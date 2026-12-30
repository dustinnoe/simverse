package ics

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"time"
)

// Modbus function codes.
const (
	fcReadCoils              byte = 0x01
	fcReadDiscreteInputs     byte = 0x02
	fcReadHoldingRegisters   byte = 0x03
	fcReadInputRegisters     byte = 0x04
	fcWriteSingleCoil        byte = 0x05
	fcWriteSingleRegister    byte = 0x06
	fcWriteMultipleCoils     byte = 0x0F
	fcWriteMultipleRegisters byte = 0x10
	fcEncapsulatedInterface  byte = 0x2B

	meiReadDeviceIdentification byte = 0x0E
)

// Modbus exception codes.
const (
	exIllegalFunction         byte = 0x01
	exIllegalDataAddress      byte = 0x02
	exIllegalDataValue        byte = 0x03
	exServerDeviceFailure     byte = 0x04
	exGatewayTargetNoResponse byte = 0x0B
)

const modbusIdleTimeout = 30 * time.Second

func (t *Twin) handleModbusTCP(ctx context.Context, conn net.Conn) error {
	var hdr [7]byte
	for {
		if ctx.Err() != nil {
			return nil
		}
		_ = conn.SetReadDeadline(time.Now().Add(modbusIdleTimeout))
		if _, err := io.ReadFull(conn, hdr[:]); err != nil {
			if errors.Is(err, io.EOF) || errors.Is(err, net.ErrClosed) {
				return nil
			}
			var ne net.Error
			if errors.As(err, &ne) && ne.Timeout() {
				return nil
			}
			return err
		}

		txID := binary.BigEndian.Uint16(hdr[0:2])
		protoID := binary.BigEndian.Uint16(hdr[2:4])
		length := binary.BigEndian.Uint16(hdr[4:6])
		unitID := hdr[6]

		if protoID != 0x0000 || length < 2 || length > 1024 {
			return nil
		}

		pdu := make([]byte, int(length)-1)
		if _, err := io.ReadFull(conn, pdu); err != nil {
			return nil
		}

		respPDU := t.processModbusPDU(ctx, unitID, pdu, remoteAddrString(conn))

		frame := make([]byte, 7+len(respPDU))
		binary.BigEndian.PutUint16(frame[0:2], txID)
		binary.BigEndian.PutUint16(frame[2:4], 0x0000)
		binary.BigEndian.PutUint16(frame[4:6], uint16(1+len(respPDU)))
		frame[6] = unitID
		copy(frame[7:], respPDU)

		_ = conn.SetWriteDeadline(time.Now().Add(10 * time.Second))
		if _, err := conn.Write(frame); err != nil {
			return err
		}
	}
}

func modbusException(fc, code byte) []byte {
	return []byte{fc | 0x80, code}
}

func (t *Twin) processModbusPDU(ctx context.Context, unitID byte, pdu []byte, remote string) []byte {
	if len(pdu) == 0 {
		return modbusException(0x00, exIllegalFunction)
	}
	fc := pdu[0]

	t.mu.Lock()
	st := t.loadStateLocked(ctx)
	maxAddr := st.effectiveAddressSpace()

	if st.StrictUnitID && unitID != 0x00 && unitID != 0xFF && unitID != st.UnitID {
		t.mu.Unlock()
		return modbusException(fc, exGatewayTargetNoResponse)
	}

	switch fc {
	case fcReadCoils, fcReadDiscreteInputs:
		t.mu.Unlock()
		if len(pdu) != 5 {
			return modbusException(fc, exIllegalDataValue)
		}
		start := binary.BigEndian.Uint16(pdu[1:3])
		qty := binary.BigEndian.Uint16(pdu[3:5])
		if qty < 1 || qty > 2000 {
			return modbusException(fc, exIllegalDataValue)
		}
		if int(start)+int(qty) > maxAddr {
			return modbusException(fc, exIllegalDataAddress)
		}
		byteCount := (int(qty) + 7) / 8
		resp := make([]byte, 2+byteCount)
		resp[0] = fc
		resp[1] = byte(byteCount)
		src := st.Coils
		if fc == fcReadDiscreteInputs {
			src = st.DiscreteInputs
		}
		for i := 0; i < int(qty); i++ {
			if src[start+uint16(i)] {
				resp[2+i/8] |= 1 << uint(i%8)
			}
		}
		return resp

	case fcReadHoldingRegisters, fcReadInputRegisters:
		t.mu.Unlock()
		if len(pdu) != 5 {
			return modbusException(fc, exIllegalDataValue)
		}
		start := binary.BigEndian.Uint16(pdu[1:3])
		qty := binary.BigEndian.Uint16(pdu[3:5])
		if qty < 1 || qty > 125 {
			return modbusException(fc, exIllegalDataValue)
		}
		if int(start)+int(qty) > maxAddr {
			return modbusException(fc, exIllegalDataAddress)
		}
		resp := make([]byte, 2+int(qty)*2)
		resp[0] = fc
		resp[1] = byte(qty * 2)
		src := st.HoldingRegisters
		if fc == fcReadInputRegisters {
			src = st.InputRegisters
		}
		for i := 0; i < int(qty); i++ {
			binary.BigEndian.PutUint16(resp[2+i*2:4+i*2], src[start+uint16(i)])
		}
		return resp

	case fcWriteSingleCoil:
		if len(pdu) != 5 {
			t.mu.Unlock()
			return modbusException(fc, exIllegalDataValue)
		}
		addr := binary.BigEndian.Uint16(pdu[1:3])
		rawVal := binary.BigEndian.Uint16(pdu[3:5])
		var val bool
		switch rawVal {
		case 0xFF00:
			val = true
		case 0x0000:
			val = false
		default:
			t.mu.Unlock()
			return modbusException(fc, exIllegalDataValue)
		}
		if int(addr) >= maxAddr {
			t.mu.Unlock()
			return modbusException(fc, exIllegalDataAddress)
		}
		prev := st.Coils[addr]
		st.Coils[addr] = val
		if err := t.saveStateLocked(ctx, st); err != nil {
			t.mu.Unlock()
			return modbusException(fc, exServerDeviceFailure)
		}
		mode := st.Mode
		t.mu.Unlock()

		t.emitTelemetry("ics", "warn", "modbus",
			fmt.Sprintf("Modbus FC 0x05 write single coil %d = %v (was %v)", addr, val, prev),
			map[string]any{
				"function_code": int(fc),
				"unit_id":       int(unitID),
				"address":       int(addr),
				"value":         val,
				"previous":      prev,
				"plc_mode":      mode,
				"remote_addr":   remote,
			})
		resp := make([]byte, 5)
		copy(resp, pdu[:5])
		return resp

	case fcWriteSingleRegister:
		if len(pdu) != 5 {
			t.mu.Unlock()
			return modbusException(fc, exIllegalDataValue)
		}
		addr := binary.BigEndian.Uint16(pdu[1:3])
		val := binary.BigEndian.Uint16(pdu[3:5])
		if int(addr) >= maxAddr {
			t.mu.Unlock()
			return modbusException(fc, exIllegalDataAddress)
		}
		prev := st.HoldingRegisters[addr]
		st.HoldingRegisters[addr] = val
		if err := t.saveStateLocked(ctx, st); err != nil {
			t.mu.Unlock()
			return modbusException(fc, exServerDeviceFailure)
		}
		mode := st.Mode
		t.mu.Unlock()

		t.emitTelemetry("ics", "warn", "modbus",
			fmt.Sprintf("Modbus FC 0x06 write single holding register %d = %d (was %d)", addr, val, prev),
			map[string]any{
				"function_code": int(fc),
				"unit_id":       int(unitID),
				"address":       int(addr),
				"value":         int(val),
				"previous":      int(prev),
				"plc_mode":      mode,
				"remote_addr":   remote,
			})
		resp := make([]byte, 5)
		copy(resp, pdu[:5])
		return resp

	case fcWriteMultipleCoils:
		if len(pdu) < 6 {
			t.mu.Unlock()
			return modbusException(fc, exIllegalDataValue)
		}
		start := binary.BigEndian.Uint16(pdu[1:3])
		qty := binary.BigEndian.Uint16(pdu[3:5])
		byteCount := int(pdu[5])
		expectedBytes := (int(qty) + 7) / 8
		if qty < 1 || qty > 1968 || byteCount != expectedBytes || len(pdu) != 6+byteCount {
			t.mu.Unlock()
			return modbusException(fc, exIllegalDataValue)
		}
		if int(start)+int(qty) > maxAddr {
			t.mu.Unlock()
			return modbusException(fc, exIllegalDataAddress)
		}
		values := make([]bool, int(qty))
		for i := 0; i < int(qty); i++ {
			v := (pdu[6+i/8] & (1 << uint(i%8))) != 0
			st.Coils[start+uint16(i)] = v
			values[i] = v
		}
		if err := t.saveStateLocked(ctx, st); err != nil {
			t.mu.Unlock()
			return modbusException(fc, exServerDeviceFailure)
		}
		mode := st.Mode
		t.mu.Unlock()

		t.emitTelemetry("ics", "warn", "modbus",
			fmt.Sprintf("Modbus FC 0x0F write %d coils starting at %d", qty, start),
			map[string]any{
				"function_code": int(fc),
				"unit_id":       int(unitID),
				"start_address": int(start),
				"quantity":      int(qty),
				"values":        values,
				"plc_mode":      mode,
				"remote_addr":   remote,
			})
		resp := make([]byte, 5)
		copy(resp, pdu[:5])
		return resp

	case fcWriteMultipleRegisters:
		if len(pdu) < 6 {
			t.mu.Unlock()
			return modbusException(fc, exIllegalDataValue)
		}
		start := binary.BigEndian.Uint16(pdu[1:3])
		qty := binary.BigEndian.Uint16(pdu[3:5])
		byteCount := int(pdu[5])
		if qty < 1 || qty > 123 || byteCount != int(qty)*2 || len(pdu) != 6+byteCount {
			t.mu.Unlock()
			return modbusException(fc, exIllegalDataValue)
		}
		if int(start)+int(qty) > maxAddr {
			t.mu.Unlock()
			return modbusException(fc, exIllegalDataAddress)
		}
		values := make([]int, int(qty))
		for i := 0; i < int(qty); i++ {
			v := binary.BigEndian.Uint16(pdu[6+i*2 : 8+i*2])
			st.HoldingRegisters[start+uint16(i)] = v
			values[i] = int(v)
		}
		if err := t.saveStateLocked(ctx, st); err != nil {
			t.mu.Unlock()
			return modbusException(fc, exServerDeviceFailure)
		}
		mode := st.Mode
		t.mu.Unlock()

		t.emitTelemetry("ics", "warn", "modbus",
			fmt.Sprintf("Modbus FC 0x10 write %d holding registers starting at %d", qty, start),
			map[string]any{
				"function_code": int(fc),
				"unit_id":       int(unitID),
				"start_address": int(start),
				"quantity":      int(qty),
				"values":        values,
				"plc_mode":      mode,
				"remote_addr":   remote,
			})
		resp := make([]byte, 5)
		copy(resp, pdu[:5])
		return resp

	case fcEncapsulatedInterface:
		t.mu.Unlock()
		return buildModbusDeviceIDResponse(st, pdu)

	default:
		t.mu.Unlock()
		return modbusException(fc, exIllegalFunction)
	}
}

func buildModbusDeviceIDResponse(st DeviceState, pdu []byte) []byte {
	if len(pdu) < 4 {
		return modbusException(fcEncapsulatedInterface, exIllegalDataValue)
	}
	meiType := pdu[1]
	if meiType != meiReadDeviceIdentification {
		return modbusException(fcEncapsulatedInterface, exIllegalFunction)
	}
	readDevIDCode := pdu[2]
	objID := pdu[3]

	p := st.effectiveProfile()
	type meiObj struct {
		id  byte
		val string
	}
	allObjs := []meiObj{
		{0x00, st.VendorName},
		{0x01, st.ProductCode},
		{0x02, st.Firmware},
		{0x03, p.VendorURL},
		{0x04, st.Model},
		{0x05, st.OrderNumber},
		{0x06, st.PlantID},
	}

	var selected []meiObj
	switch readDevIDCode {
	case 0x01: // Basic Device Identification (0x00..0x02)
		for _, o := range allObjs[:3] {
			if o.id >= objID {
				selected = append(selected, o)
			}
		}
		if len(selected) == 0 {
			selected = allObjs[:3]
		}
	case 0x02, 0x03: // Regular / Extended Device Identification (0x00..0x06)
		for _, o := range allObjs {
			if o.id >= objID {
				selected = append(selected, o)
			}
		}
		if len(selected) == 0 {
			selected = allObjs
		}
	case 0x04: // Individual access
		for _, o := range allObjs {
			if o.id == objID {
				selected = append(selected, o)
				break
			}
		}
		if len(selected) == 0 {
			return modbusException(fcEncapsulatedInterface, exIllegalDataAddress)
		}
	default:
		return modbusException(fcEncapsulatedInterface, exIllegalDataValue)
	}

	resp := []byte{
		fcEncapsulatedInterface,
		meiReadDeviceIdentification,
		readDevIDCode,
		0x82, // Conformity level: Regular identification (stream + individual)
		0x00, // More Follows: no
		0x00, // Next Object ID
		byte(len(selected)),
	}
	for _, o := range selected {
		b := []byte(o.val)
		if len(b) > 200 {
			b = b[:200]
		}
		resp = append(resp, o.id, byte(len(b)))
		resp = append(resp, b...)
	}
	return resp
}

func remoteAddrString(conn net.Conn) string {
	if conn == nil || conn.RemoteAddr() == nil {
		return ""
	}
	return conn.RemoteAddr().String()
}
