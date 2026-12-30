package iot

import (
	"context"
	"encoding/binary"
	"fmt"
	"net"
)

const (
	bvlcTypeBACnetIP         byte = 0x81
	bvlcOriginalUnicast      byte = 0x0A
	bvlcOriginalBroadcast    byte = 0x0B
	bacnetNPDUVersion1       byte = 0x01
	bacnetAPDUConfirmedReq   byte = 0x00
	bacnetAPDUUnconfirmedReq byte = 0x10
	bacnetAPDUComplexAck     byte = 0x30
	bacnetServiceIAm         byte = 0x00
	bacnetServiceWhoIs       byte = 0x08
	bacnetServiceReadProp    byte = 0x0C
	bacnetObjTypeDevice           = 8
)

func (t *Twin) handleBACnetPacket(ctx context.Context, remoteAddr net.Addr, pkt []byte) ([]byte, error) {
	if len(pkt) < 8 {
		return nil, nil
	}
	if pkt[0] != bvlcTypeBACnetIP {
		return nil, nil
	}
	bvlcFunc := pkt[1]
	if bvlcFunc != bvlcOriginalUnicast && bvlcFunc != bvlcOriginalBroadcast {
		return nil, nil
	}
	bvlcLen := int(binary.BigEndian.Uint16(pkt[2:4]))
	if bvlcLen < 8 || bvlcLen > len(pkt) {
		bvlcLen = len(pkt)
	}
	npdu := pkt[4:bvlcLen]
	if len(npdu) < 4 || npdu[0] != bacnetNPDUVersion1 {
		return nil, nil
	}

	ctrl := npdu[1]
	if (ctrl & 0x80) != 0 {
		// Network-layer message (not an APDU).
		return nil, nil
	}
	off := 2
	if (ctrl & 0x20) != 0 { // DNET + DLEN + DADR + HopCount
		if off+3 > len(npdu) {
			return nil, nil
		}
		dlen := int(npdu[off+2])
		off += 3 + dlen
	}
	if (ctrl & 0x08) != 0 { // SNET + SLEN + SADR
		if off+3 > len(npdu) {
			return nil, nil
		}
		slen := int(npdu[off+2])
		off += 3 + slen
	}
	if (ctrl & 0x20) != 0 { // Hop count follows DADR/SADR
		off++
	}
	if off >= len(npdu) {
		return nil, nil
	}
	apdu := npdu[off:]
	if len(apdu) < 2 {
		return nil, nil
	}

	t.mu.Lock()
	st := t.loadStateLocked(ctx)
	t.mu.Unlock()

	apduType := apdu[0] & 0xF0
	switch apduType {
	case bacnetAPDUUnconfirmedReq:
		service := apdu[1]
		if service != bacnetServiceWhoIs {
			return nil, nil
		}
		low, high, hasRange := parseWhoIsRange(apdu[2:])
		if hasRange && (st.BACnet.DeviceID < low || st.BACnet.DeviceID > high) {
			return nil, nil
		}

		respFunc := bvlcOriginalBroadcast
		if bvlcFunc == bvlcOriginalUnicast {
			respFunc = bvlcOriginalUnicast
		}
		iam := buildBACnetIAm(respFunc, st.BACnet.DeviceID, st.BACnet.VendorID)

		remote := ""
		if remoteAddr != nil {
			remote = remoteAddr.String()
		}
		t.emitEvent("iot", "info", "bacnet", fmt.Sprintf("BACnet Who-Is answered with I-Am (device=%d vendor=%d)", st.BACnet.DeviceID, st.BACnet.VendorID), map[string]any{
			"device_id":   st.BACnet.DeviceID,
			"vendor_id":   st.BACnet.VendorID,
			"remote_addr": remote,
		})
		return iam, nil

	case bacnetAPDUConfirmedReq:
		return t.handleBACnetConfirmed(apdu, st), nil

	default:
		return nil, nil
	}
}

func parseWhoIsRange(payload []byte) (low, high uint32, hasRange bool) {
	if len(payload) == 0 {
		return 0, 0, false
	}
	off := 0
	var gotLow, gotHigh bool
	for off < len(payload) {
		tag := payload[off]
		off++
		tagNum := (tag >> 4) & 0x0F
		isContext := (tag & 0x08) != 0
		lvt := int(tag & 0x07)
		if !isContext || lvt == 0 || lvt > 4 || off+lvt > len(payload) {
			break
		}
		var val uint32
		for i := 0; i < lvt; i++ {
			val = (val << 8) | uint32(payload[off+i])
		}
		off += lvt
		if tagNum == 0 {
			low = val
			gotLow = true
		} else if tagNum == 1 {
			high = val
			gotHigh = true
		}
	}
	if gotLow && gotHigh {
		return low, high, true
	}
	return 0, 0, false
}

// buildBACnetIAm constructs a standards-compliant BACnet/IP I-Am Unconfirmed-Request packet.
func buildBACnetIAm(bvlcFunc byte, deviceInstance uint32, vendorID uint16) []byte {
	objID := (uint32(bacnetObjTypeDevice) << 22) | (deviceInstance & 0x3FFFFF)

	apdu := make([]byte, 0, 20)
	apdu = append(apdu,
		bacnetAPDUUnconfirmedReq, // Unconfirmed-Request PDU
		bacnetServiceIAm,         // I-Am service choice (0x00)
		0xC4,                     // Application Tag 12 (ObjectIdentifier), length 4
		byte(objID>>24),
		byte(objID>>16),
		byte(objID>>8),
		byte(objID),
		0x22, 0x05, 0xC4, // Application Tag 2 (Unsigned), Max APDU Length Accepted = 1476
		0x91, 0x03, // Application Tag 9 (Enumerated), Segmentation Supported = no-segmentation (3)
	)
	if vendorID <= 0xFF {
		apdu = append(apdu, 0x21, byte(vendorID))
	} else {
		apdu = append(apdu, 0x22, byte(vendorID>>8), byte(vendorID))
	}

	npdu := []byte{bacnetNPDUVersion1, 0x00}
	totalLen := 4 + len(npdu) + len(apdu)

	out := make([]byte, 0, totalLen)
	out = append(out,
		bvlcTypeBACnetIP,
		bvlcFunc,
		byte(totalLen>>8),
		byte(totalLen),
	)
	out = append(out, npdu...)
	out = append(out, apdu...)
	return out
}

// handleBACnetConfirmed handles basic BACnet ReadProperty requests for device metadata.
func (t *Twin) handleBACnetConfirmed(apdu []byte, st DeviceState) []byte {
	// Confirmed-Request header: [pduType|flags][maxSegs/maxResp][invokeID][serviceChoice]...
	if len(apdu) < 4 {
		return nil
	}
	segmented := (apdu[0] & 0x08) != 0
	off := 2
	invokeID := apdu[off]
	off++
	if segmented {
		off += 2 // sequence number + proposed window size
	}
	if off >= len(apdu) {
		return nil
	}
	service := apdu[off]
	off++
	if service != bacnetServiceReadProp {
		return nil
	}

	// Parse Context Tag 0 (ObjectIdentifier, 4 bytes) and Context Tag 1 (PropertyIdentifier, 1..4 bytes).
	if off+5 > len(apdu) || apdu[off] != 0x0C {
		return nil
	}
	objID := binary.BigEndian.Uint32(apdu[off+1 : off+5])
	off += 5
	if off >= len(apdu) || (apdu[off]&0xF8) != 0x18 {
		return nil
	}
	propLen := int(apdu[off] & 0x07)
	off++
	if propLen == 0 || propLen > 4 || off+propLen > len(apdu) {
		return nil
	}
	var propID uint32
	for i := 0; i < propLen; i++ {
		propID = (propID << 8) | uint32(apdu[off+i])
	}

	var valueStr string
	switch propID {
	case 77: // object-name
		valueStr = st.BACnet.ObjectName
	case 70: // model-name
		valueStr = st.Model
	case 121: // vendor-name
		valueStr = st.Manufacturer
	case 44: // firmware-revision
		valueStr = st.Firmware.Version
	case 12: // application-software-version
		valueStr = st.Firmware.Version
	case 28: // description
		valueStr = st.SNMP.SysDescr
	default:
		return nil
	}

	// Build Complex-ACK ReadProperty response with CharacterString value.
	strBytes := append([]byte{0x00}, []byte(valueStr)...) // 0x00 = ANSI X3.4 / UTF-8
	respAPDU := make([]byte, 0, 24+len(strBytes))
	respAPDU = append(respAPDU,
		bacnetAPDUComplexAck,
		invokeID,
		bacnetServiceReadProp,
		0x0C, byte(objID>>24), byte(objID>>16), byte(objID>>8), byte(objID),
		0x19, byte(propID),
		0x3E, // Opening tag 3 (propertyValue)
	)
	// Application Tag 7 (CharacterString)
	if len(strBytes) < 5 {
		respAPDU = append(respAPDU, byte(0x70|len(strBytes)))
	} else {
		respAPDU = append(respAPDU, 0x75, byte(len(strBytes)))
	}
	respAPDU = append(respAPDU, strBytes...)
	respAPDU = append(respAPDU, 0x3F) // Closing tag 3

	npdu := []byte{bacnetNPDUVersion1, 0x00}
	totalLen := 4 + len(npdu) + len(respAPDU)
	out := make([]byte, 0, totalLen)
	out = append(out, bvlcTypeBACnetIP, bvlcOriginalUnicast, byte(totalLen>>8), byte(totalLen))
	out = append(out, npdu...)
	out = append(out, respAPDU...)
	return out
}
