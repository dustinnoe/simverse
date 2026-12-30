package printer

import (
	"context"
	"fmt"
	"time"

	"github.com/dustinnoe/simverse/internal/snmpserver"
	"github.com/gosnmp/gosnmp"
)

// HandleSNMP serves SNMPv1/v2c Get, GetNext, and GetBulk queries against MIB-II,
// Host-Resources-MIB (RFC 2790), and Printer-MIB (RFC 3805).
func (t *Twin) HandleSNMP(ctx context.Context, pdu []byte) ([]byte, error) {
	t.mu.Lock()
	st := t.loadStateLocked(ctx)
	t.mu.Unlock()

	return snmpserver.ServePDU(pdu, st.effectiveCommunity(), t.buildMIB(st))
}

func (t *Twin) buildMIB(st DeviceState) map[string]gosnmp.SnmpPDU {
	uptimeTicks := uint32(time.Since(t.startedAt).Milliseconds() / 10)
	sysObjID := st.effectiveSysObjectID()

	hrDevStatus := 2 // running
	hrPrtStatus := 3 // idle
	errBits := []byte{0x00, 0x00}
	if !st.Online {
		hrDevStatus = 5 // down
		hrPrtStatus = 1 // other
		errBits[0] |= 0x08 // offline
	} else if st.emptyToner() {
		hrDevStatus = 5 // down
		errBits[0] |= 0x10 // noToner
	} else if st.lowToner() {
		hrDevStatus = 3 // warning
		errBits[0] |= 0x20 // lowToner
	} else if st.activeJobCount() > 0 {
		hrPrtStatus = 4 // printing
	}

	mib := map[string]gosnmp.SnmpPDU{
		// MIB-II System Group (1.3.6.1.2.1.1.*)
		"1.3.6.1.2.1.1.1.0": {Type: gosnmp.OctetString, Value: st.effectiveSysDescr()},
		"1.3.6.1.2.1.1.2.0": {Type: gosnmp.ObjectIdentifier, Value: sysObjID},
		"1.3.6.1.2.1.1.3.0": {Type: gosnmp.TimeTicks, Value: uptimeTicks},
		"1.3.6.1.2.1.1.4.0": {Type: gosnmp.OctetString, Value: st.SNMP.SysContact},
		"1.3.6.1.2.1.1.5.0": {Type: gosnmp.OctetString, Value: st.Hostname},
		"1.3.6.1.2.1.1.6.0": {Type: gosnmp.OctetString, Value: st.SNMP.SysLocation},
		"1.3.6.1.2.1.1.7.0": {Type: gosnmp.Integer, Value: 72},

		// MIB-II Interfaces Group (1.3.6.1.2.1.2.*)
		"1.3.6.1.2.1.2.1.0":       {Type: gosnmp.Integer, Value: 1},
		"1.3.6.1.2.1.2.2.1.1.1":   {Type: gosnmp.Integer, Value: 1},
		"1.3.6.1.2.1.2.2.1.2.1":   {Type: gosnmp.OctetString, Value: "eth0"},
		"1.3.6.1.2.1.2.2.1.6.1":   {Type: gosnmp.OctetString, Value: parseMACBytes(st.MACAddress)},
		"1.3.6.1.2.1.2.2.1.7.1":   {Type: gosnmp.Integer, Value: 1},
		"1.3.6.1.2.1.2.2.1.8.1":   {Type: gosnmp.Integer, Value: 1},

		// Host-Resources-MIB hrDeviceTable (1.3.6.1.2.1.25.3.2.1.*)
		"1.3.6.1.2.1.25.3.2.1.1.1": {Type: gosnmp.Integer, Value: 1},
		"1.3.6.1.2.1.25.3.2.1.2.1": {Type: gosnmp.ObjectIdentifier, Value: ".1.3.6.1.2.1.25.3.1.5"}, // hrDevicePrinter
		"1.3.6.1.2.1.25.3.2.1.3.1": {Type: gosnmp.OctetString, Value: st.Model},
		"1.3.6.1.2.1.25.3.2.1.4.1": {Type: gosnmp.ObjectIdentifier, Value: sysObjID},
		"1.3.6.1.2.1.25.3.2.1.5.1": {Type: gosnmp.Integer, Value: hrDevStatus},
		"1.3.6.1.2.1.25.3.2.1.6.1": {Type: gosnmp.Counter32, Value: uint32(0)},

		// Host-Resources-MIB hrPrinterTable (1.3.6.1.2.1.25.3.5.1.*)
		"1.3.6.1.2.1.25.3.5.1.1.1": {Type: gosnmp.Integer, Value: hrPrtStatus},
		"1.3.6.1.2.1.25.3.5.1.2.1": {Type: gosnmp.OctetString, Value: errBits},

		// Printer-MIB prtGeneralTable (1.3.6.1.2.1.43.5.1.1.*)
		"1.3.6.1.2.1.43.5.1.1.16.1": {Type: gosnmp.OctetString, Value: st.Hostname}, // prtGeneralPrinterName
		"1.3.6.1.2.1.43.5.1.1.17.1": {Type: gosnmp.OctetString, Value: st.Serial},   // prtGeneralSerialNumber

		// Printer-MIB prtCoverTable (1.3.6.1.2.1.43.6.1.1.*)
		"1.3.6.1.2.1.43.6.1.1.2.1.1": {Type: gosnmp.OctetString, Value: "Top Cover"},
		"1.3.6.1.2.1.43.6.1.1.3.1.1": {Type: gosnmp.Integer, Value: 4}, // coverClosed

		// Printer-MIB prtMarkerTable (1.3.6.1.2.1.43.10.2.1.*)
		"1.3.6.1.2.1.43.10.2.1.4.1.1": {Type: gosnmp.Counter32, Value: uint32(st.PageCount)},        // prtMarkerLifeCount
		"1.3.6.1.2.1.43.10.2.1.5.1.1": {Type: gosnmp.Counter32, Value: uint32(st.SessionPageCount)}, // prtMarkerPowerOnCount

		// Printer-MIB prtConsoleDisplayBufferTable (1.3.6.1.2.1.43.16.5.1.*)
		"1.3.6.1.2.1.43.16.5.1.2.1.1": {Type: gosnmp.OctetString, Value: st.DisplayMessage}, // prtConsoleDisplayBufferText
	}

	// Printer-MIB prtInputTable (1.3.6.1.2.1.43.8.2.1.*)
	for i, tray := range st.Trays {
		idx := tray.Index
		if idx <= 0 {
			idx = i + 1
		}
		mib[fmt.Sprintf("1.3.6.1.2.1.43.8.2.1.9.1.%d", idx)] = gosnmp.SnmpPDU{Type: gosnmp.Integer, Value: tray.MaxCapacity}
		mib[fmt.Sprintf("1.3.6.1.2.1.43.8.2.1.10.1.%d", idx)] = gosnmp.SnmpPDU{Type: gosnmp.Integer, Value: tray.Level}
		mib[fmt.Sprintf("1.3.6.1.2.1.43.8.2.1.13.1.%d", idx)] = gosnmp.SnmpPDU{Type: gosnmp.OctetString, Value: tray.Name}
		mib[fmt.Sprintf("1.3.6.1.2.1.43.8.2.1.18.1.%d", idx)] = gosnmp.SnmpPDU{Type: gosnmp.OctetString, Value: tray.Description}
	}

	// Printer-MIB prtMarkerSuppliesTable (1.3.6.1.2.1.43.11.1.1.*) & prtMarkerColorantTable (1.3.6.1.2.1.43.12.1.1.*)
	for i, sup := range st.Supplies {
		idx := sup.Index
		if idx <= 0 {
			idx = i + 1
		}
		mib[fmt.Sprintf("1.3.6.1.2.1.43.11.1.1.2.1.%d", idx)] = gosnmp.SnmpPDU{Type: gosnmp.Integer, Value: 1}              // prtMarkerSuppliesMarkerIndex
		mib[fmt.Sprintf("1.3.6.1.2.1.43.11.1.1.3.1.%d", idx)] = gosnmp.SnmpPDU{Type: gosnmp.Integer, Value: idx}            // prtMarkerSuppliesColorantIndex
		mib[fmt.Sprintf("1.3.6.1.2.1.43.11.1.1.4.1.%d", idx)] = gosnmp.SnmpPDU{Type: gosnmp.Integer, Value: 3}              // supplyThatIsConsumed
		mib[fmt.Sprintf("1.3.6.1.2.1.43.11.1.1.5.1.%d", idx)] = gosnmp.SnmpPDU{Type: gosnmp.Integer, Value: 3}              // toner
		mib[fmt.Sprintf("1.3.6.1.2.1.43.11.1.1.6.1.%d", idx)] = gosnmp.SnmpPDU{Type: gosnmp.OctetString, Value: sup.Description}
		mib[fmt.Sprintf("1.3.6.1.2.1.43.11.1.1.7.1.%d", idx)] = gosnmp.SnmpPDU{Type: gosnmp.Integer, Value: 19}             // percent
		mib[fmt.Sprintf("1.3.6.1.2.1.43.11.1.1.8.1.%d", idx)] = gosnmp.SnmpPDU{Type: gosnmp.Integer, Value: sup.MaxCapacity}
		mib[fmt.Sprintf("1.3.6.1.2.1.43.11.1.1.9.1.%d", idx)] = gosnmp.SnmpPDU{Type: gosnmp.Integer, Value: sup.Level}
		mib[fmt.Sprintf("1.3.6.1.2.1.43.12.1.1.4.1.%d", idx)] = gosnmp.SnmpPDU{Type: gosnmp.OctetString, Value: sup.Color}
	}

	return mib
}
