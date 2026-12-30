package bmc

import (
	"context"
	"strings"
	"time"

	"github.com/dustinnoe/simverse/internal/snmpserver"
	"github.com/gosnmp/gosnmp"
)

// HandleSNMP serves SNMPv1/v2c queries (MIB-II, ENTITY-MIB, and vendor BMC
// firmware/health/power OIDs) via snmpserver.ServePDU.
func (t *Twin) HandleSNMP(ctx context.Context, pdu []byte) ([]byte, error) {
	t.mu.Lock()
	st := t.loadStateLocked(ctx)
	t.mu.Unlock()

	return snmpserver.ServePDU(pdu, st.effectiveCommunity(), t.buildMIB(st))
}

func (t *Twin) buildMIB(st DeviceState) map[string]gosnmp.SnmpPDU {
	prof := st.effectiveProfile()
	uptimeTicks := uint32(time.Since(t.startedAt).Milliseconds() / 10)
	sysObjID := st.SNMP.SysObjectID
	if sysObjID == "" {
		sysObjID = prof.SNMPSysObjectID
	}
	if !strings.HasPrefix(sysObjID, ".") {
		sysObjID = "." + sysObjID
	}

	inletTempC := 24
	if st.PowerState == "Off" {
		inletTempC = 23
	}

	mib := map[string]gosnmp.SnmpPDU{
		// MIB-II System Group
		"1.3.6.1.2.1.1.1.0": {Type: gosnmp.OctetString, Value: st.SNMP.SysDescr},
		"1.3.6.1.2.1.1.2.0": {Type: gosnmp.ObjectIdentifier, Value: sysObjID},
		"1.3.6.1.2.1.1.3.0": {Type: gosnmp.TimeTicks, Value: uptimeTicks},
		"1.3.6.1.2.1.1.4.0": {Type: gosnmp.OctetString, Value: st.SNMP.SysContact},
		"1.3.6.1.2.1.1.5.0": {Type: gosnmp.OctetString, Value: st.Hostname},
		"1.3.6.1.2.1.1.6.0": {Type: gosnmp.OctetString, Value: st.SNMP.SysLocation},
		"1.3.6.1.2.1.1.7.0": {Type: gosnmp.Integer, Value: 72},

		// MIB-II Interfaces (dedicated BMC management NIC)
		"1.3.6.1.2.1.2.1.0":     {Type: gosnmp.Integer, Value: 1},
		"1.3.6.1.2.1.2.2.1.2.1": {Type: gosnmp.OctetString, Value: "bmc0"},
		"1.3.6.1.2.1.2.2.1.7.1": {Type: gosnmp.Integer, Value: 1},
		"1.3.6.1.2.1.2.2.1.8.1": {Type: gosnmp.Integer, Value: 1},

		// ENTITY-MIB (RFC 4133)
		"1.3.6.1.2.1.47.1.1.1.1.2.1":  {Type: gosnmp.OctetString, Value: st.Model},
		"1.3.6.1.2.1.47.1.1.1.1.9.1":  {Type: gosnmp.OctetString, Value: st.FirmwareVersion},
		"1.3.6.1.2.1.47.1.1.1.1.10.1": {Type: gosnmp.OctetString, Value: st.BiosVersion},
		"1.3.6.1.2.1.47.1.1.1.1.11.1": {Type: gosnmp.OctetString, Value: st.SerialNumber},
		"1.3.6.1.2.1.47.1.1.1.1.12.1": {Type: gosnmp.OctetString, Value: st.Manufacturer},
	}

	// Vendor-specific BMC firmware, health, power, and temperature OIDs.
	switch prof.ID {
	case "dell_idrac9":
		// IDRAC-MIB-SMIv2 (.1.3.6.1.4.1.674.10892.5.*)
		healthCode := 3 // 3=ok, 4=nonCritical, 5=critical
		if strings.EqualFold(st.Health, "Warning") {
			healthCode = 4
		} else if strings.EqualFold(st.Health, "Critical") {
			healthCode = 5
		}
		powerCode := 4 // 4=on, 3=off
		if st.PowerState == "Off" {
			powerCode = 3
		}
		mib["1.3.6.1.4.1.674.10892.5.1.1.2.0"] = gosnmp.SnmpPDU{Type: gosnmp.OctetString, Value: st.BMCName}
		mib["1.3.6.1.4.1.674.10892.5.1.1.8.0"] = gosnmp.SnmpPDU{Type: gosnmp.OctetString, Value: st.FirmwareVersion}
		mib["1.3.6.1.4.1.674.10892.5.1.3.2.0"] = gosnmp.SnmpPDU{Type: gosnmp.OctetString, Value: st.SerialNumber}
		mib["1.3.6.1.4.1.674.10892.5.1.3.12.0"] = gosnmp.SnmpPDU{Type: gosnmp.OctetString, Value: st.Model}
		mib["1.3.6.1.4.1.674.10892.5.2.1.0"] = gosnmp.SnmpPDU{Type: gosnmp.Integer, Value: healthCode}
		mib["1.3.6.1.4.1.674.10892.5.2.4.0"] = gosnmp.SnmpPDU{Type: gosnmp.Integer, Value: powerCode}
		mib["1.3.6.1.4.1.674.10892.5.4.600.20.1.6.1.1"] = gosnmp.SnmpPDU{Type: gosnmp.Integer, Value: inletTempC * 10}

	case "hpe_ilo6":
		// CPQSM2-MIB & CPQHLTH-MIB (.1.3.6.1.4.1.232.*)
		cond := 2 // 2=ok, 3=degraded, 4=failed
		if strings.EqualFold(st.Health, "Warning") {
			cond = 3
		} else if strings.EqualFold(st.Health, "Critical") {
			cond = 4
		}
		mib["1.3.6.1.4.1.232.2.2.2.1.0"] = gosnmp.SnmpPDU{Type: gosnmp.OctetString, Value: st.SerialNumber}
		mib["1.3.6.1.4.1.232.2.2.4.2.0"] = gosnmp.SnmpPDU{Type: gosnmp.OctetString, Value: st.Model}
		mib["1.3.6.1.4.1.232.6.1.3.0"] = gosnmp.SnmpPDU{Type: gosnmp.Integer, Value: cond}
		mib["1.3.6.1.4.1.232.6.2.6.8.1.4.0.1"] = gosnmp.SnmpPDU{Type: gosnmp.Integer, Value: inletTempC}
		mib["1.3.6.1.4.1.232.9.2.2.1.0"] = gosnmp.SnmpPDU{Type: gosnmp.OctetString, Value: st.BMCName}
		mib["1.3.6.1.4.1.232.9.2.2.2.0"] = gosnmp.SnmpPDU{Type: gosnmp.OctetString, Value: st.FirmwareVersion}

	case "supermicro_bmc":
		// SUPERMICRO-HEALTH-MIB (.1.3.6.1.4.1.10876.*)
		mib["1.3.6.1.4.1.10876.101.1.1.1.0"] = gosnmp.SnmpPDU{Type: gosnmp.OctetString, Value: st.BMCName}
		mib["1.3.6.1.4.1.10876.101.1.1.2.0"] = gosnmp.SnmpPDU{Type: gosnmp.OctetString, Value: st.FirmwareVersion}
		mib["1.3.6.1.4.1.10876.101.1.1.3.0"] = gosnmp.SnmpPDU{Type: gosnmp.OctetString, Value: st.Model}
		mib["1.3.6.1.4.1.10876.101.1.1.4.0"] = gosnmp.SnmpPDU{Type: gosnmp.OctetString, Value: st.SerialNumber}
		mib["1.3.6.1.4.1.10876.101.1.1.5.0"] = gosnmp.SnmpPDU{Type: gosnmp.OctetString, Value: st.Health}
		mib["1.3.6.1.4.1.10876.101.1.1.6.0"] = gosnmp.SnmpPDU{Type: gosnmp.OctetString, Value: st.PowerState}
		mib["1.3.6.1.4.1.10876.101.1.1.7.0"] = gosnmp.SnmpPDU{Type: gosnmp.Integer, Value: inletTempC}

	case "lenovo_xcc":
		// LENOVO-XCC-MIB (.1.3.6.1.4.1.19046.*)
		healthStat := 255 // 255=normal, 4=non-critical, 2=critical
		if strings.EqualFold(st.Health, "Warning") {
			healthStat = 4
		} else if strings.EqualFold(st.Health, "Critical") {
			healthStat = 2
		}
		mib["1.3.6.1.4.1.19046.11.1.1.1.0"] = gosnmp.SnmpPDU{Type: gosnmp.OctetString, Value: st.BMCName}
		mib["1.3.6.1.4.1.19046.11.1.1.2.0"] = gosnmp.SnmpPDU{Type: gosnmp.OctetString, Value: st.FirmwareVersion}
		mib["1.3.6.1.4.1.19046.11.1.1.3.0"] = gosnmp.SnmpPDU{Type: gosnmp.OctetString, Value: st.Model}
		mib["1.3.6.1.4.1.19046.11.1.1.4.0"] = gosnmp.SnmpPDU{Type: gosnmp.OctetString, Value: st.SerialNumber}
		mib["1.3.6.1.4.1.19046.11.1.1.5.0"] = gosnmp.SnmpPDU{Type: gosnmp.Integer, Value: healthStat}
		mib["1.3.6.1.4.1.19046.11.1.1.6.0"] = gosnmp.SnmpPDU{Type: gosnmp.OctetString, Value: st.PowerState}
		mib["1.3.6.1.4.1.19046.11.1.1.7.0"] = gosnmp.SnmpPDU{Type: gosnmp.Integer, Value: inletTempC}
	}

	return mib
}
