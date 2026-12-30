package facility

import (
	"context"
	"fmt"
	"math"
	"strings"
	"time"

	"github.com/dustinnoe/simverse/internal/snmpserver"
	"github.com/gosnmp/gosnmp"
)

// HandleSNMP serves SNMPv1/v2c queries against live persisted power or VoIP state.
func (t *Twin) HandleSNMP(ctx context.Context, pdu []byte) ([]byte, error) {
	t.mu.Lock()
	st := t.loadStateLocked(ctx)
	t.mu.Unlock()

	expected := st.SNMP.Community
	resp, err := snmpserver.ServePDU(pdu, expected, t.buildMIB(st))
	if err == nil && resp == nil && expected != "" {
		// Community mismatch (or unsupported PDU) dropped silently like a real agent.
		helper := &gosnmp.GoSNMP{Version: gosnmp.Version2c}
		if pkt, decErr := helper.SnmpDecodePacket(pdu); decErr == nil && pkt.Community != expected {
			t.emitTelemetry("auth", "warn", "snmp",
				fmt.Sprintf("SNMP authentication failed: invalid community %q", pkt.Community),
				map[string]any{
					"profile":   st.Profile,
					"community": pkt.Community,
				},
			)
		}
	}
	return resp, err
}

func (t *Twin) buildMIB(st DeviceState) map[string]gosnmp.SnmpPDU {
	uptimeTicks := uint32(time.Since(t.startedAt).Milliseconds() / 10)
	sysObjID := st.SNMP.SysObjectID
	if sysObjID == "" {
		sysObjID = st.effectiveProfile().SysObjectID
	}
	if !strings.HasPrefix(sysObjID, ".") {
		sysObjID = "." + sysObjID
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
	}

	if st.Category == CategoryPower {
		addRFC1628UPSMIB(mib, st)
		switch st.Profile {
		case ProfileAPCUPS:
			addAPCPowerNetMIB(mib, st)
		case ProfileEatonUPS:
			addEatonXUPSMIB(mib, st)
		case ProfileRaritanPDU:
			addRaritanPDU2MIB(mib, st)
		default:
			addAPCPowerNetMIB(mib, st)
		}
		return mib
	}

	// VoIP profiles
	regCount := st.registeredExtensionCount()
	unregCount := len(st.Extensions) - regCount
	if unregCount < 0 {
		unregCount = 0
	}
	activeCalls := st.activeCallCount()

	switch st.Profile {
	case ProfileAsteriskPBX:
		// ASTERISK-MIB (1.3.6.1.4.1.22736.1.*)
		mib["1.3.6.1.4.1.22736.1.1.1.0"] = gosnmp.SnmpPDU{Type: gosnmp.OctetString, Value: st.Firmware}
		mib["1.3.6.1.4.1.22736.1.2.1.0"] = gosnmp.SnmpPDU{Type: gosnmp.TimeTicks, Value: uptimeTicks}
		mib["1.3.6.1.4.1.22736.1.5.1.0"] = gosnmp.SnmpPDU{Type: gosnmp.Gauge32, Value: uint(activeCalls)}
		mib["1.3.6.1.4.1.22736.1.5.4.0"] = gosnmp.SnmpPDU{Type: gosnmp.Integer, Value: len(st.Extensions)}
		mib["1.3.6.1.4.1.22736.1.5.5.0"] = gosnmp.SnmpPDU{Type: gosnmp.Gauge32, Value: uint(regCount)}
	case ProfileCiscoCUCM:
		// CISCO-CCM-MIB (1.3.6.1.4.1.9.9.156.1.*)
		mib["1.3.6.1.4.1.9.9.156.1.1.2.1.5.1"] = gosnmp.SnmpPDU{Type: gosnmp.OctetString, Value: st.Firmware}
		mib["1.3.6.1.4.1.9.9.156.1.5.5.0"] = gosnmp.SnmpPDU{Type: gosnmp.Gauge32, Value: uint(regCount)}
		mib["1.3.6.1.4.1.9.9.156.1.5.6.0"] = gosnmp.SnmpPDU{Type: gosnmp.Gauge32, Value: uint(unregCount)}
		mib["1.3.6.1.4.1.9.9.156.1.5.7.0"] = gosnmp.SnmpPDU{Type: gosnmp.Gauge32, Value: uint(activeCalls)}
	case ProfilePolyPhone:
		// Polycom Enterprise MIB (1.3.6.1.4.1.13885.9.1.*)
		mib["1.3.6.1.4.1.13885.9.1.1.0"] = gosnmp.SnmpPDU{Type: gosnmp.OctetString, Value: st.Model}
		mib["1.3.6.1.4.1.13885.9.1.2.0"] = gosnmp.SnmpPDU{Type: gosnmp.OctetString, Value: st.Firmware}
		mib["1.3.6.1.4.1.13885.9.1.3.0"] = gosnmp.SnmpPDU{Type: gosnmp.Gauge32, Value: uint(regCount)}
		mib["1.3.6.1.4.1.13885.9.1.4.0"] = gosnmp.SnmpPDU{Type: gosnmp.Gauge32, Value: uint(activeCalls)}
	}
	return mib
}

// addRFC1628UPSMIB populates standard RFC 1628 UPS-MIB (1.3.6.1.2.1.33.1.*) from live state.
func addRFC1628UPSMIB(mib map[string]gosnmp.SnmpPDU, st DeviceState) {
	p := st.Power
	outputSource := 3 // normal
	switch p.OutputStatus {
	case 3:
		outputSource = 5 // battery
	case 9:
		outputSource = 4 // bypass
	case 7:
		outputSource = 2 // none/off
	}

	mib["1.3.6.1.2.1.33.1.1.1.0"] = gosnmp.SnmpPDU{Type: gosnmp.OctetString, Value: st.Manufacturer}
	mib["1.3.6.1.2.1.33.1.1.2.0"] = gosnmp.SnmpPDU{Type: gosnmp.OctetString, Value: st.Model}
	mib["1.3.6.1.2.1.33.1.1.3.0"] = gosnmp.SnmpPDU{Type: gosnmp.OctetString, Value: st.Firmware}
	mib["1.3.6.1.2.1.33.1.1.4.0"] = gosnmp.SnmpPDU{Type: gosnmp.OctetString, Value: st.AgentVersion}
	mib["1.3.6.1.2.1.33.1.1.5.0"] = gosnmp.SnmpPDU{Type: gosnmp.OctetString, Value: st.Hostname}

	// Battery group
	mib["1.3.6.1.2.1.33.1.2.1.0"] = gosnmp.SnmpPDU{Type: gosnmp.Integer, Value: p.BatteryStatus}
	mib["1.3.6.1.2.1.33.1.2.2.0"] = gosnmp.SnmpPDU{Type: gosnmp.Integer, Value: p.SecondsOnBattery}
	mib["1.3.6.1.2.1.33.1.2.3.0"] = gosnmp.SnmpPDU{Type: gosnmp.Integer, Value: p.BatteryRunTimeMins}
	mib["1.3.6.1.2.1.33.1.2.4.0"] = gosnmp.SnmpPDU{Type: gosnmp.Integer, Value: p.BatteryCapacity}
	mib["1.3.6.1.2.1.33.1.2.5.0"] = gosnmp.SnmpPDU{Type: gosnmp.Integer, Value: p.BatteryVoltageDC}
	mib["1.3.6.1.2.1.33.1.2.7.0"] = gosnmp.SnmpPDU{Type: gosnmp.Integer, Value: p.BatteryTempC}

	// Input group
	mib["1.3.6.1.2.1.33.1.3.2.0"] = gosnmp.SnmpPDU{Type: gosnmp.Integer, Value: 1}
	mib["1.3.6.1.2.1.33.1.3.3.1.2.1"] = gosnmp.SnmpPDU{Type: gosnmp.Integer, Value: p.InputFrequencyHz * 10}
	mib["1.3.6.1.2.1.33.1.3.3.1.3.1"] = gosnmp.SnmpPDU{Type: gosnmp.Integer, Value: p.InputLineVoltage}

	// Output group
	mib["1.3.6.1.2.1.33.1.4.1.0"] = gosnmp.SnmpPDU{Type: gosnmp.Integer, Value: outputSource}
	mib["1.3.6.1.2.1.33.1.4.2.0"] = gosnmp.SnmpPDU{Type: gosnmp.Integer, Value: p.OutputFrequencyHz * 10}
	mib["1.3.6.1.2.1.33.1.4.3.0"] = gosnmp.SnmpPDU{Type: gosnmp.Integer, Value: 1}
	mib["1.3.6.1.2.1.33.1.4.4.1.2.1"] = gosnmp.SnmpPDU{Type: gosnmp.Integer, Value: p.OutputVoltage}
	mib["1.3.6.1.2.1.33.1.4.4.1.3.1"] = gosnmp.SnmpPDU{Type: gosnmp.Integer, Value: int(math.Round(p.TotalAmps * 10))}
	mib["1.3.6.1.2.1.33.1.4.4.1.4.1"] = gosnmp.SnmpPDU{Type: gosnmp.Integer, Value: int(math.Round(p.TotalWatts))}
	mib["1.3.6.1.2.1.33.1.4.4.1.5.1"] = gosnmp.SnmpPDU{Type: gosnmp.Integer, Value: p.OutputLoadPct}

	// Alarms
	mib["1.3.6.1.2.1.33.1.6.1.0"] = gosnmp.SnmpPDU{Type: gosnmp.Gauge32, Value: uint(max(0, p.AlarmsPresent))}
}

// addAPCPowerNetMIB populates APC PowerNet-MIB (1.3.6.1.4.1.318.1.1.1.*) from live state.
func addAPCPowerNetMIB(mib map[string]gosnmp.SnmpPDU, st DeviceState) {
	p := st.Power
	runtimeTicks := uint32(max(0, p.BatteryRunTimeMins) * 60 * 100)

	mib["1.3.6.1.4.1.318.1.1.1.1.1.1.0"] = gosnmp.SnmpPDU{Type: gosnmp.OctetString, Value: st.Model}
	mib["1.3.6.1.4.1.318.1.1.1.1.1.2.0"] = gosnmp.SnmpPDU{Type: gosnmp.OctetString, Value: st.Hostname}
	mib["1.3.6.1.4.1.318.1.1.1.1.2.1.0"] = gosnmp.SnmpPDU{Type: gosnmp.OctetString, Value: st.Firmware}
	mib["1.3.6.1.4.1.318.1.1.1.1.2.3.0"] = gosnmp.SnmpPDU{Type: gosnmp.OctetString, Value: st.Serial}

	mib["1.3.6.1.4.1.318.1.1.1.2.1.1.0"] = gosnmp.SnmpPDU{Type: gosnmp.Integer, Value: p.BatteryStatus}
	mib["1.3.6.1.4.1.318.1.1.1.2.2.1.0"] = gosnmp.SnmpPDU{Type: gosnmp.Gauge32, Value: uint(max(0, p.BatteryCapacity))}
	mib["1.3.6.1.4.1.318.1.1.1.2.2.2.0"] = gosnmp.SnmpPDU{Type: gosnmp.Gauge32, Value: uint(max(0, p.BatteryTempC))}
	mib["1.3.6.1.4.1.318.1.1.1.2.2.3.0"] = gosnmp.SnmpPDU{Type: gosnmp.TimeTicks, Value: runtimeTicks}
	mib["1.3.6.1.4.1.318.1.1.1.2.2.4.0"] = gosnmp.SnmpPDU{Type: gosnmp.Integer, Value: 1} // noBatteryNeedsReplacing

	mib["1.3.6.1.4.1.318.1.1.1.3.2.1.0"] = gosnmp.SnmpPDU{Type: gosnmp.Gauge32, Value: uint(max(0, p.InputLineVoltage))}
	mib["1.3.6.1.4.1.318.1.1.1.3.2.4.0"] = gosnmp.SnmpPDU{Type: gosnmp.Gauge32, Value: uint(max(0, p.InputFrequencyHz))}

	mib["1.3.6.1.4.1.318.1.1.1.4.1.1.0"] = gosnmp.SnmpPDU{Type: gosnmp.Integer, Value: p.OutputStatus}
	mib["1.3.6.1.4.1.318.1.1.1.4.2.1.0"] = gosnmp.SnmpPDU{Type: gosnmp.Gauge32, Value: uint(max(0, p.OutputVoltage))}
	mib["1.3.6.1.4.1.318.1.1.1.4.2.2.0"] = gosnmp.SnmpPDU{Type: gosnmp.Gauge32, Value: uint(max(0, p.OutputFrequencyHz))}
	mib["1.3.6.1.4.1.318.1.1.1.4.2.3.0"] = gosnmp.SnmpPDU{Type: gosnmp.Gauge32, Value: uint(max(0, p.OutputLoadPct))}
	mib["1.3.6.1.4.1.318.1.1.1.4.2.4.0"] = gosnmp.SnmpPDU{Type: gosnmp.Gauge32, Value: uint(max(0, int(math.Round(p.TotalAmps))))}

	// Switched outlet group table (upsOutletGroupStatusTable)
	for _, o := range st.Outlets {
		stateInt := 2 // off
		if strings.EqualFold(o.State, "on") {
			stateInt = 1 // on
		}
		mib[fmt.Sprintf("1.3.6.1.4.1.318.1.1.1.12.3.2.1.2.%d", o.ID)] = gosnmp.SnmpPDU{Type: gosnmp.OctetString, Value: o.Name}
		mib[fmt.Sprintf("1.3.6.1.4.1.318.1.1.1.12.3.2.1.3.%d", o.ID)] = gosnmp.SnmpPDU{Type: gosnmp.Integer, Value: stateInt}
	}
}

// addEatonXUPSMIB populates Eaton XUPS-MIB (1.3.6.1.4.1.534.1.*) from live state.
func addEatonXUPSMIB(mib map[string]gosnmp.SnmpPDU, st DeviceState) {
	p := st.Power
	outputSource := 3 // normal
	switch p.OutputStatus {
	case 3:
		outputSource = 5 // battery
	case 9:
		outputSource = 4 // bypass
	case 7:
		outputSource = 2 // none/off
	}

	mib["1.3.6.1.4.1.534.1.1.1.0"] = gosnmp.SnmpPDU{Type: gosnmp.OctetString, Value: st.Manufacturer}
	mib["1.3.6.1.4.1.534.1.1.2.0"] = gosnmp.SnmpPDU{Type: gosnmp.OctetString, Value: st.Model}
	mib["1.3.6.1.4.1.534.1.1.3.0"] = gosnmp.SnmpPDU{Type: gosnmp.OctetString, Value: st.Firmware}
	mib["1.3.6.1.4.1.534.1.2.1.0"] = gosnmp.SnmpPDU{Type: gosnmp.Integer, Value: p.BatteryRunTimeMins * 60}
	mib["1.3.6.1.4.1.534.1.2.2.0"] = gosnmp.SnmpPDU{Type: gosnmp.Integer, Value: p.BatteryVoltageDC / 10}
	mib["1.3.6.1.4.1.534.1.2.4.0"] = gosnmp.SnmpPDU{Type: gosnmp.Integer, Value: p.BatteryCapacity}
	mib["1.3.6.1.4.1.534.1.3.4.1.2.1"] = gosnmp.SnmpPDU{Type: gosnmp.Integer, Value: p.InputLineVoltage}
	mib["1.3.6.1.4.1.534.1.4.1.0"] = gosnmp.SnmpPDU{Type: gosnmp.Integer, Value: p.OutputLoadPct}
	mib["1.3.6.1.4.1.534.1.4.4.1.2.1"] = gosnmp.SnmpPDU{Type: gosnmp.Integer, Value: p.OutputVoltage}
	mib["1.3.6.1.4.1.534.1.4.5.0"] = gosnmp.SnmpPDU{Type: gosnmp.Integer, Value: outputSource}
	mib["1.3.6.1.4.1.534.1.6.1.0"] = gosnmp.SnmpPDU{Type: gosnmp.Integer, Value: p.BatteryTempC}
}

// addRaritanPDU2MIB populates Raritan PDU2-MIB (1.3.6.1.4.1.13742.6.*) from live state.
func addRaritanPDU2MIB(mib map[string]gosnmp.SnmpPDU, st DeviceState) {
	p := st.Power
	mib["1.3.6.1.4.1.13742.6.3.2.1.1.2.1"] = gosnmp.SnmpPDU{Type: gosnmp.OctetString, Value: st.Manufacturer}
	mib["1.3.6.1.4.1.13742.6.3.2.1.1.3.1"] = gosnmp.SnmpPDU{Type: gosnmp.OctetString, Value: st.Model}
	mib["1.3.6.1.4.1.13742.6.3.2.1.1.4.1"] = gosnmp.SnmpPDU{Type: gosnmp.OctetString, Value: st.Serial}
	mib["1.3.6.1.4.1.13742.6.3.2.2.1.4.1"] = gosnmp.SnmpPDU{Type: gosnmp.Integer, Value: len(st.Outlets)}

	// Inlet sensors: current (mA), voltage (V), active power (W)
	mib["1.3.6.1.4.1.13742.6.5.2.3.1.4.1.1.1"] = gosnmp.SnmpPDU{Type: gosnmp.Gauge32, Value: uint(max(0, int(math.Round(p.TotalAmps*1000))))}
	mib["1.3.6.1.4.1.13742.6.5.2.3.1.4.1.1.4"] = gosnmp.SnmpPDU{Type: gosnmp.Gauge32, Value: uint(max(0, p.InputLineVoltage))}
	mib["1.3.6.1.4.1.13742.6.5.2.3.1.4.1.1.5"] = gosnmp.SnmpPDU{Type: gosnmp.Gauge32, Value: uint(max(0, int(math.Round(p.TotalWatts))))}

	// Per-outlet name, switching state (7=on, 8=off), current (mA), active power (W)
	for _, o := range st.Outlets {
		switchState := 8 // off
		if strings.EqualFold(o.State, "on") {
			switchState = 7 // on
		}
		mib[fmt.Sprintf("1.3.6.1.4.1.13742.6.3.5.3.1.3.1.%d", o.ID)] = gosnmp.SnmpPDU{Type: gosnmp.OctetString, Value: o.Name}
		mib[fmt.Sprintf("1.3.6.1.4.1.13742.6.4.1.2.1.3.1.%d", o.ID)] = gosnmp.SnmpPDU{Type: gosnmp.Integer, Value: switchState}
		mib[fmt.Sprintf("1.3.6.1.4.1.13742.6.5.4.3.1.4.1.%d.1", o.ID)] = gosnmp.SnmpPDU{Type: gosnmp.Gauge32, Value: uint(max(0, int(math.Round(o.Amps*1000))))}
		mib[fmt.Sprintf("1.3.6.1.4.1.13742.6.5.4.3.1.4.1.%d.5", o.ID)] = gosnmp.SnmpPDU{Type: gosnmp.Gauge32, Value: uint(max(0, int(math.Round(o.Watts))))}
	}
}
