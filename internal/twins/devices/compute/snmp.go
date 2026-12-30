package compute

import (
	"context"
	"fmt"
	"strings"
	"time"

	"github.com/dustinnoe/simverse/internal/snmpserver"
	"github.com/gosnmp/gosnmp"
)

// HandleSNMP serves SNMPv1/v2c queries (MIB-II, ENTITY-MIB, and VMware/Linux
// hypervisor OIDs) via snmpserver.ServePDU.
func (t *Twin) HandleSNMP(ctx context.Context, pdu []byte) ([]byte, error) {
	t.mu.Lock()
	st := t.loadStateLocked(ctx)
	t.mu.Unlock()

	if !st.serviceEnabled("snmp") {
		return nil, fmt.Errorf("snmp is not enabled on compute device %s (profile %s)", t.id, st.Profile)
	}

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

	ifName := "eth0"
	switch prof.ID {
	case "vmware_vcenter":
		ifName = "vmk0"
	case "proxmox_ve":
		ifName = "vmbr0"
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

		// MIB-II Interfaces
		"1.3.6.1.2.1.2.1.0":     {Type: gosnmp.Integer, Value: 1},
		"1.3.6.1.2.1.2.2.1.2.1": {Type: gosnmp.OctetString, Value: ifName},
		"1.3.6.1.2.1.2.2.1.7.1": {Type: gosnmp.Integer, Value: 1},
		"1.3.6.1.2.1.2.2.1.8.1": {Type: gosnmp.Integer, Value: 1},

		// HOST-RESOURCES-MIB hrSystemUptime
		"1.3.6.1.2.1.25.1.1.0": {Type: gosnmp.TimeTicks, Value: uptimeTicks},

		// ENTITY-MIB
		"1.3.6.1.2.1.47.1.1.1.1.2.1":  {Type: gosnmp.OctetString, Value: prof.DisplayName},
		"1.3.6.1.2.1.47.1.1.1.1.10.1": {Type: gosnmp.OctetString, Value: st.ProductVersion},
		"1.3.6.1.2.1.47.1.1.1.1.12.1": {Type: gosnmp.OctetString, Value: prof.VendorName},
	}

	if prof.ID == "vmware_vcenter" {
		// VMWARE-SYSTEM-MIB (.1.3.6.1.4.1.6876.1.*)
		mib["1.3.6.1.4.1.6876.1.1.0"] = gosnmp.SnmpPDU{Type: gosnmp.OctetString, Value: "VMware ESXi"}
		mib["1.3.6.1.4.1.6876.1.2.0"] = gosnmp.SnmpPDU{Type: gosnmp.OctetString, Value: st.ProductVersion}
		mib["1.3.6.1.4.1.6876.1.4.0"] = gosnmp.SnmpPDU{Type: gosnmp.OctetString, Value: st.Build}

		// VMWARE-VMINFO-MIB (.1.3.6.1.4.1.6876.2.1.1.*)
		for i, vm := range st.VSphereVMs {
			idx := i + 1
			mib[fmt.Sprintf("1.3.6.1.4.1.6876.2.1.1.2.%d", idx)] = gosnmp.SnmpPDU{Type: gosnmp.OctetString, Value: vm.Name}
			mib[fmt.Sprintf("1.3.6.1.4.1.6876.2.1.1.6.%d", idx)] = gosnmp.SnmpPDU{Type: gosnmp.OctetString, Value: strings.ToLower(vm.PowerState)}
			mib[fmt.Sprintf("1.3.6.1.4.1.6876.2.1.1.7.%d", idx)] = gosnmp.SnmpPDU{Type: gosnmp.Integer, Value: vm.Vmid}
		}
	}

	return mib
}
