package snmpserver_test

import (
	"testing"

	"github.com/dustinnoe/simverse/internal/snmpserver"
	"github.com/gosnmp/gosnmp"
)

func decodeResp(t *testing.T, raw []byte) *gosnmp.SnmpPacket {
	t.Helper()
	h := &gosnmp.GoSNMP{Version: gosnmp.Version2c}
	pkt, err := h.SnmpDecodePacket(raw)
	if err != nil {
		t.Fatalf("decode response: %v", err)
	}
	return pkt
}

func TestServePDU_GetGetNextGetBulkAndCommunity(t *testing.T) {
	mib := map[string]gosnmp.SnmpPDU{
		"1.3.6.1.2.1.1.1.0": {Type: gosnmp.OctetString, Value: "Palo Alto Networks PA-3400 series firewall"},
		"1.3.6.1.2.1.1.2.0": {Type: gosnmp.ObjectIdentifier, Value: ".1.3.6.1.4.1.25461.2.3.62"},
		"1.3.6.1.2.1.1.5.0": {Type: gosnmp.OctetString, Value: "fw01"},
	}

	// Wrong community is silently dropped.
	badReq, err := (&gosnmp.SnmpPacket{
		Version:   gosnmp.Version2c,
		Community: "wrong",
		PDUType:   gosnmp.GetRequest,
		RequestID: 1,
		Variables: []gosnmp.SnmpPDU{{Name: ".1.3.6.1.2.1.1.1.0", Type: gosnmp.Null}},
	}).MarshalMsg()
	if err != nil {
		t.Fatalf("marshal badReq: %v", err)
	}
	if resp, err := snmpserver.ServePDU(badReq, "public", mib); err != nil || resp != nil {
		t.Fatalf("expected silent drop for wrong community, got resp=%v err=%v", resp, err)
	}

	// SNMPv2c GetRequest.
	getReq, _ := (&gosnmp.SnmpPacket{
		Version:   gosnmp.Version2c,
		Community: "public",
		PDUType:   gosnmp.GetRequest,
		RequestID: 2,
		Variables: []gosnmp.SnmpPDU{
			{Name: ".1.3.6.1.2.1.1.1.0", Type: gosnmp.Null},
			{Name: ".1.3.6.1.2.1.1.2.0", Type: gosnmp.Null},
			{Name: ".1.3.6.1.2.1.1.99.0", Type: gosnmp.Null},
		},
	}).MarshalMsg()
	rawResp, err := snmpserver.ServePDU(getReq, "public", mib)
	if err != nil {
		t.Fatalf("ServePDU GetRequest: %v", err)
	}
	pkt := decodeResp(t, rawResp)
	if len(pkt.Variables) != 3 {
		t.Fatalf("expected 3 vars, got %d", len(pkt.Variables))
	}
	if got := string(pkt.Variables[0].Value.([]byte)); got != "Palo Alto Networks PA-3400 series firewall" {
		t.Fatalf("unexpected sysDescr: %q", got)
	}
	if got := pkt.Variables[1].Value.(string); got != ".1.3.6.1.4.1.25461.2.3.62" {
		t.Fatalf("unexpected sysObjectID: %q", got)
	}
	if pkt.Variables[2].Type != gosnmp.NoSuchObject {
		t.Fatalf("expected NoSuchObject for missing v2c OID, got %v", pkt.Variables[2].Type)
	}

	// SNMPv1 GetRequest missing OID sets NoSuchName.
	v1Req, _ := (&gosnmp.SnmpPacket{
		Version:   gosnmp.Version1,
		Community: "public",
		PDUType:   gosnmp.GetRequest,
		RequestID: 3,
		Variables: []gosnmp.SnmpPDU{{Name: ".1.3.6.1.2.1.1.99.0", Type: gosnmp.Null}},
	}).MarshalMsg()
	v1Raw, err := snmpserver.ServePDU(v1Req, "public", mib)
	if err != nil {
		t.Fatalf("ServePDU v1: %v", err)
	}
	v1Pkt := decodeResp(t, v1Raw)
	if v1Pkt.Error != gosnmp.NoSuchName || v1Pkt.ErrorIndex != 1 {
		t.Fatalf("expected v1 NoSuchName index 1, got err=%v idx=%d", v1Pkt.Error, v1Pkt.ErrorIndex)
	}

	// SNMPv2c GetBulkRequest walks all 3 entries.
	bulkReq, _ := (&gosnmp.SnmpPacket{
		Version:        gosnmp.Version2c,
		Community:      "public",
		PDUType:        gosnmp.GetBulkRequest,
		RequestID:      4,
		NonRepeaters:   0,
		MaxRepetitions: 4,
		Variables:      []gosnmp.SnmpPDU{{Name: ".1.3.6.1.2.1.1", Type: gosnmp.Null}},
	}).MarshalMsg()
	bulkRaw, err := snmpserver.ServePDU(bulkReq, "public", mib)
	if err != nil {
		t.Fatalf("ServePDU GetBulkRequest: %v", err)
	}
	bulkPkt := decodeResp(t, bulkRaw)
	if len(bulkPkt.Variables) != 4 {
		t.Fatalf("expected 4 bulk vars (3 entries + EndOfMibView), got %d", len(bulkPkt.Variables))
	}
	if bulkPkt.Variables[0].Name != ".1.3.6.1.2.1.1.1.0" ||
		bulkPkt.Variables[1].Name != ".1.3.6.1.2.1.1.2.0" ||
		bulkPkt.Variables[2].Name != ".1.3.6.1.2.1.1.5.0" ||
		bulkPkt.Variables[3].Type != gosnmp.EndOfMibView {
		t.Fatalf("unexpected bulk walk results: %+v", bulkPkt.Variables)
	}
}
