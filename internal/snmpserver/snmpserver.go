package snmpserver

import (
	"sort"
	"strconv"
	"strings"

	"github.com/gosnmp/gosnmp"
)

// ServePDU decodes a raw SNMPv1/v2c request PDU, validates the community string,
// evaluates GetRequest, GetNextRequest, and GetBulkRequest against mib, and
// returns the wire-encoded GetResponse bytes.
//
// Keys in mib should be numeric dotted OIDs without a leading dot
// (for example, "1.3.6.1.2.1.1.1.0"); leading dots are tolerated and normalized.
// If expectedCommunity is non-empty and does not match the request community,
// ServePDU returns (nil, nil) so the caller drops the packet silently like a real agent.
func ServePDU(raw []byte, expectedCommunity string, mib map[string]gosnmp.SnmpPDU) ([]byte, error) {
	helper := &gosnmp.GoSNMP{
		Version: gosnmp.Version2c,
	}
	pkt, err := helper.SnmpDecodePacket(raw)
	if err != nil {
		return nil, err
	}

	if expectedCommunity != "" && pkt.Community != expectedCommunity {
		return nil, nil
	}

	normMIB := make(map[string]gosnmp.SnmpPDU, len(mib))
	oids := make([]string, 0, len(mib))
	for k, pdu := range mib {
		norm := strings.TrimPrefix(k, ".")
		if pdu.Name == "" {
			pdu.Name = "." + norm
		} else if !strings.HasPrefix(pdu.Name, ".") {
			pdu.Name = "." + pdu.Name
		}
		normMIB[norm] = pdu
		oids = append(oids, norm)
	}
	sort.Slice(oids, func(i, j int) bool { return CompareOID(oids[i], oids[j]) < 0 })

	resp := &gosnmp.SnmpPacket{
		Version:   pkt.Version,
		Community: pkt.Community,
		PDUType:   gosnmp.GetResponse,
		RequestID: pkt.RequestID,
	}

	switch pkt.PDUType {
	case gosnmp.GetRequest:
		respVars := make([]gosnmp.SnmpPDU, 0, len(pkt.Variables))
		for i, v := range pkt.Variables {
			reqOID := strings.TrimPrefix(v.Name, ".")
			if pdu, ok := normMIB[reqOID]; ok {
				respVars = append(respVars, pdu)
				continue
			}
			if pkt.Version == gosnmp.Version1 {
				if resp.Error == gosnmp.NoError {
					resp.Error = gosnmp.NoSuchName
					resp.ErrorIndex = uint8(i + 1)
				}
				respVars = append(respVars, gosnmp.SnmpPDU{
					Name: "." + reqOID,
					Type: gosnmp.Null,
				})
			} else {
				respVars = append(respVars, gosnmp.SnmpPDU{
					Name: "." + reqOID,
					Type: gosnmp.NoSuchObject,
				})
			}
		}
		resp.Variables = respVars

	case gosnmp.GetNextRequest:
		respVars := make([]gosnmp.SnmpPDU, 0, len(pkt.Variables))
		for i, v := range pkt.Variables {
			reqOID := strings.TrimPrefix(v.Name, ".")
			nextOID, ok := findNextOID(oids, reqOID)
			if ok {
				respVars = append(respVars, normMIB[nextOID])
				continue
			}
			if pkt.Version == gosnmp.Version1 {
				if resp.Error == gosnmp.NoError {
					resp.Error = gosnmp.NoSuchName
					resp.ErrorIndex = uint8(i + 1)
				}
				respVars = append(respVars, gosnmp.SnmpPDU{
					Name: "." + reqOID,
					Type: gosnmp.Null,
				})
			} else {
				respVars = append(respVars, gosnmp.SnmpPDU{
					Name: "." + reqOID,
					Type: gosnmp.EndOfMibView,
				})
			}
		}
		resp.Variables = respVars

	case gosnmp.GetBulkRequest:
		nonRep := int(pkt.NonRepeaters)
		if nonRep < 0 {
			nonRep = 0
		}
		if nonRep > len(pkt.Variables) {
			nonRep = len(pkt.Variables)
		}
		maxRep := int(pkt.MaxRepetitions)
		if maxRep < 0 {
			maxRep = 0
		}
		if maxRep > 64 {
			maxRep = 64
		}

		respVars := make([]gosnmp.SnmpPDU, 0, len(pkt.Variables))
		// Non-repeaters: single GetNext per variable.
		for i := 0; i < nonRep; i++ {
			reqOID := strings.TrimPrefix(pkt.Variables[i].Name, ".")
			if nextOID, ok := findNextOID(oids, reqOID); ok {
				respVars = append(respVars, normMIB[nextOID])
			} else {
				respVars = append(respVars, gosnmp.SnmpPDU{
					Name: "." + reqOID,
					Type: gosnmp.EndOfMibView,
				})
			}
		}
		// Repeaters: walk up to maxRep successors per remaining variable.
		repVars := pkt.Variables[nonRep:]
		cursors := make([]string, len(repVars))
		exhausted := make([]bool, len(repVars))
		for i, v := range repVars {
			cursors[i] = strings.TrimPrefix(v.Name, ".")
		}
		for r := 0; r < maxRep && len(repVars) > 0; r++ {
			allDone := true
			for i := range repVars {
				if exhausted[i] {
					respVars = append(respVars, gosnmp.SnmpPDU{
						Name: "." + cursors[i],
						Type: gosnmp.EndOfMibView,
					})
					continue
				}
				if nextOID, ok := findNextOID(oids, cursors[i]); ok {
					respVars = append(respVars, normMIB[nextOID])
					cursors[i] = nextOID
					allDone = false
				} else {
					exhausted[i] = true
					respVars = append(respVars, gosnmp.SnmpPDU{
						Name: "." + cursors[i],
						Type: gosnmp.EndOfMibView,
					})
				}
			}
			if allDone {
				break
			}
		}
		resp.Variables = respVars

	default:
		return nil, nil
	}

	return resp.MarshalMsg()
}

func findNextOID(sortedOIDs []string, reqOID string) (string, bool) {
	idx := sort.Search(len(sortedOIDs), func(i int) bool {
		return CompareOID(sortedOIDs[i], reqOID) > 0
	})
	if idx < len(sortedOIDs) {
		return sortedOIDs[idx], true
	}
	return "", false
}

// CompareOID compares two dotted numeric OIDs lexicographically by arc integer.
func CompareOID(a, b string) int {
	pa := strings.Split(strings.TrimPrefix(a, "."), ".")
	pb := strings.Split(strings.TrimPrefix(b, "."), ".")
	n := len(pa)
	if len(pb) < n {
		n = len(pb)
	}
	for i := 0; i < n; i++ {
		na, _ := strconv.Atoi(pa[i])
		nb, _ := strconv.Atoi(pb[i])
		if na < nb {
			return -1
		}
		if na > nb {
			return 1
		}
	}
	if len(pa) < len(pb) {
		return -1
	}
	if len(pa) > len(pb) {
		return 1
	}
	return 0
}
