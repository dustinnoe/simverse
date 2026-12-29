package windows

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/binary"
	"fmt"
	"regexp"
	"sort"
	"strings"
)

// MS-WMIO CIM type constants (MS-WMIO §2.2.82).
const (
	cimTypeSint16    uint32 = 2
	cimTypeSint32    uint32 = 3
	cimTypeString    uint32 = 8
	cimTypeBoolean   uint32 = 11
	cimTypeObject    uint32 = 13
	cimTypeSint8     uint32 = 16
	cimTypeUint8     uint32 = 17
	cimTypeUint16    uint32 = 18
	cimTypeUint32    uint32 = 19
	cimTypeSint64    uint32 = 20
	cimTypeUint64    uint32 = 21
	cimTypeDatetime  uint32 = 101
	cimTypeArrayFlag uint32 = 0x2000
)

type wmioPropDef struct {
	Name string
	Type uint32
}

type wmioMethodDef struct {
	Name      string
	InParams  []wmioPropDef
	OutParams []wmioPropDef
}

// --- WMI DCOM Interface Handlers ---

// handleWbemNTLMLogin handles IWbemLevel1Login::NTLMLogin (opnum 6).
func (s *dcomTCPSession) handleWbemNTLMLogin(ctx context.Context, stub []byte) []byte {
	// Skip ORPCTHIS(32) + ptr(4) + conformant UTF-16LE network resource string
	ns := `root\CIMV2`
	if len(stub) >= 36 {
		r := newNDRReader(stub[32:])
		if parsed := strings.TrimRight(r.readOptionalPtrString(), "\x00"); parsed != "" {
			ns = parsed
		}
	}

	svcIPID := s.mgr.newObject(&dcomObject{
		kind:      dcomObjWbemServices,
		namespace: ns,
	})

	s.twin.recordActivity(ctx, "wmi", "NTLMLogin", "/wmi/"+strings.ReplaceAll(ns, `\`, "/"), s.remoteAddr, 200,
		fmt.Sprintf("user=%s namespace=%s", s.user, ns))

	dsa := encodeDualStringArray(fmt.Sprintf("%s[%d]", s.twin.ip.String(), dcomDynamicWMIPort))
	objRef := encodeOBJREFStandard(parseGUID(iidIWbemServices), s.mgr.oxid, 10, svcIPID, dsa)
	mip := encodeMInterfacePointer(objRef)

	var out bytes.Buffer
	writeORPCTHAT(&out)
	writeLE32(&out, 0x00020000) // ppNamespace != NULL
	out.Write(mip)
	writeLE32(&out, 0) // S_OK
	return out.Bytes()
}

// handleWbemGetObject handles IWbemServices::GetObject (opnum 6).
func (s *dcomTCPSession) handleWbemGetObject(ctx context.Context, _ [16]byte, stub []byte) []byte {
	objName := ""
	if len(stub) > 32 {
		objName, _ = readNDRBSTR(stub[32:])
	}
	objName = strings.TrimSpace(objName)

	s.twin.recordActivity(ctx, "wmi", "GetObject", "/wmi/object/"+objName, s.remoteAddr, 200, "user="+s.user)

	var wbemObj []byte
	switch strings.ToLower(objName) {
	case "win32_process":
		wbemObj = encodeWMIOClassObject("Win32_Process", []wmioPropDef{
			{Name: "Name", Type: cimTypeString},
			{Name: "ProcessId", Type: cimTypeUint32},
			{Name: "ExecutablePath", Type: cimTypeString},
			{Name: "CommandLine", Type: cimTypeString},
		}, []wmioMethodDef{
			{
				Name: "Create",
				InParams: []wmioPropDef{
					{Name: "CommandLine", Type: cimTypeString},
					{Name: "CurrentDirectory", Type: cimTypeString},
					{Name: "ProcessStartupInformation", Type: cimTypeObject},
				},
				OutParams: []wmioPropDef{
					{Name: "ReturnValue", Type: cimTypeUint32},
					{Name: "ProcessId", Type: cimTypeUint32},
				},
			},
		})

	case "win32_processstartup":
		wbemObj = encodeWMIOClassObject("Win32_ProcessStartup", []wmioPropDef{
			{Name: "ShowWindow", Type: cimTypeUint16},
			{Name: "Title", Type: cimTypeString},
			{Name: "CreateFlags", Type: cimTypeUint32},
		}, nil)

	case "stdregprov":
		wbemObj = encodeWMIOClassObject("StdRegProv", nil, []wmioMethodDef{
			{
				Name: "GetDWORDValue",
				InParams: []wmioPropDef{
					{Name: "hDefKey", Type: cimTypeUint32},
					{Name: "sSubKeyName", Type: cimTypeString},
					{Name: "sValueName", Type: cimTypeString},
				},
				OutParams: []wmioPropDef{
					{Name: "ReturnValue", Type: cimTypeUint32},
					{Name: "uValue", Type: cimTypeUint32},
				},
			},
			{
				Name: "GetStringValue",
				InParams: []wmioPropDef{
					{Name: "hDefKey", Type: cimTypeUint32},
					{Name: "sSubKeyName", Type: cimTypeString},
					{Name: "sValueName", Type: cimTypeString},
				},
				OutParams: []wmioPropDef{
					{Name: "ReturnValue", Type: cimTypeUint32},
					{Name: "sValue", Type: cimTypeString},
				},
			},
			{
				Name: "GetExpandedStringValue",
				InParams: []wmioPropDef{
					{Name: "hDefKey", Type: cimTypeUint32},
					{Name: "sSubKeyName", Type: cimTypeString},
					{Name: "sValueName", Type: cimTypeString},
				},
				OutParams: []wmioPropDef{
					{Name: "ReturnValue", Type: cimTypeUint32},
					{Name: "sValue", Type: cimTypeString},
				},
			},
			{
				Name: "GetMultiStringValue",
				InParams: []wmioPropDef{
					{Name: "hDefKey", Type: cimTypeUint32},
					{Name: "sSubKeyName", Type: cimTypeString},
					{Name: "sValueName", Type: cimTypeString},
				},
				OutParams: []wmioPropDef{
					{Name: "ReturnValue", Type: cimTypeUint32},
					{Name: "sValue", Type: cimTypeArrayFlag | cimTypeString},
				},
			},
		})

	default:
		wbemObj = encodeWMIOClassObject(objName, []wmioPropDef{
			{Name: "Name", Type: cimTypeString},
		}, nil)
	}

	objRef := encodeOBJREFCustom(parseGUID(iidIWbemClassObject), parseGUID(clsidIWbemClassObject), wbemObj)
	mip := encodeMInterfacePointer(objRef)

	var out bytes.Buffer
	writeORPCTHAT(&out)
	writeLE32(&out, 0x00020000) // ppObject outer ptr
	writeLE32(&out, 0x00020004) // ppObject inner ptr (MS-WMI IWbemServices::GetObject)
	out.Write(mip)
	writeLE32(&out, 0) // ppCallResult = NULL
	writeLE32(&out, 0) // S_OK
	return out.Bytes()
}

// handleWbemExecQuery handles IWbemServices::ExecQuery (opnum 20).
func (s *dcomTCPSession) handleWbemExecQuery(ctx context.Context, objUUID [16]byte, stub []byte) []byte {
	query := ""
	if len(stub) > 32 {
		_, consumed := readNDRBSTR(stub[32:]) // strQueryLanguage ("WQL")
		if 32+consumed < len(stub) {
			query, _ = readNDRBSTR(stub[32+consumed:])
		}
	}
	query = strings.TrimSpace(query)

	ns := `root\CIMV2`
	if svcObj := s.mgr.get(objUUID); svcObj != nil && svcObj.namespace != "" {
		ns = svcObj.namespace
	}

	s.twin.mu.Lock()
	st := s.twin.loadStateLocked(ctx)
	s.twin.mu.Unlock()

	className, props, rows := s.twin.evalWQL(st, ns, query)
	s.twin.recordActivity(ctx, "wmi", "ExecQuery", "/wmi/query", s.remoteAddr, 200,
		fmt.Sprintf("user=%s ns=%s query=%q rows=%d", s.user, ns, query, len(rows)))

	queryIPID := s.mgr.newObject(&dcomObject{
		kind:      dcomObjQueryEnum,
		namespace: ns,
		className: className,
		props:     props,
		rows:      rows,
	})

	dsa := encodeDualStringArray(fmt.Sprintf("%s[%d]", s.twin.ip.String(), dcomDynamicWMIPort))
	objRef := encodeOBJREFStandard(parseGUID(iidIEnumWbemClassObj), s.mgr.oxid, 20, queryIPID, dsa)
	mip := encodeMInterfacePointer(objRef)

	var out bytes.Buffer
	writeORPCTHAT(&out)
	writeLE32(&out, 0x00020000) // ppEnum != NULL
	out.Write(mip)
	writeLE32(&out, 0) // S_OK
	return out.Bytes()
}

// handleWbemExecMethod handles IWbemServices::ExecMethod (opnum 24),
// supporting Win32_Process.Create and StdRegProv.Get*Value (used by Nessus bios_get_info_wmi.nasl).
func (s *dcomTCPSession) handleWbemExecMethod(ctx context.Context, _ [16]byte, stub []byte) []byte {
	var objPath, methodName string
	var inStrs map[string]string
	var inU32s map[string]uint32

	if len(stub) > 32 {
		pos := 32
		p, n1 := readNDRBSTR(stub[pos:])
		objPath = strings.TrimSpace(p)
		pos += n1
		if pos < len(stub) {
			m, n2 := readNDRBSTR(stub[pos:])
			methodName = strings.TrimSpace(m)
			pos += n2
		}
		// Skip lFlags(4) + pCtx ptr(4) + pInParams ptr(4) = 12 bytes, then MInterfacePointer(OBJREF_CUSTOM(WBEMObject))
		if pos+12 < len(stub) {
			inStrs, inU32s = extractWMIOExecMethodParams(stub[pos+12:])
		}
	}

	var outProps []wmioPropDef
	var outValues map[string]any

	if strings.EqualFold(objPath, "StdRegProv") {
		hDefKey := inU32s["hDefKey"]
		if hDefKey == 0 {
			hDefKey = 0x80000002 // HKEY_LOCAL_MACHINE default
		}
		subKey := inStrs["sSubKeyName"]
		valName := inStrs["sValueName"]
		fullKey := stdRegHivePrefix(hDefKey)
		if subKey != "" {
			fullKey += `\` + strings.Trim(subKey, `\`)
		}

		s.twin.mu.Lock()
		st := s.twin.loadStateLocked(ctx)
		s.twin.mu.Unlock()

		rv, found := st.RegGetValue(fullKey, valName)
		s.twin.recordActivity(ctx, "wmi", "ExecMethod", "/wmi/method/StdRegProv."+methodName, s.remoteAddr, 200,
			fmt.Sprintf("user=%s key=%s\\%s found=%v", s.user, fullKey, valName, found))

		switch strings.ToLower(methodName) {
		case "getdwordvalue":
			outProps = []wmioPropDef{
				{Name: "ReturnValue", Type: cimTypeUint32},
				{Name: "uValue", Type: cimTypeUint32},
			}
			if found {
				outValues = map[string]any{"ReturnValue": uint32(0), "uValue": toUint32(rv.Value)}
			} else {
				outValues = map[string]any{"ReturnValue": uint32(2), "uValue": uint32(0)}
			}
		case "getmultistringvalue":
			outProps = []wmioPropDef{
				{Name: "ReturnValue", Type: cimTypeUint32},
				{Name: "sValue", Type: cimTypeArrayFlag | cimTypeString},
			}
			if found {
				var vals []string
				switch v := rv.Value.(type) {
				case []string:
					vals = v
				default:
					vals = []string{fmt.Sprint(v)}
				}
				outValues = map[string]any{"ReturnValue": uint32(0), "sValue": vals}
			} else {
				outValues = map[string]any{"ReturnValue": uint32(2)}
			}
		default: // GetStringValue, GetExpandedStringValue
			outProps = []wmioPropDef{
				{Name: "ReturnValue", Type: cimTypeUint32},
				{Name: "sValue", Type: cimTypeString},
			}
			if found {
				outValues = map[string]any{"ReturnValue": uint32(0), "sValue": fmt.Sprint(rv.Value)}
			} else {
				outValues = map[string]any{"ReturnValue": uint32(2), "sValue": ""}
			}
		}
	} else {
		cmdLine := inStrs["CommandLine"]
		curDir := inStrs["CurrentDirectory"]
		s.twin.recordActivity(ctx, "wmi", "ExecMethod", "/wmi/method/"+objPath+"."+methodName, s.remoteAddr, 200,
			fmt.Sprintf("user=%s cmd=%s", s.user, cmdLine))

		retVal := uint32(0)
		procID := uint32(4208)

		if strings.EqualFold(objPath, "Win32_Process") && strings.EqualFold(methodName, "Create") && cmdLine != "" {
			if curDir == "" {
				curDir = `C:\Windows\System32`
			}
			res := s.twin.ExecuteCommand(ctx, s.user, curDir, cmdLine)
			if res.ExitCode != 0 && res.Stdout == "" && res.Stderr != "" {
				retVal = 0
			}
		}

		outProps = []wmioPropDef{
			{Name: "ReturnValue", Type: cimTypeUint32},
			{Name: "ProcessId", Type: cimTypeUint32},
		}
		outValues = map[string]any{
			"ReturnValue": retVal,
			"ProcessId":   procID,
		}
	}

	outObj := encodeWMIOInstanceObject("__PARAMETERS", outProps, outValues)

	objRef := encodeOBJREFCustom(parseGUID(iidIWbemClassObject), parseGUID(clsidIWbemClassObject), outObj)
	mip := encodeMInterfacePointer(objRef)

	var out bytes.Buffer
	writeORPCTHAT(&out)
	writeLE32(&out, 0x00020000) // ppOutParams outer ptr
	writeLE32(&out, 0x00020004) // ppOutParams inner ptr
	out.Write(mip)
	writeLE32(&out, 0) // S_OK
	return out.Bytes()
}

func stdRegHivePrefix(hDefKey uint32) string {
	switch hDefKey {
	case 0x80000000:
		return "HKCR"
	case 0x80000001:
		return "HKCU"
	case 0x80000003:
		return "HKU"
	default:
		return "HKLM"
	}
}

// handleWbemGetSmartEnum handles IWbemFetchSmartEnum::GetSmartEnum (opnum 3).
func (s *dcomTCPSession) handleWbemGetSmartEnum(objUUID [16]byte) []byte {
	var queryID [16]byte
	if fetchObj := s.mgr.get(objUUID); fetchObj != nil {
		if fetchObj.kind == dcomObjQueryEnum {
			queryID = objUUID
		} else {
			queryID = fetchObj.queryID
		}
	}

	smartIPID := s.mgr.newObject(&dcomObject{
		kind:    dcomObjWCOSmartEnum,
		queryID: queryID,
	})

	dsa := encodeDualStringArray(fmt.Sprintf("%s[%d]", s.twin.ip.String(), dcomDynamicWMIPort))
	objRef := encodeOBJREFStandard(parseGUID(iidIWbemWCOSmartEnum), s.mgr.oxid, 30, smartIPID, dsa)
	mip := encodeMInterfacePointer(objRef)

	var out bytes.Buffer
	writeORPCTHAT(&out)
	writeLE32(&out, 0x00020000) // ppSmartEnum != NULL
	out.Write(mip)
	writeLE32(&out, 0) // S_OK
	return out.Bytes()
}

// handleWbemSmartEnumNext handles IWbemWCOSmartEnum::Next (opnum 3).
func (s *dcomTCPSession) handleWbemSmartEnumNext(objUUID [16]byte, stub []byte) []byte {
	// Request: ORPCTHIS(32) + proxyGUID(16) + lTimeout(4) + uCount(4)
	want := 1
	if len(stub) >= 56 {
		if n := int(binary.LittleEndian.Uint32(stub[52:56])); n > 0 {
			want = n
		}
	}

	var queryObj *dcomObject
	if smartObj := s.mgr.get(objUUID); smartObj != nil {
		queryObj = s.mgr.get(smartObj.queryID)
	}

	if queryObj == nil {
		return encodeSmartEnumEmpty()
	}

	s.mgr.mu.Lock()
	remaining := len(queryObj.rows) - queryObj.cursor
	if remaining <= 0 {
		s.mgr.mu.Unlock()
		return encodeSmartEnumEmpty()
	}
	take := want
	if take > remaining {
		take = remaining
	}
	batch := queryObj.rows[queryObj.cursor : queryObj.cursor+take]
	queryObj.cursor += take
	className := queryObj.className
	props := queryObj.props
	s.mgr.mu.Unlock()

	arrBytes := encodeWMIOObjectArray(className, props, batch)

	var out bytes.Buffer
	writeORPCTHAT(&out)
	writeLE32(&out, uint32(len(batch)))    // puReturned
	writeLE32(&out, uint32(len(arrBytes))) // pdwBuffSize
	writeLE32(&out, 0x00020000)            // pBuffer != NULL
	writeLE32(&out, uint32(len(arrBytes))) // conformant array maxCount
	out.Write(arrBytes)
	for out.Len()%4 != 0 {
		out.WriteByte(0)
	}
	writeLE32(&out, 0) // S_OK
	return out.Bytes()
}

func encodeSmartEnumEmpty() []byte {
	var out bytes.Buffer
	writeORPCTHAT(&out)
	writeLE32(&out, 0) // puReturned = 0
	writeLE32(&out, 0) // pdwBuffSize = 0
	writeLE32(&out, 0) // pBuffer = NULL
	writeLE32(&out, 1) // WBEM_S_FALSE
	return out.Bytes()
}

// --- NDR BSTR & ExecMethod Input Parameter Extraction ---

func readNDRBSTR(b []byte) (string, int) {
	// Handles MS-OAUT FLAGGED_WORD_BLOB BSTR marshaling ("User"(4) or refID(4) + cMax(4) + cbSize(4) + cWords(4) + UTF16LE),
	// standard MS-OAUT FLAGGED_WORD_BLOB (refID(4) + cMax(4) + cbSize(4) + cWords(4) + UTF16LE),
	// and NULL BSTR (refID == 0).
	if len(b) < 4 {
		return "", len(b)
	}
	if binary.LittleEndian.Uint32(b[0:4]) == 0 {
		return "", 4
	}
	if len(b) < 16 {
		return "", len(b)
	}
	off := 0
	if string(b[0:4]) == "User" || binary.LittleEndian.Uint32(b[0:4]) == 0x72657355 {
		off = 4
	} else if len(b) >= 20 && (string(b[4:8]) == "User" || binary.LittleEndian.Uint32(b[4:8]) == 0x72657355) {
		// Unique pointer referent ID before "User" FLAGGED_WORD_BLOB
		off = 8
	} else if len(b) >= 16 {
		cMax := binary.LittleEndian.Uint32(b[4:8])
		cbSize := binary.LittleEndian.Uint32(b[8:12])
		cWords := binary.LittleEndian.Uint32(b[12:16])
		if cMax == cWords && cbSize == cWords*2 {
			off = 4
		}
	}
	if off+12 > len(b) {
		return "", len(b)
	}
	charCount := int(binary.LittleEndian.Uint32(b[off+8 : off+12]))
	off += 12
	byteLen := charCount * 2
	if off+byteLen > len(b) {
		byteLen = len(b) - off
	}
	s := strings.TrimRight(decodeUTF16LEBytes(b[off:off+byteLen]), "\x00")
	off += byteLen
	for off%4 != 0 && off < len(b) {
		off++
	}
	return s, off
}

// extractWMIOExecMethodParams decodes the MS-WMIO instance sent in IWbemServices::ExecMethod
// to retrieve string and uint32 input parameters (Win32_Process.Create, StdRegProv.Get*Value).
func extractWMIOExecMethodParams(data []byte) (map[string]string, map[string]uint32) {
	outStr := make(map[string]string)
	outU32 := make(map[string]uint32)
	// Locate WBEMObject signature 0x12345678 inside OBJREF_CUSTOM data.
	sigIdx := bytes.Index(data, []byte{0x78, 0x56, 0x34, 0x12})
	if sigIdx < 0 || sigIdx+8 > len(data) {
		return outStr, outU32
	}
	objLen := int(binary.LittleEndian.Uint32(data[sigIdx+4 : sigIdx+8]))
	if sigIdx+8+objLen > len(data) {
		objLen = len(data) - (sigIdx + 8)
	}
	unit := data[sigIdx+8 : sigIdx+8+objLen]
	if len(unit) < 6 || unit[0]&0x02 == 0 {
		return outStr, outU32
	}

	// MS-WMIO instance encoding: [flags=2 (1)] + [classLen(4) + classBody] + [optional MethodsPart] + [instLen(4) + instBody]
	pos := 1
	if pos+4 > len(unit) {
		return outStr, outU32
	}
	classLen := int(binary.LittleEndian.Uint32(unit[pos : pos+4]))
	if classLen < 4 || pos+classLen > len(unit) {
		return outStr, outU32
	}
	classBody := unit[pos+4 : pos+classLen]
	pos += classLen

	if pos+4 > len(unit) {
		return outStr, outU32
	}
	instLen := int(binary.LittleEndian.Uint32(unit[pos : pos+4]))
	// Standard MS-WMIO puts a 4-byte empty MethodsPart (0x00000004) before InstancePart; skip it if present.
	if instLen == 4 && pos+8 <= len(unit) {
		pos += 4
		instLen = int(binary.LittleEndian.Uint32(unit[pos : pos+4]))
	}
	if instLen < 4 || pos+instLen > len(unit) {
		return outStr, outU32
	}
	instBody := unit[pos+4 : pos+instLen]

	// Parse class property names + types from classBody
	props := decodeWMIOClassProps(classBody)
	if len(props) == 0 {
		return outStr, outU32
	}

	// Parse instance values from instBody:
	// instanceClassNameRef(4) + flags(1) + ndTable((pnum-1)/4+1) + pTable(sum sizes) + qualLen(4) + qualFlag(1) + heapLen(4) + heap
	pnum := len(props)
	ndLen := (pnum-1)/4 + 1
	pTableStart := 5 + ndLen
	pTableLen := 0
	for _, p := range props {
		pTableLen += cimTypeSize(p.Type)
	}
	if pTableStart+pTableLen+9 > len(instBody) {
		return outStr, outU32
	}
	ndTable := instBody[5 : 5+ndLen]
	pTable := instBody[pTableStart : pTableStart+pTableLen]

	afterPTable := pTableStart + pTableLen
	qualLen := int(binary.LittleEndian.Uint32(instBody[afterPTable : afterPTable+4]))
	if qualLen < 4 || afterPTable+qualLen+1+4 > len(instBody) {
		return outStr, outU32
	}
	heapPos := afterPTable + qualLen + 1 // skip iQualifierSet + iPropQualSetFlag(1)
	if instBody[afterPTable+qualLen] == 2 {
		// Skip per-property qualifier sets if present
		for range pnum {
			if heapPos+4 > len(instBody) {
				return outStr, outU32
			}
			ql := int(binary.LittleEndian.Uint32(instBody[heapPos : heapPos+4]))
			heapPos += ql
		}
	}
	if heapPos+4 > len(instBody) {
		return outStr, outU32
	}
	heapLen := int(binary.LittleEndian.Uint32(instBody[heapPos:heapPos+4]) & 0x0FFFFFFF)
	heapPos += 4
	if heapPos+heapLen > len(instBody) {
		heapLen = len(instBody) - heapPos
	}
	heap := instBody[heapPos : heapPos+heapLen]

	valOff := 0
	for i, p := range props {
		sz := cimTypeSize(p.Type)
		ndFlag := (ndTable[i/4] >> ((i % 4) * 2)) & 0x03
		if ndFlag == 0 {
			switch p.Type & 0xFFF {
			case cimTypeString:
				if valOff+4 <= len(pTable) {
					ref := binary.LittleEndian.Uint32(pTable[valOff : valOff+4])
					if ref != 0xFFFFFFFF && (ref&0x80000000) == 0 && int(ref) < len(heap) {
						outStr[p.Name] = readWMIOCString(heap[ref:])
					}
				}
			case cimTypeUint32, cimTypeSint32:
				if valOff+4 <= len(pTable) {
					outU32[p.Name] = binary.LittleEndian.Uint32(pTable[valOff : valOff+4])
				}
			}
		}
		valOff += sz
	}
	return outStr, outU32
}

func decodeWMIOClassProps(classBody []byte) []wmioPropDef {
	if len(classBody) < 17 {
		return nil
	}
	// reserved(1) + classNameRef(4) + valueTableLen(4) + derivLen(4)
	vtLen := int(binary.LittleEndian.Uint32(classBody[5:9]))
	derivLen := int(binary.LittleEndian.Uint32(classBody[9:13]))
	pos := 9 + derivLen
	if pos+4 > len(classBody) {
		return nil
	}
	cqsLen := int(binary.LittleEndian.Uint32(classBody[pos : pos+4]))
	pos += cqsLen
	if pos+4 > len(classBody) {
		return nil
	}
	propCount := int(binary.LittleEndian.Uint32(classBody[pos : pos+4]))
	pos += 4
	if propCount <= 0 || propCount > 128 || pos+propCount*8+vtLen+4 > len(classBody) {
		return nil
	}
	plt := classBody[pos : pos+propCount*8]
	pos += propCount*8 + vtLen
	heapLen := int(binary.LittleEndian.Uint32(classBody[pos:pos+4]) & 0x0FFFFFFF)
	pos += 4
	if pos+heapLen > len(classBody) {
		heapLen = len(classBody) - pos
	}
	heap := classBody[pos : pos+heapLen]

	out := make([]wmioPropDef, propCount)
	for i := 0; i < propCount; i++ {
		nameRef := binary.LittleEndian.Uint32(plt[i*8 : i*8+4])
		infoRef := binary.LittleEndian.Uint32(plt[i*8+4 : i*8+8])
		name := ""
		if nameRef != 0xFFFFFFFF && (nameRef&0x80000000) == 0 && int(nameRef) < len(heap) {
			name = readWMIOCString(heap[nameRef:])
		}
		var typ uint32 = cimTypeString
		declOrder := i
		if infoRef != 0xFFFFFFFF && int(infoRef)+6 <= len(heap) {
			typ = binary.LittleEndian.Uint32(heap[infoRef : infoRef+4])
			declOrder = int(binary.LittleEndian.Uint16(heap[infoRef+4 : infoRef+6]))
		}
		if declOrder >= 0 && declOrder < propCount {
			out[declOrder] = wmioPropDef{Name: name, Type: typ}
		}
	}
	return out
}

func readWMIOCString(b []byte) string {
	if len(b) < 2 {
		return ""
	}
	if b[0] == 0 {
		end := bytes.IndexByte(b[1:], 0)
		if end < 0 {
			return string(b[1:])
		}
		return string(b[1 : 1+end])
	}
	// UTF-16LE CString (type == 1)
	raw := b[1:]
	for i := 0; i+1 < len(raw); i += 2 {
		if raw[i] == 0 && raw[i+1] == 0 {
			return decodeUTF16LEBytes(raw[:i])
		}
	}
	return decodeUTF16LEBytes(raw)
}

// --- MS-WMIO Binary Object Encoder (MS-WMIO §2.2) ---

func cimTypeSize(t uint32) int {
	if t&cimTypeArrayFlag != 0 {
		return 4
	}
	switch t & 0xFFF {
	case cimTypeSint8, cimTypeUint8:
		return 1
	case cimTypeSint16, cimTypeUint16, cimTypeBoolean:
		return 2
	case cimTypeSint64, cimTypeUint64:
		return 8
	default:
		return 4
	}
}

func writeWMIOCString(heap *bytes.Buffer, s string) uint32 {
	off := uint32(heap.Len())
	heap.WriteByte(0) // ASCII CString
	heap.WriteString(s)
	heap.WriteByte(0)
	return off
}

func writeWMIOCIMValue(dst, heap *bytes.Buffer, typ uint32, val any) {
	if typ&cimTypeArrayFlag != 0 {
		baseType := typ & 0xFFF
		var elems []any
		switch v := val.(type) {
		case []uint16:
			for _, x := range v {
				elems = append(elems, x)
			}
		case []string:
			for _, x := range v {
				elems = append(elems, x)
			}
		case []uint32:
			for _, x := range v {
				elems = append(elems, x)
			}
		}
		if len(elems) == 0 {
			writeLE32(dst, 0xFFFFFFFF)
			return
		}
		// Pre-encode elements into a sub-buffer after reserving the array header on the heap.
		elemOff := uint32(heap.Len())
		writeLE32(heap, uint32(len(elems)))
		if baseType == cimTypeString {
			// Reserve string ref slots, then append strings
			slotStart := heap.Len()
			heap.Write(make([]byte, len(elems)*4))
			for i, el := range elems {
				sRef := writeWMIOCString(heap, fmt.Sprint(el))
				binary.LittleEndian.PutUint32(heap.Bytes()[slotStart+i*4:slotStart+(i+1)*4], sRef)
			}
		} else {
			for _, el := range elems {
				writeWMIOCIMValue(heap, heap, baseType, el)
			}
		}
		writeLE32(dst, elemOff)
		return
	}

	switch typ & 0xFFF {
	case cimTypeSint8, cimTypeUint8:
		dst.WriteByte(byte(toUint32(val)))
	case cimTypeSint16, cimTypeUint16:
		writeLE16(dst, uint16(toUint32(val)))
	case cimTypeBoolean:
		if b, ok := val.(bool); ok && b {
			writeLE16(dst, 0xFFFF)
		} else {
			writeLE16(dst, 0)
		}
	case cimTypeSint32, cimTypeUint32:
		writeLE32(dst, toUint32(val))
	case cimTypeSint64, cimTypeUint64:
		writeLE64(dst, toUint64(val))
	case cimTypeString, cimTypeDatetime:
		ref := writeWMIOCString(heap, fmt.Sprint(val))
		writeLE32(dst, ref)
	default:
		writeLE32(dst, 0xFFFFFFFF)
	}
}

func encodeWMIOClassBody(className string, props []wmioPropDef) []byte {
	var heap bytes.Buffer
	var vt bytes.Buffer
	var plt bytes.Buffer

	nameRef := writeWMIOCString(&heap, className)
	propCount := len(props)
	ndLen := 1
	if propCount > 0 {
		ndLen = (propCount-1)/4 + 1
	}
	// Mark all class defaults as NULL (ndBits = 0x03 per property)
	ndTable := bytes.Repeat([]byte{0xFF}, ndLen)

	for i, p := range props {
		pNameRef := writeWMIOCString(&heap, p.Name)
		vtOff := uint32(vt.Len())
		vt.Write(make([]byte, cimTypeSize(p.Type)))

		pInfoRef := uint32(heap.Len())
		writeLE32(&heap, p.Type)     // CIM type
		writeLE16(&heap, uint16(i))  // DeclarationOrder
		writeLE32(&heap, vtOff)      // ValueTable offset
		writeLE32(&heap, 0)          // ClassOfOrigin
		writeLE32(&heap, 4)          // empty PropertyQualifierSet length

		writeLE32(&plt, pNameRef)
		writeLE32(&plt, pInfoRef)
	}

	var out bytes.Buffer
	out.WriteByte(0)                                       // reserved
	writeLE32(&out, nameRef)                               // classNameRef
	writeLE32(&out, uint32(vt.Len()+len(ndTable)))         // valueTableLength
	writeLE32(&out, 4)                                     // derivationListLength (empty)
	writeLE32(&out, 4)                                     // classQualifierSetLength (empty)
	writeLE32(&out, uint32(propCount))                     // propertyCount
	out.Write(plt.Bytes())                                 // propertyLookupTable
	out.Write(ndTable)                                     // ndTable
	out.Write(vt.Bytes())                                  // valueTable
	writeLE32(&out, uint32(heap.Len())|0x80000000)         // heapLength
	out.Write(heap.Bytes())                                // heap
	return out.Bytes()
}

func encodeWMIOMethodsBody(methods []wmioMethodDef) []byte {
	var heap bytes.Buffer
	var table bytes.Buffer

	for _, m := range methods {
		nameRef := writeWMIOCString(&heap, m.Name)

		inSigRef := uint32(0xFFFFFFFF)
		if len(m.InParams) > 0 {
			inUnit := encodeWMIOClassUnit("__PARAMETERS", m.InParams, nil)
			inSigRef = uint32(heap.Len())
			writeLE32(&heap, uint32(len(inUnit)))
			heap.Write(inUnit)
		}

		outSigRef := uint32(0xFFFFFFFF)
		if len(m.OutParams) > 0 {
			outUnit := encodeWMIOClassUnit("__PARAMETERS", m.OutParams, nil)
			outSigRef = uint32(heap.Len())
			writeLE32(&heap, uint32(len(outUnit)))
			heap.Write(outUnit)
		}

		writeLE32(&table, nameRef)
		writeLE32(&table, 0)          // reserved
		writeLE32(&table, 0)          // origin
		writeLE32(&table, 0xFFFFFFFF) // qualifierSetRef
		writeLE32(&table, inSigRef)
		writeLE32(&table, outSigRef)
	}

	var out bytes.Buffer
	writeLE16(&out, uint16(len(methods)))
	writeLE16(&out, 0) // padding
	out.Write(table.Bytes())
	writeLE32(&out, uint32(heap.Len())|0x80000000)
	out.Write(heap.Bytes())
	return out.Bytes()
}

func wrapLenPrefixed(body []byte) []byte {
	var b bytes.Buffer
	writeLE32(&b, uint32(len(body)+4))
	b.Write(body)
	return b.Bytes()
}

func encodeWMIOClassUnit(className string, props []wmioPropDef, methods []wmioMethodDef) []byte {
	var unit bytes.Buffer
	unit.WriteByte(0x01) // WBEMOBJECT_CLASS
	// Empty superclass + empty superclass methods
	unit.Write(wrapLenPrefixed(encodeWMIOClassBody("", nil)))
	unit.Write(wrapLenPrefixed(encodeWMIOMethodsBody(nil)))
	// Current class + current class methods
	unit.Write(wrapLenPrefixed(encodeWMIOClassBody(className, props)))
	unit.Write(wrapLenPrefixed(encodeWMIOMethodsBody(methods)))
	return unit.Bytes()
}

func encodeWMIOClassObject(className string, props []wmioPropDef, methods []wmioMethodDef) []byte {
	unit := encodeWMIOClassUnit(className, props, methods)
	return wrapWBEMObject(unit)
}

func encodeWMIOInstanceBody(className string, props []wmioPropDef, row map[string]any) []byte {
	var heap bytes.Buffer
	var pTable bytes.Buffer

	nameRef := writeWMIOCString(&heap, className)
	propCount := len(props)
	ndLen := 1
	if propCount > 0 {
		ndLen = (propCount-1)/4 + 1
	}
	ndTable := make([]byte, ndLen)

	for i, p := range props {
		val, exists := row[p.Name]
		if !exists {
			for k, v := range row {
				if strings.EqualFold(k, p.Name) {
					val = v
					exists = true
					break
				}
			}
		}
		if !exists || val == nil {
			ndTable[i/4] |= (3 << ((i % 4) * 2)) // NULL
			pTable.Write(make([]byte, cimTypeSize(p.Type)))
		} else {
			writeWMIOCIMValue(&pTable, &heap, p.Type, val)
		}
	}

	var out bytes.Buffer
	writeLE32(&out, nameRef)
	out.WriteByte(0) // flags
	out.Write(ndTable)
	out.Write(pTable.Bytes())
	writeLE32(&out, 4) // iQualifierSetLength (empty)
	out.WriteByte(1)   // iPropQualSetFlag = 1 (no per-property qualifiers)
	writeLE32(&out, uint32(heap.Len())|0x80000000)
	out.Write(heap.Bytes())
	return out.Bytes()
}

func encodeWMIOInstanceUnit(className string, props []wmioPropDef, row map[string]any) []byte {
	var unit bytes.Buffer
	unit.WriteByte(0x02) // WBEMOBJECT_INSTANCE
	unit.Write(wrapLenPrefixed(encodeWMIOClassBody(className, props)))
	unit.Write(wrapLenPrefixed(encodeWMIOInstanceBody(className, props, row)))
	return unit.Bytes()
}

func encodeWMIOInstanceObject(className string, props []wmioPropDef, row map[string]any) []byte {
	unit := encodeWMIOInstanceUnit(className, props, row)
	return wrapWBEMObject(unit)
}

func wrapWBEMObject(unit []byte) []byte {
	var out bytes.Buffer
	writeLE32(&out, 0x12345678)
	writeLE32(&out, uint32(len(unit)))
	out.Write(unit)
	return align8Bytes(out.Bytes())
}

// encodeWMIOObjectArray builds an MS-WMI WBEMDATA smart-enumerator packet array.
func encodeWMIOObjectArray(className string, props []wmioPropDef, rows []map[string]any) []byte {
	var objs bytes.Buffer
	for _, row := range rows {
		unit := encodeWMIOInstanceUnit(className, props, row)
		var classID [16]byte
		_, _ = rand.Read(classID[:])

		// Inner WBEMDataPacketObject payload: dwHeaderSize(4)=24 + dwDataSize(4) + classID(16) + unit
		var inner bytes.Buffer
		writeLE32(&inner, 24)
		writeLE32(&inner, uint32(len(unit)))
		inner.Write(classID[:])
		inner.Write(unit)

		// Outer WBEMDataPacketObject header: dwHeaderSize(4)=9 + dwDataSize(4) + bObjectType(1)=2
		writeLE32(&objs, 9)
		writeLE32(&objs, uint32(inner.Len()))
		objs.WriteByte(2) // WBEMOBJECT_INSTANCE
		objs.Write(inner.Bytes())
	}

	// Level 2: object list header (12 bytes)
	var lvl2 bytes.Buffer
	writeLE32(&lvl2, 12)
	writeLE32(&lvl2, uint32(objs.Len()))
	writeLE32(&lvl2, uint32(len(rows)))
	lvl2.Write(objs.Bytes())

	// Level 1: smart enum packet header (8 bytes)
	var lvl1 bytes.Buffer
	writeLE32(&lvl1, 8)
	writeLE32(&lvl1, uint32(lvl2.Len()))
	lvl1.Write(lvl2.Bytes())

	// Outer WBEMDATA header (0x1a = 26 bytes)
	var outer bytes.Buffer
	writeLE32(&outer, 0)         // dwByteOrdering = little-endian
	outer.WriteString("WBEMDATA") // 8-byte signature
	writeLE32(&outer, 0x1a)      // dwHeaderSize = 26
	writeLE32(&outer, uint32(lvl1.Len()))
	writeLE32(&outer, 0)         // dwFlags
	outer.WriteByte(1)           // bVersion = 1
	outer.WriteByte(1)           // bPacketType = 1
	outer.Write(lvl1.Bytes())
	return outer.Bytes()
}

// --- WQL Query Engine ---

var reWQL = regexp.MustCompile(`(?is)^\s*SELECT\s+(.+?)\s+FROM\s+([A-Za-z0-9_]+)(?:\s+WHERE\s+(.+))?$`)

func (t *Twin) evalWQL(st WindowsState, namespace, query string) (string, []wmioPropDef, []map[string]any) {
	m := reWQL.FindStringSubmatch(strings.TrimSpace(query))
	if len(m) < 3 {
		return "Win32_Empty", []wmioPropDef{{Name: "Name", Type: cimTypeString}}, nil
	}
	selectPart := strings.TrimSpace(m[1])
	className := strings.TrimSpace(m[2])
	wherePart := ""
	if len(m) >= 4 {
		wherePart = strings.TrimSpace(m[3])
	}

	allProps, allRows := t.wmiClassData(st, namespace, className, wherePart)
	if len(allProps) == 0 {
		allProps = []wmioPropDef{{Name: "Name", Type: cimTypeString}}
	}

	// Filter rows by simple WHERE clauses (`Field = 'Val'` / `Field = "Val"` / `Field = 123`)
	filtered := filterWQLRows(allRows, wherePart)

	// Project SELECT columns if not `*`
	if selectPart != "*" {
		wantCols := strings.Split(selectPart, ",")
		projProps := make([]wmioPropDef, 0, len(wantCols))
		propByLower := make(map[string]wmioPropDef, len(allProps))
		for _, p := range allProps {
			propByLower[strings.ToLower(p.Name)] = p
		}
		for _, raw := range wantCols {
			col := strings.TrimSpace(raw)
			if col == "" {
				continue
			}
			if p, ok := propByLower[strings.ToLower(col)]; ok {
				projProps = append(projProps, p)
			} else {
				projProps = append(projProps, wmioPropDef{Name: col, Type: cimTypeString})
			}
		}
		if len(projProps) > 0 {
			allProps = projProps
		}
	}

	return className, allProps, filtered
}

var reWQLClause = regexp.MustCompile(`(?i)([A-Za-z0-9_]+)\s*(=|!=|<>)\s*(?:'([^']*)'|"([^"]*)"|(TRUE|FALSE|NULL|[0-9]+))`)

func splitTopLevelKeyword(s, kw string) []string {
	upper := strings.ToUpper(s)
	kwUpper := " " + strings.ToUpper(kw) + " "
	var parts []string
	depth := 0
	inSingle, inDouble := false, false
	start := 0
	for i := 0; i < len(s); i++ {
		ch := s[i]
		if ch == '\'' && !inDouble {
			inSingle = !inSingle
		} else if ch == '"' && !inSingle {
			inDouble = !inDouble
		} else if !inSingle && !inDouble {
			if ch == '(' {
				depth++
			} else if ch == ')' && depth > 0 {
				depth--
			} else if depth == 0 && strings.HasPrefix(upper[i:], kwUpper) {
				parts = append(parts, strings.TrimSpace(s[start:i]))
				i += len(kwUpper) - 1
				start = i + 1
			}
		}
	}
	if tail := strings.TrimSpace(s[start:]); tail != "" {
		parts = append(parts, tail)
	}
	return parts
}

func stripOuterParens(s string) string {
	s = strings.TrimSpace(s)
	for strings.HasPrefix(s, "(") && strings.HasSuffix(s, ")") {
		depth := 0
		inSingle, inDouble := false, false
		wrapsAll := true
		for i := 0; i < len(s)-1; i++ {
			ch := s[i]
			if ch == '\'' && !inDouble {
				inSingle = !inSingle
			} else if ch == '"' && !inSingle {
				inDouble = !inDouble
			} else if !inSingle && !inDouble {
				if ch == '(' {
					depth++
				} else if ch == ')' {
					depth--
					if depth == 0 {
						wrapsAll = false
						break
					}
				}
			}
		}
		if !wrapsAll {
			break
		}
		s = strings.TrimSpace(s[1 : len(s)-1])
	}
	return s
}

func evalWQLPredicate(row map[string]any, expr string) bool {
	expr = stripOuterParens(expr)
	if expr == "" {
		return true
	}
	// Top-level OR has lower precedence than AND.
	if orParts := splitTopLevelKeyword(expr, "OR"); len(orParts) > 1 {
		for _, p := range orParts {
			if evalWQLPredicate(row, p) {
				return true
			}
		}
		return false
	}
	if andParts := splitTopLevelKeyword(expr, "AND"); len(andParts) > 1 {
		for _, p := range andParts {
			if !evalWQLPredicate(row, p) {
				return false
			}
		}
		return true
	}

	cl := reWQLClause.FindStringSubmatch(expr)
	if len(cl) == 0 {
		return true
	}
	field := cl[1]
	op := cl[2]
	want := cl[3]
	if want == "" {
		want = cl[4]
	}
	if want == "" {
		want = cl[5]
	}
	// Unescape WQL doubled backslashes (`\\` -> `\`) and escaped quotes (`\"` -> `"`).
	want = strings.ReplaceAll(want, `\\`, `\`)
	want = strings.ReplaceAll(want, `\"`, `"`)

	var gotVal any
	for k, v := range row {
		if strings.EqualFold(k, field) && v != nil {
			gotVal = v
			break
		}
	}
	var eq bool
	if strings.EqualFold(want, "NULL") {
		eq = gotVal == nil || fmt.Sprint(gotVal) == ""
	} else if b, isBool := gotVal.(bool); isBool {
		wLower := strings.ToLower(strings.TrimSpace(want))
		wantBool := wLower == "true" || wLower == "1"
		wantFalse := wLower == "false" || wLower == "0"
		if wantBool {
			eq = b
		} else if wantFalse {
			eq = !b
		}
	} else if gotVal != nil {
		gotStr := fmt.Sprint(gotVal)
		eq = strings.EqualFold(gotStr, want)
		// Allow WMI object-path matching across full (`\\HOST\root\cimv2:Class...`) and relative (`Class...`) forms and single/double quotes.
		if !eq && (strings.EqualFold(field, "GroupComponent") || strings.EqualFold(field, "PartComponent")) {
			normGot := strings.ToLower(strings.ReplaceAll(gotStr, `'`, `"`))
			normWant := strings.ToLower(strings.ReplaceAll(want, `'`, `"`))
			eq = normGot == normWant || strings.HasSuffix(normGot, ":"+normWant)
		}
	}
	if op == "!=" || op == "<>" {
		return !eq
	}
	return eq
}

func filterWQLRows(rows []map[string]any, where string) []map[string]any {
	where = strings.TrimSpace(where)
	if where == "" || len(rows) == 0 {
		return rows
	}
	var out []map[string]any
	for _, row := range rows {
		if evalWQLPredicate(row, where) {
			out = append(out, row)
		}
	}
	return out
}

func (t *Twin) wmiClassData(st WindowsState, _ string, className, where string) ([]wmioPropDef, []map[string]any) {
	hw := st.effectiveHardware()

	switch strings.ToLower(className) {
	case "win32_operatingsystem":
		prodType := uint32(1) // Workstation
		if strings.EqualFold(st.OS.ProductType, "ServerNT") {
			prodType = 3 // Server
		}
		bootStr := st.effectiveBootTime().UTC().Format("20060102150405.000000+000")
		return []wmioPropDef{
				{Name: "Caption", Type: cimTypeString},
				{Name: "Version", Type: cimTypeString},
				{Name: "BuildNumber", Type: cimTypeString},
				{Name: "OSArchitecture", Type: cimTypeString},
				{Name: "CSName", Type: cimTypeString},
				{Name: "CSDVersion", Type: cimTypeString},
				{Name: "WindowsDirectory", Type: cimTypeString},
				{Name: "SystemDirectory", Type: cimTypeString},
				{Name: "LastBootUpTime", Type: cimTypeDatetime},
				{Name: "ProductType", Type: cimTypeUint32},
				{Name: "DataExecutionPrevention_Available", Type: cimTypeBoolean},
				{Name: "DataExecutionPrevention_SupportPolicy", Type: cimTypeUint8},
			}, []map[string]any{
				{
					"Caption":                               "Microsoft " + st.OS.ProductName,
					"Version":                               fmt.Sprintf("%d.%d.%d", st.OS.MajorVersion, st.OS.MinorVersion, st.OS.BuildNumber),
					"BuildNumber":                           fmt.Sprintf("%d", st.OS.BuildNumber),
					"OSArchitecture":                        strings.TrimPrefix(st.OS.Architecture, "x") + "-bit",
					"CSName":                                st.ComputerName,
					"CSDVersion":                            st.OS.CSDVersion,
					"WindowsDirectory":                      `C:\Windows`,
					"SystemDirectory":                       `C:\Windows\system32`,
					"LastBootUpTime":                        bootStr,
					"ProductType":                           prodType,
					"DataExecutionPrevention_Available":     true,
					"DataExecutionPrevention_SupportPolicy": uint8(2),
				},
			}

	case "win32_computersystem":
		partOfDomain := !strings.EqualFold(st.Domain, "WORKGROUP")
		sockets := uint32(hw.Sockets)
		if sockets == 0 {
			sockets = 1
		}
		logical := uint32(hw.CPUs)
		if logical == 0 {
			logical = 4
		}
		memBytes := hw.MemoryMB * 1024 * 1024
		if memBytes == 0 {
			memBytes = 16 * 1024 * 1024 * 1024
		}
		return []wmioPropDef{
				{Name: "Name", Type: cimTypeString},
				{Name: "DNSHostName", Type: cimTypeString},
				{Name: "Domain", Type: cimTypeString},
				{Name: "Workgroup", Type: cimTypeString},
				{Name: "Manufacturer", Type: cimTypeString},
				{Name: "Model", Type: cimTypeString},
				{Name: "SystemType", Type: cimTypeString},
				{Name: "NumberOfProcessors", Type: cimTypeUint32},
				{Name: "NumberOfLogicalProcessors", Type: cimTypeUint32},
				{Name: "TotalPhysicalMemory", Type: cimTypeUint64},
				{Name: "PartOfDomain", Type: cimTypeBoolean},
			}, []map[string]any{
				{
					"Name":                      st.ComputerName,
					"DNSHostName":               strings.ToLower(st.ComputerName),
					"Domain":                    st.DNSDomain,
					"Workgroup":                 st.Workgroup,
					"Manufacturer":              hw.Manufacturer,
					"Model":                     hw.Model,
					"SystemType":                st.OS.Architecture + "-based PC",
					"NumberOfProcessors":        sockets,
					"NumberOfLogicalProcessors": logical,
					"TotalPhysicalMemory":       memBytes,
					"PartOfDomain":              partOfDomain,
				},
			}

	case "win32_computersystemproduct":
		return []wmioPropDef{
				{Name: "Caption", Type: cimTypeString},
				{Name: "Description", Type: cimTypeString},
				{Name: "IdentifyingNumber", Type: cimTypeString},
				{Name: "Name", Type: cimTypeString},
				{Name: "SKUNumber", Type: cimTypeString},
				{Name: "Vendor", Type: cimTypeString},
				{Name: "Version", Type: cimTypeString},
				{Name: "UUID", Type: cimTypeString},
			}, []map[string]any{
				{
					"Caption":           "Computer System Product",
					"Description":       "Computer System Product",
					"IdentifyingNumber": hw.SerialNumber,
					"Name":              hw.Model,
					"SKUNumber":         hw.Preset,
					"Vendor":            hw.Manufacturer,
					"Version":           hw.BIOSVersion,
					"UUID":              hw.UUID,
				},
			}

	case "win32_bios":
		return []wmioPropDef{
				{Name: "Manufacturer", Type: cimTypeString},
				{Name: "Name", Type: cimTypeString},
				{Name: "SerialNumber", Type: cimTypeString},
				{Name: "SMBIOSBIOSVersion", Type: cimTypeString},
				{Name: "ReleaseDate", Type: cimTypeDatetime},
			}, []map[string]any{
				{
					"Manufacturer":      hw.BIOSVendor,
					"Name":              hw.BIOSVersion,
					"SerialNumber":      hw.SerialNumber,
					"SMBIOSBIOSVersion": hw.BIOSVersion,
					"ReleaseDate":       biosDateToWMI(hw.BIOSDate),
				},
			}

	case "win32_systemenclosure":
		chassis := hw.ChassisCode
		if chassis == 0 {
			chassis = 3 // Desktop
		}
		return []wmioPropDef{
				{Name: "Manufacturer", Type: cimTypeString},
				{Name: "SerialNumber", Type: cimTypeString},
				{Name: "SMBIOSAssetTag", Type: cimTypeString},
				{Name: "ChassisTypes", Type: cimTypeArrayFlag | cimTypeUint16},
			}, []map[string]any{
				{
					"Manufacturer":   hw.Manufacturer,
					"SerialNumber":   hw.SerialNumber,
					"SMBIOSAssetTag": hw.AssetTag,
					"ChassisTypes":   []uint16{chassis},
				},
			}

	case "win32_processor":
		addrWidth := uint16(64)
		archCode := uint16(9) // x64
		if strings.EqualFold(st.OS.Architecture, "x86") {
			addrWidth = 32
			archCode = 0
		}
		cores := uint32(hw.Cores)
		if cores == 0 {
			cores = 4
		}
		logical := uint32(hw.CPUs)
		if logical == 0 {
			logical = cores
		}
		cpuVendor := "GenuineIntel"
		if strings.Contains(strings.ToLower(hw.CPUModel), "amd") {
			cpuVendor = "AuthenticAMD"
		}
		return []wmioPropDef{
				{Name: "DeviceID", Type: cimTypeString},
				{Name: "ProcessorId", Type: cimTypeString},
				{Name: "Name", Type: cimTypeString},
				{Name: "Manufacturer", Type: cimTypeString},
				{Name: "AddressWidth", Type: cimTypeUint16},
				{Name: "Architecture", Type: cimTypeUint16},
				{Name: "NumberOfCores", Type: cimTypeUint32},
				{Name: "NumberOfLogicalProcessors", Type: cimTypeUint32},
			}, []map[string]any{
				{
					"DeviceID":                  "CPU0",
					"ProcessorId":               "BFEBFBFF000406F1",
					"Name":                      hw.CPUModel,
					"Manufacturer":              cpuVendor,
					"AddressWidth":              addrWidth,
					"Architecture":              archCode,
					"NumberOfCores":             cores,
					"NumberOfLogicalProcessors": logical,
				},
			}

	case "win32_physicalmemory":
		memBytes := uint64(hw.MemoryMB) * 1024 * 1024
		if memBytes == 0 {
			memBytes = 16 * 1024 * 1024 * 1024
		}
		return []wmioPropDef{
				{Name: "BankLabel", Type: cimTypeString},
				{Name: "Capacity", Type: cimTypeUint64},
				{Name: "MemoryType", Type: cimTypeUint16},
				{Name: "FormFactor", Type: cimTypeUint16},
				{Name: "Manufacturer", Type: cimTypeString},
				{Name: "PartNumber", Type: cimTypeString},
			}, []map[string]any{
				{
					"BankLabel":    "BANK 0",
					"Capacity":     memBytes,
					"MemoryType":   uint16(24), // DDR3/DDR4
					"FormFactor":   uint16(8),  // DIMM
					"Manufacturer": hw.Manufacturer,
					"PartNumber":   "DIMM-0001",
				},
			}

	case "win32_logicaldisk":
		vols := st.effectiveVolumes()
		rows := make([]map[string]any, 0, len(vols))
		for _, v := range vols {
			dl := strings.ToUpper(strings.TrimSuffix(strings.TrimSpace(v.DriveLetter), `\`))
			if !strings.HasSuffix(dl, ":") {
				dl += ":"
			}
			sizeBytes := v.SizeGB * 1024 * 1024 * 1024
			freeBytes := v.FreeGB * 1024 * 1024 * 1024
			if freeBytes > sizeBytes {
				freeBytes = sizeBytes / 2
			}
			fs := v.FileSystem
			if fs == "" {
				fs = "NTFS"
			}
			dt := v.DriveType
			if dt == 0 {
				dt = 3
			}
			rows = append(rows, map[string]any{
				"Name":        dl,
				"DeviceID":    dl,
				"FileSystem":  fs,
				"DriveType":   dt,
				"Caption":     dl,
				"Description": "Local Fixed Disk",
				"VolumeName":  v.Label,
				"Size":        sizeBytes,
				"FreeSpace":   freeBytes,
			})
		}
		return []wmioPropDef{
			{Name: "Name", Type: cimTypeString},
			{Name: "DeviceID", Type: cimTypeString},
			{Name: "FileSystem", Type: cimTypeString},
			{Name: "DriveType", Type: cimTypeUint32},
			{Name: "Caption", Type: cimTypeString},
			{Name: "Description", Type: cimTypeString},
			{Name: "VolumeName", Type: cimTypeString},
			{Name: "Size", Type: cimTypeUint64},
			{Name: "FreeSpace", Type: cimTypeUint64},
		}, rows

	case "win32_process":
		bootStr := st.effectiveBootTime().UTC().Format("20060102150405.000000+000")
		osName := fmt.Sprintf("Microsoft %s|C:\\Windows|\\Device\\Harddisk0\\Partition1", st.OS.ProductName)
		winVer := fmt.Sprintf("%d.%d.%d", st.OS.MajorVersion, st.OS.MinorVersion, st.OS.BuildNumber)
		rows := make([]map[string]any, 0, len(st.Processes))
		for _, p := range st.Processes {
			exePath := resolveProcessExecutablePath(st, p)
			cmdLine := exePath
			if p.Service != "" {
				if svc, ok := st.FindService(p.Service); ok && svc.ImagePath != "" {
					cmdLine = svc.ImagePath
				}
			}
			var parentPID uint32 = 580
			if p.PID == 4 {
				parentPID = 0
			} else if strings.EqualFold(p.Name, "smss.exe") {
				parentPID = 4
			} else if p.Service != "" || strings.EqualFold(p.Name, "svchost.exe") || strings.EqualFold(p.Name, "lsass.exe") {
				parentPID = 644
			}
			var sessID uint32
			if strings.EqualFold(p.Session, "Console") {
				sessID = 1
			}
			ws := p.MemKB * 1024
			if ws == 0 {
				ws = 4096 * 1024
			}
			rows = append(rows, map[string]any{
				"Name":                       p.Name,
				"Description":                p.Name,
				"Caption":                    p.Name,
				"Handle":                     fmt.Sprintf("%d", p.PID),
				"ProcessId":                  p.PID,
				"ParentProcessId":            parentPID,
				"SessionId":                  sessID,
				"ExecutablePath":             exePath,
				"CommandLine":                cmdLine,
				"CreationDate":               bootStr,
				"CreationClassName":          "Win32_Process",
				"CSCreationClassName":        "Win32_ComputerSystem",
				"CSName":                     st.ComputerName,
				"OSCreationClassName":        "Win32_OperatingSystem",
				"OSName":                     osName,
				"WindowsVersion":             winVer,
				"Priority":                   uint32(8),
				"ThreadCount":                uint32(12),
				"HandleCount":                uint32(180),
				"Status":                     "OK",
				"WorkingSetSize":             ws,
				"PeakWorkingSetSize":         uint32(p.MemKB),
				"MinimumWorkingSetSize":      uint32(200),
				"MaximumWorkingSetSize":      uint32(1380),
				"VirtualSize":                ws * 4,
				"PeakVirtualSize":            ws * 4,
				"PrivatePageCount":           ws,
				"PageFaults":                 uint32(1024),
				"PageFileUsage":              uint32(p.MemKB),
				"PeakPageFileUsage":          uint32(p.MemKB),
				"KernelModeTime":             uint64(1500000),
				"UserModeTime":               uint64(2500000),
				"ReadOperationCount":         uint64(120),
				"ReadTransferCount":          uint64(65536),
				"WriteOperationCount":        uint64(45),
				"WriteTransferCount":         uint64(16384),
				"OtherOperationCount":        uint64(200),
				"OtherTransferCount":         uint64(8192),
				"QuotaNonPagedPoolUsage":     uint32(16),
				"QuotaPagedPoolUsage":        uint32(128),
				"QuotaPeakNonPagedPoolUsage": uint32(24),
				"QuotaPeakPagedPoolUsage":    uint32(160),
			})
		}
		return []wmioPropDef{
			{Name: "Name", Type: cimTypeString},
			{Name: "Description", Type: cimTypeString},
			{Name: "Caption", Type: cimTypeString},
			{Name: "Handle", Type: cimTypeString},
			{Name: "ProcessId", Type: cimTypeUint32},
			{Name: "ParentProcessId", Type: cimTypeUint32},
			{Name: "SessionId", Type: cimTypeUint32},
			{Name: "ExecutablePath", Type: cimTypeString},
			{Name: "CommandLine", Type: cimTypeString},
			{Name: "CreationDate", Type: cimTypeDatetime},
			{Name: "CreationClassName", Type: cimTypeString},
			{Name: "CSCreationClassName", Type: cimTypeString},
			{Name: "CSName", Type: cimTypeString},
			{Name: "OSCreationClassName", Type: cimTypeString},
			{Name: "OSName", Type: cimTypeString},
			{Name: "WindowsVersion", Type: cimTypeString},
			{Name: "Priority", Type: cimTypeUint32},
			{Name: "ThreadCount", Type: cimTypeUint32},
			{Name: "HandleCount", Type: cimTypeUint32},
			{Name: "Status", Type: cimTypeString},
			{Name: "WorkingSetSize", Type: cimTypeUint64},
			{Name: "PeakWorkingSetSize", Type: cimTypeUint32},
			{Name: "MinimumWorkingSetSize", Type: cimTypeUint32},
			{Name: "MaximumWorkingSetSize", Type: cimTypeUint32},
			{Name: "VirtualSize", Type: cimTypeUint64},
			{Name: "PeakVirtualSize", Type: cimTypeUint64},
			{Name: "PrivatePageCount", Type: cimTypeUint64},
			{Name: "PageFaults", Type: cimTypeUint32},
			{Name: "PageFileUsage", Type: cimTypeUint32},
			{Name: "PeakPageFileUsage", Type: cimTypeUint32},
			{Name: "KernelModeTime", Type: cimTypeUint64},
			{Name: "UserModeTime", Type: cimTypeUint64},
			{Name: "ReadOperationCount", Type: cimTypeUint64},
			{Name: "ReadTransferCount", Type: cimTypeUint64},
			{Name: "WriteOperationCount", Type: cimTypeUint64},
			{Name: "WriteTransferCount", Type: cimTypeUint64},
			{Name: "OtherOperationCount", Type: cimTypeUint64},
			{Name: "OtherTransferCount", Type: cimTypeUint64},
			{Name: "QuotaNonPagedPoolUsage", Type: cimTypeUint32},
			{Name: "QuotaPagedPoolUsage", Type: cimTypeUint32},
			{Name: "QuotaPeakNonPagedPoolUsage", Type: cimTypeUint32},
			{Name: "QuotaPeakPagedPoolUsage", Type: cimTypeUint32},
		}, rows

	case "win32_service":
		rows := make([]map[string]any, 0, len(st.Services))
		for _, svc := range st.Services {
			state := "Stopped"
			if strings.EqualFold(svc.State, "running") {
				state = "Running"
			}
			rows = append(rows, map[string]any{
				"Name":        svc.Name,
				"DisplayName": svc.DisplayName,
				"State":       state,
				"StartMode":   svc.StartType,
				"PathName":    svc.ImagePath,
				"ProcessId":   svc.PID,
				"StartName":   svc.Account,
			})
		}
		return []wmioPropDef{
			{Name: "Name", Type: cimTypeString},
			{Name: "DisplayName", Type: cimTypeString},
			{Name: "State", Type: cimTypeString},
			{Name: "StartMode", Type: cimTypeString},
			{Name: "PathName", Type: cimTypeString},
			{Name: "ProcessId", Type: cimTypeUint32},
			{Name: "StartName", Type: cimTypeString},
		}, rows

	case "win32_quickfixengineering":
		rows := make([]map[string]any, 0, len(st.Hotfixes))
		for _, hf := range st.Hotfixes {
			kbNum := strings.TrimPrefix(strings.ToUpper(strings.TrimSpace(hf.KB)), "KB")
			rows = append(rows, map[string]any{
				"CSName":      st.ComputerName,
				"HotFixID":    hf.KB,
				"Description": hf.Description,
				"InstalledBy": hf.InstalledBy,
				"InstalledOn": hf.InstalledOn,
				"Status":      "OK",
				"Caption":     "https://support.microsoft.com/help/" + kbNum,
			})
		}
		return []wmioPropDef{
			{Name: "CSName", Type: cimTypeString},
			{Name: "HotFixID", Type: cimTypeString},
			{Name: "Description", Type: cimTypeString},
			{Name: "InstalledBy", Type: cimTypeString},
			{Name: "InstalledOn", Type: cimTypeString},
			{Name: "Status", Type: cimTypeString},
			{Name: "Caption", Type: cimTypeString},
		}, rows

	case "win32_product":
		rows := make([]map[string]any, 0, len(st.Software))
		for _, sw := range st.Software {
			rows = append(rows, map[string]any{
				"Name":            sw.Name,
				"Version":         sw.Version,
				"Vendor":          sw.Publisher,
				"InstallLocation": sw.InstallDir,
			})
		}
		return []wmioPropDef{
			{Name: "Name", Type: cimTypeString},
			{Name: "Version", Type: cimTypeString},
			{Name: "Vendor", Type: cimTypeString},
			{Name: "InstallLocation", Type: cimTypeString},
		}, rows

	case "win32_useraccount":
		rows := make([]map[string]any, 0, len(st.Users))
		for _, u := range st.Users {
			sid := fmt.Sprintf("%s-%d", st.MachineSID, u.RID)
			rows = append(rows, map[string]any{
				"Name":               u.Username,
				"FullName":           u.FullName,
				"Domain":             st.ComputerName,
				"SID":                sid,
				"Disabled":           !u.Enabled,
				"Lockout":            false,
				"PasswordChangeable": true,
				"LocalAccount":       true,
				"Description":        u.Comment,
			})
		}
		return []wmioPropDef{
			{Name: "Name", Type: cimTypeString},
			{Name: "FullName", Type: cimTypeString},
			{Name: "Domain", Type: cimTypeString},
			{Name: "SID", Type: cimTypeString},
			{Name: "Disabled", Type: cimTypeBoolean},
			{Name: "Lockout", Type: cimTypeBoolean},
			{Name: "PasswordChangeable", Type: cimTypeBoolean},
			{Name: "LocalAccount", Type: cimTypeBoolean},
			{Name: "Description", Type: cimTypeString},
		}, rows

	case "win32_group":
		groups := []string{"Administrators", "Guests", "Remote Management Users", "Users"}
		rows := make([]map[string]any, 0, len(groups))
		for i, g := range groups {
			rows = append(rows, map[string]any{
				"Name":         g,
				"Domain":       st.ComputerName,
				"SID":          fmt.Sprintf("S-1-5-32-%d", 544+i),
				"LocalAccount": true,
			})
		}
		return []wmioPropDef{
			{Name: "Name", Type: cimTypeString},
			{Name: "Domain", Type: cimTypeString},
			{Name: "SID", Type: cimTypeString},
			{Name: "LocalAccount", Type: cimTypeBoolean},
		}, rows

	case "win32_account":
		rows := make([]map[string]any, 0, len(st.Users)+4)
		for _, u := range st.Users {
			rows = append(rows, map[string]any{
				"Name":         u.Username,
				"Domain":       st.ComputerName,
				"SID":          fmt.Sprintf("%s-%d", st.MachineSID, u.RID),
				"LocalAccount": true,
				"SIDType":      uint8(1), // User
			})
		}
		groups := []string{"Administrators", "Guests", "Remote Management Users", "Users"}
		for i, g := range groups {
			rows = append(rows, map[string]any{
				"Name":         g,
				"Domain":       st.ComputerName,
				"SID":          fmt.Sprintf("S-1-5-32-%d", 544+i),
				"LocalAccount": true,
				"SIDType":      uint8(4), // Alias / local group
			})
		}
		return []wmioPropDef{
			{Name: "Name", Type: cimTypeString},
			{Name: "Domain", Type: cimTypeString},
			{Name: "SID", Type: cimTypeString},
			{Name: "LocalAccount", Type: cimTypeBoolean},
			{Name: "SIDType", Type: cimTypeUint8},
		}, rows

	case "win32_shortcutfile":
		// Resolve .lnk entries in VFS (if a .lnk file contains "Target=<path>" or matches an installed PE binary).
		nodes := st.WalkFiles(`C:\`, "*.lnk", true, true)
		rows := make([]map[string]any, 0, len(nodes))
		for _, n := range nodes {
			target := strings.TrimSpace(string(n.NodeBytes()))
			if strings.HasPrefix(strings.ToLower(target), "target=") {
				target = strings.TrimSpace(target[len("target="):])
			}
			rows = append(rows, map[string]any{
				"Name":   n.Path,
				"Target": target,
			})
		}
		return []wmioPropDef{
			{Name: "Name", Type: cimTypeString},
			{Name: "Target", Type: cimTypeString},
		}, rows

	case "cim_datafile":
		seen := make(map[string]bool)
		var nodes []*VFSNode
		for _, v := range st.effectiveVolumes() {
			dl := strings.ToUpper(strings.TrimSuffix(strings.TrimSpace(v.DriveLetter), `\`))
			if !strings.HasSuffix(dl, ":") {
				dl += ":"
			}
			for _, n := range st.WalkFiles(dl+`\`, "*", true, true) {
				low := strings.ToLower(n.Path)
				if !seen[low] {
					seen[low] = true
					nodes = append(nodes, n)
				}
			}
		}
		rows := make([]map[string]any, 0, len(nodes))
		for _, n := range nodes {
			base := BaseWinName(n.Path)
			ext := ""
			fname := base
			if idx := strings.LastIndex(base, "."); idx >= 0 {
				fname = base[:idx]
				ext = strings.TrimPrefix(base[idx:], ".")
			}
			drive := "c:"
			if len(n.Path) >= 2 && n.Path[1] == ':' {
				drive = strings.ToLower(n.Path[:2])
			}
			parent, _ := ParentWinPath(n.Path)
			relDir := parent
			if len(relDir) >= 2 && relDir[1] == ':' {
				relDir = relDir[2:]
			}
			if !strings.HasPrefix(relDir, `\`) {
				relDir = `\` + relDir
			}
			if !strings.HasSuffix(relDir, `\`) {
				relDir += `\`
			}
			ver := ""
			mfr := "Microsoft Corporation"
			if n.PE != nil {
				ver = n.PE.FileVersion
				if n.PE.CompanyName != "" {
					mfr = n.PE.CompanyName
				}
			}
			ctime := n.CreatedTime
			if ctime.IsZero() {
				ctime = st.effectiveBootTime()
			}
			mtime := n.ModTime
			if mtime.IsZero() {
				mtime = ctime
			}
			cStr := ctime.UTC().Format("20060102150405.000000+000")
			mStr := mtime.UTC().Format("20060102150405.000000+000")
			rows = append(rows, map[string]any{
				"Name":         n.Path,
				"Caption":      n.Path,
				"Description":  n.Path,
				"Drive":        drive,
				"Path":         relDir,
				"FileName":     fname,
				"Extension":    ext,
				"Version":      ver,
				"FileSize":     uint64(len(n.NodeBytes())),
				"AccessMask":   uint32(1179817),
				"Archive":      true,
				"Compressed":   false,
				"CreationDate": cStr,
				"Encrypted":    false,
				"FSName":       "NTFS",
				"Hidden":       n.Hidden,
				"InstallDate":  cStr,
				"LastAccessed": mStr,
				"LastModified": mStr,
				"Manufacturer": mfr,
				"Readable":     true,
				"Status":       "OK",
				"System":       n.System,
				"Writeable":    !n.ReadOnly,
			})
		}
		_ = where
		return []wmioPropDef{
			{Name: "Name", Type: cimTypeString},
			{Name: "Caption", Type: cimTypeString},
			{Name: "Description", Type: cimTypeString},
			{Name: "Drive", Type: cimTypeString},
			{Name: "Path", Type: cimTypeString},
			{Name: "FileName", Type: cimTypeString},
			{Name: "Extension", Type: cimTypeString},
			{Name: "Version", Type: cimTypeString},
			{Name: "FileSize", Type: cimTypeUint64},
			{Name: "AccessMask", Type: cimTypeUint32},
			{Name: "Archive", Type: cimTypeBoolean},
			{Name: "Compressed", Type: cimTypeBoolean},
			{Name: "CreationDate", Type: cimTypeDatetime},
			{Name: "Encrypted", Type: cimTypeBoolean},
			{Name: "FSName", Type: cimTypeString},
			{Name: "Hidden", Type: cimTypeBoolean},
			{Name: "InstallDate", Type: cimTypeDatetime},
			{Name: "LastAccessed", Type: cimTypeDatetime},
			{Name: "LastModified", Type: cimTypeDatetime},
			{Name: "Manufacturer", Type: cimTypeString},
			{Name: "Readable", Type: cimTypeBoolean},
			{Name: "Status", Type: cimTypeString},
			{Name: "System", Type: cimTypeBoolean},
			{Name: "Writeable", Type: cimTypeBoolean},
		}, rows

	case "cim_processexecutable":
		var rows []map[string]any
		for _, p := range st.Processes {
			exePath := resolveProcessExecutablePath(st, p)
			if exePath == "" {
				continue
			}
			escapedExe := strings.ReplaceAll(exePath, `\`, `\\`)
			rows = append(rows, map[string]any{
				"Antecedent":         fmt.Sprintf(`\\%s\root\cimv2:CIM_DataFile.Name="%s"`, st.ComputerName, escapedExe),
				"Dependent":          fmt.Sprintf(`\\%s\root\cimv2:Win32_Process.Handle="%d"`, st.ComputerName, p.PID),
				"BaseAddress":        uint64(0x00400000),
				"GlobalProcessCount": uint32(1),
				"ModuleInstance":     uint32(0x00400000),
				"ProcessCount":       uint32(1),
			})
		}
		return []wmioPropDef{
			{Name: "Antecedent", Type: cimTypeString},
			{Name: "Dependent", Type: cimTypeString},
			{Name: "BaseAddress", Type: cimTypeUint64},
			{Name: "GlobalProcessCount", Type: cimTypeUint32},
			{Name: "ModuleInstance", Type: cimTypeUint32},
			{Name: "ProcessCount", Type: cimTypeUint32},
		}, rows

	case "antivirusproduct", "antispywareproduct":
		def := st.effectiveDefender()
		enabled := def.RealTimeProtection != nil && *def.RealTimeProtection
		prodState := uint32(397568) // Enabled & up to date (0x61100)
		if !enabled {
			prodState = uint32(393472) // Disabled (0x60100)
		}
		return []wmioPropDef{
				{Name: "displayName", Type: cimTypeString},
				{Name: "companyName", Type: cimTypeString},
				{Name: "versionNumber", Type: cimTypeString},
				{Name: "instanceGuid", Type: cimTypeString},
				{Name: "pathToSignedProductExe", Type: cimTypeString},
				{Name: "pathToSignedReportingExe", Type: cimTypeString},
				{Name: "productState", Type: cimTypeUint32},
				{Name: "onAccessScanningEnabled", Type: cimTypeBoolean},
				{Name: "productHasNotifiedUser", Type: cimTypeBoolean},
				{Name: "productUptoDate", Type: cimTypeBoolean},
				{Name: "enabled", Type: cimTypeBoolean},
				{Name: "productEnabled", Type: cimTypeBoolean},
			}, []map[string]any{
				{
					"displayName":              def.ProductName,
					"companyName":              "Microsoft Corporation",
					"versionNumber":            def.EngineVersion,
					"instanceGuid":             "{D68DDC3A-831F-4fae-9E44-DA132C1ACF46}",
					"pathToSignedProductExe":   `windowsdefender://`,
					"pathToSignedReportingExe": `%ProgramFiles%\Windows Defender\MsMpeng.exe`,
					"productState":             prodState,
					"onAccessScanningEnabled":  enabled,
					"productHasNotifiedUser":   false,
					"productUptoDate":          true,
					"enabled":                  enabled,
					"productEnabled":           enabled,
				},
			}

	case "firewallproduct":
		fw := st.effectiveFirewall()
		fwEnabled := fw.Enabled != nil && *fw.Enabled
		fwState := uint32(266240)
		if !fwEnabled {
			fwState = uint32(262144)
		}
		return []wmioPropDef{
				{Name: "displayName", Type: cimTypeString},
				{Name: "companyName", Type: cimTypeString},
				{Name: "versionNumber", Type: cimTypeString},
				{Name: "instanceGuid", Type: cimTypeString},
				{Name: "pathToSignedProductExe", Type: cimTypeString},
				{Name: "pathToSignedReportingExe", Type: cimTypeString},
				{Name: "productState", Type: cimTypeUint32},
				{Name: "enabled", Type: cimTypeBoolean},
			}, []map[string]any{
				{
					"displayName":              fw.ProductName,
					"companyName":              "Microsoft Corporation",
					"versionNumber":            fmt.Sprintf("%d.%d.%d", st.OS.MajorVersion, st.OS.MinorVersion, st.OS.BuildNumber),
					"instanceGuid":             "{F114C202-5E1B-4F3F-A111-111111111111}",
					"pathToSignedProductExe":   `%SystemRoot%\System32\FirewallControlPanel.dll`,
					"pathToSignedReportingExe": `%SystemRoot%\System32\svchost.exe`,
					"productState":             fwState,
					"enabled":                  fwEnabled,
				},
			}

	case "softwarelicensingproduct":
		return []wmioPropDef{
				{Name: "Name", Type: cimTypeString},
				{Name: "ApplicationId", Type: cimTypeString},
				{Name: "LicenseStatus", Type: cimTypeUint32},
				{Name: "PartialProductKey", Type: cimTypeString},
			}, []map[string]any{
				{
					"Name":              "Windows(R) Operating System",
					"ApplicationId":     "55c92734-d682-4d71-983e-d6ec3f16059f",
					"LicenseStatus":     uint32(1), // Licensed
					"PartialProductKey": "SIM01",
				},
			}

	case "win32_share":
		rows := []map[string]any{
			{"Name": "IPC$", "Path": "", "Description": "Remote IPC", "Type": uint32(0x80000003)},
		}
		if st.SMB.AutoShareWks {
			rows = append(rows,
				map[string]any{"Name": "ADMIN$", "Path": `C:\Windows`, "Description": "Remote Admin", "Type": uint32(0x80000000)},
			)
			seenDrives := make(map[string]bool)
			for _, v := range st.effectiveVolumes() {
				if v.DriveType != 0 && v.DriveType != 3 {
					continue
				}
				dl := strings.ToUpper(strings.TrimSuffix(strings.TrimSpace(v.DriveLetter), `\`))
				dl = strings.TrimSuffix(dl, ":")
				if len(dl) == 1 && !seenDrives[dl] {
					seenDrives[dl] = true
					rows = append(rows, map[string]any{
						"Name":        dl + "$",
						"Path":        dl + `:\`,
						"Description": "Default share",
						"Type":        uint32(0x80000000),
					})
				}
			}
			if !seenDrives["C"] {
				rows = append(rows, map[string]any{"Name": "C$", "Path": `C:\`, "Description": "Default share", "Type": uint32(0x80000000)})
			}
		}
		for _, sh := range st.SMB.Shares {
			rows = append(rows, map[string]any{
				"Name":        sh.Name,
				"Path":        sh.Path,
				"Description": sh.Comment,
				"Type":        uint32(0),
			})
		}
		return []wmioPropDef{
			{Name: "Name", Type: cimTypeString},
			{Name: "Path", Type: cimTypeString},
			{Name: "Description", Type: cimTypeString},
			{Name: "Type", Type: cimTypeUint32},
		}, rows

	case "win32_networkadapterconfiguration":
		ifaces := st.effectiveInterfaces(t.ip.String())
		dnsCfg := st.effectiveDNS()
		rows := make([]map[string]any, 0, len(ifaces))
		for i, nic := range ifaces {
			var ips, masks []string
			for _, rawAddr := range nic.Addresses {
				if ipAddr, mask, _, ok := parseWinCIDR(rawAddr); ok {
					ips = append(ips, ipAddr)
					masks = append(masks, mask)
				}
			}
			if len(ips) == 0 && t.ip.IsValid() {
				ips = []string{t.ip.String()}
				masks = []string{"255.255.0.0"}
			}
			var gateways []string
			if len(ips) > 0 {
				if gw := deriveDefaultGateway(ips[0]); gw != "" {
					gateways = []string{gw}
				}
			}
			mtu := nic.MTU
			if mtu == 0 {
				mtu = 1500
			}
			idx := uint32(i + 1)
			desc := nic.Description
			if desc == "" {
				desc = nic.Name
			}
			ipEnabled := len(ips) > 0 && (nic.Enabled == nil || *nic.Enabled)
			rows = append(rows, map[string]any{
				"Caption":              fmt.Sprintf("[%08d] %s", idx, desc),
				"Description":          desc,
				"InterfaceIndex":       idx,
				"IPEnabled":            ipEnabled,
				"IPAddress":            ips,
				"IPSubnet":             masks,
				"DefaultIPGateway":     gateways,
				"DHCPEnabled":          false,
				"DNSServerSearchOrder": dnsCfg.Nameservers,
				"MACAddress":           nic.MAC,
				"MTU":                  mtu,
				"DNSDomain":            st.DNSDomain,
				"DNSHostName":          strings.ToLower(st.ComputerName),
				"IGMPLevel":            uint8(2),
			})
		}
		return []wmioPropDef{
			{Name: "Caption", Type: cimTypeString},
			{Name: "Description", Type: cimTypeString},
			{Name: "InterfaceIndex", Type: cimTypeUint32},
			{Name: "IPEnabled", Type: cimTypeBoolean},
			{Name: "IPAddress", Type: cimTypeArrayFlag | cimTypeString},
			{Name: "IPSubnet", Type: cimTypeArrayFlag | cimTypeString},
			{Name: "DefaultIPGateway", Type: cimTypeArrayFlag | cimTypeString},
			{Name: "DHCPEnabled", Type: cimTypeBoolean},
			{Name: "DNSServerSearchOrder", Type: cimTypeArrayFlag | cimTypeString},
			{Name: "MACAddress", Type: cimTypeString},
			{Name: "MTU", Type: cimTypeUint32},
			{Name: "DNSDomain", Type: cimTypeString},
			{Name: "DNSHostName", Type: cimTypeString},
			{Name: "IGMPLevel", Type: cimTypeUint8},
		}, rows

	case "win32_networkadapter":
		ifaces := st.effectiveInterfaces(t.ip.String())
		bootStr := st.effectiveBootTime().UTC().Format("20060102150405.000000+000")
		rows := make([]map[string]any, 0, len(ifaces))
		for i, nic := range ifaces {
			idx := uint32(i + 1)
			desc := nic.Description
			if desc == "" {
				desc = nic.Name
			}
			mfr := nic.Manufacturer
			if mfr == "" {
				mfr = "Intel Corporation"
			}
			phys := nic.Physical == nil || *nic.Physical
			enabled := nic.Enabled == nil || *nic.Enabled
			connStatus := uint16(2) // Connected
			if !enabled {
				connStatus = 7 // Media disconnected
			}
			svcName := "e1iexpress"
			if strings.Contains(strings.ToLower(desc), "vmxnet") {
				svcName = "vmxnet3ndis6"
			} else if strings.Contains(strings.ToLower(desc), "ena") || strings.Contains(strings.ToLower(desc), "amazon") {
				svcName = "ena"
			}
			rows = append(rows, map[string]any{
				"Caption":             fmt.Sprintf("[%08d] %s", idx, desc),
				"Name":                desc,
				"ProductName":         desc,
				"AdapterType":         "Ethernet 802.3",
				"InterfaceIndex":      idx,
				"MACAddress":          nic.MAC,
				"Manufacturer":        mfr,
				"PhysicalAdapter":     phys,
				"PNPDeviceID":         fmt.Sprintf(`PCI\VEN_8086&DEV_100E&SUBSYS_001E8086&REV_02\3&11583659&0&%02X`, 18+i),
				"NetConnectionStatus": connStatus,
				"NetEnabled":          enabled,
				"SystemName":          st.ComputerName,
				"ServiceName":         svcName,
				"InstallDate":         bootStr,
				"Speed":               uint64(1000000000),
			})
		}
		return []wmioPropDef{
			{Name: "Caption", Type: cimTypeString},
			{Name: "Name", Type: cimTypeString},
			{Name: "ProductName", Type: cimTypeString},
			{Name: "AdapterType", Type: cimTypeString},
			{Name: "InterfaceIndex", Type: cimTypeUint32},
			{Name: "MACAddress", Type: cimTypeString},
			{Name: "Manufacturer", Type: cimTypeString},
			{Name: "PhysicalAdapter", Type: cimTypeBoolean},
			{Name: "PNPDeviceID", Type: cimTypeString},
			{Name: "NetConnectionStatus", Type: cimTypeUint16},
			{Name: "NetEnabled", Type: cimTypeBoolean},
			{Name: "SystemName", Type: cimTypeString},
			{Name: "ServiceName", Type: cimTypeString},
			{Name: "InstallDate", Type: cimTypeDatetime},
			{Name: "Speed", Type: cimTypeUint64},
		}, rows

	case "win32_groupuser":
		var rows []map[string]any
		for _, u := range st.Users {
			for _, g := range u.Groups {
				rows = append(rows, map[string]any{
					"GroupComponent": fmt.Sprintf(`\\%s\root\cimv2:Win32_Group.Domain="%s",Name="%s"`, st.ComputerName, st.ComputerName, g),
					"PartComponent":  fmt.Sprintf(`\\%s\root\cimv2:Win32_UserAccount.Domain="%s",Name="%s"`, st.ComputerName, st.ComputerName, u.Username),
				})
			}
		}
		return []wmioPropDef{
			{Name: "GroupComponent", Type: cimTypeString},
			{Name: "PartComponent", Type: cimTypeString},
		}, rows

	case "win32_baseboard":
		return []wmioPropDef{
				{Name: "Manufacturer", Type: cimTypeString},
				{Name: "Product", Type: cimTypeString},
				{Name: "SerialNumber", Type: cimTypeString},
				{Name: "Version", Type: cimTypeString},
			}, []map[string]any{
				{
					"Manufacturer": hw.BoardVendor,
					"Product":      hw.BoardProduct,
					"SerialNumber": "BB-" + hw.SerialNumber,
					"Version":      "1.0",
				},
			}

	case "win32_printerdriver":
		return []wmioPropDef{
				{Name: "Name", Type: cimTypeString},
				{Name: "DriverPath", Type: cimTypeString},
				{Name: "Version", Type: cimTypeUint32},
				{Name: "SupportedPlatform", Type: cimTypeString},
			}, []map[string]any{
				{
					"Name":              "Microsoft Print To PDF,3,Windows x64",
					"DriverPath":        `C:\Windows\System32\DriverStore\FileRepository\ntprint.inf_amd64\Amd64\mxdwdrv.dll`,
					"Version":           uint32(3),
					"SupportedPlatform": "Windows x64",
				},
			}

	case "win32_environment":
		env := map[string]string{
			"ComSpec":                `C:\Windows\system32\cmd.exe`,
			"OS":                     "Windows_NT",
			"Path":                   `C:\Windows\system32;C:\Windows;C:\Windows\System32\Wbem;C:\Windows\System32\WindowsPowerShell\v1.0\`,
			"PROCESSOR_ARCHITECTURE": archEnv(st.OS.Architecture),
			"TEMP":                   `C:\Windows\TEMP`,
			"TMP":                    `C:\Windows\TEMP`,
		}
		for k, v := range st.EnvVars {
			env[k] = v
		}
		keys := make([]string, 0, len(env))
		for k := range env {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		rows := make([]map[string]any, 0, len(keys))
		for _, k := range keys {
			rows = append(rows, map[string]any{
				"Name":           k,
				"VariableValue":  env[k],
				"UserName":       "<SYSTEM>",
				"SystemVariable": true,
			})
		}
		return []wmioPropDef{
			{Name: "Name", Type: cimTypeString},
			{Name: "VariableValue", Type: cimTypeString},
			{Name: "UserName", Type: cimTypeString},
			{Name: "SystemVariable", Type: cimTypeBoolean},
		}, rows

	case "win32_systemdriver":
		rows := []map[string]any{
			{"Name": "Tcpip", "DisplayName": "TCP/IP Protocol Driver", "Description": "TCP/IP Protocol Driver", "ServiceType": "Kernel Driver", "PathName": `C:\Windows\system32\drivers\tcpip.sys`, "Started": true, "State": "Running", "StartMode": "Boot", "Status": "OK"},
			{"Name": "Ntfs", "DisplayName": "Ntfs", "Description": "NT File System Driver", "ServiceType": "File System Driver", "PathName": `C:\Windows\system32\drivers\ntfs.sys`, "Started": true, "State": "Running", "StartMode": "Boot", "Status": "OK"},
			{"Name": "HTTP", "DisplayName": "HTTP Service", "Description": "HTTP Protocol Stack", "ServiceType": "Kernel Driver", "PathName": `C:\Windows\system32\drivers\http.sys`, "Started": true, "State": "Running", "StartMode": "Manual", "Status": "OK"},
			{"Name": "srv2", "DisplayName": "Server SMB 2.xxx Driver", "Description": "Server SMB 2.xxx Driver", "ServiceType": "File System Driver", "PathName": `C:\Windows\system32\drivers\srv2.sys`, "Started": st.SMB.Enabled, "State": "Running", "StartMode": "Manual", "Status": "OK"},
			{"Name": "AFD", "DisplayName": "Ancillary Function Driver for Winsock", "Description": "Ancillary Function Driver for Winsock", "ServiceType": "Kernel Driver", "PathName": `C:\Windows\system32\drivers\afd.sys`, "Started": true, "State": "Running", "StartMode": "System", "Status": "OK"},
			{"Name": "NDIS", "DisplayName": "NDIS System Driver", "Description": "NDIS System Driver", "ServiceType": "Kernel Driver", "PathName": `C:\Windows\system32\drivers\ndis.sys`, "Started": true, "State": "Running", "StartMode": "Boot", "Status": "OK"},
			{"Name": "WdFilter", "DisplayName": "Microsoft Defender Antivirus Mini-Filter Driver", "Description": "Microsoft Defender Antivirus Mini-Filter Driver", "ServiceType": "File System Driver", "PathName": `C:\Windows\system32\drivers\wd\WdFilter.sys`, "Started": true, "State": "Running", "StartMode": "Boot", "Status": "OK"},
		}
		return []wmioPropDef{
			{Name: "Name", Type: cimTypeString},
			{Name: "DisplayName", Type: cimTypeString},
			{Name: "Description", Type: cimTypeString},
			{Name: "ServiceType", Type: cimTypeString},
			{Name: "PathName", Type: cimTypeString},
			{Name: "Started", Type: cimTypeBoolean},
			{Name: "State", Type: cimTypeString},
			{Name: "StartMode", Type: cimTypeString},
			{Name: "Status", Type: cimTypeString},
		}, rows

	case "win32_ip4routetable":
		var rows []map[string]any
		localIP := t.ip.String()
		gw := deriveDefaultGateway(localIP)
		if gw != "" {
			rows = append(rows, map[string]any{
				"Destination":    "0.0.0.0",
				"Mask":           "0.0.0.0",
				"NextHop":        gw,
				"InterfaceIndex": int32(1),
				"Metric1":        int32(25),
				"Type":           uint32(4), // Indirect
				"Protocol":       uint32(3), // NetMgmt
			})
		}
		if localIP != "" {
			rows = append(rows, map[string]any{
				"Destination":    localIP,
				"Mask":           "255.255.255.255",
				"NextHop":        "127.0.0.1",
				"InterfaceIndex": int32(1),
				"Metric1":        int32(281),
				"Type":           uint32(3), // Direct
				"Protocol":       uint32(2), // Local
			})
		}
		rows = append(rows, map[string]any{
			"Destination":    "127.0.0.0",
			"Mask":           "255.0.0.0",
			"NextHop":        "127.0.0.1",
			"InterfaceIndex": int32(1),
			"Metric1":        int32(331),
			"Type":           uint32(3),
			"Protocol":       uint32(2),
		})
		return []wmioPropDef{
			{Name: "Destination", Type: cimTypeString},
			{Name: "Mask", Type: cimTypeString},
			{Name: "NextHop", Type: cimTypeString},
			{Name: "InterfaceIndex", Type: cimTypeSint32},
			{Name: "Metric1", Type: cimTypeSint32},
			{Name: "Type", Type: cimTypeUint32},
			{Name: "Protocol", Type: cimTypeUint32},
		}, rows

	case "msft_netipaddress":
		ifaces := st.effectiveInterfaces(t.ip.String())
		var rows []map[string]any
		for i, nic := range ifaces {
			idx := uint32(i + 1)
			alias := nic.Name
			if alias == "" {
				alias = fmt.Sprintf("Ethernet%d", i)
			}
			added := false
			for _, rawAddr := range nic.Addresses {
				if ipAddr, mask, isV6, ok := parseWinCIDR(rawAddr); ok {
					fam := uint16(2) // IPv4
					pfxLen := uint8(24)
					if isV6 {
						fam = 23
						pfxLen = 64
					} else if slash := strings.IndexByte(rawAddr, '/'); slash >= 0 {
						var n int
						if _, err := fmt.Sscanf(rawAddr[slash+1:], "%d", &n); err == nil && n >= 0 && n <= 32 {
							pfxLen = uint8(n)
						}
					} else if mask == "255.255.0.0" {
						pfxLen = 16
					}
					rows = append(rows, map[string]any{
						"IPAddress":      ipAddr,
						"AddressFamily":  fam,
						"PrefixOrigin":   uint16(1), // Manual
						"SuffixOrigin":   uint16(1), // Manual
						"InterfaceAlias": alias,
						"InterfaceIndex": idx,
						"PrefixLength":   pfxLen,
						"AddressState":   uint16(4), // Preferred
					})
					added = true
				}
			}
			if !added && t.ip.IsValid() {
				rows = append(rows, map[string]any{
					"IPAddress":      t.ip.String(),
					"AddressFamily":  uint16(2),
					"PrefixOrigin":   uint16(1),
					"SuffixOrigin":   uint16(1),
					"InterfaceAlias": alias,
					"InterfaceIndex": idx,
					"PrefixLength":   uint8(16),
					"AddressState":   uint16(4),
				})
			}
		}
		return []wmioPropDef{
			{Name: "IPAddress", Type: cimTypeString},
			{Name: "AddressFamily", Type: cimTypeUint16},
			{Name: "PrefixOrigin", Type: cimTypeUint16},
			{Name: "SuffixOrigin", Type: cimTypeUint16},
			{Name: "InterfaceAlias", Type: cimTypeString},
			{Name: "InterfaceIndex", Type: cimTypeUint32},
			{Name: "PrefixLength", Type: cimTypeUint8},
			{Name: "AddressState", Type: cimTypeUint16},
		}, rows

	case "win32_serverfeature":
		var rows []map[string]any
		if strings.EqualFold(st.OS.ProductType, "ServerNT") {
			rows = []map[string]any{
				{"ID": uint32(10), "Name": "File and Storage Services", "ParentID": uint32(0)},
				{"ID": uint32(413), "Name": "Windows PowerShell", "ParentID": uint32(0)},
				{"ID": uint32(414), "Name": "Windows PowerShell 5.1", "ParentID": uint32(413)},
				{"ID": uint32(484), "Name": "Windows Defender Antivirus", "ParentID": uint32(0)},
				{"ID": uint32(142), "Name": ".NET Framework 4.8 Features", "ParentID": uint32(0)},
			}
		}
		return []wmioPropDef{
			{Name: "ID", Type: cimTypeUint32},
			{Name: "Name", Type: cimTypeString},
			{Name: "ParentID", Type: cimTypeUint32},
		}, rows

	case "win32_optionalfeature":
		rows := []map[string]any{
			{"Name": "NetFx4-AdvSrvs", "Caption": ".NET Framework 4.8 Advanced Services", "InstallState": uint32(1)},
			{"Name": "MicrosoftWindowsPowerShellV2Root", "Caption": "Windows PowerShell 2.0", "InstallState": uint32(1)},
			{"Name": "WCF-Services45", "Caption": "WCF Services", "InstallState": uint32(1)},
		}
		if st.SSH.Installed {
			rows = append(rows, map[string]any{"Name": "OpenSSH.Server", "Caption": "OpenSSH Server", "InstallState": uint32(1)})
		}
		return []wmioPropDef{
			{Name: "Name", Type: cimTypeString},
			{Name: "Caption", Type: cimTypeString},
			{Name: "InstallState", Type: cimTypeUint32},
		}, rows

	case "win32_videocontroller":
		gpuName := "Intel(R) UHD Graphics"
		gpuVendor := "Intel Corporation"
		driverVer := "31.0.101.4502"
		switch strings.ToLower(hw.Preset) {
		case "vmware":
			gpuName = "VMware SVGA 3D"
			gpuVendor = "VMware, Inc."
			driverVer = "9.17.6.2"
		case "aws_ec2", "azure", "hyperv", "kvm", "qemu":
			gpuName = "Microsoft Basic Display Adapter"
			gpuVendor = "(Standard display types)"
			driverVer = fmt.Sprintf("10.0.%d.1", st.OS.BuildNumber)
		}
		return []wmioPropDef{
				{Name: "Name", Type: cimTypeString},
				{Name: "Caption", Type: cimTypeString},
				{Name: "AdapterCompatibility", Type: cimTypeString},
				{Name: "VideoProcessor", Type: cimTypeString},
				{Name: "DriverDate", Type: cimTypeDatetime},
				{Name: "DriverVersion", Type: cimTypeString},
				{Name: "Status", Type: cimTypeString},
			}, []map[string]any{
				{
					"Name":                 gpuName,
					"Caption":              gpuName,
					"AdapterCompatibility": gpuVendor,
					"VideoProcessor":       gpuName,
					"DriverDate":           "20240115000000.000000-000",
					"DriverVersion":        driverVer,
					"Status":               "OK",
				},
			}

	case "win32_tpm":
		var rows []map[string]any
		if st.effectiveSecureBoot() {
			rows = append(rows, map[string]any{
				"IsActivated_InitialValue":    true,
				"IsEnabled_InitialValue":      true,
				"IsOwned_InitialValue":        true,
				"SpecVersion":                 "2.0, 0, 1.38",
				"ManufacturerVersion":         "7.2.0.2",
				"ManufacturerVersionFull20":   "7.2.0.2",
				"PhysicalPresenceVersionInfo": "1.3",
			})
		}
		return []wmioPropDef{
			{Name: "IsActivated_InitialValue", Type: cimTypeBoolean},
			{Name: "IsEnabled_InitialValue", Type: cimTypeBoolean},
			{Name: "IsOwned_InitialValue", Type: cimTypeBoolean},
			{Name: "SpecVersion", Type: cimTypeString},
			{Name: "ManufacturerVersion", Type: cimTypeString},
			{Name: "ManufacturerVersionFull20", Type: cimTypeString},
			{Name: "PhysicalPresenceVersionInfo", Type: cimTypeString},
		}, rows

	case "win32_encryptablevolume":
		var rows []map[string]any
		for i, v := range st.effectiveVolumes() {
			if v.DriveType != 0 && v.DriveType != 3 {
				continue
			}
			dl := strings.ToUpper(strings.TrimSuffix(strings.TrimSpace(v.DriveLetter), `\`))
			if !strings.HasSuffix(dl, ":") {
				dl += ":"
			}
			volGUID := fmt.Sprintf(`\\?\Volume{00000000-0000-0000-0000-%012d}\`, i+1)
			rows = append(rows, map[string]any{
				"DeviceID":           volGUID,
				"DriveLetter":        dl,
				"PersistentVolumeID": fmt.Sprintf("{00000000-0000-0000-0000-%012d}", i+1),
				"ProtectionStatus":   uint32(0), // Protection Off
				"ConversionStatus":   uint32(0), // Fully Decrypted
				"EncryptionMethod":   uint32(0), // None
			})
		}
		return []wmioPropDef{
			{Name: "DeviceID", Type: cimTypeString},
			{Name: "DriveLetter", Type: cimTypeString},
			{Name: "PersistentVolumeID", Type: cimTypeString},
			{Name: "ProtectionStatus", Type: cimTypeUint32},
			{Name: "ConversionStatus", Type: cimTypeUint32},
			{Name: "EncryptionMethod", Type: cimTypeUint32},
		}, rows

	case "win32_windowsproductactivation":
		return []wmioPropDef{
				{Name: "ServerName", Type: cimTypeString},
				{Name: "ProductID", Type: cimTypeString},
				{Name: "ActivationRequired", Type: cimTypeUint32},
				{Name: "RemainingGracePeriod", Type: cimTypeUint32},
				{Name: "RemainingEvaluationPeriod", Type: cimTypeUint32},
			}, []map[string]any{
				{
					"ServerName":                st.ComputerName,
					"ProductID":                 "00330-80000-00000-AA123",
					"ActivationRequired":        uint32(0),
					"RemainingGracePeriod":      uint32(0),
					"RemainingEvaluationPeriod": uint32(0),
				},
			}

	default:
		return []wmioPropDef{{Name: "Name", Type: cimTypeString}}, nil
	}
}

func deriveDefaultGateway(ipStr string) string {
	parts := strings.Split(strings.TrimSpace(ipStr), ".")
	if len(parts) != 4 {
		return ""
	}
	return parts[0] + "." + parts[1] + "." + parts[2] + ".1"
}

func resolveProcessExecutablePath(st WindowsState, p ProcessEntry) string {
	low := strings.ToLower(strings.TrimSpace(p.Name))
	if p.PID == 4 || low == "system" || low == "system idle process" || low == "" {
		return ""
	}
	switch low {
	case "explorer.exe":
		return `C:\Windows\explorer.exe`
	case "sshd.exe":
		return `C:\Windows\System32\OpenSSH\sshd.exe`
	case "msmpeng.exe":
		return `C:\ProgramData\Microsoft\Windows Defender\Platform\MsMpEng.exe`
	}
	for _, svc := range st.Services {
		if (p.Service != "" && strings.EqualFold(svc.Name, p.Service)) || (p.PID != 0 && svc.PID == p.PID) {
			if exe := extractExeFromImagePath(svc.ImagePath); exe != "" {
				return exe
			}
		}
	}
	for _, sw := range st.Software {
		if sw.PEBinary != "" && strings.EqualFold(BaseWinName(sw.PEBinary), p.Name) && sw.InstallDir != "" {
			binPath := strings.TrimRight(sw.InstallDir, `\`) + `\bin\` + BaseWinName(sw.PEBinary)
			if _, ok := st.GetNode(binPath); ok {
				return binPath
			}
			return strings.TrimRight(sw.InstallDir, `\`) + `\` + BaseWinName(sw.PEBinary)
		}
	}
	return `C:\Windows\System32\` + p.Name
}

func extractExeFromImagePath(imgPath string) string {
	s := strings.TrimSpace(imgPath)
	if s == "" {
		return ""
	}
	if strings.HasPrefix(s, `"`) {
		if end := strings.IndexByte(s[1:], '"'); end >= 0 {
			return strings.TrimSpace(s[1 : 1+end])
		}
	}
	if idx := strings.Index(strings.ToLower(s), ".exe"); idx >= 0 {
		return strings.TrimSpace(s[:idx+4])
	}
	if sp := strings.IndexByte(s, ' '); sp >= 0 {
		return strings.TrimSpace(s[:sp])
	}
	return s
}
