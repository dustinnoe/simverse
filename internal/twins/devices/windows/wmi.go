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
// notably Win32_Process.Create for remote command execution over WMI.
func (s *dcomTCPSession) handleWbemExecMethod(ctx context.Context, _ [16]byte, stub []byte) []byte {
	var objPath, methodName string
	var cmdLine, curDir string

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
			inParams := extractWMIOExecMethodStrings(stub[pos+12:])
			if v, ok := inParams["CommandLine"]; ok {
				cmdLine = v
			}
			if v, ok := inParams["CurrentDirectory"]; ok {
				curDir = v
			}
		}
	}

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
			// Process still launched cleanly from WMI's perspective (Windows returns 0 + PID for cmd.exe).
			retVal = 0
		}
	}

	outProps := []wmioPropDef{
		{Name: "ReturnValue", Type: cimTypeUint32},
		{Name: "ProcessId", Type: cimTypeUint32},
	}
	outObj := encodeWMIOInstanceObject("__PARAMETERS", outProps, map[string]any{
		"ReturnValue": retVal,
		"ProcessId":   procID,
	})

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

// extractWMIOExecMethodStrings decodes the MS-WMIO instance sent in IWbemServices::ExecMethod
// to retrieve Win32_Process.Create's CommandLine and CurrentDirectory parameters cleanly.
func extractWMIOExecMethodStrings(data []byte) map[string]string {
	out := make(map[string]string)
	// Locate WBEMObject signature 0x12345678 inside OBJREF_CUSTOM data.
	sigIdx := bytes.Index(data, []byte{0x78, 0x56, 0x34, 0x12})
	if sigIdx < 0 || sigIdx+8 > len(data) {
		return out
	}
	objLen := int(binary.LittleEndian.Uint32(data[sigIdx+4 : sigIdx+8]))
	if sigIdx+8+objLen > len(data) {
		objLen = len(data) - (sigIdx + 8)
	}
	unit := data[sigIdx+8 : sigIdx+8+objLen]
	if len(unit) < 6 || unit[0]&0x02 == 0 {
		return out
	}

	// MS-WMIO instance encoding: [flags=2 (1)] + [classLen(4) + classBody] + [optional MethodsPart] + [instLen(4) + instBody]
	pos := 1
	if pos+4 > len(unit) {
		return out
	}
	classLen := int(binary.LittleEndian.Uint32(unit[pos : pos+4]))
	if classLen < 4 || pos+classLen > len(unit) {
		return out
	}
	classBody := unit[pos+4 : pos+classLen]
	pos += classLen

	if pos+4 > len(unit) {
		return out
	}
	instLen := int(binary.LittleEndian.Uint32(unit[pos : pos+4]))
	// Standard MS-WMIO puts a 4-byte empty MethodsPart (0x00000004) before InstancePart; skip it if present.
	if instLen == 4 && pos+8 <= len(unit) {
		pos += 4
		instLen = int(binary.LittleEndian.Uint32(unit[pos : pos+4]))
	}
	if instLen < 4 || pos+instLen > len(unit) {
		return out
	}
	instBody := unit[pos+4 : pos+instLen]

	// Parse class property names + types from classBody
	props := decodeWMIOClassProps(classBody)
	if len(props) == 0 {
		return out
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
		return out
	}
	ndTable := instBody[5 : 5+ndLen]
	pTable := instBody[pTableStart : pTableStart+pTableLen]

	afterPTable := pTableStart + pTableLen
	qualLen := int(binary.LittleEndian.Uint32(instBody[afterPTable : afterPTable+4]))
	if qualLen < 4 || afterPTable+qualLen+1+4 > len(instBody) {
		return out
	}
	heapPos := afterPTable + qualLen + 1 // skip iQualifierSet + iPropQualSetFlag(1)
	if instBody[afterPTable+qualLen] == 2 {
		// Skip per-property qualifier sets if present
		for range pnum {
			if heapPos+4 > len(instBody) {
				return out
			}
			ql := int(binary.LittleEndian.Uint32(instBody[heapPos : heapPos+4]))
			heapPos += ql
		}
	}
	if heapPos+4 > len(instBody) {
		return out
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
		if ndFlag == 0 && (p.Type&0xFFF) == cimTypeString && valOff+4 <= len(pTable) {
			ref := binary.LittleEndian.Uint32(pTable[valOff : valOff+4])
			if ref != 0xFFFFFFFF && (ref&0x80000000) == 0 && int(ref) < len(heap) {
				out[p.Name] = readWMIOCString(heap[ref:])
			}
		}
		valOff += sz
	}
	return out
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

func filterWQLRows(rows []map[string]any, where string) []map[string]any {
	where = strings.TrimSpace(where)
	if where == "" || len(rows) == 0 {
		return rows
	}
	// Parse simple `Key = 'Value'` / `Key = "Value"` / `Key = 123` clauses split on AND.
	reClause := regexp.MustCompile(`(?i)([A-Za-z0-9_]+)\s*(=|!=|<>)\s*(?:'([^']*)'|"([^"]*)"|([0-9]+))`)
	clauses := reClause.FindAllStringSubmatch(where, -1)
	if len(clauses) == 0 {
		return rows
	}

	// If OR is present, accept a row matching any clause; otherwise require all clauses (AND).
	isOR := strings.Contains(strings.ToUpper(where), " OR ")
	var out []map[string]any
	for _, row := range rows {
		matched := !isOR
		for _, cl := range clauses {
			field := cl[1]
			op := cl[2]
			want := cl[3]
			if want == "" {
				want = cl[4]
			}
			if want == "" {
				want = cl[5]
			}
			// Unescape WQL doubled backslashes (`\\` -> `\`)
			want = strings.ReplaceAll(want, `\\`, `\`)

			var got string
			for k, v := range row {
				if strings.EqualFold(k, field) && v != nil {
					got = fmt.Sprint(v)
					break
				}
			}
			eq := strings.EqualFold(got, want)
			cond := eq
			if op == "!=" || op == "<>" {
				cond = !eq
			}
			if isOR {
				if cond {
					matched = true
					break
				}
			} else if !cond {
				matched = false
				break
			}
		}
		if matched {
			out = append(out, row)
		}
	}
	return out
}

func (t *Twin) wmiClassData(st WindowsState, _ string, className, where string) ([]wmioPropDef, []map[string]any) {
	switch strings.ToLower(className) {
	case "win32_operatingsystem":
		prodType := uint32(1) // Workstation
		if strings.EqualFold(st.OS.ProductType, "ServerNT") {
			prodType = 3 // Server
		}
		bootStr := st.BootTime.UTC().Format("20060102150405.000000+000")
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
			}, []map[string]any{
				{
					"Caption":          "Microsoft " + st.OS.ProductName,
					"Version":          fmt.Sprintf("%d.%d.%d", st.OS.MajorVersion, st.OS.MinorVersion, st.OS.BuildNumber),
					"BuildNumber":      fmt.Sprintf("%d", st.OS.BuildNumber),
					"OSArchitecture":   strings.TrimPrefix(st.OS.Architecture, "x") + "-bit",
					"CSName":           st.ComputerName,
					"CSDVersion":       st.OS.CSDVersion,
					"WindowsDirectory": `C:\Windows`,
					"SystemDirectory":  `C:\Windows\system32`,
					"LastBootUpTime":   bootStr,
					"ProductType":      prodType,
				},
			}

	case "win32_computersystem":
		partOfDomain := !strings.EqualFold(st.Domain, "WORKGROUP")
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
					"Manufacturer":              "Simverse Virtual Hardware",
					"Model":                     "Simverse Virtual Workstation",
					"SystemType":                st.OS.Architecture + "-based PC",
					"NumberOfProcessors":        uint32(1),
					"NumberOfLogicalProcessors": uint32(4),
					"TotalPhysicalMemory":       uint64(16) * 1024 * 1024 * 1024,
					"PartOfDomain":              partOfDomain,
				},
			}

	case "win32_computersystemproduct":
		return []wmioPropDef{
				{Name: "IdentifyingNumber", Type: cimTypeString},
				{Name: "Name", Type: cimTypeString},
				{Name: "Vendor", Type: cimTypeString},
				{Name: "Version", Type: cimTypeString},
				{Name: "UUID", Type: cimTypeString},
			}, []map[string]any{
				{
					"IdentifyingNumber": "SIM-" + st.ComputerName + "-0001",
					"Name":              "Simverse Virtual Workstation",
					"Vendor":            "Simverse",
					"Version":           "1.0",
					"UUID":              "00000000-0000-0000-0000-000000000001",
				},
			}

	case "win32_bios":
		return []wmioPropDef{
				{Name: "Manufacturer", Type: cimTypeString},
				{Name: "Name", Type: cimTypeString},
				{Name: "SerialNumber", Type: cimTypeString},
				{Name: "SMBIOSBIOSVersion", Type: cimTypeString},
			}, []map[string]any{
				{
					"Manufacturer":      "Simverse Virtual BIOS",
					"Name":              "Simverse UEFI 2.7",
					"SerialNumber":      "SIM-" + st.ComputerName + "-0001",
					"SMBIOSBIOSVersion": "SVBIOS-2024.1",
				},
			}

	case "win32_systemenclosure":
		return []wmioPropDef{
				{Name: "Manufacturer", Type: cimTypeString},
				{Name: "SerialNumber", Type: cimTypeString},
				{Name: "SMBIOSAssetTag", Type: cimTypeString},
				{Name: "ChassisTypes", Type: cimTypeArrayFlag | cimTypeUint16},
			}, []map[string]any{
				{
					"Manufacturer":   "Simverse",
					"SerialNumber":   "SIM-" + st.ComputerName + "-0001",
					"SMBIOSAssetTag": "ASSET-" + st.ComputerName,
					"ChassisTypes":   []uint16{3}, // Desktop
				},
			}

	case "win32_processor":
		addrWidth := uint16(64)
		archCode := uint16(9) // x64
		if strings.EqualFold(st.OS.Architecture, "x86") {
			addrWidth = 32
			archCode = 0
		}
		return []wmioPropDef{
				{Name: "Name", Type: cimTypeString},
				{Name: "Manufacturer", Type: cimTypeString},
				{Name: "AddressWidth", Type: cimTypeUint16},
				{Name: "Architecture", Type: cimTypeUint16},
				{Name: "NumberOfCores", Type: cimTypeUint32},
				{Name: "NumberOfLogicalProcessors", Type: cimTypeUint32},
			}, []map[string]any{
				{
					"Name":                      "Intel(R) Xeon(R) CPU E5-2680 v4 @ 2.40GHz",
					"Manufacturer":              "GenuineIntel",
					"AddressWidth":              addrWidth,
					"Architecture":              archCode,
					"NumberOfCores":             uint32(4),
					"NumberOfLogicalProcessors": uint32(4),
				},
			}

	case "win32_logicaldisk":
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
			}, []map[string]any{
				{
					"Name":        "C:",
					"DeviceID":    "C:",
					"FileSystem":  "NTFS",
					"DriveType":   uint32(3), // Local Fixed Disk
					"Caption":     "C:",
					"Description": "Local Fixed Disk",
					"VolumeName":  "OS",
					"Size":        uint64(120) * 1024 * 1024 * 1024,
					"FreeSpace":   uint64(64) * 1024 * 1024 * 1024,
				},
			}

	case "win32_process":
		rows := make([]map[string]any, 0, len(st.Processes))
		for _, p := range st.Processes {
			exePath := `C:\Windows\System32\` + p.Name
			rows = append(rows, map[string]any{
				"Name":           p.Name,
				"ProcessId":      p.PID,
				"ExecutablePath": exePath,
				"CommandLine":    exePath,
			})
		}
		return []wmioPropDef{
			{Name: "Name", Type: cimTypeString},
			{Name: "ProcessId", Type: cimTypeUint32},
			{Name: "ExecutablePath", Type: cimTypeString},
			{Name: "CommandLine", Type: cimTypeString},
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
			rows = append(rows, map[string]any{
				"CSName":      st.ComputerName,
				"HotFixID":    hf.KB,
				"Description": hf.Description,
				"InstalledBy": hf.InstalledBy,
				"InstalledOn": hf.InstalledOn,
			})
		}
		return []wmioPropDef{
			{Name: "CSName", Type: cimTypeString},
			{Name: "HotFixID", Type: cimTypeString},
			{Name: "Description", Type: cimTypeString},
			{Name: "InstalledBy", Type: cimTypeString},
			{Name: "InstalledOn", Type: cimTypeString},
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
				"Name":         u.Username,
				"Domain":       st.ComputerName,
				"SID":          sid,
				"Disabled":     !u.Enabled,
				"LocalAccount": true,
				"Description":  u.Comment,
			})
		}
		return []wmioPropDef{
			{Name: "Name", Type: cimTypeString},
			{Name: "Domain", Type: cimTypeString},
			{Name: "SID", Type: cimTypeString},
			{Name: "Disabled", Type: cimTypeBoolean},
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
		nodes := st.WalkFiles(`C:\`, "*", true, true)
		rows := make([]map[string]any, 0, len(nodes))
		for _, n := range nodes {
			base := BaseWinName(n.Path)
			ext := ""
			fname := base
			if idx := strings.LastIndex(base, "."); idx >= 0 {
				fname = base[:idx]
				ext = strings.TrimPrefix(base[idx:], ".")
			}
			parent, _ := ParentWinPath(n.Path)
			relDir := strings.TrimPrefix(parent, "C:")
			if !strings.HasSuffix(relDir, `\`) {
				relDir += `\`
			}
			ver := ""
			if n.PE != nil {
				ver = n.PE.FileVersion
			}
			rows = append(rows, map[string]any{
				"Name":      n.Path,
				"Drive":     "c:",
				"Path":      relDir,
				"FileName":  fname,
				"Extension": ext,
				"Version":   ver,
				"FileSize":  uint64(len(n.NodeBytes())),
			})
		}
		_ = where
		return []wmioPropDef{
			{Name: "Name", Type: cimTypeString},
			{Name: "Drive", Type: cimTypeString},
			{Name: "Path", Type: cimTypeString},
			{Name: "FileName", Type: cimTypeString},
			{Name: "Extension", Type: cimTypeString},
			{Name: "Version", Type: cimTypeString},
			{Name: "FileSize", Type: cimTypeUint64},
		}, rows

	case "antivirusproduct", "antispywareproduct":
		return []wmioPropDef{
				{Name: "displayName", Type: cimTypeString},
				{Name: "instanceGuid", Type: cimTypeString},
				{Name: "pathToSignedProductExe", Type: cimTypeString},
				{Name: "productState", Type: cimTypeUint32},
			}, []map[string]any{
				{
					"displayName":            "Windows Defender",
					"instanceGuid":           "{D68DDC3A-831F-4fae-9E44-DA132C1ACF46}",
					"pathToSignedProductExe": `windowsdefender://`,
					"productState":           uint32(397568), // Enabled & up to date
				},
			}

	case "firewallproduct":
		return []wmioPropDef{
				{Name: "displayName", Type: cimTypeString},
				{Name: "instanceGuid", Type: cimTypeString},
				{Name: "productState", Type: cimTypeUint32},
			}, []map[string]any{
				{
					"displayName":  "Windows Firewall",
					"instanceGuid": "{F114C202-5E1B-4F3F-A111-111111111111}",
					"productState": uint32(266240),
				},
			}

	case "softwarelicensingproduct":
		return []wmioPropDef{
				{Name: "Name", Type: cimTypeString},
				{Name: "LicenseStatus", Type: cimTypeUint32},
				{Name: "PartialProductKey", Type: cimTypeString},
			}, []map[string]any{
				{
					"Name":              "Windows(R) Operating System",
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
				map[string]any{"Name": "C$", "Path": `C:\`, "Description": "Default share", "Type": uint32(0x80000000)},
			)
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
		ipStr := t.ip.String()
		return []wmioPropDef{
				{Name: "Description", Type: cimTypeString},
				{Name: "IPEnabled", Type: cimTypeBoolean},
				{Name: "IPAddress", Type: cimTypeArrayFlag | cimTypeString},
				{Name: "IPSubnet", Type: cimTypeArrayFlag | cimTypeString},
				{Name: "MACAddress", Type: cimTypeString},
				{Name: "DNSDomain", Type: cimTypeString},
				{Name: "DNSHostName", Type: cimTypeString},
			}, []map[string]any{
				{
					"Description": "Simverse Virtual Ethernet Adapter",
					"IPEnabled":   true,
					"IPAddress":   []string{ipStr},
					"IPSubnet":    []string{"255.255.0.0"},
					"MACAddress":  "02:53:49:4D:00:10",
					"DNSDomain":   st.DNSDomain,
					"DNSHostName": strings.ToLower(st.ComputerName),
				},
			}

	case "win32_groupuser":
		var rows []map[string]any
		for _, u := range st.Users {
			for _, g := range u.Groups {
				rows = append(rows, map[string]any{
					"GroupComponent": fmt.Sprintf(`Win32_Group.Domain="%s",Name="%s"`, st.ComputerName, g),
					"PartComponent":  fmt.Sprintf(`Win32_UserAccount.Domain="%s",Name="%s"`, st.ComputerName, u.Username),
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
					"Manufacturer": "Simverse Virtual Hardware",
					"Product":      "SV-Board-Q35",
					"SerialNumber": "BB-" + st.ComputerName + "-0001",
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

	default:
		return []wmioPropDef{{Name: "Name", Type: cimTypeString}}, nil
	}
}
