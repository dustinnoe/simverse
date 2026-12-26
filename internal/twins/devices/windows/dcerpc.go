package windows

import (
	"context"
	"crypto/rand"
	"encoding/binary"
	"fmt"
	"strconv"
	"strings"
	"unicode/utf16"
)

// DCE/RPC v5 PDU types (C706 / MS-RPCE).
const (
	rpcPDUTypeRequest          uint8 = 0x00
	rpcPDUTypeResponse         uint8 = 0x02
	rpcPDUTypeFault            uint8 = 0x03
	rpcPDUTypeBind             uint8 = 0x0B
	rpcPDUTypeBindAck          uint8 = 0x0C
	rpcPDUTypeAlterContext     uint8 = 0x0E
	rpcPDUTypeAlterContextResp uint8 = 0x0F
)

// Win32 / MS-RRP / MS-SCMR error codes returned inside RPC stubs.
const (
	winErrSuccess            uint32 = 0
	winErrFileNotFound       uint32 = 2
	winErrAccessDenied       uint32 = 5
	winErrInvalidHandle      uint32 = 6
	winErrInvalidParameter   uint32 = 87
	winErrInsufficientBuffer uint32 = 122
	winErrMoreData           uint32 = 234
	winErrNoMoreItems        uint32 = 259
	winErrServiceNotFound    uint32 = 1060
	winErrServiceNotActive   uint32 = 1062
)

// rpcPipeSession maintains per-open named pipe state (bound interface + open context handles)
// for a single client connection to \pipe\srvsvc, \pipe\winreg, \pipe\svcctl, \pipe\wkssvc, \pipe\lsarpc, \pipe\samr.
type rpcPipeSession struct {
	twin       *Twin
	pipeName   string
	user       string
	remoteAddr string
	isAdmin    bool

	regHandles map[[20]byte]string         // RPC_HKEY -> normalized registry key path
	scmHandles map[[20]byte]*scmHandleObj  // SC_HANDLE -> SCM or service reference
	lsaHandles map[[20]byte]string         // LSAPR_HANDLE
	samHandles map[[20]byte]string         // SAMPR_HANDLE
	tempSvcs   map[string]*ServiceEntry    // temporary services created via RCreateServiceW
	pendingOut []byte                      // unread response bytes for Write + Read clients
}

type scmHandleObj struct {
	isManager   bool
	serviceName string
}

func newRPCPipeSession(t *Twin, pipeName, user, remoteAddr string, isAdmin bool) *rpcPipeSession {
	return &rpcPipeSession{
		twin:       t,
		pipeName:   strings.ToLower(pipeName),
		user:       user,
		remoteAddr: remoteAddr,
		isAdmin:    isAdmin,
		regHandles: make(map[[20]byte]string),
		scmHandles: make(map[[20]byte]*scmHandleObj),
		lsaHandles: make(map[[20]byte]string),
		samHandles: make(map[[20]byte]string),
		tempSvcs:   make(map[string]*ServiceEntry),
	}
}

func newContextHandle() [20]byte {
	var h [20]byte
	_, _ = rand.Read(h[4:]) // attributes=0 in bytes 0..4, 16-byte UUID in bytes 4..20
	return h
}

// ProcessPDU processes one DCE/RPC v5 PDU and returns the response PDU bytes.
func (s *rpcPipeSession) ProcessPDU(ctx context.Context, pdu []byte) []byte {
	if len(pdu) < 16 {
		return buildRPCFault(0, 0x1C010002)
	}
	pduType := pdu[2]
	callID := binary.LittleEndian.Uint32(pdu[12:16])

	switch pduType {
	case rpcPDUTypeBind:
		return buildRPCBindAck(callID, s.pipeName, rpcPDUTypeBindAck)
	case rpcPDUTypeAlterContext:
		return buildRPCBindAck(callID, s.pipeName, rpcPDUTypeAlterContextResp)
	case rpcPDUTypeRequest:
		if len(pdu) < 24 {
			return buildRPCFault(callID, 0x1C010002)
		}
		opnum := binary.LittleEndian.Uint16(pdu[22:24])
		stub := pdu[24:]
		respStub, ok := s.dispatchOp(ctx, opnum, stub)
		if !ok {
			s.twin.recordActivity(ctx, "dcerpc", "UNHANDLED_OP", "/pipe/"+s.pipeName, s.remoteAddr, 501,
				fmt.Sprintf("pipe=%s opnum=%d user=%s", s.pipeName, opnum, s.user))
			return buildRPCFault(callID, 0x1C010002) // nca_s_op_rng_error
		}
		return buildRPCResponse(callID, respStub)
	default:
		return buildRPCFault(callID, 0x1C010002)
	}
}

func (s *rpcPipeSession) dispatchOp(ctx context.Context, opnum uint16, stub []byte) ([]byte, bool) {
	switch s.pipeName {
	case "srvsvc":
		return s.handleSrvsvc(ctx, opnum, stub)
	case "winreg":
		return s.handleWinreg(ctx, opnum, stub)
	case "svcctl", "ntsvcs":
		return s.handleSvcctl(ctx, opnum, stub)
	case "wkssvc":
		return s.handleWkssvc(ctx, opnum, stub)
	case "lsarpc":
		return s.handleLsarpc(ctx, opnum, stub)
	case "samr":
		return s.handleSamr(ctx, opnum, stub)
	default:
		return nil, false
	}
}

// --- \pipe\srvsvc (MS-SRVS) ---

func (s *rpcPipeSession) handleSrvsvc(ctx context.Context, opnum uint16, stub []byte) ([]byte, bool) {
	s.twin.mu.Lock()
	st := s.twin.loadStateLocked(ctx)
	s.twin.mu.Unlock()

	switch opnum {
	case 15: // NetrShareEnum (supports Level 0 SHARE_INFO_0 and Level 1 SHARE_INFO_1)
		level := uint32(1)
		r := newNDRReader(stub)
		_ = r.readOptionalPtrString() // ServerName
		if lvl, ok := r.readU32(); ok && (lvl == 0 || lvl == 1) {
			level = lvl
		}
		s.twin.recordActivity(ctx, "dcerpc", "NetrShareEnum", "/pipe/srvsvc", s.remoteAddr, 200,
			fmt.Sprintf("level=%d user=%s", level, s.user))
		return buildNetrShareEnumStub(st, level), true

	case 21: // NetrServerGetInfo
		level := uint32(101)
		r := newNDRReader(stub)
		_ = r.readOptionalPtrString() // ServerName
		if lvl, ok := r.readU32(); ok && (lvl == 100 || lvl == 101 || lvl == 102) {
			level = lvl
		}
		s.twin.recordActivity(ctx, "dcerpc", "NetrServerGetInfo", "/pipe/srvsvc", s.remoteAddr, 200,
			fmt.Sprintf("level=%d user=%s", level, s.user))
		return buildNetrServerGetInfoStub(st, level), true

	default:
		return nil, false
	}
}

func buildNetrShareEnumStub(st WindowsState, level uint32) []byte {
	type shareEntry struct {
		name    string
		typ     uint32
		comment string
	}
	entries := []shareEntry{
		{name: "IPC$", typ: 0x80000003, comment: "Remote IPC"},
	}
	if st.SMB.AutoShareWks {
		entries = append(entries,
			shareEntry{name: "ADMIN$", typ: 0x80000000, comment: "Remote Admin"},
			shareEntry{name: "C$", typ: 0x80000000, comment: "Default share"},
		)
	}
	for _, sh := range st.SMB.Shares {
		entries = append(entries, shareEntry{name: sh.Name, typ: 0x00000000, comment: sh.Comment})
	}

	w := newNDRWriter()
	w.writeU32(level)       // InfoStruct.Level
	w.writeU32(level)       // Union switch
	w.writeU32(w.nextRef()) // ShareInfoContainer ptr
	n := uint32(len(entries))
	w.writeU32(n)           // EntriesRead
	w.writeU32(w.nextRef()) // Buffer ptr
	w.writeU32(n)           // Conformant array max count
	if level == 0 {
		for range entries {
			w.writeU32(w.nextRef()) // shi0_netname ptr
		}
		for _, e := range entries {
			w.writeConformantString(e.name)
		}
	} else {
		for _, e := range entries {
			w.writeU32(w.nextRef()) // shi1_netname ptr
			w.writeU32(e.typ)       // shi1_type
			w.writeU32(w.nextRef()) // shi1_remark ptr
		}
		for _, e := range entries {
			w.writeConformantString(e.name)
			w.writeConformantString(e.comment)
		}
	}
	w.writeU32(n)             // TotalEntries
	w.writeU32(0)             // ResumeHandle ptr = NULL
	w.writeU32(winErrSuccess) // Return status
	return w.bytes()
}

func buildNetrServerGetInfoStub(st WindowsState, level uint32) []byte {
	w := newNDRWriter()
	w.writeU32(level)       // Union switch
	w.writeU32(w.nextRef()) // InfoStruct ptr
	w.writeU32(500)         // PLATFORM_ID_NT
	w.writeU32(w.nextRef()) // sv_name ptr
	if level >= 101 {
		w.writeU32(uint32(st.OS.MajorVersion))
		w.writeU32(uint32(st.OS.MinorVersion))
		svType := uint32(0x00001003) // SV_TYPE_WORKSTATION | SV_TYPE_SERVER | SV_TYPE_NT
		if strings.EqualFold(st.OS.ProductType, "ServerNT") {
			svType |= 0x00008000 // SV_TYPE_SERVER_NT
		}
		w.writeU32(svType)
		w.writeU32(w.nextRef()) // sv_comment ptr
	}
	w.writeConformantString(st.ComputerName)
	if level >= 101 {
		w.writeConformantString("")
	}
	w.writeU32(winErrSuccess)
	return w.bytes()
}

// --- \pipe\winreg (MS-RRP) ---

func (s *rpcPipeSession) handleWinreg(ctx context.Context, opnum uint16, stub []byte) ([]byte, bool) {
	s.twin.mu.Lock()
	st := s.twin.loadStateLocked(ctx)
	s.twin.mu.Unlock()

	if !st.ServiceRunning("RemoteRegistry") {
		w := newNDRWriter()
		if opnum <= 4 || opnum == 15 {
			var zero [20]byte
			w.writeRaw(zero[:])
		}
		w.writeU32(winErrServiceNotActive)
		return w.bytes(), true
	}

	switch opnum {
	case 0, 1, 2, 4: // OpenClassesRoot, OpenCurrentUser, OpenLocalMachine, OpenUsers
		hive := "HKLM"
		switch opnum {
		case 0:
			hive = "HKCR"
		case 1:
			hive = "HKCU"
		case 4:
			hive = "HKU"
		}
		if !s.isAdmin {
			w := newNDRWriter()
			var zero [20]byte
			w.writeRaw(zero[:])
			w.writeU32(winErrAccessDenied)
			return w.bytes(), true
		}
		h := newContextHandle()
		s.regHandles[h] = hive
		s.twin.recordActivity(ctx, "dcerpc", "OpenHive", "/pipe/winreg", s.remoteAddr, 200, "hive="+hive)
		w := newNDRWriter()
		w.writeRaw(h[:])
		w.writeU32(winErrSuccess)
		return w.bytes(), true

	case 5: // BaseRegCloseKey
		r := newNDRReader(stub)
		if h, ok := r.readContextHandle(); ok {
			delete(s.regHandles, h)
		}
		w := newNDRWriter()
		var zero [20]byte
		w.writeRaw(zero[:])
		w.writeU32(winErrSuccess)
		return w.bytes(), true

	case 15: // BaseRegOpenKey(hKey, lpSubKey RPC_UNICODE_STRING, dwOptions, samDesired) -> (phkResult, err)
		r := newNDRReader(stub)
		parentH, ok := r.readContextHandle()
		if !ok {
			return winregHandleErr(winErrInvalidHandle), true
		}
		parentPath, exists := s.regHandles[parentH]
		if !exists {
			return winregHandleErr(winErrInvalidHandle), true
		}
		subKey, _ := r.readRPCUnicodeString()
		subKey = strings.Trim(strings.TrimRight(subKey, "\x00"), `\`)
		fullPath := parentPath
		if subKey != "" {
			fullPath = parentPath + `\` + subKey
		}
		_, ok = st.RegListValues(fullPath)
		if !ok {
			s.twin.recordActivity(ctx, "dcerpc", "BaseRegOpenKey", "/pipe/winreg", s.remoteAddr, 404, fullPath)
			return winregHandleErr(winErrFileNotFound), true
		}
		childH := newContextHandle()
		disp, _ := NormalizeRegPath(fullPath)
		s.regHandles[childH] = disp
		s.twin.recordActivity(ctx, "dcerpc", "BaseRegOpenKey", "/pipe/winreg", s.remoteAddr, 200, disp)
		w := newNDRWriter()
		w.writeRaw(childH[:])
		w.writeU32(winErrSuccess)
		return w.bytes(), true

	case 17: // BaseRegQueryValue(hKey, lpValueName, lpType, lpData, lpcbData, lpcbLen)
		r := newNDRReader(stub)
		h, ok := r.readContextHandle()
		if !ok {
			return winregQueryValueErr(winErrInvalidHandle), true
		}
		keyPath, exists := s.regHandles[h]
		if !exists {
			return winregQueryValueErr(winErrInvalidHandle), true
		}
		valName, _ := r.readRPCUnicodeString()
		valName = strings.TrimRight(valName, "\x00")

		rv, found := st.RegGetValue(keyPath, valName)
		if !found {
			s.twin.recordActivity(ctx, "dcerpc", "BaseRegQueryValue", "/pipe/winreg", s.remoteAddr, 404, keyPath+`\`+valName)
			return winregQueryValueErr(winErrFileNotFound), true
		}
		rawVal := EncodeRegValueWire(rv)
		s.twin.recordActivity(ctx, "dcerpc", "BaseRegQueryValue", "/pipe/winreg", s.remoteAddr, 200,
			fmt.Sprintf("%s\\%s (%s)", keyPath, valName, RegTypeName(rv.Type)))

		w := newNDRWriter()
		// lpType (unique ptr to DWORD)
		w.writeU32(w.nextRef())
		w.writeU32(rv.Type)
		// lpData (unique ptr to conformant varying byte array)
		w.writeU32(w.nextRef())
		w.writeU32(uint32(len(rawVal))) // MaxCount
		w.writeU32(0)                   // Offset
		w.writeU32(uint32(len(rawVal))) // ActualCount
		w.writeRaw(rawVal)
		w.align4()
		// lpcbData (unique ptr to DWORD)
		w.writeU32(w.nextRef())
		w.writeU32(uint32(len(rawVal)))
		// lpcbLen (unique ptr to DWORD)
		w.writeU32(w.nextRef())
		w.writeU32(uint32(len(rawVal)))
		// Return code
		w.writeU32(winErrSuccess)
		return w.bytes(), true

	case 9: // BaseRegEnumKey(hKey, dwIndex, lpNameIn, lpClassIn, lpftLastWriteTime)
		r := newNDRReader(stub)
		h, ok := r.readContextHandle()
		if !ok {
			return winregEnumKeyErr(winErrInvalidHandle), true
		}
		keyPath, exists := s.regHandles[h]
		if !exists {
			return winregEnumKeyErr(winErrInvalidHandle), true
		}
		idx, _ := r.readU32()
		subkeys, ok := st.RegListSubkeys(keyPath)
		if !ok || int(idx) >= len(subkeys) {
			return winregEnumKeyErr(winErrNoMoreItems), true
		}
		name := subkeys[idx]
		w := newNDRWriter()
		w.writeRPCUnicodeString(name, true)
		w.writeU32(0) // lpClassOut ptr = NULL
		w.writeU32(0) // lpftLastWriteTime ptr = NULL
		w.writeU32(winErrSuccess)
		return w.bytes(), true

	case 10: // BaseRegEnumValue(hKey, dwIndex, lpValueNameIn, ...)
		r := newNDRReader(stub)
		h, ok := r.readContextHandle()
		if !ok {
			return winregEnumValErr(winErrInvalidHandle), true
		}
		keyPath, exists := s.regHandles[h]
		if !exists {
			return winregEnumValErr(winErrInvalidHandle), true
		}
		idx, _ := r.readU32()
		vals, ok := st.RegListValues(keyPath)
		if !ok || int(idx) >= len(vals) {
			return winregEnumValErr(winErrNoMoreItems), true
		}
		rv := vals[idx]
		rawVal := EncodeRegValueWire(rv)
		w := newNDRWriter()
		w.writeRPCUnicodeString(rv.Name, true)
		// lpType
		w.writeU32(w.nextRef())
		w.writeU32(rv.Type)
		// lpData
		w.writeU32(w.nextRef())
		w.writeU32(uint32(len(rawVal)))
		w.writeU32(0)
		w.writeU32(uint32(len(rawVal)))
		w.writeRaw(rawVal)
		w.align4()
		// lpcbData
		w.writeU32(w.nextRef())
		w.writeU32(uint32(len(rawVal)))
		// lpcbLen
		w.writeU32(w.nextRef())
		w.writeU32(uint32(len(rawVal)))
		w.writeU32(winErrSuccess)
		return w.bytes(), true

	case 16: // BaseRegQueryInfoKey
		r := newNDRReader(stub)
		h, ok := r.readContextHandle()
		if !ok {
			return winregQueryInfoErr(winErrInvalidHandle), true
		}
		keyPath, exists := s.regHandles[h]
		if !exists {
			return winregQueryInfoErr(winErrInvalidHandle), true
		}
		subkeys, _ := st.RegListSubkeys(keyPath)
		vals, _ := st.RegListValues(keyPath)
		maxSub, maxValName, maxValLen := uint32(0), uint32(0), uint32(0)
		for _, sk := range subkeys {
			if uint32(len(sk)*2) > maxSub {
				maxSub = uint32(len(sk) * 2)
			}
		}
		for _, rv := range vals {
			if uint32(len(rv.Name)*2) > maxValName {
				maxValName = uint32(len(rv.Name) * 2)
			}
			if l := uint32(len(EncodeRegValueWire(rv))); l > maxValLen {
				maxValLen = l
			}
		}
		w := newNDRWriter()
		w.writeRPCUnicodeString("", false) // lpClassOut
		w.writeU32(uint32(len(subkeys)))   // lpcSubKeys
		w.writeU32(maxSub)                 // lpcbMaxSubKeyLen
		w.writeU32(0)                      // lpcbMaxClassLen
		w.writeU32(uint32(len(vals)))      // lpcValues
		w.writeU32(maxValName)             // lpcbMaxValueNameLen
		w.writeU32(maxValLen)              // lpcbMaxValueLen
		w.writeU32(0)                      // lpcbSecurityDescriptor
		w.writeU32(0)                      // lpftLastWriteTime low
		w.writeU32(0)                      // lpftLastWriteTime high
		w.writeU32(winErrSuccess)
		return w.bytes(), true

	default:
		return nil, false
	}
}

func winregHandleErr(code uint32) []byte {
	w := newNDRWriter()
	var zero [20]byte
	w.writeRaw(zero[:])
	w.writeU32(code)
	return w.bytes()
}

func winregQueryValueErr(code uint32) []byte {
	w := newNDRWriter()
	w.writeU32(0) // lpType NULL
	w.writeU32(0) // lpData NULL
	w.writeU32(0) // lpcbData NULL
	w.writeU32(0) // lpcbLen NULL
	w.writeU32(code)
	return w.bytes()
}

func winregEnumKeyErr(code uint32) []byte {
	w := newNDRWriter()
	w.writeRPCUnicodeString("", false)
	w.writeU32(0)
	w.writeU32(0)
	w.writeU32(code)
	return w.bytes()
}

func winregEnumValErr(code uint32) []byte {
	w := newNDRWriter()
	w.writeRPCUnicodeString("", false)
	w.writeU32(0)
	w.writeU32(0)
	w.writeU32(0)
	w.writeU32(0)
	w.writeU32(code)
	return w.bytes()
}

func winregQueryInfoErr(code uint32) []byte {
	w := newNDRWriter()
	w.writeRPCUnicodeString("", false)
	for range 9 {
		w.writeU32(0)
	}
	w.writeU32(code)
	return w.bytes()
}

// --- \pipe\svcctl (MS-SCMR) ---

func (s *rpcPipeSession) handleSvcctl(ctx context.Context, opnum uint16, stub []byte) ([]byte, bool) {
	switch opnum {
	case 0: // RCloseServiceHandle
		r := newNDRReader(stub)
		if h, ok := r.readContextHandle(); ok {
			delete(s.scmHandles, h)
		}
		w := newNDRWriter()
		var zero [20]byte
		w.writeRaw(zero[:])
		w.writeU32(winErrSuccess)
		return w.bytes(), true

	case 15: // ROpenSCManagerW
		if !s.isAdmin {
			return winregHandleErr(winErrAccessDenied), true
		}
		h := newContextHandle()
		s.scmHandles[h] = &scmHandleObj{isManager: true}
		s.twin.recordActivity(ctx, "dcerpc", "ROpenSCManagerW", "/pipe/svcctl", s.remoteAddr, 200, "user="+s.user)
		w := newNDRWriter()
		w.writeRaw(h[:])
		w.writeU32(winErrSuccess)
		return w.bytes(), true

	case 16: // ROpenServiceW(hSCManager, lpServiceName, dwDesiredAccess)
		r := newNDRReader(stub)
		mgrH, ok := r.readContextHandle()
		if !ok || s.scmHandles[mgrH] == nil {
			return winregHandleErr(winErrInvalidHandle), true
		}
		svcName, _ := r.readConformantString()
		svcName = strings.TrimRight(svcName, "\x00")

		s.twin.mu.Lock()
		st := s.twin.loadStateLocked(ctx)
		_, exists := st.FindService(svcName)
		s.twin.mu.Unlock()
		if !exists {
			if _, tmpOK := s.tempSvcs[strings.ToLower(svcName)]; !tmpOK {
				return winregHandleErr(winErrServiceNotFound), true
			}
		}
		h := newContextHandle()
		s.scmHandles[h] = &scmHandleObj{serviceName: svcName}
		s.twin.recordActivity(ctx, "dcerpc", "ROpenServiceW", "/pipe/svcctl", s.remoteAddr, 200, "service="+svcName)
		w := newNDRWriter()
		w.writeRaw(h[:])
		w.writeU32(winErrSuccess)
		return w.bytes(), true

	case 12: // RCreateServiceW — used by remote management/scanners (e.g. Impacket smbexec) for SMB command execution.
		if !s.isAdmin {
			return scmCreateServiceErr(winErrAccessDenied), true
		}
		r := newNDRReader(stub)
		mgrH, ok := r.readContextHandle()
		if !ok || s.scmHandles[mgrH] == nil {
			return scmCreateServiceErr(winErrInvalidHandle), true
		}
		svcName, _ := r.readConformantString()
		dispName := r.readOptionalPtrString()
		_, _ = r.readU32() // dwDesiredAccess
		_, _ = r.readU32() // dwServiceType
		_, _ = r.readU32() // dwStartType
		_, _ = r.readU32() // dwErrorControl
		binPath, _ := r.readConformantString()

		svcName = strings.TrimRight(svcName, "\x00")
		dispName = strings.TrimRight(dispName, "\x00")
		binPath = strings.TrimRight(binPath, "\x00")
		if dispName == "" {
			dispName = svcName
		}

		s.tempSvcs[strings.ToLower(svcName)] = &ServiceEntry{
			Name:        svcName,
			DisplayName: dispName,
			ImagePath:   binPath,
			StartType:   "manual",
			State:       "stopped",
			Account:     "LocalSystem",
		}

		s.twin.mu.Lock()
		st := s.twin.loadStateLocked(ctx)
		st.AppendEvent("System", 7045, "Service Control Manager",
			fmt.Sprintf("A service was installed in the system: ServiceName=%s ImagePath=%s", svcName, binPath))
		_ = s.twin.saveStateLocked(ctx, st)
		s.twin.mu.Unlock()

		s.twin.recordActivity(ctx, "dcerpc", "RCreateServiceW", "/pipe/svcctl", s.remoteAddr, 200,
			fmt.Sprintf("service=%s binPath=%s", svcName, binPath))

		h := newContextHandle()
		s.scmHandles[h] = &scmHandleObj{serviceName: svcName}
		w := newNDRWriter()
		w.writeU32(0) // lpdwTagId = NULL
		w.writeRaw(h[:])
		w.writeU32(winErrSuccess)
		return w.bytes(), true

	case 19: // RStartServiceW — starts real service OR executes command-service binPath!
		r := newNDRReader(stub)
		h, ok := r.readContextHandle()
		if !ok {
			return ndrU32(winErrInvalidHandle), true
		}
		obj := s.scmHandles[h]
		if obj == nil || obj.serviceName == "" {
			return ndrU32(winErrInvalidHandle), true
		}

		// Case 1: Temporary command-execution service (remote SMB command execution / Impacket smbexec)
		if tmpSvc, ok := s.tempSvcs[strings.ToLower(obj.serviceName)]; ok {
			s.twin.recordActivity(ctx, "dcerpc", "RStartServiceW_EXEC", "/pipe/svcctl", s.remoteAddr, 200,
				fmt.Sprintf("service=%s cmd=%s", tmpSvc.Name, tmpSvc.ImagePath))
			_ = s.twin.ExecuteCommand(ctx, s.user, `C:\Windows\System32`, tmpSvc.ImagePath)
			tmpSvc.State = "stopped" // Oneshot command services finish after executing
			return ndrU32(winErrSuccess), true
		}

		// Case 2: Built-in Windows service (e.g., starting RemoteRegistry or sshd)
		s.twin.mu.Lock()
		st := s.twin.loadStateLocked(ctx)
		svc, found := st.FindService(obj.serviceName)
		if !found {
			s.twin.mu.Unlock()
			return ndrU32(winErrServiceNotFound), true
		}
		svc.State = "running"
		changed := applyServiceSideEffects(&st, svc.Name, true)
		_ = s.twin.saveStateLocked(ctx, st)
		s.twin.mu.Unlock()
		if changed {
			s.twin.notifyServiceChange()
		}
		s.twin.recordActivity(ctx, "dcerpc", "RStartServiceW", "/pipe/svcctl", s.remoteAddr, 200, "service="+obj.serviceName)
		return ndrU32(winErrSuccess), true

	case 1: // RControlService (stop/interrogate)
		r := newNDRReader(stub)
		h, ok := r.readContextHandle()
		if !ok {
			return scmStatusErr(winErrInvalidHandle), true
		}
		ctrl, _ := r.readU32()
		obj := s.scmHandles[h]
		if obj == nil || obj.serviceName == "" {
			return scmStatusErr(winErrInvalidHandle), true
		}
		stateCode := uint32(4) // SERVICE_RUNNING
		if ctrl == 1 {         // SERVICE_CONTROL_STOP
			stateCode = 1 // SERVICE_STOPPED
			s.twin.mu.Lock()
			st := s.twin.loadStateLocked(ctx)
			if svc, found := st.FindService(obj.serviceName); found {
				svc.State = "stopped"
				changed := applyServiceSideEffects(&st, svc.Name, false)
				_ = s.twin.saveStateLocked(ctx, st)
				s.twin.mu.Unlock()
				if changed {
					s.twin.notifyServiceChange()
				}
			} else {
				s.twin.mu.Unlock()
			}
		}
		w := newNDRWriter()
		writeServiceStatus(w, stateCode)
		w.writeU32(winErrSuccess)
		return w.bytes(), true

	case 2: // RDeleteService
		r := newNDRReader(stub)
		h, ok := r.readContextHandle()
		if !ok {
			return ndrU32(winErrInvalidHandle), true
		}
		if obj := s.scmHandles[h]; obj != nil {
			delete(s.tempSvcs, strings.ToLower(obj.serviceName))
			s.twin.recordActivity(ctx, "dcerpc", "RDeleteService", "/pipe/svcctl", s.remoteAddr, 200, "service="+obj.serviceName)
		}
		return ndrU32(winErrSuccess), true

	case 6: // RQueryServiceStatus
		r := newNDRReader(stub)
		h, ok := r.readContextHandle()
		if !ok {
			return scmStatusErr(winErrInvalidHandle), true
		}
		obj := s.scmHandles[h]
		if obj == nil || obj.serviceName == "" {
			return scmStatusErr(winErrInvalidHandle), true
		}
		stateCode := uint32(1)
		s.twin.mu.Lock()
		st := s.twin.loadStateLocked(ctx)
		if svc, found := st.FindService(obj.serviceName); found && strings.EqualFold(svc.State, "running") {
			stateCode = 4
		}
		s.twin.mu.Unlock()
		w := newNDRWriter()
		writeServiceStatus(w, stateCode)
		w.writeU32(winErrSuccess)
		return w.bytes(), true

	case 14: // REnumServicesStatusW(hSCManager, dwServiceType, dwServiceState, cbBufSize, lpResumeIndex)
		r := newNDRReader(stub)
		mgrH, ok := r.readContextHandle()
		if !ok || s.scmHandles[mgrH] == nil {
			return scmEnumServicesErr(winErrInvalidHandle, 0), true
		}
		_, _ = r.readU32()          // dwServiceType
		svcState, _ := r.readU32()  // 1=ACTIVE, 2=INACTIVE, 3=ALL
		cbBufSize, _ := r.readU32() // offered buffer size

		s.twin.mu.Lock()
		st := s.twin.loadStateLocked(ctx)
		s.twin.mu.Unlock()

		var matched []ServiceEntry
		for _, svc := range st.Services {
			running := strings.EqualFold(svc.State, "running")
			if svcState == 1 && !running {
				continue
			}
			if svcState == 2 && running {
				continue
			}
			matched = append(matched, svc)
		}

		buf := encodeEnumServiceStatusW(matched)
		if cbBufSize < uint32(len(buf)) {
			return scmEnumServicesErr(winErrMoreData, uint32(len(buf))), true
		}

		s.twin.recordActivity(ctx, "dcerpc", "REnumServicesStatusW", "/pipe/svcctl", s.remoteAddr, 200,
			fmt.Sprintf("state=%d count=%d", svcState, len(matched)))

		w := newNDRWriter()
		w.writeU32(uint32(len(buf))) // lpBuffer MaxCount (already 4-byte aligned)
		w.writeRaw(buf)
		w.writeU32(0)                    // pcbBytesNeeded
		w.writeU32(uint32(len(matched))) // lpServicesReturned
		w.writeU32(w.nextRef())          // lpResumeIndex ptr
		w.writeU32(0)                    // lpResumeIndex value
		w.writeU32(winErrSuccess)
		return w.bytes(), true

	case 17: // RQueryServiceConfigW(hService, cbBufSize) — supports MS-SCMR 2-step buffer sizing.
		r := newNDRReader(stub)
		h, ok := r.readContextHandle()
		if !ok || s.scmHandles[h] == nil {
			return ndrU32(winErrInvalidHandle), true
		}
		cbBufSize, _ := r.readU32()
		obj := s.scmHandles[h]
		s.twin.mu.Lock()
		st := s.twin.loadStateLocked(ctx)
		svc, found := st.FindService(obj.serviceName)
		s.twin.mu.Unlock()
		if !found {
			if tmp, ok := s.tempSvcs[strings.ToLower(obj.serviceName)]; ok {
				svc = tmp
				found = true
			}
		}
		if !found {
			return ndrU32(winErrServiceNotFound), true
		}

		// Build full QUERY_SERVICE_CONFIGW payload first to know exact pcbBytesNeeded.
		fullW := newNDRWriter()
		fullW.writeU32(0x10) // dwServiceType
		fullW.writeU32(serviceStartToDWORD(svc.StartType))
		fullW.writeU32(1)                // dwErrorControl = NORMAL
		fullW.writeU32(fullW.nextRef())  // lpBinaryPathName ptr
		fullW.writeU32(fullW.nextRef())  // lpLoadOrderGroup ptr
		fullW.writeU32(0)                // dwTagId
		fullW.writeU32(fullW.nextRef())  // lpDependencies ptr
		fullW.writeU32(fullW.nextRef())  // lpServiceStartName ptr
		fullW.writeU32(fullW.nextRef())  // lpDisplayName ptr
		fullW.writeConformantString(svc.ImagePath)
		fullW.writeConformantString("")
		fullW.writeConformantString("")
		fullW.writeConformantString(svc.Account)
		fullW.writeConformantString(svc.DisplayName)
		needed := uint32(len(fullW.bytes()))

		// Per MS-SCMR §3.1.4.17, callers query with cbBufSize=0 first and expect
		// ERROR_INSUFFICIENT_BUFFER (122) with pcbBytesNeeded at offset 36.
		if cbBufSize < needed {
			errW := newNDRWriter()
			for range 9 {
				errW.writeU32(0) // empty 36-byte QUERY_SERVICE_CONFIGW header
			}
			errW.writeU32(needed) // pcbBytesNeeded at offset 36
			errW.writeU32(winErrInsufficientBuffer)
			return errW.bytes(), true
		}

		fullW.writeU32(needed) // pcbBytesNeeded
		fullW.writeU32(winErrSuccess)
		return fullW.bytes(), true

	default:
		return nil, false
	}
}

func scmCreateServiceErr(code uint32) []byte {
	w := newNDRWriter()
	w.writeU32(0)
	var zero [20]byte
	w.writeRaw(zero[:])
	w.writeU32(code)
	return w.bytes()
}

func scmStatusErr(code uint32) []byte {
	w := newNDRWriter()
	writeServiceStatus(w, 1)
	w.writeU32(code)
	return w.bytes()
}

func scmEnumServicesErr(code, needed uint32) []byte {
	w := newNDRWriter()
	w.writeU32(0)           // lpBuffer MaxCount = 0
	w.writeU32(needed)      // pcbBytesNeeded at offset 4
	w.writeU32(0)           // lpServicesReturned
	w.writeU32(w.nextRef()) // lpResumeIndex ptr
	w.writeU32(0)           // lpResumeIndex value
	w.writeU32(code)
	return w.bytes()
}

// encodeEnumServiceStatusW builds the flat ENUM_SERVICE_STATUSW buffer per MS-SCMR §2.2.40.
func encodeEnumServiceStatusW(services []ServiceEntry) []byte {
	if len(services) == 0 {
		return make([]byte, 4)
	}
	headerLen := len(services) * 36
	var strs []byte
	buf := make([]byte, headerLen)

	for i, svc := range services {
		off := i * 36
		nameOff := uint32(headerLen + len(strs))
		strs = append(strs, encodeUTF16LENull(svc.Name)...)
		disp := svc.DisplayName
		if disp == "" {
			disp = svc.Name
		}
		dispOff := uint32(headerLen + len(strs))
		strs = append(strs, encodeUTF16LENull(disp)...)

		stateCode := uint32(1) // SERVICE_STOPPED
		if strings.EqualFold(svc.State, "running") {
			stateCode = 4 // SERVICE_RUNNING
		}
		binary.LittleEndian.PutUint32(buf[off+0:off+4], nameOff)
		binary.LittleEndian.PutUint32(buf[off+4:off+8], dispOff)
		binary.LittleEndian.PutUint32(buf[off+8:off+12], 0x10)      // dwServiceType = SERVICE_WIN32_OWN_PROCESS
		binary.LittleEndian.PutUint32(buf[off+12:off+16], stateCode) // dwCurrentState
		binary.LittleEndian.PutUint32(buf[off+16:off+20], 0x01)     // dwControlsAccepted = SERVICE_ACCEPT_STOP
	}

	out := append(buf, strs...)
	for len(out)%4 != 0 {
		out = append(out, 0)
	}
	return out
}

func writeServiceStatus(w *ndrWriter, currentState uint32) {
	w.writeU32(0x10)         // dwServiceType = SERVICE_WIN32_OWN_PROCESS
	w.writeU32(currentState) // dwCurrentState
	w.writeU32(0x01)         // dwControlsAccepted = SERVICE_ACCEPT_STOP
	w.writeU32(0)            // dwWin32ExitCode
	w.writeU32(0)            // dwServiceSpecificExitCode
	w.writeU32(0)            // dwCheckPoint
	w.writeU32(0)            // dwWaitHint
}

// --- \pipe\wkssvc (MS-WKST) ---

func (s *rpcPipeSession) handleWkssvc(ctx context.Context, opnum uint16, stub []byte) ([]byte, bool) {
	if opnum != 0 { // NetrWkstaGetInfo
		return nil, false
	}
	s.twin.mu.Lock()
	st := s.twin.loadStateLocked(ctx)
	s.twin.mu.Unlock()

	level := uint32(100)
	r := newNDRReader(stub)
	_ = r.readOptionalPtrString()
	if lvl, ok := r.readU32(); ok && (lvl == 100 || lvl == 101 || lvl == 102) {
		level = lvl
	}

	w := newNDRWriter()
	w.writeU32(level)
	w.writeU32(w.nextRef())
	w.writeU32(500) // PLATFORM_ID_NT
	w.writeU32(w.nextRef())
	w.writeU32(w.nextRef())
	w.writeU32(uint32(st.OS.MajorVersion))
	w.writeU32(uint32(st.OS.MinorVersion))
	if level >= 101 {
		w.writeU32(w.nextRef()) // lanroot
	}
	if level >= 102 {
		w.writeU32(1) // logged_on_users
	}
	w.writeConformantString(st.ComputerName)
	w.writeConformantString(st.Domain)
	if level >= 101 {
		w.writeConformantString(`C:\Windows`)
	}
	w.writeU32(winErrSuccess)
	return w.bytes(), true
}

// --- \pipe\lsarpc (MS-LSAD) ---

func (s *rpcPipeSession) handleLsarpc(ctx context.Context, opnum uint16, stub []byte) ([]byte, bool) {
	s.twin.mu.Lock()
	st := s.twin.loadStateLocked(ctx)
	s.twin.mu.Unlock()

	switch opnum {
	case 0: // LsarClose
		r := newNDRReader(stub)
		if h, ok := r.readContextHandle(); ok {
			delete(s.lsaHandles, h)
		}
		var zero [20]byte
		w := newNDRWriter()
		w.writeRaw(zero[:])
		w.writeU32(winErrSuccess)
		return w.bytes(), true

	case 44, 6: // LsarOpenPolicy2 / LsarOpenPolicy
		h := newContextHandle()
		s.lsaHandles[h] = "policy"
		w := newNDRWriter()
		w.writeRaw(h[:])
		w.writeU32(winErrSuccess)
		return w.bytes(), true

	case 7: // LsarQueryInformationPolicy (PolicyPrimaryDomainInformation=3 / PolicyAccountDomainInformation=5)
		r := newNDRReader(stub)
		_, _ = r.readContextHandle()
		infoClass, _ := r.readU16()
		if infoClass == 0 {
			infoClass = 5
		}
		sidBytes, subAuthCount := encodeBinarySID(st.MachineSID)
		w := newNDRWriter()
		w.writeU32(w.nextRef())       // PolicyInformation ptr (pos 0)
		w.writeU32(uint32(infoClass)) // union switch (pos 4..6) + pad (pos 6..8)
		w.writeRPCUnicodeStringHeader(st.Domain, false) // pos 8..16
		if len(sidBytes) > 0 {
			w.writeU32(w.nextRef()) // pos 16..20: DomainSid ptr
		} else {
			w.writeU32(0)
		}
		w.writeConformantVaryingUTF16(st.Domain, false) // pos 20..32+alignedLen
		if len(sidBytes) > 0 {
			w.writeU32(uint32(subAuthCount)) // RPC_SID conformant max_count
			w.writeRaw(sidBytes)
			w.align4()
		}
		w.writeU32(winErrSuccess)
		return w.bytes(), true

	default:
		return nil, false
	}
}

// --- \pipe\samr (MS-SAMR) ---

func (s *rpcPipeSession) handleSamr(ctx context.Context, opnum uint16, stub []byte) ([]byte, bool) {
	s.twin.mu.Lock()
	st := s.twin.loadStateLocked(ctx)
	s.twin.mu.Unlock()

	switch opnum {
	case 1: // SamrCloseHandle
		r := newNDRReader(stub)
		if h, ok := r.readContextHandle(); ok {
			delete(s.samHandles, h)
		}
		var zero [20]byte
		w := newNDRWriter()
		w.writeRaw(zero[:])
		w.writeU32(winErrSuccess)
		return w.bytes(), true

	case 0, 57, 62, 64: // SamrConnect / SamrConnect2 / SamrConnect4 / SamrConnect5
		h := newContextHandle()
		s.samHandles[h] = "server"
		w := newNDRWriter()
		if opnum == 64 {
			w.writeU32(1) // OutVersion
			w.writeU32(1) // Union switch
			w.writeU32(0) // OutRevisionInfo.V1.Revision
			w.writeU32(0) // SupportedFeatures
		}
		w.writeRaw(h[:])
		w.writeU32(winErrSuccess)
		return w.bytes(), true

	case 6: // SamrEnumerateDomainsInSamServer
		w := newNDRWriter()
		w.writeU32(0)           // EnumerationContext
		w.writeU32(w.nextRef()) // Buffer ptr
		w.writeU32(1)           // EntriesRead
		w.writeU32(w.nextRef()) // Buffer array ptr
		w.writeU32(1)           // MaxCount
		w.writeU32(0)           // RelativeId
		w.writeRPCUnicodeStringHeader(st.ComputerName, false)
		w.writeConformantVaryingUTF16(st.ComputerName, false)
		w.writeU32(1) // CountReturned
		w.writeU32(winErrSuccess)
		return w.bytes(), true

	case 7: // SamrOpenDomain
		h := newContextHandle()
		s.samHandles[h] = "domain"
		w := newNDRWriter()
		w.writeRaw(h[:])
		w.writeU32(winErrSuccess)
		return w.bytes(), true

	case 13: // SamrEnumerateUsersInDomain
		w := newNDRWriter()
		w.writeU32(0)           // EnumerationContext
		w.writeU32(w.nextRef()) // Buffer ptr
		n := uint32(len(st.Users))
		w.writeU32(n)
		w.writeU32(w.nextRef())
		w.writeU32(n)
		for _, u := range st.Users {
			w.writeU32(u.RID)
			w.writeRPCUnicodeStringHeader(u.Username, false)
		}
		for _, u := range st.Users {
			w.writeConformantVaryingUTF16(u.Username, false)
		}
		w.writeU32(n)
		w.writeU32(winErrSuccess)
		return w.bytes(), true

	default:
		return nil, false
	}
}

// --- DCE/RPC PDU Framing & NDR Helpers ---

func buildRPCBindAck(callID uint32, pipeName string, pduType uint8) []byte {
	secAddr := `\PIPE\` + pipeName + "\x00"
	secLen := len(secAddr)
	secPad := (4 - ((2 + secLen) % 4)) % 4

	bodyLen := 16 + (2 + secLen + secPad) + 4 + 24 // max_xmit/recv/assoc + sec_addr + num_results + 1 result
	total := 16 + bodyLen

	b := make([]byte, total)
	b[0] = 5 // rpc_vers
	b[1] = 0 // rpc_vers_minor
	b[2] = pduType
	b[3] = 0x03 // PFC_FIRST_FRAG | PFC_LAST_FRAG
	b[4] = 0x10 // Little-endian, ASCII, IEEE float
	binary.LittleEndian.PutUint16(b[8:10], uint16(total))
	binary.LittleEndian.PutUint32(b[12:16], callID)

	binary.LittleEndian.PutUint16(b[16:18], 4280) // max_xmit_frag
	binary.LittleEndian.PutUint16(b[18:20], 4280) // max_recv_frag
	binary.LittleEndian.PutUint32(b[20:24], 0x000053B6)

	off := 24
	binary.LittleEndian.PutUint16(b[off:off+2], uint16(secLen))
	off += 2
	copy(b[off:], secAddr)
	off += secLen + secPad

	binary.LittleEndian.PutUint32(b[off:off+4], 1) // num_results = 1
	off += 4
	// Result 0: acceptance (0), reason (0), NDR32 transfer syntax UUID + version 2
	binary.LittleEndian.PutUint16(b[off:off+2], 0)
	binary.LittleEndian.PutUint16(b[off+2:off+4], 0)
	off += 4
	ndr32UUID := [16]byte{0x04, 0x5d, 0x88, 0x8a, 0xeb, 0x1c, 0xc9, 0x11, 0x9f, 0xe8, 0x08, 0x00, 0x2b, 0x10, 0x48, 0x60}
	copy(b[off:off+16], ndr32UUID[:])
	off += 16
	binary.LittleEndian.PutUint32(b[off:off+4], 2)
	return b
}

func buildRPCResponse(callID uint32, stub []byte) []byte {
	pad := (4 - len(stub)%4) % 4
	total := 24 + len(stub) + pad
	b := make([]byte, total)
	b[0] = 5
	b[1] = 0
	b[2] = rpcPDUTypeResponse
	b[3] = 0x03 // FIRST | LAST
	b[4] = 0x10
	binary.LittleEndian.PutUint16(b[8:10], uint16(total))
	binary.LittleEndian.PutUint32(b[12:16], callID)
	binary.LittleEndian.PutUint32(b[16:20], uint32(len(stub))) // alloc_hint
	copy(b[24:], stub)
	return b
}

func buildRPCFault(callID, status uint32) []byte {
	b := make([]byte, 32)
	b[0] = 5
	b[1] = 0
	b[2] = rpcPDUTypeFault
	b[3] = 0x03
	b[4] = 0x10
	binary.LittleEndian.PutUint16(b[8:10], 32)
	binary.LittleEndian.PutUint32(b[12:16], callID)
	binary.LittleEndian.PutUint32(b[16:20], 0)
	binary.LittleEndian.PutUint32(b[24:28], status)
	return b
}

func encodeBinarySID(sid string) ([]byte, uint8) {
	// Format: S-1-5-21-3623811015-3361044348-30300820
	s := strings.TrimSpace(sid)
	if !strings.HasPrefix(strings.ToUpper(s), "S-") {
		return nil, 0
	}
	parts := strings.Split(s[2:], "-")
	if len(parts) < 3 {
		return nil, 0
	}
	rev, err := strconv.ParseUint(parts[0], 10, 8)
	if err != nil {
		return nil, 0
	}
	identAuth, err := strconv.ParseUint(parts[1], 10, 48)
	if err != nil {
		return nil, 0
	}
	subCount := len(parts) - 2
	out := make([]byte, 8+subCount*4)
	out[0] = byte(rev)
	out[1] = byte(subCount)
	// 6-byte big-endian IdentifierAuthority
	out[2] = byte(identAuth >> 40)
	out[3] = byte(identAuth >> 32)
	out[4] = byte(identAuth >> 24)
	out[5] = byte(identAuth >> 16)
	out[6] = byte(identAuth >> 8)
	out[7] = byte(identAuth)
	for i := 0; i < subCount; i++ {
		v, err := strconv.ParseUint(parts[2+i], 10, 32)
		if err != nil {
			return nil, 0
		}
		binary.LittleEndian.PutUint32(out[8+i*4:12+i*4], uint32(v))
	}
	return out, uint8(subCount)
}

func ndrU32(v uint32) []byte {
	var b [4]byte
	binary.LittleEndian.PutUint32(b[:], v)
	return b[:]
}

type ndrWriter struct {
	buf   []byte
	refID uint32
}

func newNDRWriter() *ndrWriter {
	return &ndrWriter{refID: 0x00020000}
}

func (w *ndrWriter) nextRef() uint32 {
	r := w.refID
	w.refID += 4
	return r
}

func (w *ndrWriter) align4() {
	for len(w.buf)%4 != 0 {
		w.buf = append(w.buf, 0)
	}
}

func (w *ndrWriter) writeU16(v uint16) {
	w.buf = binary.LittleEndian.AppendUint16(w.buf, v)
}

func (w *ndrWriter) writeU32(v uint32) {
	w.align4()
	w.buf = binary.LittleEndian.AppendUint32(w.buf, v)
}

func (w *ndrWriter) writeRaw(p []byte) {
	w.buf = append(w.buf, p...)
}

func (w *ndrWriter) writeConformantString(s string) {
	u16 := utf16.Encode([]rune(s))
	cnt := uint32(len(u16) + 1)
	w.writeU32(cnt)
	w.writeU32(0)
	w.writeU32(cnt)
	for _, c := range u16 {
		w.writeU16(c)
	}
	w.writeU16(0)
	w.align4()
}

func (w *ndrWriter) writeRPCUnicodeStringHeader(s string, includeNull bool) {
	u16 := utf16.Encode([]rune(s))
	byteLen := uint16(len(u16) * 2)
	maxLen := byteLen
	if includeNull {
		byteLen += 2
		maxLen += 2
	}
	w.writeU16(byteLen)
	w.writeU16(maxLen)
	w.writeU32(w.nextRef())
}

func (w *ndrWriter) writeConformantVaryingUTF16(s string, includeNull bool) {
	u16 := utf16.Encode([]rune(s))
	cnt := uint32(len(u16))
	if includeNull {
		cnt++
	}
	w.writeU32(cnt)
	w.writeU32(0)
	w.writeU32(cnt)
	for _, c := range u16 {
		w.writeU16(c)
	}
	if includeNull {
		w.writeU16(0)
	}
	w.align4()
}

func (w *ndrWriter) writeRPCUnicodeString(s string, includeNull bool) {
	w.writeRPCUnicodeStringHeader(s, includeNull)
	w.writeConformantVaryingUTF16(s, includeNull)
}

func (w *ndrWriter) bytes() []byte { return w.buf }

type ndrReader struct {
	b   []byte
	off int
}

func newNDRReader(b []byte) *ndrReader { return &ndrReader{b: b} }

func (r *ndrReader) align4() {
	if rem := r.off % 4; rem != 0 {
		r.off += 4 - rem
	}
}

func (r *ndrReader) readU16() (uint16, bool) {
	if r.off+2 > len(r.b) {
		return 0, false
	}
	v := binary.LittleEndian.Uint16(r.b[r.off : r.off+2])
	r.off += 2
	return v, true
}

func (r *ndrReader) readU32() (uint32, bool) {
	r.align4()
	if r.off+4 > len(r.b) {
		return 0, false
	}
	v := binary.LittleEndian.Uint32(r.b[r.off : r.off+4])
	r.off += 4
	return v, true
}

func (r *ndrReader) readContextHandle() ([20]byte, bool) {
	var h [20]byte
	r.align4()
	if r.off+20 > len(r.b) {
		return h, false
	}
	copy(h[:], r.b[r.off:r.off+20])
	r.off += 20
	return h, true
}

func (r *ndrReader) readConformantString() (string, bool) {
	_, ok := r.readU32() // MaxCount
	if !ok {
		return "", false
	}
	_, ok = r.readU32() // Offset
	if !ok {
		return "", false
	}
	actual, ok := r.readU32()
	if !ok {
		return "", false
	}
	byteLen := int(actual) * 2
	if r.off+byteLen > len(r.b) {
		return "", false
	}
	s := decodeUTF16LEBytes(r.b[r.off : r.off+byteLen])
	r.off += byteLen
	r.align4()
	return s, true
}

func (r *ndrReader) readOptionalPtrString() string {
	ptr, ok := r.readU32()
	if !ok || ptr == 0 {
		return ""
	}
	s, _ := r.readConformantString()
	return s
}

func (r *ndrReader) readRPCUnicodeString() (string, bool) {
	r.align4()
	if _, ok := r.readU16(); !ok {
		return "", false
	}
	if _, ok := r.readU16(); !ok {
		return "", false
	}
	ptr, ok := r.readU32()
	if !ok {
		return "", false
	}
	if ptr == 0 {
		return "", true
	}
	return r.readConformantString()
}
