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
	regTree    map[string]*RegKeyNode      // per-pipe cached registry tree (invalidated on write)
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
	case "epmapper":
		return s.handleEpmapper(ctx, opnum, stub)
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
	case 15: // NetrShareEnum (supports Level 0, 1, 2, and 502 SHARE_INFO_502 with security descriptors)
		level := uint32(1)
		r := newNDRReader(stub)
		_ = r.readOptionalPtrString() // ServerName
		if lvl, ok := r.readU32(); ok && (lvl == 0 || lvl == 1 || lvl == 2 || lvl == 502) {
			level = lvl
		}
		s.twin.recordActivity(ctx, "dcerpc", "NetrShareEnum", "/pipe/srvsvc", s.remoteAddr, 200,
			fmt.Sprintf("level=%d user=%s", level, s.user))
		return buildNetrShareEnumStub(st, level), true

	case 16: // NetrShareGetInfo(ServerName, NetName, Level)
		r := newNDRReader(stub)
		_ = r.readOptionalPtrString() // ServerName
		netName, _ := r.readConformantString()
		netName = strings.TrimRight(netName, "\x00")
		level := uint32(1)
		if lvl, ok := r.readU32(); ok && (lvl == 0 || lvl == 1 || lvl == 2 || lvl == 502) {
			level = lvl
		}
		s.twin.recordActivity(ctx, "dcerpc", "NetrShareGetInfo", "/pipe/srvsvc", s.remoteAddr, 200,
			fmt.Sprintf("share=%s level=%d user=%s", netName, level, s.user))
		return buildNetrShareGetInfoStub(st, netName, level), true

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

type srvShareEntry struct {
	name       string
	typ        uint32
	comment    string
	path       string
	maxUses    uint32
	sd         []byte
	allowGuest bool
	readOnly   bool
}

func buildSrvShareEntries(st WindowsState) []srvShareEntry {
	adminSD := buildSelfRelativeSD("S-1-5-32-544", "S-1-5-18", []sdACE{
		{aceType: 0, mask: 0x001F01FF, sid: "S-1-5-32-544"}, // Administrators: FULL_CONTROL
		{aceType: 0, mask: 0x001F01FF, sid: "S-1-5-18"},     // SYSTEM: FULL_CONTROL
	})

	entries := []srvShareEntry{
		{name: "IPC$", typ: 0x80000003, comment: "Remote IPC", path: "", maxUses: 0xFFFFFFFF},
	}
	if st.SMB.AutoShareWks {
		entries = append(entries,
			srvShareEntry{name: "ADMIN$", typ: 0x80000000, comment: "Remote Admin", path: `C:\Windows`, maxUses: 0xFFFFFFFF, sd: adminSD},
		)
		seenDrives := make(map[string]bool)
		for _, v := range st.effectiveVolumes() {
			if v.DriveType != 0 && v.DriveType != 3 {
				continue
			}
			dl := strings.ToUpper(strings.TrimSuffix(strings.TrimSpace(v.DriveLetter), `\`))
			dl = strings.TrimSuffix(dl, ":")
			if dl == "" || seenDrives[dl] {
				continue
			}
			seenDrives[dl] = true
			entries = append(entries, srvShareEntry{
				name:    dl + "$",
				typ:     0x80000000,
				comment: "Default share",
				path:    dl + `:\`,
				maxUses: 0xFFFFFFFF,
				sd:      adminSD,
			})
		}
		if !seenDrives["C"] {
			entries = append(entries, srvShareEntry{
				name:    "C$",
				typ:     0x80000000,
				comment: "Default share",
				path:    `C:\`,
				maxUses: 0xFFFFFFFF,
				sd:      adminSD,
			})
		}
	}
	for _, sh := range st.SMB.Shares {
		aces := []sdACE{
			{aceType: 0, mask: 0x001F01FF, sid: "S-1-5-32-544"}, // Administrators: FULL_CONTROL
			{aceType: 0, mask: 0x001F01FF, sid: "S-1-5-18"},     // SYSTEM: FULL_CONTROL
		}
		userMask := uint32(0x001301BF) // CHANGE
		if sh.ReadOnly {
			userMask = 0x001200A9 // READ
		}
		if sh.AllowGuest {
			aces = append(aces, sdACE{aceType: 0, mask: userMask, sid: "S-1-1-0"}) // Everyone
		} else {
			aces = append(aces, sdACE{aceType: 0, mask: userMask, sid: "S-1-5-11"}) // Authenticated Users
		}
		shPath := sh.Path
		if disp, _ := NormalizeWinPath(shPath); disp != "" {
			shPath = disp
		}
		entries = append(entries, srvShareEntry{
			name:       sh.Name,
			typ:        0x00000000,
			comment:    sh.Comment,
			path:       shPath,
			maxUses:    0xFFFFFFFF,
			sd:         buildSelfRelativeSD("S-1-5-32-544", "S-1-5-18", aces),
			allowGuest: sh.AllowGuest,
			readOnly:   sh.ReadOnly,
		})
	}
	return entries
}

func buildNetrShareEnumStub(st WindowsState, level uint32) []byte {
	entries := buildSrvShareEntries(st)

	w := newNDRWriter()
	w.writeU32(level)       // InfoStruct.Level
	w.writeU32(level)       // Union switch
	w.writeU32(w.nextRef()) // ShareInfoContainer ptr
	n := uint32(len(entries))
	w.writeU32(n)           // EntriesRead
	w.writeU32(w.nextRef()) // Buffer ptr
	w.writeU32(n)           // Conformant array max count

	switch level {
	case 0:
		for range entries {
			w.writeU32(w.nextRef()) // shi0_netname ptr
		}
		for _, e := range entries {
			w.writeConformantString(e.name)
		}
	case 2:
		for _, e := range entries {
			w.writeU32(w.nextRef()) // shi2_netname ptr
			w.writeU32(e.typ)       // shi2_type
			w.writeU32(w.nextRef()) // shi2_remark ptr
			w.writeU32(0)           // shi2_permissions
			w.writeU32(e.maxUses)   // shi2_max_uses
			w.writeU32(0)           // shi2_current_uses
			if e.path != "" {
				w.writeU32(w.nextRef()) // shi2_path ptr
			} else {
				w.writeU32(0)
			}
			w.writeU32(0) // shi2_passwd = NULL
		}
		for _, e := range entries {
			w.writeConformantString(e.name)
			w.writeConformantString(e.comment)
			if e.path != "" {
				w.writeConformantString(e.path)
			}
		}
	case 502:
		for _, e := range entries {
			w.writeU32(w.nextRef()) // shi502_netname ptr
			w.writeU32(e.typ)       // shi502_type
			w.writeU32(w.nextRef()) // shi502_remark ptr
			w.writeU32(0)           // shi502_permissions
			w.writeU32(e.maxUses)   // shi502_max_uses
			w.writeU32(0)           // shi502_current_uses
			if e.path != "" {
				w.writeU32(w.nextRef()) // shi502_path ptr
			} else {
				w.writeU32(0)
			}
			w.writeU32(0)                 // shi502_passwd = NULL
			w.writeU32(uint32(len(e.sd))) // shi502_reserved (SD byte length)
			if len(e.sd) > 0 {
				w.writeU32(w.nextRef()) // shi502_security_descriptor ptr
			} else {
				w.writeU32(0)
			}
		}
		for _, e := range entries {
			w.writeConformantString(e.name)
			w.writeConformantString(e.comment)
			if e.path != "" {
				w.writeConformantString(e.path)
			}
			if len(e.sd) > 0 {
				w.writeU32(uint32(len(e.sd))) // conformant byte array MaxCount
				w.writeRaw(e.sd)
				w.align4()
			}
		}
	default: // Level 1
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

func buildNetrShareGetInfoStub(st WindowsState, netName string, level uint32) []byte {
	entries := buildSrvShareEntries(st)
	var found *srvShareEntry
	for i := range entries {
		if strings.EqualFold(entries[i].name, netName) {
			found = &entries[i]
			break
		}
	}
	if found == nil {
		w := newNDRWriter()
		w.writeU32(level)
		w.writeU32(0)    // NULL ptr
		w.writeU32(2310) // NERR_NetNameNotFound
		return w.bytes()
	}
	e := *found
	w := newNDRWriter()
	w.writeU32(level)       // Union switch
	w.writeU32(w.nextRef()) // InfoStruct ptr
	switch level {
	case 0:
		w.writeU32(w.nextRef())
		w.writeConformantString(e.name)
	case 2:
		w.writeU32(w.nextRef())
		w.writeU32(e.typ)
		w.writeU32(w.nextRef())
		w.writeU32(0)
		w.writeU32(e.maxUses)
		w.writeU32(0)
		if e.path != "" {
			w.writeU32(w.nextRef())
		} else {
			w.writeU32(0)
		}
		w.writeU32(0)
		w.writeConformantString(e.name)
		w.writeConformantString(e.comment)
		if e.path != "" {
			w.writeConformantString(e.path)
		}
	case 502:
		w.writeU32(w.nextRef())
		w.writeU32(e.typ)
		w.writeU32(w.nextRef())
		w.writeU32(0)
		w.writeU32(e.maxUses)
		w.writeU32(0)
		if e.path != "" {
			w.writeU32(w.nextRef())
		} else {
			w.writeU32(0)
		}
		w.writeU32(0)
		w.writeU32(uint32(len(e.sd)))
		if len(e.sd) > 0 {
			w.writeU32(w.nextRef())
		} else {
			w.writeU32(0)
		}
		w.writeConformantString(e.name)
		w.writeConformantString(e.comment)
		if e.path != "" {
			w.writeConformantString(e.path)
		}
		if len(e.sd) > 0 {
			w.writeU32(uint32(len(e.sd)))
			w.writeRaw(e.sd)
			w.align4()
		}
	default:
		w.writeU32(w.nextRef())
		w.writeU32(e.typ)
		w.writeU32(w.nextRef())
		w.writeConformantString(e.name)
		w.writeConformantString(e.comment)
	}
	w.writeU32(winErrSuccess)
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

func (s *rpcPipeSession) getRegTree(ctx context.Context) (map[string]*RegKeyNode, bool) {
	if s.regTree != nil {
		return s.regTree, true
	}
	s.twin.mu.Lock()
	st := s.twin.loadStateLocked(ctx)
	s.twin.mu.Unlock()
	if !st.ServiceRunning("RemoteRegistry") {
		return nil, false
	}
	s.regTree = st.BuildRegistryTree()
	return s.regTree, true
}

func (s *rpcPipeSession) handleWinreg(ctx context.Context, opnum uint16, stub []byte) ([]byte, bool) {
	tree, running := s.getRegTree(ctx)
	if !running {
		w := newNDRWriter()
		if opnum <= 4 || opnum == 6 || opnum == 15 {
			var zero [20]byte
			w.writeRaw(zero[:])
			if opnum == 6 {
				w.writeU32(0) // lpdwDisposition ptr = NULL
			}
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

	case 6: // BaseRegCreateKey(hKey, lpSubKey, lpClass, dwOptions, samDesired, lpSecurityAttributes, phkResult, lpdwDisposition)
		if !s.isAdmin {
			w := newNDRWriter()
			var zero [20]byte
			w.writeRaw(zero[:])
			w.writeU32(0)
			w.writeU32(winErrAccessDenied)
			return w.bytes(), true
		}
		r := newNDRReader(stub)
		parentH, ok := r.readContextHandle()
		if !ok {
			w := newNDRWriter()
			var zero [20]byte
			w.writeRaw(zero[:])
			w.writeU32(0)
			w.writeU32(winErrInvalidHandle)
			return w.bytes(), true
		}
		parentPath, exists := s.regHandles[parentH]
		if !exists {
			w := newNDRWriter()
			var zero [20]byte
			w.writeRaw(zero[:])
			w.writeU32(0)
			w.writeU32(winErrInvalidHandle)
			return w.bytes(), true
		}
		subKey, _ := r.readRPCUnicodeString()
		subKey = strings.Trim(strings.TrimRight(subKey, "\x00"), `\`)
		fullPath := parentPath
		if subKey != "" {
			fullPath = parentPath + `\` + subKey
		}
		disp, normKey := NormalizeRegPath(fullPath)
		disposition := uint32(2) // REG_OPENED_EXISTING_KEY
		if _, already := tree[normKey]; !already {
			disposition = 1 // REG_CREATED_NEW_KEY
			s.twin.mu.Lock()
			st := s.twin.loadStateLocked(ctx)
			if st.RegistryOverrides == nil {
				st.RegistryOverrides = make(map[string]map[string]RegValue)
			}
			if st.RegistryOverrides[normKey] == nil {
				st.RegistryOverrides[normKey] = make(map[string]RegValue)
			}
			_ = s.twin.saveStateLocked(ctx, st)
			s.twin.mu.Unlock()
			s.regTree = nil
		}
		childH := newContextHandle()
		s.regHandles[childH] = disp
		s.twin.recordActivity(ctx, "dcerpc", "BaseRegCreateKey", "/pipe/winreg", s.remoteAddr, 200, disp)
		w := newNDRWriter()
		w.writeRaw(childH[:])
		w.writeU32(w.nextRef()) // lpdwDisposition ptr
		w.writeU32(disposition)
		w.writeU32(winErrSuccess)
		return w.bytes(), true

	case 12: // BaseRegGetKeySecurity(hKey, SecurityInformation, pRpcSecurityDescriptorIn)
		r := newNDRReader(stub)
		h, ok := r.readContextHandle()
		if !ok {
			return winregGetSecurityErr(winErrInvalidHandle, 0), true
		}
		if _, exists := s.regHandles[h]; !exists {
			return winregGetSecurityErr(winErrInvalidHandle, 0), true
		}
		_, _ = r.readU32()         // SecurityInformation
		_, _ = r.readU32()         // lpSecurityDescriptor ptr
		cbIn, hasIn := r.readU32() // cbInSecurityDescriptor
		_, _ = r.readU32()         // cbOutSecurityDescriptor

		sd := buildSelfRelativeSD("S-1-5-18", "S-1-5-18", []sdACE{
			{aceType: 0, mask: 0x000F003F, sid: "S-1-5-18"},     // SYSTEM: KEY_ALL_ACCESS
			{aceType: 0, mask: 0x000F003F, sid: "S-1-5-32-544"}, // Administrators: KEY_ALL_ACCESS
			{aceType: 0, mask: 0x00020019, sid: "S-1-5-32-545"}, // Users: KEY_READ
		})
		if hasIn && cbIn < uint32(len(sd)) {
			return winregGetSecurityErr(winErrInsufficientBuffer, uint32(len(sd))), true
		}
		w := newNDRWriter()
		w.writeU32(w.nextRef())     // lpSecurityDescriptor ptr
		w.writeU32(uint32(len(sd))) // cbInSecurityDescriptor
		w.writeU32(uint32(len(sd))) // cbOutSecurityDescriptor
		w.writeU32(uint32(len(sd))) // MaxCount
		w.writeU32(0)               // Offset
		w.writeU32(uint32(len(sd))) // ActualCount
		w.writeRaw(sd)
		w.align4()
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
		disp, normKey := NormalizeRegPath(fullPath)
		if _, ok = tree[normKey]; !ok {
			s.twin.recordActivity(ctx, "dcerpc", "BaseRegOpenKey", "/pipe/winreg", s.remoteAddr, 404, fullPath)
			return winregHandleErr(winErrFileNotFound), true
		}
		childH := newContextHandle()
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

		rv, found := regTreeGetValue(tree, keyPath, valName)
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
		subkeys, ok := regTreeListSubkeys(tree, keyPath)
		if !ok || int(idx) >= len(subkeys) {
			return winregEnumKeyErr(winErrNoMoreItems), true
		}
		name := subkeys[idx]
		w := newNDRWriter()
		w.writeRPCUnicodeString(name, true)
		w.writeU32(0)           // lpClassOut ptr = NULL
		w.writeU32(w.nextRef()) // lpftLastWriteTime ptr != NULL (20-byte trailer expected by MS-RRP/Nessus)
		w.writeU32(0)           // dwLowDateTime
		w.writeU32(0)           // dwHighDateTime
		w.writeU32(winErrSuccess)
		return w.bytes(), true

	case 10: // BaseRegEnumValue(hKey, dwIndex, lpValueNameIn, lpType, lpData, lpcbData, lpcbLen)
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
		// Inspect optional lpData pointer in request: clients like Nessus pass lpData = NULL
		// when enumerating value names/types and expect lpData = NULL (4 bytes) in the response.
		_, _ = r.readRPCUnicodeString() // lpValueNameIn
		if lpTypePtr, ok := r.readU32(); ok && lpTypePtr != 0 {
			_, _ = r.readU32()
		}
		reqDataPtr, hasDataPtr := r.readU32()
		wantData := hasDataPtr && reqDataPtr != 0

		vals, ok := regTreeListValues(tree, keyPath)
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
		// lpData (omit payload when caller passed NULL)
		if wantData {
			w.writeU32(w.nextRef())
			w.writeU32(uint32(len(rawVal)))
			w.writeU32(0)
			w.writeU32(uint32(len(rawVal)))
			w.writeRaw(rawVal)
			w.align4()
		} else {
			w.writeU32(0)
		}
		// lpcbData
		w.writeU32(w.nextRef())
		w.writeU32(uint32(len(rawVal)))
		// lpcbLen
		w.writeU32(w.nextRef())
		if wantData {
			w.writeU32(uint32(len(rawVal)))
		} else {
			w.writeU32(0)
		}
		w.writeU32(winErrSuccess)
		return w.bytes(), true

	case 16: // BaseRegQueryInfoKey (exact 48-byte response with NULL lpClassOut)
		r := newNDRReader(stub)
		h, ok := r.readContextHandle()
		if !ok {
			return winregQueryInfoErr(winErrInvalidHandle), true
		}
		keyPath, exists := s.regHandles[h]
		if !exists {
			return winregQueryInfoErr(winErrInvalidHandle), true
		}
		subkeys, _ := regTreeListSubkeys(tree, keyPath)
		vals, _ := regTreeListValues(tree, keyPath)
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
		// lpClassOut: 8-byte NULL RPC_UNICODE_STRING (Length=0, MaximumLength=0, Buffer=NULL)
		w.writeU16(0)
		w.writeU16(0)
		w.writeU32(0)
		w.writeU32(uint32(len(subkeys))) // lpcSubKeys (offset 8)
		w.writeU32(maxSub)               // lpcbMaxSubKeyLen (offset 12)
		w.writeU32(0)                    // lpcbMaxClassLen (offset 16)
		w.writeU32(uint32(len(vals)))    // lpcValues (offset 20)
		w.writeU32(maxValName)           // lpcbMaxValueNameLen (offset 24)
		w.writeU32(maxValLen)            // lpcbMaxValueLen (offset 28)
		w.writeU32(0)                    // lpcbSecurityDescriptor (offset 32)
		w.writeU32(0)                    // lpftLastWriteTime low (offset 36)
		w.writeU32(0)                    // lpftLastWriteTime high (offset 40)
		w.writeU32(winErrSuccess)        // Return code (offset 44; total = 48 bytes)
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
	w.writeU32(0)           // lpClassOut NULL
	w.writeU32(w.nextRef()) // lpftLastWriteTime ptr
	w.writeU32(0)           // dwLowDateTime
	w.writeU32(0)           // dwHighDateTime
	w.writeU32(code)
	return w.bytes()
}

func winregEnumValErr(code uint32) []byte {
	w := newNDRWriter()
	w.writeRPCUnicodeString("", false)
	w.writeU32(w.nextRef()) // lpType ptr
	w.writeU32(0)           // lpType val
	w.writeU32(0)           // lpData NULL
	w.writeU32(w.nextRef()) // lpcbData ptr
	w.writeU32(0)           // lpcbData val
	w.writeU32(w.nextRef()) // lpcbLen ptr
	w.writeU32(0)           // lpcbLen val
	w.writeU32(code)
	return w.bytes()
}

func winregQueryInfoErr(code uint32) []byte {
	w := newNDRWriter()
	w.writeU16(0)
	w.writeU16(0)
	w.writeU32(0)
	for range 9 {
		w.writeU32(0)
	}
	w.writeU32(code)
	return w.bytes()
}

func winregGetSecurityErr(code, needed uint32) []byte {
	w := newNDRWriter()
	w.writeU32(0)      // lpSecurityDescriptor = NULL
	w.writeU32(needed) // cbInSecurityDescriptor
	w.writeU32(0)      // cbOutSecurityDescriptor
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

	case 4: // RQueryServiceObjectSecurity(hService, dwSecurityInformation, cbBufSize)
		r := newNDRReader(stub)
		h, ok := r.readContextHandle()
		if !ok || s.scmHandles[h] == nil {
			w := newNDRWriter()
			w.writeU32(0) // MaxCount
			w.writeU32(0) // pcbBytesNeeded
			w.writeU32(winErrInvalidHandle)
			return w.bytes(), true
		}
		_, _ = r.readU32()          // dwSecurityInformation
		cbBufSize, _ := r.readU32() // cbBufSize
		sd := buildSelfRelativeSD("S-1-5-18", "S-1-5-18", []sdACE{
			{aceType: 0, mask: 0x000F01FF, sid: "S-1-5-18"},     // SYSTEM: SERVICE_ALL_ACCESS
			{aceType: 0, mask: 0x000F01FF, sid: "S-1-5-32-544"}, // Administrators: SERVICE_ALL_ACCESS
			{aceType: 0, mask: 0x0002008D, sid: "S-1-5-32-545"}, // Users: read/query only
		})
		if cbBufSize < uint32(len(sd)) {
			w := newNDRWriter()
			w.writeU32(0)               // lpSecurityDescriptor MaxCount = 0
			w.writeU32(uint32(len(sd))) // pcbBytesNeeded
			w.writeU32(winErrInsufficientBuffer)
			return w.bytes(), true
		}
		w := newNDRWriter()
		w.writeU32(uint32(len(sd))) // lpSecurityDescriptor MaxCount
		w.writeRaw(sd)
		w.align4()
		w.writeU32(uint32(len(sd))) // pcbBytesNeeded
		w.writeU32(winErrSuccess)
		return w.bytes(), true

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
	s.twin.mu.Lock()
	st := s.twin.loadStateLocked(ctx)
	s.twin.mu.Unlock()

	switch opnum {
	case 0: // NetrWkstaGetInfo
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

	case 2, 10: // NetrWkstaUserEnum (MS-WKST opnum 2; some clients/scanners also probe opnum 10)
		level := uint32(1)
		r := newNDRReader(stub)
		_ = r.readOptionalPtrString()
		if lvl, ok := r.readU32(); ok && (lvl == 0 || lvl == 1) {
			level = lvl
		}
		activeUser := "Administrator"
		for _, u := range st.Users {
			if u.Enabled {
				activeUser = u.Username
				break
			}
		}
		w := newNDRWriter()
		w.writeU32(level)       // UserInfo.Level
		w.writeU32(level)       // Union switch
		w.writeU32(w.nextRef()) // Container ptr
		w.writeU32(1)           // EntriesRead
		w.writeU32(w.nextRef()) // Buffer ptr
		w.writeU32(1)           // MaxCount
		if level == 0 {
			w.writeU32(w.nextRef()) // wkui0_username ptr
			w.writeConformantString(activeUser)
		} else {
			w.writeU32(w.nextRef()) // wkui1_username ptr
			w.writeU32(w.nextRef()) // wkui1_logon_domain ptr
			w.writeU32(w.nextRef()) // wkui1_oth_domains ptr
			w.writeU32(w.nextRef()) // wkui1_logon_server ptr
			w.writeConformantString(activeUser)
			w.writeConformantString(st.Domain)
			w.writeConformantString("")
			w.writeConformantString(st.ComputerName)
		}
		w.writeU32(1)             // TotalEntries
		w.writeU32(0)             // ResumeHandle = NULL
		w.writeU32(winErrSuccess) // Return status
		return w.bytes(), true

	case 32: // NetrGetJoinInformation(ServerName, NameBuffer, BufferType) -> NetSetupDomainName(3) / NetSetupWorkgroupName(2)
		joinName := st.Workgroup
		joinType := uint32(2) // NetSetupWorkgroupName
		if st.Domain != "" && !strings.EqualFold(st.Domain, "WORKGROUP") {
			joinName = st.Domain
			joinType = 3 // NetSetupDomainName
		}
		if joinName == "" {
			joinName = "WORKGROUP"
		}
		w := newNDRWriter()
		w.writeU32(w.nextRef()) // NameBuffer ptr
		w.writeConformantString(joinName)
		w.writeU32(joinType)      // BufferType
		w.writeU32(winErrSuccess) // Return status
		return w.bytes(), true

	default:
		return nil, false
	}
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

	case 15, 57: // LsarLookupSids (15) / LsarLookupSids2 (57) (MS-LSAT §3.1.4.11)
		sids := parseLsarLookupSidsRequest(stub)
		return buildLsarLookupSidsStub(st, sids, opnum == 57), true

	default:
		return nil, false
	}
}

func parseLsarLookupSidsRequest(stub []byte) []string {
	r := newNDRReader(stub)
	if _, ok := r.readContextHandle(); !ok {
		return nil
	}
	entries, ok := r.readU32()
	if !ok || entries == 0 || entries > 256 {
		return nil
	}
	sidInfoPtr, ok := r.readU32()
	if !ok || sidInfoPtr == 0 {
		return nil
	}
	maxCount, ok := r.readU32()
	if !ok {
		return nil
	}
	if maxCount < entries {
		entries = maxCount
	}
	// Each LSAPR_SID_INFORMATION contains one unique PRPC_SID pointer.
	ptrs := make([]uint32, entries)
	for i := uint32(0); i < entries; i++ {
		ptrs[i], _ = r.readU32()
	}
	var out []string
	for _, p := range ptrs {
		if p == 0 {
			out = append(out, "")
			continue
		}
		subAuthCount, ok := r.readU32()
		if !ok || subAuthCount > 15 {
			out = append(out, "")
			continue
		}
		sidLen := 8 + int(subAuthCount)*4
		if r.off+sidLen > len(r.b) {
			out = append(out, "")
			continue
		}
		out = append(out, decodeBinarySID(r.b[r.off:r.off+sidLen]))
		r.off += sidLen
		r.align4()
	}
	return out
}

func resolveWindowsSID(st WindowsState, sid string) (use uint16, domain, name, domSID string) {
	switch strings.ToUpper(strings.TrimSpace(sid)) {
	case "S-1-1-0":
		return 5, "", "Everyone", "S-1-1"
	case "S-1-5-11":
		return 5, "NT AUTHORITY", "Authenticated Users", "S-1-5"
	case "S-1-5-18":
		return 5, "NT AUTHORITY", "SYSTEM", "S-1-5"
	case "S-1-5-19":
		return 5, "NT AUTHORITY", "LOCAL SERVICE", "S-1-5"
	case "S-1-5-20":
		return 5, "NT AUTHORITY", "NETWORK SERVICE", "S-1-5"
	case "S-1-5-32-544":
		return 4, "BUILTIN", "Administrators", "S-1-5-32"
	case "S-1-5-32-545":
		return 4, "BUILTIN", "Users", "S-1-5-32"
	case "S-1-5-32-546":
		return 4, "BUILTIN", "Guests", "S-1-5-32"
	case "S-1-5-32-555":
		return 4, "BUILTIN", "Remote Desktop Users", "S-1-5-32"
	case "S-1-5-32-580":
		return 4, "BUILTIN", "Remote Management Users", "S-1-5-32"
	}
	for _, u := range st.Users {
		uSID := fmt.Sprintf("%s-%d", st.MachineSID, u.RID)
		if strings.EqualFold(uSID, sid) {
			return 1, st.ComputerName, u.Username, st.MachineSID
		}
	}
	return 8, "", sid, "" // SidTypeUnknown
}

func buildLsarLookupSidsStub(st WindowsState, sids []string, isV2 bool) []byte {
	type domEntry struct {
		name string
		sid  string
	}
	type nameEntry struct {
		use      uint16
		name     string
		domIndex int32
	}

	var domains []domEntry
	domIdxByName := make(map[string]int32)
	var names []nameEntry
	mappedCount := uint32(0)

	for _, sid := range sids {
		use, dom, nm, dSID := resolveWindowsSID(st, sid)
		var domIdx int32 = -1
		if use != 8 {
			mappedCount++
			if dom != "" {
				key := strings.ToUpper(dom)
				if idx, ok := domIdxByName[key]; ok {
					domIdx = idx
				} else {
					domIdx = int32(len(domains))
					domIdxByName[key] = domIdx
					domains = append(domains, domEntry{name: dom, sid: dSID})
				}
			}
		}
		names = append(names, nameEntry{use: use, name: nm, domIndex: domIdx})
	}

	w := newNDRWriter()
	// 1. ReferencedDomains (unique ptr to LSAPR_REFERENCED_DOMAIN_LIST)
	w.writeU32(w.nextRef())
	w.writeU32(uint32(len(domains))) // Entries
	if len(domains) > 0 {
		w.writeU32(w.nextRef()) // Domains ptr
	} else {
		w.writeU32(0)
	}
	w.writeU32(uint32(len(domains))) // MaxEntries
	if len(domains) > 0 {
		w.writeU32(uint32(len(domains))) // Conformant array MaxCount
		domSIDs := make([][]byte, len(domains))
		domSubCounts := make([]uint8, len(domains))
		for i, d := range domains {
			domSIDs[i], domSubCounts[i] = encodeBinarySID(d.sid)
			w.writeRPCUnicodeStringHeader(d.name, false)
			if len(domSIDs[i]) > 0 {
				w.writeU32(w.nextRef()) // Sid ptr
			} else {
				w.writeU32(0)
			}
		}
		for i, d := range domains {
			w.writeConformantVaryingUTF16(d.name, false)
			if len(domSIDs[i]) > 0 {
				w.writeU32(uint32(domSubCounts[i])) // RPC_SID MaxCount
				w.writeRaw(domSIDs[i])
				w.align4()
			}
		}
	}

	// 2. TranslatedNames (inline LSAPR_TRANSLATED_NAMES / LSAPR_TRANSLATED_NAMES_EX)
	w.writeU32(uint32(len(names))) // Entries
	if len(names) > 0 {
		w.writeU32(w.nextRef())        // Names ptr
		w.writeU32(uint32(len(names))) // Conformant array MaxCount
		for _, n := range names {
			w.writeU16(n.use)
			w.writeU16(0) // alignment pad before RPC_UNICODE_STRING
			w.writeRPCUnicodeStringHeader(n.name, false)
			w.writeU32(uint32(n.domIndex))
			if isV2 {
				w.writeU32(0) // Flags (LSAPR_TRANSLATED_NAME_EX)
			}
		}
		for _, n := range names {
			w.writeConformantVaryingUTF16(n.name, false)
		}
	} else {
		w.writeU32(0)
	}

	// 3. MappedCount + ReturnStatus
	w.writeU32(mappedCount)
	status := winErrSuccess
	if len(names) > 0 && mappedCount == 0 {
		status = 0xC0000073 // STATUS_NONE_MAPPED
	} else if int(mappedCount) < len(names) {
		status = 0x00000107 // STATUS_SOME_NOT_MAPPED
	}
	w.writeU32(status)
	return w.bytes()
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

	case 5: // SamrLookupDomainInSamServer(ServerHandle, Name) -> (DomainId, status)
		sidBytes, subAuthCount := encodeBinarySID(st.MachineSID)
		if len(sidBytes) == 0 {
			sidBytes, subAuthCount = encodeBinarySID("S-1-5-21-3623811015-3361044348-30300820")
		}
		w := newNDRWriter()
		w.writeU32(w.nextRef())          // DomainId unique ptr (offset 0)
		w.writeU32(uint32(subAuthCount)) // RPC_SID conformant SubAuthorityCount (offset 4)
		w.writeRaw(sidBytes)             // Binary SID starting at offset 8
		w.align4()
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

	case 8, 46: // SamrQueryInformationDomain / SamrQueryInformationDomain2 (levels 1, 3, 12)
		r := newNDRReader(stub)
		_, _ = r.readContextHandle()
		level, _ := r.readU16()
		if level == 0 {
			level = 1
		}
		return buildSamrQueryInformationDomainStub(st, level), true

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

	case 17: // SamrLookupNamesInDomain(DomainHandle, Count, Names[]) -> (RelativeIds, Use, status)
		r := newNDRReader(stub)
		_, _ = r.readContextHandle()
		count, _ := r.readU32()
		if count > 64 {
			count = 64
		}
		maxCount, _ := r.readU32()
		_, _ = r.readU32() // offset
		actual, _ := r.readU32()
		if actual > maxCount {
			actual = maxCount
		}
		if actual == 0 {
			actual = count
		}
		hasPtr := make([]bool, actual)
		for i := uint32(0); i < actual; i++ {
			_, _ = r.readU16()
			_, _ = r.readU16()
			ptr, _ := r.readU32()
			hasPtr[i] = ptr != 0
		}
		reqNames := make([]string, actual)
		for i := uint32(0); i < actual; i++ {
			if hasPtr[i] {
				s, _ := r.readConformantString()
				reqNames[i] = strings.TrimRight(s, "\x00")
			}
		}
		rids := make([]uint32, actual)
		uses := make([]uint32, actual)
		foundAny := false
		for i, nm := range reqNames {
			if u, ok := st.FindUser(nm); ok {
				rids[i] = u.RID
				uses[i] = 1 // SidTypeUser
				foundAny = true
			} else if strings.EqualFold(nm, "Administrators") {
				rids[i] = 544
				uses[i] = 4 // SidTypeAlias
				foundAny = true
			} else if strings.EqualFold(nm, "Users") {
				rids[i] = 545
				uses[i] = 4
				foundAny = true
			} else if strings.EqualFold(nm, "Guests") {
				rids[i] = 546
				uses[i] = 4
				foundAny = true
			} else {
				uses[i] = 8 // SidTypeUnknown
			}
		}
		w := newNDRWriter()
		// RelativeIds (SAMPR_ULONG_ARRAY)
		w.writeU32(uint32(len(rids)))
		if len(rids) > 0 {
			w.writeU32(w.nextRef())
			w.writeU32(uint32(len(rids)))
			for _, id := range rids {
				w.writeU32(id)
			}
		} else {
			w.writeU32(0)
		}
		// Use (SAMPR_ULONG_ARRAY)
		w.writeU32(uint32(len(uses)))
		if len(uses) > 0 {
			w.writeU32(w.nextRef())
			w.writeU32(uint32(len(uses)))
			for _, u := range uses {
				w.writeU32(u)
			}
		} else {
			w.writeU32(0)
		}
		if len(rids) > 0 && !foundAny {
			w.writeU32(0xC0000073) // STATUS_NONE_MAPPED
		} else {
			w.writeU32(winErrSuccess)
		}
		return w.bytes(), true

	case 40: // SamrQueryDisplayInformation (0x28) — used by smb_samr_user_enum.nasl
		r := newNDRReader(stub)
		_, _ = r.readContextHandle()
		_, _ = r.readU32()        // DisplayInformationClass (1 = DomainDisplayUser)
		startIdx, _ := r.readU32()
		entryCount, _ := r.readU32()
		if entryCount == 0 {
			entryCount = 1
		}
		return buildSamrQueryDisplayInfoStub(st, startIdx, entryCount), true

	default:
		return nil, false
	}
}

// buildSamrQueryInformationDomainStub encodes SAMPR_DOMAIN_INFO_BUFFER for levels 1, 3, and 12
// matching MS-SAMR §3.1.5.5.1 and Nessus smb_password_policy.nasl (exact lengths: 36, 20, 32).
func buildSamrQueryInformationDomainStub(st WindowsState, level uint16) []byte {
	w := newNDRWriter()
	w.writeU32(w.nextRef()) // Buffer ptr (offset 0)
	w.writeU16(level)       // Union discriminant (offset 4)
	w.writeU16(0)           // Alignment pad (offset 6)

	neg100ns := func(seconds int64) uint64 {
		if seconds <= 0 {
			return 0
		}
		return uint64(-seconds * 10000000)
	}

	switch level {
	case 1: // DomainPasswordInformation (exact 36 bytes)
		minLen := uint16(st.PasswordPolicy.MinLength)
		if minLen == 0 {
			minLen = 8
		}
		histLen := uint16(st.PasswordPolicy.HistoryLength)
		var complexity uint32
		if st.PasswordPolicy.ComplexityRequired {
			complexity = 1 // DOMAIN_PASSWORD_COMPLEX
		}
		maxAge := uint64(0x8000000000000000) // never expires
		if st.PasswordPolicy.MaxAgeDays > 0 {
			maxAge = neg100ns(int64(st.PasswordPolicy.MaxAgeDays) * 86400)
		}
		minAge := neg100ns(int64(st.PasswordPolicy.MinAgeDays) * 86400)

		w.writeU16(minLen)
		w.writeU16(histLen)
		w.writeU32(complexity)
		w.writeU64(maxAge)
		w.writeU64(minAge)
		w.writeU32(winErrSuccess)

	case 3: // DomainLogoffInformation (exact 20 bytes)
		// 0x8000000000000000 => never force logoff (-1 in Nessus convert_time_to_sec)
		w.writeU64(0x8000000000000000)
		w.writeU32(winErrSuccess)

	case 12: // DomainLockoutInformation (exact 32 bytes)
		lockMin := st.PasswordPolicy.LockoutDurationMinutes
		if lockMin == 0 {
			lockMin = 30
		}
		obsMin := st.PasswordPolicy.LockoutObservationMinutes
		if obsMin == 0 {
			obsMin = 30
		}
		lockDur := neg100ns(int64(lockMin) * 60)
		obsWin := neg100ns(int64(obsMin) * 60)
		thresh := uint16(st.PasswordPolicy.LockoutThreshold)

		w.writeU64(lockDur)
		w.writeU64(obsWin)
		w.writeU16(thresh)
		w.writeU16(0)
		w.writeU32(winErrSuccess)

	default:
		w.writeU32(0xC0000003) // STATUS_INVALID_INFO_CLASS
	}
	return w.bytes()
}

// buildSamrQueryDisplayInfoStub encodes MS-SAMR §3.1.5.3.1 DomainDisplayUser (level 1).
func buildSamrQueryDisplayInfoStub(st WindowsState, startIdx, entryCount uint32) []byte {
	const statusMoreEntries uint32 = 0x00000105
	w := newNDRWriter()

	if int(startIdx) >= len(st.Users) {
		w.writeU32(0) // TotalAvailable
		w.writeU32(0) // TotalReturned
		w.writeU32(1) // Union switch (DomainDisplayUser)
		w.writeU32(0) // EntriesRead
		w.writeU32(0) // Buffer ptr = NULL
		w.writeU32(winErrSuccess)
		return w.bytes()
	}

	end := int(startIdx + entryCount)
	if end > len(st.Users) {
		end = len(st.Users)
	}
	slice := st.Users[startIdx:end]

	w.writeU32(uint32(len(st.Users))) // TotalAvailable (offset 0)
	w.writeU32(uint32(len(slice)))    // TotalReturned (offset 4)
	w.writeU32(1)                     // Union switch = 1 (offset 8)
	w.writeU32(uint32(len(slice)))    // EntriesRead (offset 12)
	w.writeU32(w.nextRef())           // Buffer ptr (offset 16)
	w.writeU32(uint32(len(slice)))    // Conformant array MaxCount (offset 20)

	for i, u := range slice {
		acctCtrl := uint32(0x00000210) // USER_NORMAL_ACCOUNT | USER_DONT_EXPIRE_PASSWORD
		if !u.Enabled {
			acctCtrl |= 0x00000001 // USER_ACCOUNT_DISABLED
		}
		w.writeU32(startIdx + uint32(i) + 1) // Index (offset 24 for single entry)
		w.writeU32(u.RID)                    // Rid (offset 28 for single entry)
		w.writeU32(acctCtrl)                 // AccountControl (offset 32)
		w.writeRPCUnicodeStringHeader(u.Username, false)
		if u.Comment != "" {
			w.writeRPCUnicodeStringHeader(u.Comment, false)
		} else {
			w.writeU16(0)
			w.writeU16(0)
			w.writeU32(0)
		}
		if u.FullName != "" {
			w.writeRPCUnicodeStringHeader(u.FullName, false)
		} else {
			w.writeU16(0)
			w.writeU16(0)
			w.writeU32(0)
		}
	}

	for _, u := range slice {
		w.writeConformantVaryingUTF16(u.Username, false)
		if u.Comment != "" {
			w.writeConformantVaryingUTF16(u.Comment, false)
		}
		if u.FullName != "" {
			w.writeConformantVaryingUTF16(u.FullName, false)
		}
	}

	status := winErrSuccess
	if end < len(st.Users) {
		status = statusMoreEntries
	}
	w.writeU32(status)
	return w.bytes()
}

// --- \pipe\epmapper & TCP :135 Endpoint Mapper (MS-RPCE / EPMAP) ---

func (s *rpcPipeSession) handleEpmapper(ctx context.Context, opnum uint16, stub []byte) ([]byte, bool) {
	if opnum != 2 { // ept_lookup
		return nil, false
	}
	s.twin.mu.Lock()
	st := s.twin.loadStateLocked(ctx)
	s.twin.mu.Unlock()

	s.twin.recordActivity(ctx, "dcerpc", "ept_lookup", "/pipe/epmapper", s.remoteAddr, 200, "user="+s.user)
	return buildEptLookupStub(s.twin.ip.String(), st, stub), true
}

type epmEndpoint struct {
	ifaceUUID  string
	majorVer   uint16
	minorVer   uint16
	annotation string
	tcpPort    uint16 // >0 for ncacn_ip_tcp
	namedPipe  string // non-empty for ncacn_np
}

func buildEPMEndpoints(st WindowsState) []epmEndpoint {
	eps := []epmEndpoint{
		{
			ifaceUUID:  "e1af8308-5d1f-11c9-91a4-08002b14a0fa",
			majorVer:   3,
			minorVer:   0,
			annotation: "RPC Endpoint Mapper",
			tcpPort:    135,
		},
		{
			ifaceUUID:  "000001a0-0000-0000-c000-000000000046",
			majorVer:   0,
			minorVer:   0,
			annotation: "ISystemActivator",
			tcpPort:    135,
		},
		{
			ifaceUUID:  "99fcfec4-5260-101b-bbcb-00aa0021347a",
			majorVer:   0,
			minorVer:   0,
			annotation: "IOXIDResolver",
			tcpPort:    135,
		},
	}
	if st.WMI.Enabled {
		eps = append(eps, epmEndpoint{
			ifaceUUID:  "f309ad18-d86a-11d0-a075-00c04fb68820",
			majorVer:   0,
			minorVer:   0,
			annotation: "Windows Management Instrumentation",
			tcpPort:    dcomDynamicWMIPort,
		})
	}
	eps = append(eps,
		epmEndpoint{
			ifaceUUID:  "367abb81-9844-35f1-ad32-98f038001003",
			majorVer:   2,
			minorVer:   0,
			annotation: "Service Control Manager",
			namedPipe:  `\PIPE\svcctl`,
		},
		epmEndpoint{
			ifaceUUID:  "4b324fc8-1670-01d3-1278-5a47bf6ee188",
			majorVer:   3,
			minorVer:   0,
			annotation: "Server Service",
			namedPipe:  `\PIPE\srvsvc`,
		},
		epmEndpoint{
			ifaceUUID:  "12345778-1234-abcd-ef00-0123456789ac",
			majorVer:   1,
			minorVer:   0,
			annotation: "Security Accounts Manager",
			namedPipe:  `\PIPE\samr`,
		},
		epmEndpoint{
			ifaceUUID:  "12345778-1234-abcd-ef00-0123456789ab",
			majorVer:   0,
			minorVer:   0,
			annotation: "Local Security Authority",
			namedPipe:  `\PIPE\lsarpc`,
		},
	)
	if st.ServiceRunning("RemoteRegistry") {
		eps = append(eps, epmEndpoint{
			ifaceUUID:  "338cd001-2244-31f1-aaaa-900038001003",
			majorVer:   1,
			minorVer:   0,
			annotation: "Remote Registry",
			namedPipe:  `\PIPE\winreg`,
		})
	}
	return eps
}

// buildEptLookupStub encodes an ept_lookup (opnum 2) response matching C706 / dcetest.nasl.
func buildEptLookupStub(ipStr string, st WindowsState, reqStub []byte) []byte {
	r := newNDRReader(reqStub)
	_, _ = r.readU32() // inquiry_type
	if objPtr, ok := r.readU32(); ok && objPtr != 0 {
		r.off += 16 // skip object UUID
	}
	if ifPtr, ok := r.readU32(); ok && ifPtr != 0 {
		r.off += 20 // skip interface UUID + version
	}
	_, _ = r.readU32() // vers_option
	reqHandle, _ := r.readContextHandle()
	maxEnts, ok := r.readU32()
	if !ok || maxEnts == 0 {
		maxEnts = 10
	}

	startIdx := 0
	if binary.LittleEndian.Uint32(reqHandle[0:4]) == 0x45504D31 {
		startIdx = int(binary.LittleEndian.Uint32(reqHandle[4:8]))
	}

	all := buildEPMEndpoints(st)
	var slice []epmEndpoint
	if startIdx < len(all) {
		end := startIdx + int(maxEnts)
		if end > len(all) {
			end = len(all)
		}
		slice = all[startIdx:end]
	}

	var nextHandle [20]byte
	if startIdx+len(slice) < len(all) {
		binary.LittleEndian.PutUint32(nextHandle[0:4], 0x45504D31)
		binary.LittleEndian.PutUint32(nextHandle[4:8], uint32(startIdx+len(slice)))
	}

	w := newNDRWriter()
	w.writeRaw(nextHandle[:])           // entry_handle (20 bytes)
	w.writeU32(uint32(len(slice)))      // num_entries
	if len(slice) > 0 {
		w.writeU32(uint32(len(slice))) // max_count
		w.writeU32(0)                  // offset
		w.writeU32(uint32(len(slice))) // actual_count

		towers := make([][]byte, len(slice))
		for i, ep := range slice {
			var zeroObj [16]byte
			w.writeRaw(zeroObj[:])      // object UUID
			w.writeU32(w.nextRef())     // tower ptr != 0
			ann := append([]byte(ep.annotation), 0)
			w.writeU32(0)               // annotation offset
			w.writeU32(uint32(len(ann))) // annotation length
			w.writeRaw(ann)
			w.align4()
			towers[i] = encodeEPMTower(ep, ipStr, st.ComputerName)
		}
		for _, tw := range towers {
			w.writeU32(uint32(len(tw))) // tower_length
			w.writeU32(uint32(len(tw))) // tower_octet_string MaxCount
			w.writeRaw(tw)
			w.align4()
		}
	}
	w.writeU32(winErrSuccess) // status = 0
	return w.bytes()
}

func encodeEPMTower(ep epmEndpoint, ipStr, computerName string) []byte {
	var b []byte
	appendFloor := func(lhs, rhs []byte) {
		b = binary.LittleEndian.AppendUint16(b, uint16(len(lhs)))
		b = append(b, lhs...)
		b = binary.LittleEndian.AppendUint16(b, uint16(len(rhs)))
		b = append(b, rhs...)
	}

	// 5 floors: interface UUID, NDR32 syntax, RPC protocol, transport, host/IP.
	b = binary.LittleEndian.AppendUint16(b, 5)

	// Floor 1: Interface UUID (protocol 0x0d)
	f1LHS := make([]byte, 19)
	f1LHS[0] = 0x0d
	copy(f1LHS[1:17], parseGUID(ep.ifaceUUID))
	binary.LittleEndian.PutUint16(f1LHS[17:19], ep.majorVer)
	f1RHS := make([]byte, 2)
	binary.LittleEndian.PutUint16(f1RHS, ep.minorVer)
	appendFloor(f1LHS, f1RHS)

	// Floor 2: NDR32 transfer syntax UUID (protocol 0x0d)
	ndr32 := [16]byte{0x04, 0x5d, 0x88, 0x8a, 0xeb, 0x1c, 0xc9, 0x11, 0x9f, 0xe8, 0x08, 0x00, 0x2b, 0x10, 0x48, 0x60}
	f2LHS := make([]byte, 19)
	f2LHS[0] = 0x0d
	copy(f2LHS[1:17], ndr32[:])
	binary.LittleEndian.PutUint16(f2LHS[17:19], 2)
	appendFloor(f2LHS, []byte{0, 0})

	// Floor 3: Connection-oriented RPC (protocol 0x0b)
	appendFloor([]byte{0x0b}, []byte{0, 0})

	if ep.tcpPort > 0 {
		// Floor 4: TCP port (protocol 0x07, big-endian port)
		appendFloor([]byte{0x07}, []byte{byte(ep.tcpPort >> 8), byte(ep.tcpPort)})
		// Floor 5: IPv4 address (protocol 0x09)
		ipOctets := [4]byte{127, 0, 0, 1}
		if parts := strings.Split(ipStr, "."); len(parts) == 4 {
			for i := 0; i < 4; i++ {
				if v, err := strconv.Atoi(parts[i]); err == nil && v >= 0 && v <= 255 {
					ipOctets[i] = byte(v)
				}
			}
		}
		appendFloor([]byte{0x09}, ipOctets[:])
	} else {
		// Floor 4: SMB named pipe (protocol 0x0f)
		appendFloor([]byte{0x0f}, append([]byte(ep.namedPipe), 0))
		// Floor 5: NetBIOS name (protocol 0x11)
		host := computerName
		if host == "" {
			host = "WORKSTATION"
		}
		appendFloor([]byte{0x11}, append([]byte(host), 0))
	}
	return b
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

func decodeBinarySID(b []byte) string {
	if len(b) < 8 {
		return ""
	}
	rev := b[0]
	subCount := int(b[1])
	if len(b) < 8+subCount*4 {
		return ""
	}
	var identAuth uint64
	for i := 2; i < 8; i++ {
		identAuth = (identAuth << 8) | uint64(b[i])
	}
	var sb strings.Builder
	fmt.Fprintf(&sb, "S-%d-%d", rev, identAuth)
	for i := 0; i < subCount; i++ {
		sub := binary.LittleEndian.Uint32(b[8+i*4 : 12+i*4])
		fmt.Fprintf(&sb, "-%d", sub)
	}
	return sb.String()
}

type sdACE struct {
	aceType uint8  // 0 = ACCESS_ALLOWED_ACE_TYPE, 1 = ACCESS_DENIED_ACE_TYPE
	flags   uint8
	mask    uint32
	sid     string
}

// buildSelfRelativeSD encodes a standard MS-DTYP §2.4.6 self-relative SECURITY_DESCRIPTOR
// (header + Owner SID + Group SID + DACL with ACCESS_ALLOWED/DENIED ACEs).
func buildSelfRelativeSD(ownerSID, groupSID string, aces []sdACE) []byte {
	ownerBytes, _ := encodeBinarySID(ownerSID)
	groupBytes, _ := encodeBinarySID(groupSID)

	// Encode DACL (ACL header 8 bytes + ACEs)
	var daclBody []byte
	aceCount := uint16(0)
	for _, a := range aces {
		sBytes, _ := encodeBinarySID(a.sid)
		if len(sBytes) == 0 {
			continue
		}
		aceSize := uint16(8 + len(sBytes))
		aceBuf := make([]byte, aceSize)
		aceBuf[0] = a.aceType
		aceBuf[1] = a.flags
		binary.LittleEndian.PutUint16(aceBuf[2:4], aceSize)
		binary.LittleEndian.PutUint32(aceBuf[4:8], a.mask)
		copy(aceBuf[8:], sBytes)
		daclBody = append(daclBody, aceBuf...)
		aceCount++
	}
	daclSize := uint16(8 + len(daclBody))
	dacl := make([]byte, daclSize)
	dacl[0] = 2 // ACL_REVISION
	dacl[1] = 0
	binary.LittleEndian.PutUint16(dacl[2:4], daclSize)
	binary.LittleEndian.PutUint16(dacl[4:6], aceCount)
	binary.LittleEndian.PutUint16(dacl[6:8], 0)
	copy(dacl[8:], daclBody)

	const hdrSize = 20
	offDacl := uint32(hdrSize)
	offOwner := offDacl + uint32(len(dacl))
	offGroup := offOwner + uint32(len(ownerBytes))

	sd := make([]byte, offGroup+uint32(len(groupBytes)))
	sd[0] = 1                                         // Revision
	sd[1] = 0                                         // Sbz1
	binary.LittleEndian.PutUint16(sd[2:4], 0x8004)    // SE_SELF_RELATIVE | SE_DACL_PRESENT
	binary.LittleEndian.PutUint32(sd[4:8], offOwner)  // OffsetOwner
	binary.LittleEndian.PutUint32(sd[8:12], offGroup) // OffsetGroup
	binary.LittleEndian.PutUint32(sd[12:16], 0)       // OffsetSacl
	binary.LittleEndian.PutUint32(sd[16:20], offDacl) // OffsetDacl
	copy(sd[offDacl:], dacl)
	copy(sd[offOwner:], ownerBytes)
	copy(sd[offGroup:], groupBytes)
	return sd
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

func (w *ndrWriter) writeU64(v uint64) {
	w.align4()
	w.buf = binary.LittleEndian.AppendUint64(w.buf, v)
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
