package windows_test

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/md5"
	"crypto/rc4"
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
	"unicode/utf16"

	"github.com/dustinnoe/simverse/internal/core"
	"github.com/dustinnoe/simverse/internal/scenarios"
	"github.com/dustinnoe/simverse/internal/store"
	"github.com/hirochachacha/go-smb2"
	"golang.org/x/crypto/md4"
)

func setupWindowsLab(t *testing.T) (context.Context, *core.Registry, *core.WireGuardServer) {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)

	st, err := store.Open(ctx, "sqlite://"+filepath.Join(t.TempDir(), "win-inv.db"))
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	t.Cleanup(func() { _ = st.Close() })

	ca, err := core.LoadOrCreateCA(t.TempDir(), "simverse")
	if err != nil {
		t.Fatalf("load CA: %v", err)
	}

	reg := core.NewRegistry("simverse")
	faults := core.NewFaultEngine()
	loader := scenarios.NewLoader(reg, st, faults)

	scenarioPath := filepath.Join("testdata", "windows-scan-lab.yaml")
	rawScenario, err := os.ReadFile(scenarioPath)
	if err != nil {
		t.Fatalf("read windows-scan-lab.yaml: %v", err)
	}
	if _, err := loader.SeedBytes(ctx, rawScenario); err != nil {
		t.Fatalf("seed windows-scan-lab.yaml: %v", err)
	}

	nr := core.NewNetRouter(core.NetRouterConfig{
		CIDR:           netip.MustParsePrefix("10.10.0.0/16"),
		EnableNetRoute: false,
	}, reg, faults, st, ca, nil)
	if err := nr.Start(ctx); err != nil {
		t.Fatalf("start netrouter: %v", err)
	}
	t.Cleanup(nr.Shutdown)

	wgSrv, err := core.NewWireGuardServer(core.WGConfig{
		Enabled:            true,
		ListenPort:         0,
		AllowEphemeralPort: true,
		DeviceCIDR:         netip.MustParsePrefix("10.10.0.0/16"),
		DataDir:            t.TempDir(),
	}, reg, nr, ca, nil)
	if err != nil {
		t.Fatalf("new wg server: %v", err)
	}
	if err := wgSrv.Start(ctx); err != nil {
		t.Fatalf("start wg server: %v", err)
	}
	t.Cleanup(wgSrv.Shutdown)

	return ctx, reg, wgSrv
}

func TestPhase1_SMB_DCERPC_Registry_Inventory(t *testing.T) {
	ctx, _, wgSrv := setupWindowsLab(t)
	tnet := wgSrv.Net()

	rawConn, err := tnet.DialContext(ctx, "tcp", "10.10.0.10:445")
	if err != nil {
		t.Fatalf("dial 10.10.0.10:445: %v", err)
	}
	defer rawConn.Close()

	d := &smb2.Dialer{
		Initiator: &smb2.NTLMInitiator{
			User:     "Administrator",
			Password: "Password123!",
			Domain:   "CORP",
		},
	}
	sess, err := d.Dial(rawConn)
	if err != nil {
		t.Fatalf("smb2 dial: %v", err)
	}
	defer sess.Logoff()

	ipc, err := sess.Mount("IPC$")
	if err != nil {
		t.Fatalf("mount IPC$: %v", err)
	}
	defer ipc.Umount()

	rpcCall := func(pipe *smb2.File, pdu []byte) []byte {
		t.Helper()
		if _, err := pipe.Write(pdu); err != nil {
			t.Fatalf("pipe write: %v", err)
		}
		buf := make([]byte, 32768)
		n, err := pipe.Read(buf)
		if err != nil {
			t.Fatalf("pipe read: %v", err)
		}
		return buf[:n]
	}

	// 1a. \pipe\svcctl opnum 14 (REnumServicesStatusW) & opnum 17 (RQueryServiceConfigW)
	t.Run("Svcctl_EnumServicesStatusW_And_QueryServiceConfigW", func(t *testing.T) {
		svcPipe, err := ipc.OpenFile("svcctl", os.O_RDWR, 0)
		if err != nil {
			t.Fatalf("open svcctl: %v", err)
		}
		defer svcPipe.Close()

		_ = rpcCall(svcPipe, makeTestRPCBind(1))
		scmResp := rpcCall(svcPipe, makeTestRPCRequest(2, 15, make([]byte, 12)))
		scmHandle := scmResp[24:44]

		// Step 1 of opnum 14: cbBufSize = 0 -> ERROR_MORE_DATA (234) + needed at stub offset 4
		var enumReq0 []byte
		enumReq0 = append(enumReq0, scmHandle...)
		enumReq0 = binary.LittleEndian.AppendUint32(enumReq0, 0x30) // SERVICE_WIN32
		enumReq0 = binary.LittleEndian.AppendUint32(enumReq0, 3)    // SERVICE_STATE_ALL
		enumReq0 = binary.LittleEndian.AppendUint32(enumReq0, 0)    // cbBufSize = 0
		enumReq0 = binary.LittleEndian.AppendUint32(enumReq0, 0)    // lpResumeIndex = NULL
		resp0 := rpcCall(svcPipe, makeTestRPCRequest(3, 14, enumReq0))
		stub0 := resp0[24:]
		if len(stub0) < 20 {
			t.Fatalf("short opnum 14 step1 response: %d", len(stub0))
		}
		if rc := binary.LittleEndian.Uint32(stub0[len(stub0)-4:]); rc != 234 {
			t.Fatalf("opnum 14 step1 rc = %d, want 234 (ERROR_MORE_DATA)", rc)
		}
		needed := binary.LittleEndian.Uint32(stub0[4:8])
		if needed < 100 {
			t.Fatalf("opnum 14 pcbBytesNeeded = %d, expected >= 100", needed)
		}

		// Step 2 of opnum 14: cbBufSize = needed -> verify MS-SCMR ENUM_SERVICE_STATUSW layout & 20-byte trailer
		var enumReq1 []byte
		enumReq1 = append(enumReq1, scmHandle...)
		enumReq1 = binary.LittleEndian.AppendUint32(enumReq1, 0x30)
		enumReq1 = binary.LittleEndian.AppendUint32(enumReq1, 3)
		enumReq1 = binary.LittleEndian.AppendUint32(enumReq1, needed)
		enumReq1 = binary.LittleEndian.AppendUint32(enumReq1, 0)
		resp1 := rpcCall(svcPipe, makeTestRPCRequest(4, 14, enumReq1))
		stub1 := resp1[24:]
		arrLen := binary.LittleEndian.Uint32(stub1[0:4])
		pos := 4 + arrLen + (arrLen % 4)
		if uint32(len(stub1)) != pos+20 {
			t.Fatalf("opnum 14 trailer mismatch: len(stub)=%d want pos+20=%d (arrLen=%d)", len(stub1), pos+20, arrLen)
		}
		numServices := binary.LittleEndian.Uint32(stub1[pos+4 : pos+8])
		rc1 := binary.LittleEndian.Uint32(stub1[pos+16 : pos+20])
		if rc1 != 0 || numServices < 4 {
			t.Fatalf("opnum 14 step2 rc=%d numServices=%d", rc1, numServices)
		}
		bufData := stub1[4 : 4+arrLen]
		foundWinmgmt := false
		foundSSH := false
		for i := uint32(0); i < numServices; i++ {
			off := i * 36
			nameOff := binary.LittleEndian.Uint32(bufData[off : off+4])
			name := readUTF16Z(bufData[nameOff:])
			if strings.EqualFold(name, "Winmgmt") {
				foundWinmgmt = true
			}
			if strings.EqualFold(name, "sshd") {
				foundSSH = true
			}
		}
		if !foundWinmgmt || !foundSSH {
			t.Fatalf("REnumServicesStatusW missing expected services (Winmgmt=%v, sshd=%v)", foundWinmgmt, foundSSH)
		}

		// Open Winmgmt and test opnum 17 (RQueryServiceConfigW) 2-step buffer sizing
		var openReq []byte
		openReq = append(openReq, scmHandle...)
		openReq = append(openReq, encodeTestConformantStr("Winmgmt")...)
		openReq = binary.LittleEndian.AppendUint32(openReq, 0xF01FF)
		openResp := rpcCall(svcPipe, makeTestRPCRequest(5, 16, openReq))
		svcHandle := openResp[24:44]

		// Step 1: cbBufSize = 0 -> ERROR_INSUFFICIENT_BUFFER (122) + pcbBytesNeeded at stub offset 36
		var qsc0 []byte
		qsc0 = append(qsc0, svcHandle...)
		qsc0 = binary.LittleEndian.AppendUint32(qsc0, 0)
		qscResp0 := rpcCall(svcPipe, makeTestRPCRequest(6, 17, qsc0))
		qscStub0 := qscResp0[24:]
		if len(qscStub0) < 44 {
			t.Fatalf("short opnum 17 step1 response: %d", len(qscStub0))
		}
		if rc := binary.LittleEndian.Uint32(qscStub0[40:44]); rc != 122 {
			t.Fatalf("opnum 17 step1 rc=%d, want 122 (ERROR_INSUFFICIENT_BUFFER)", rc)
		}
		qscNeeded := binary.LittleEndian.Uint32(qscStub0[36:40])
		if qscNeeded == 0 {
			t.Fatalf("opnum 17 step1 pcbBytesNeeded = 0")
		}

		// Step 2: cbBufSize = qscNeeded -> verify all 5 conformant strings starting at stub offset 36
		var qsc1 []byte
		qsc1 = append(qsc1, svcHandle...)
		qsc1 = binary.LittleEndian.AppendUint32(qsc1, qscNeeded)
		qscResp1 := rpcCall(svcPipe, makeTestRPCRequest(7, 17, qsc1))
		qscStub1 := qscResp1[24:]
		if rc := binary.LittleEndian.Uint32(qscStub1[len(qscStub1)-4:]); rc != 0 {
			t.Fatalf("opnum 17 step2 rc=%d", rc)
		}
		// All 5 pointer fields in QUERY_SERVICE_CONFIGW must be non-NULL
		for _, ptrOff := range []int{12, 16, 24, 28, 32} {
			if binary.LittleEndian.Uint32(qscStub1[ptrOff:ptrOff+4]) == 0 {
				t.Fatalf("opnum 17 pointer at offset %d is NULL", ptrOff)
			}
		}
		var strs []string
		cur := 36
		for i := 0; i < 5; i++ {
			s, next := readConformantUTF16(qscStub1, cur)
			strs = append(strs, s)
			cur = next
		}
		if !strings.Contains(strings.ToLower(strs[0]), "svchost.exe") || !strings.Contains(strs[4], "Windows Management Instrumentation") {
			t.Fatalf("unexpected RQueryServiceConfigW strings: %v", strs)
		}
	})

	// 1b. \pipe\lsarpc opnum 7 (LsarQueryInformationPolicy) real binary RPC_SID
	t.Run("Lsarpc_Binary_MachineSID", func(t *testing.T) {
		lsaPipe, err := ipc.OpenFile("lsarpc", os.O_RDWR, 0)
		if err != nil {
			t.Fatalf("open lsarpc: %v", err)
		}
		defer lsaPipe.Close()
		_ = rpcCall(lsaPipe, makeTestRPCBind(10))

		openResp := rpcCall(lsaPipe, makeTestRPCRequest(11, 44, make([]byte, 32)))
		polHandle := openResp[24:44]

		var qStub []byte
		qStub = append(qStub, polHandle...)
		qStub = binary.LittleEndian.AppendUint16(qStub, 5) // PolicyAccountDomainInformation
		qResp := rpcCall(lsaPipe, makeTestRPCRequest(12, 7, qStub))
		stub := qResp[24:]

		// Verify MS-LSAD PolicyAccountDomainInformation NDR offsets:
		// stub[8:10]=length, stub[12:16]=str_ref, stub[16:20]=sid_ref_id, stub[20..]=string, then SubAuthCount + SID
		if sidRef := binary.LittleEndian.Uint32(stub[16:20]); sidRef == 0 {
			t.Fatalf("lsarpc sid_ref_id is NULL")
		}
		domName, next := readConformantUTF16(stub, 20)
		if domName != "CORP" {
			t.Fatalf("lsarpc domain = %q, want CORP", domName)
		}
		subAuthCount := binary.LittleEndian.Uint32(stub[next : next+4])
		sidBytes := stub[next+4:]
		if subAuthCount != 4 || sidBytes[0] != 1 || sidBytes[1] != 4 || sidBytes[7] != 5 {
			t.Fatalf("unexpected binary RPC_SID: count=%d bytes=%x", subAuthCount, sidBytes[:min(24, len(sidBytes))])
		}
		sa0 := binary.LittleEndian.Uint32(sidBytes[8:12])
		if sa0 != 21 {
			t.Fatalf("expected NT authority sub-authority 21, got %d", sa0)
		}
	})

	// 1c. \pipe\winreg HKU & HKLM baseline keys
	t.Run("Winreg_HKU_And_HKLM_Baseline", func(t *testing.T) {
		regPipe, err := ipc.OpenFile("winreg", os.O_RDWR, 0)
		if err != nil {
			t.Fatalf("open winreg: %v", err)
		}
		defer regPipe.Close()
		_ = rpcCall(regPipe, makeTestRPCBind(20))

		// Opnum 4: OpenUsers (HKU)
		hkuResp := rpcCall(regPipe, makeTestRPCRequest(21, 4, make([]byte, 12)))
		hkuHandle := hkuResp[24:44]
		if rc := binary.LittleEndian.Uint32(hkuResp[44:48]); rc != 0 {
			t.Fatalf("OpenUsers failed: %d", rc)
		}

		openAndQuery := func(root []byte, subkey, valName string, callID uint32) []byte {
			var openStub []byte
			openStub = append(openStub, root...)
			openStub = append(openStub, encodeTestRPCUnicodeString(subkey)...)
			openStub = binary.LittleEndian.AppendUint32(openStub, 0)
			openStub = binary.LittleEndian.AppendUint32(openStub, 0x20019)
			oResp := rpcCall(regPipe, makeTestRPCRequest(callID, 15, openStub))
			if rc := binary.LittleEndian.Uint32(oResp[44:48]); rc != 0 {
				t.Fatalf("BaseRegOpenKey(%q) failed: %d", subkey, rc)
			}
			kh := oResp[24:44]
			var qvStub []byte
			qvStub = append(qvStub, kh...)
			qvStub = append(qvStub, encodeTestRPCUnicodeString(valName)...)
			qResp := rpcCall(regPipe, makeTestRPCRequest(callID+1, 17, qvStub))
			if rc := binary.LittleEndian.Uint32(qResp[len(qResp)-4:]); rc != 0 {
				t.Fatalf("BaseRegQueryValue(%q\\%q) failed: %d", subkey, valName, rc)
			}
			return qResp
		}

		// Verify HKU\S-1-5-20\Environment\TEMP (HKU readability check)
		tempResp := openAndQuery(hkuHandle, `S-1-5-20\Environment`, "TEMP", 22)
		if !bytes.Contains(tempResp, encodeTestUTF16LE(`NetworkService\AppData\Local\Temp`)) {
			t.Fatalf("HKU\\S-1-5-20\\Environment\\TEMP unexpected: %x", tempResp)
		}

		// Verify HKLM baseline keys: ProgramFilesDir, CentralProcessor\0, Uninstall InstallDate/DisplayIcon
		hklmResp := rpcCall(regPipe, makeTestRPCRequest(25, 2, make([]byte, 12)))
		hklmHandle := hklmResp[24:44]

		pfResp := openAndQuery(hklmHandle, `SOFTWARE\Microsoft\Windows\CurrentVersion`, "ProgramFilesDir", 26)
		if !bytes.Contains(pfResp, encodeTestUTF16LE(`C:\Program Files`)) {
			t.Fatalf("ProgramFilesDir missing C:\\Program Files")
		}
		cpuResp := openAndQuery(hklmHandle, `HARDWARE\DESCRIPTION\System\CentralProcessor\0`, "ProcessorNameString", 28)
		if !bytes.Contains(cpuResp, encodeTestUTF16LE("Intel")) {
			t.Fatalf("CentralProcessor\\0\\ProcessorNameString missing Intel")
		}
		chromeDate := openAndQuery(hklmHandle, `SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\Google Chrome`, "InstallDate", 30)
		if !bytes.Contains(chromeDate, encodeTestUTF16LE("20240115")) {
			t.Fatalf("Google Chrome InstallDate missing")
		}
		chromeIcon := openAndQuery(hklmHandle, `SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\Google Chrome`, "DisplayIcon", 32)
		if !bytes.Contains(chromeIcon, encodeTestUTF16LE("chrome.exe,0")) {
			t.Fatalf("Google Chrome DisplayIcon missing chrome.exe,0")
		}
	})

	// 1d. \pipe\srvsvc opnum 15 (NetrShareEnum Level 0 and Level 1)
	t.Run("Srvsvc_NetrShareEnum_Level0_And_Level1", func(t *testing.T) {
		srvPipe, err := ipc.OpenFile("srvsvc", os.O_RDWR, 0)
		if err != nil {
			t.Fatalf("open srvsvc: %v", err)
		}
		defer srvPipe.Close()
		_ = rpcCall(srvPipe, makeTestRPCBind(40))

		for _, lvl := range []uint32{0, 1} {
			var req []byte
			req = binary.LittleEndian.AppendUint32(req, 0)   // ServerName = NULL
			req = binary.LittleEndian.AppendUint32(req, lvl) // Level
			req = binary.LittleEndian.AppendUint32(req, lvl) // Union switch
			req = binary.LittleEndian.AppendUint32(req, 0)   // Container ptr = NULL
			req = binary.LittleEndian.AppendUint32(req, 0xFFFFFFFF)
			resp := rpcCall(srvPipe, makeTestRPCRequest(41+lvl, 15, req))
			stub := resp[24:]
			if gotLvl := binary.LittleEndian.Uint32(stub[0:4]); gotLvl != lvl {
				t.Fatalf("NetrShareEnum(level=%d) echoed level=%d", lvl, gotLvl)
			}
			if !bytes.Contains(stub, encodeTestUTF16LE("ADMIN$")) || !bytes.Contains(stub, encodeTestUTF16LE("Finance")) {
				t.Fatalf("NetrShareEnum(level=%d) missing expected shares", lvl)
			}
		}
	})

	// 1e. Baseline VFS files (prodspec.ini, dism.exe) + SMB2 directory pagination
	t.Run("VFS_Baseline_Files_And_Directory_Pagination", func(t *testing.T) {
		adminShare, err := sess.Mount("ADMIN$")
		if err != nil {
			t.Fatalf("mount ADMIN$: %v", err)
		}
		defer adminShare.Umount()

		prodspec, err := adminShare.ReadFile(`System32\prodspec.ini`)
		if err != nil || !strings.Contains(string(prodspec), "Windows 10 Pro") {
			t.Fatalf("prodspec.ini err=%v body=%q", err, string(prodspec))
		}
		dismExe, err := adminShare.ReadFile(`System32\dism.exe`)
		if err != nil || len(dismExe) < 64 || dismExe[0] != 'M' || dismExe[1] != 'Z' {
			t.Fatalf("dism.exe err=%v len=%d", err, len(dismExe))
		}

		// Verify ReadDir on System32 returns multiple files (ntoskrnl.exe, dism.exe, prodspec.ini, etc.)
		entries, err := adminShare.ReadDir("System32")
		if err != nil {
			t.Fatalf("ReadDir System32: %v", err)
		}
		names := make(map[string]bool)
		for _, e := range entries {
			names[strings.ToLower(e.Name())] = true
		}
		for _, want := range []string{"ntoskrnl.exe", "dism.exe", "prodspec.ini"} {
			if !names[want] {
				t.Fatalf("ReadDir(System32) missing %q; got %v", want, names)
			}
		}
	})
}

func TestPhase2_DCOM_WMI_EndToEnd_And_Commands(t *testing.T) {
	ctx, reg, wgSrv := setupWindowsLab(t)
	tnet := wgSrv.Net()

	// Verify registry advertises dcom_epmap:135 and dcom_wmi:49152 on ws01
	_, devSummaries := reg.Summaries()
	for _, ds := range devSummaries {
		if ds.ID == "ws01" {
			if ds.ActivePorts["dcom_epmap"] != 135 || ds.ActivePorts["dcom_wmi"] != 49152 {
				t.Fatalf("expected ws01 to advertise dcom_epmap:135 and dcom_wmi:49152, got %v", ds.ActivePorts)
			}
		}
	}

	// Step A: Connect to TCP :135 (ISystemActivator) with NTLMSSP PKT_PRIVACY (RC4 sealed!)
	epConn, err := tnet.DialContext(ctx, "tcp", "10.10.0.10:135")
	if err != nil {
		t.Fatalf("dial 10.10.0.10:135: %v", err)
	}
	defer epConn.Close()

	epClient := newTestDCOMClient(t, epConn, "Administrator", "Password123!", "CORP")
	epClient.bind(uuidISystemActivatorTest)

	// Call ISystemActivator::RemoteCreateInstance (opnum 4) for CLSID_WbemLevel1Login
	rciStub := buildTestRemoteCreateInstanceStub()
	rciResp := epClient.call(4, [16]byte{}, rciStub)
	if !bytes.Contains(rciResp, encodeTestUTF16LE("10.10.0.10[49152]")) {
		t.Fatalf("RemoteCreateInstance response missing StringBinding '10.10.0.10[49152]'")
	}
	// Extract IPIDRemUnknown (from OXID_INFO after StringBindings) and IWbemLevel1Login IPID (from OBJREF)
	meoIdx := bytes.Index(rciResp, []byte("MEOW"))
	if meoIdx < 0 || meoIdx+64 > len(rciResp) {
		t.Fatalf("RemoteCreateInstance response missing MEOW OBJREF")
	}
	// OBJREF: "MEOW"(4) + flags(4) + IID(16) + STDOBJREF(flags 4 + cPublicRefs 4 + oxid 8 + oid 8 + ipid 16)
	loginIPID := bytesTo16(rciResp[meoIdx+24+24 : meoIdx+24+40])

	// Step B: Connect to dynamic WMI endpoint TCP :49152 with NTLMSSP PKT_PRIVACY
	wmiConn, err := tnet.DialContext(ctx, "tcp", "10.10.0.10:49152")
	if err != nil {
		t.Fatalf("dial 10.10.0.10:49152: %v", err)
	}
	defer wmiConn.Close()

	wmiClient := newTestDCOMClient(t, wmiConn, "Administrator", "Password123!", "CORP")
	wmiClient.bind(uuidIRemUnknownTest)

	// RemQueryInterface (opnum 3) for IID_IWbemLevel1Login
	var rqiStub []byte
	rqiStub = append(rqiStub, makeTestORPCTHIS()...)
	rqiStub = append(rqiStub, loginIPID[:]...)
	rqiStub = binary.LittleEndian.AppendUint32(rqiStub, 1) // cRefs
	rqiStub = binary.LittleEndian.AppendUint16(rqiStub, 1) // cIids
	rqiStub = append(rqiStub, 0, 0)                        // align
	rqiStub = binary.LittleEndian.AppendUint32(rqiStub, 1) // conformant count
	rqiStub = append(rqiStub, uuidIWbemLevel1LoginTest[:]...)
	rqiResp := wmiClient.call(3, [16]byte{}, rqiStub)
	if len(rqiResp) < 48 {
		t.Fatalf("RemQueryInterface response too short: %d", len(rqiResp))
	}
	if hr := binary.LittleEndian.Uint32(rqiResp[len(rqiResp)-4:]); hr != 0 {
		t.Fatalf("RemQueryInterface HRESULT = 0x%x", hr)
	}

	// Step C: ALTER_CONTEXT to IWbemLevel1Login -> NTLMLogin("root\\CIMV2") (opnum 6)
	wmiClient.alterContext(uuidIWbemLevel1LoginTest)
	var loginStub []byte
	loginStub = append(loginStub, makeTestORPCTHIS()...)
	loginStub = binary.LittleEndian.AppendUint32(loginStub, 0x00020000) // wszNetworkResource ptr
	loginStub = append(loginStub, encodeTestConformantStr(`root\CIMV2`)...)
	loginStub = binary.LittleEndian.AppendUint32(loginStub, 0) // wszPreferredLocale = NULL
	loginStub = binary.LittleEndian.AppendUint32(loginStub, 0) // lFlags
	loginStub = binary.LittleEndian.AppendUint32(loginStub, 0) // pCtx = NULL
	loginResp := wmiClient.call(6, loginIPID, loginStub)
	svcIPID := extractMEOWIPID(t, loginResp)

	// Step D: ALTER_CONTEXT to IWbemServices -> ExecQuery + SmartEnum -> decode WBEMDATA!
	runWQL := func(query string) []byte {
		t.Helper()
		wmiClient.alterContext(uuidIWbemServicesTest)
		var qStub []byte
		qStub = append(qStub, makeTestORPCTHIS()...)
		qStub = append(qStub, encodeTestFlaggedWordBlob("WQL")...)
		qStub = append(qStub, encodeTestFlaggedWordBlob(query)...)
		qStub = binary.LittleEndian.AppendUint32(qStub, 0x30) // RETURN_IMMEDIATELY | FORWARD_ONLY
		qStub = binary.LittleEndian.AppendUint32(qStub, 0)    // pCtx = NULL
		eqResp := wmiClient.call(20, svcIPID, qStub)
		enumIPID := extractMEOWIPID(t, eqResp)

		// RemQueryInterface(enumIPID, IID_IWbemFetchSmartEnum) -> FetchSmartEnum -> GetSmartEnum
		wmiClient.alterContext(uuidIRemUnknownTest)
		var rqiFetch []byte
		rqiFetch = append(rqiFetch, makeTestORPCTHIS()...)
		rqiFetch = append(rqiFetch, enumIPID[:]...)
		rqiFetch = binary.LittleEndian.AppendUint32(rqiFetch, 1)
		rqiFetch = binary.LittleEndian.AppendUint16(rqiFetch, 1)
		rqiFetch = append(rqiFetch, 0, 0)
		rqiFetch = binary.LittleEndian.AppendUint32(rqiFetch, 1)
		rqiFetch = append(rqiFetch, uuidIWbemFetchSmartEnumTest[:]...)
		rqiFetchResp := wmiClient.call(3, [16]byte{}, rqiFetch)
		// Parse fetchIPID from REMQIRESULT: ORPCTHAT(8) + ptr(4) + count(4) + hResult(4) + pad(4) + STDOBJREF(flags 4 + refs 4 + oxid 8 + oid 8 + ipid 16)
		fetchIPID := bytesTo16(rqiFetchResp[8+4+4+8+24 : 8+4+4+8+40])

		wmiClient.alterContext(uuidIWbemFetchSmartEnumTest)
		gseResp := wmiClient.call(3, fetchIPID, makeTestORPCTHIS())
		smartIPID := extractMEOWIPID(t, gseResp)

		// IWbemWCOSmartEnum::Next (opnum 3)
		wmiClient.alterContext(uuidIWbemWCOSmartEnumTest)
		var nextStub []byte
		nextStub = append(nextStub, makeTestORPCTHIS()...)
		nextStub = append(nextStub, make([]byte, 16)...)          // proxyGUID
		nextStub = binary.LittleEndian.AppendUint32(nextStub, 5000) // lTimeout
		nextStub = binary.LittleEndian.AppendUint32(nextStub, 10)   // uCount
		nextResp := wmiClient.call(3, smartIPID, nextStub)
		if !bytes.Contains(nextResp, []byte("WBEMDATA")) {
			t.Fatalf("WQL %q Next response missing WBEMDATA signature", query)
		}
		return nextResp
	}

	osWbem := runWQL("SELECT Caption, Version, BuildNumber, OSArchitecture, CSName FROM Win32_OperatingSystem")
	for _, want := range []string{"Microsoft Windows 10 Pro", "10.0.19045", "19045", "WS01"} {
		if !bytes.Contains(osWbem, []byte(want)) {
			t.Fatalf("Win32_OperatingSystem WBEMDATA missing %q", want)
		}
	}

	diskWbem := runWQL("SELECT Name, FileSystem, DriveType FROM Win32_LogicalDisk")
	for _, want := range []string{"C:", "NTFS"} {
		if !bytes.Contains(diskWbem, []byte(want)) {
			t.Fatalf("Win32_LogicalDisk WBEMDATA missing %q", want)
		}
	}

	qfeWbem := runWQL("SELECT HotFixID, Description FROM Win32_QuickFixEngineering")
	if !bytes.Contains(qfeWbem, []byte("KB5031356")) {
		t.Fatalf("Win32_QuickFixEngineering WBEMDATA missing KB5031356")
	}

	prodWbem := runWQL("SELECT Name, Version, Vendor FROM Win32_Product")
	if !bytes.Contains(prodWbem, []byte("Google Chrome")) {
		t.Fatalf("Win32_Product WBEMDATA missing Google Chrome")
	}

	svcWbem := runWQL("SELECT Name, State, PathName FROM Win32_Service WHERE Name = 'Winmgmt'")
	if !bytes.Contains(svcWbem, []byte("Winmgmt")) || !bytes.Contains(svcWbem, []byte("Running")) {
		t.Fatalf("Win32_Service WHERE Winmgmt WBEMDATA missing Winmgmt/Running")
	}

	// Step E: End-to-end WMI remote command execution: GetObject("Win32_Process") + ExecMethod("Win32_Process", "Create", cmd)
	// then read output back from ADMIN$\Temp\scan_*.TXT over SMB2!
	wmiClient.alterContext(uuidIWbemServicesTest)
	var goStub []byte
	goStub = append(goStub, makeTestORPCTHIS()...)
	goStub = append(goStub, encodeTestFlaggedWordBlob("Win32_Process")...)
	goStub = binary.LittleEndian.AppendUint32(goStub, 0)
	goStub = binary.LittleEndian.AppendUint32(goStub, 0)
	goResp := wmiClient.call(6, svcIPID, goStub)
	if !bytes.Contains(goResp, []byte("Win32_Process")) || !bytes.Contains(goResp, []byte("CommandLine")) {
		t.Fatalf("GetObject(Win32_Process) missing class/method metadata")
	}

	execWMIProcess := func(cmdLine string) {
		t.Helper()
		wmiClient.alterContext(uuidIWbemServicesTest)
		var emStub []byte
		emStub = append(emStub, makeTestORPCTHIS()...)
		emStub = append(emStub, encodeTestFlaggedWordBlob("Win32_Process")...)
		emStub = append(emStub, encodeTestFlaggedWordBlob("Create")...)
		emStub = binary.LittleEndian.AppendUint32(emStub, 0) // lFlags
		emStub = binary.LittleEndian.AppendUint32(emStub, 0) // pCtx = NULL
		// pInParams: non-NULL MEOW OBJREF carrying MS-WMIO __PARAMETERS instance with CommandLine!
		inObjRef := buildTestExecMethodInParams(cmdLine)
		emStub = binary.LittleEndian.AppendUint32(emStub, 0x00020001)
		emStub = binary.LittleEndian.AppendUint32(emStub, uint32(len(inObjRef)))
		emStub = binary.LittleEndian.AppendUint32(emStub, uint32(len(inObjRef)))
		emStub = append(emStub, inObjRef...)
		for len(emStub)%4 != 0 {
			emStub = append(emStub, 0)
		}
		emResp := wmiClient.call(24, svcIPID, emStub)
		if !bytes.Contains(emResp, []byte("__PARAMETERS")) || !bytes.Contains(emResp, []byte("ProcessId")) {
			t.Fatalf("ExecMethod(Win32_Process.Create) response missing __PARAMETERS/ProcessId")
		}
		if hr := binary.LittleEndian.Uint32(emResp[len(emResp)-4:]); hr != 0 {
			t.Fatalf("ExecMethod HRESULT = 0x%x", hr)
		}
	}

	// Open SMB ADMIN$ share to retrieve redirected command output files
	smbRaw, err := tnet.DialContext(ctx, "tcp", "10.10.0.10:445")
	if err != nil {
		t.Fatalf("dial smb: %v", err)
	}
	defer smbRaw.Close()
	smbSess, err := (&smb2.Dialer{
		Initiator: &smb2.NTLMInitiator{User: "Administrator", Password: "Password123!", Domain: "CORP"},
	}).Dial(smbRaw)
	if err != nil {
		t.Fatalf("smb dial: %v", err)
	}
	defer smbSess.Logoff()
	adminShare, err := smbSess.Mount("ADMIN$")
	if err != nil {
		t.Fatalf("mount ADMIN$: %v", err)
	}
	defer adminShare.Umount()

	// E1: DISM package enumeration
	execWMIProcess(`C:\Windows\System32\cmd.exe /c "C:\Windows\System32\dism.exe /online /get-packages > C:\Windows\TEMP\scan_DISM0001.TMP 2>&1 & ren C:\Windows\TEMP\scan_DISM0001.TMP scan_DISM0001.TXT"`)
	dismOut, err := adminShare.ReadFile(`TEMP\scan_DISM0001.TXT`)
	if err != nil {
		t.Fatalf("read DISM output file: %v", err)
	}
	for _, want := range []string{"Deployment Image Servicing and Management tool", "Package_for_RollupFix", "Package_for_KB5031356", "State : Installed"} {
		if !strings.Contains(string(dismOut), want) {
			t.Fatalf("DISM output missing %q:\n%s", want, string(dismOut))
		}
	}

	// E2: Windows App Store enumeration (Format-List output)
	execWMIProcess(`C:\Windows\System32\cmd.exe /c C:\Windows\System32\WindowsPowershell\v1.0\powershell.exe "Get-AppxPackage -AllUsers | select name, version, installlocation, architecture, publisher | Format-List | out-string -width 4096" > C:\Windows\TEMP\scan_APPX0001.TMP & move C:\Windows\TEMP\scan_APPX0001.TMP C:\Windows\TEMP\scan_APPX0001.TXT`)
	appxOut, err := adminShare.ReadFile(`TEMP\scan_APPX0001.TXT`)
	if err != nil {
		t.Fatalf("read AppX output file: %v", err)
	}
	appxStr := string(appxOut)
	if !strings.HasPrefix(appxStr, "\r\n\r\n") {
		t.Fatalf("AppX Format-List output must start with 2 leading blank lines, got %q", appxStr[:min(40, len(appxStr))])
	}
	for _, want := range []string{"Microsoft.WindowsCalculator", "InstallLocation", "Architecture", "Publisher"} {
		if !strings.Contains(appxStr, want) {
			t.Fatalf("AppX output missing %q:\n%s", want, appxStr)
		}
	}

	// E3: PowerShell background job wrapper $PSVersionTable probe
	execWMIProcess(`C:\Windows\System32\cmd.exe /c C:\Windows\System32\WindowsPowershell\v1.0\powershell -NoProfile -Command "& {$j = sajb {$ErrorActionPreference = 'SilentlyContinue';$PSVersionTable.PSVersion.Major,$PSVersionTable.PSVersion.Minor,$PSVersionTable.PSVersion.Build};$r = wjb $j -Timeout 30; rcjb $j;}" > C:\Windows\TEMP\scan_PSVR0001.TMP 2>&1 & ren C:\Windows\TEMP\scan_PSVR0001.TMP scan_PSVR0001.TXT`)
	psVerOut, err := adminShare.ReadFile(`TEMP\scan_PSVR0001.TXT`)
	if err != nil {
		t.Fatalf("read PSVersionTable output: %v", err)
	}
	if strings.TrimSpace(string(psVerOut)) != "5\r\n1\r\n19045" {
		t.Fatalf("PSVersionTable output = %q, want 5\\r\\n1\\r\\n19045", string(psVerOut))
	}

	// E4: Regex-filtered PowerShell filesystem search via background job wrapper
	customSeek := `$fileInclude = 'log4j-core-2\.14\.1\.jar$|chrome\.exe$'; $pathExclude = 'C:\\Windows'; $pathInclude = ('C:\'); function CustomSeek( [System.IO.FileSystemInfo] $Item ) { if ( $Item.FullName -match $fileInclude ) { $Item } } CustomSeek( Get-Item $pathInclude -Force ) | % {$_.FullName} | Write-Host`
	execWMIProcess(`C:\Windows\System32\cmd.exe /c C:\Windows\System32\WindowsPowershell\v1.0\powershell -NoProfile -Command "& {$j = sajb {$ErrorActionPreference = 'SilentlyContinue';` + customSeek + `};$r = wjb $j -Timeout 60; rcjb $j;}" > C:\Windows\TEMP\scan_SEEK0001.TMP 2>&1 & ren C:\Windows\TEMP\scan_SEEK0001.TMP scan_SEEK0001.TXT`)
	seekOut, err := adminShare.ReadFile(`TEMP\scan_SEEK0001.TXT`)
	if err != nil {
		t.Fatalf("read CustomSeek output: %v", err)
	}
	seekStr := string(seekOut)
	if !strings.Contains(seekStr, `C:\opt\billing-app\lib\log4j-core-2.14.1.jar`) || !strings.Contains(seekStr, `C:\Program Files\Google\Chrome\Application\chrome.exe`) {
		t.Fatalf("CustomSeek output missing expected binaries:\n%s", seekStr)
	}

	// Step F: IRemUnknown::RemRelease (opnum 5)
	wmiClient.alterContext(uuidIRemUnknownTest)
	var relStub []byte
	relStub = append(relStub, makeTestORPCTHIS()...)
	relStub = binary.LittleEndian.AppendUint32(relStub, 0)
	relResp := wmiClient.call(5, [16]byte{}, relStub)
	if hr := binary.LittleEndian.Uint32(relResp[len(relResp)-4:]); hr != 0 {
		t.Fatalf("RemRelease HRESULT = 0x%x", hr)
	}

	// Step G: Dynamic Winmgmt stop via WMI/cmd -> TCP :135 and :49152 close immediately!
	execWMIProcess(`C:\Windows\System32\cmd.exe /c "sc stop Winmgmt"`)
	dialCtx, dCancel := context.WithTimeout(ctx, 2*time.Second)
	defer dCancel()
	if c, err := tnet.DialContext(dialCtx, "tcp", "10.10.0.10:135"); err == nil {
		_ = c.Close()
		t.Fatalf("expected 10.10.0.10:135 to close after stopping Winmgmt")
	}
	if c, err := tnet.DialContext(dialCtx, "tcp", "10.10.0.10:49152"); err == nil {
		_ = c.Close()
		t.Fatalf("expected 10.10.0.10:49152 to close after stopping Winmgmt")
	}
}

// --- Minimal DCOM ncacn_ip_tcp PKT_PRIVACY test client ---

var (
	uuidISystemActivatorTest  = parseTestUUID("000001a0-0000-0000-c000-000000000046")
	uuidIRemUnknownTest       = parseTestUUID("00000131-0000-0000-c000-000000000046")
	uuidIWbemLevel1LoginTest  = parseTestUUID("f309ad18-d86a-11d0-a075-00c04fb68820")
	uuidIWbemServicesTest     = parseTestUUID("9556dc99-828c-11cf-a37e-00aa003240c7")
	uuidIWbemFetchSmartEnumTest = parseTestUUID("1c1c45ee-4395-11d2-b60b-00104b703efd")
	uuidIWbemWCOSmartEnumTest = parseTestUUID("423ec01e-2e35-11d2-b604-00104b703efd")
	uuidNDRTest               = parseTestUUID("8a885d04-1ceb-11c9-9fe8-08002b104860")
	clsidWbemLevel1LoginTest  = parseTestUUID("8bc3f05e-d86b-11d0-a075-00c04fb68820")
)

type testDCOMClient struct {
	t        *testing.T
	conn     net.Conn
	user     string
	pass     string
	domain   string
	callID   uint32
	seqNum   uint32
	signC2S  []byte
	signS2C  []byte
	sealC2S  *rc4.Cipher
	sealS2C  *rc4.Cipher
}

func newTestDCOMClient(t *testing.T, conn net.Conn, user, pass, domain string) *testDCOMClient {
	return &testDCOMClient{t: t, conn: conn, user: user, pass: pass, domain: domain, callID: 1}
}

func (c *testDCOMClient) bind(iface [16]byte) {
	c.t.Helper()
	neg := buildTestNTLMType1()
	var body []byte
	body = binary.LittleEndian.AppendUint16(body, 5840) // max_xmit
	body = binary.LittleEndian.AppendUint16(body, 5840) // max_recv
	body = binary.LittleEndian.AppendUint32(body, 0)    // assoc_group
	body = append(body, 1, 0, 0, 0)                     // p_cont_elem count
	body = binary.LittleEndian.AppendUint16(body, 0)    // ctx_id
	body = append(body, 1, 0)                           // n_transfer_syn
	body = append(body, iface[:]...)
	body = binary.LittleEndian.AppendUint32(body, 0)
	body = append(body, uuidNDRTest[:]...)
	body = binary.LittleEndian.AppendUint32(body, 2)

	c.writePDU(0x0B, 0x03, c.callID, body, 10, 6, 1, neg)
	ack := c.readPDU()
	if ack.pduType != 0x0C || len(ack.authVal) < 32 {
		c.t.Fatalf("expected BIND_ACK with NTLM challenge, got type=%d authLen=%d", ack.pduType, len(ack.authVal))
	}
	challenge := ack.authVal[24:32]
	auth3, sessionKey := buildTestNTLMType3(c.user, c.pass, c.domain, challenge)
	c.initCrypto(sessionKey)

	// AUTH3 (type 16)
	c.writePDU(0x10, 0x03, c.callID, make([]byte, 4), 10, 6, 1, auth3)
	c.callID++
}

func (c *testDCOMClient) alterContext(iface [16]byte) {
	c.t.Helper()
	var body []byte
	body = binary.LittleEndian.AppendUint16(body, 5840)
	body = binary.LittleEndian.AppendUint16(body, 5840)
	body = binary.LittleEndian.AppendUint32(body, 0)
	body = append(body, 1, 0, 0, 0)
	body = binary.LittleEndian.AppendUint16(body, 0)
	body = append(body, 1, 0)
	body = append(body, iface[:]...)
	body = binary.LittleEndian.AppendUint32(body, 0)
	body = append(body, uuidNDRTest[:]...)
	body = binary.LittleEndian.AppendUint32(body, 2)

	c.writePDU(0x0E, 0x03, c.callID, body, 0, 0, 0, nil)
	resp := c.readPDU()
	if resp.pduType != 0x0F {
		c.t.Fatalf("expected ALTER_CONTEXT_RESP (15), got %d", resp.pduType)
	}
	c.callID++
}

func (c *testDCOMClient) call(opnum uint16, objUUID [16]byte, stub []byte) []byte {
	c.t.Helper()
	var flags byte = 0x03
	var body []byte
	body = binary.LittleEndian.AppendUint32(body, uint32(len(stub)))
	body = binary.LittleEndian.AppendUint16(body, 0)
	body = binary.LittleEndian.AppendUint16(body, opnum)
	hasObj := objUUID != [16]byte{}
	if hasObj {
		flags |= 0x80
		body = append(body, objUUID[:]...)
	}
	// PKT_PRIVACY: pad stub to 16-byte alignment, compute HMAC-MD5 over plaintext, RC4 encrypt stub + sig[0:8]
	plain := make([]byte, len(stub))
	copy(plain, stub)
	padLen := (16 - (len(plain) % 16)) % 16
	plain = append(plain, make([]byte, padLen)...)

	mac := hmac.New(md5.New, c.signC2S)
	var seqBuf [4]byte
	binary.LittleEndian.PutUint32(seqBuf[:], c.seqNum)
	mac.Write(seqBuf[:])
	mac.Write(plain)
	digest := mac.Sum(nil)

	sealed := make([]byte, len(plain))
	c.sealC2S.XORKeyStream(sealed, plain)
	sig := make([]byte, 16)
	binary.LittleEndian.PutUint32(sig[0:4], 1)
	c.sealC2S.XORKeyStream(sig[4:12], digest[:8])
	binary.LittleEndian.PutUint32(sig[12:16], c.seqNum)
	c.seqNum++

	body = append(body, sealed...)
	// Write PDU with auth_pad = padLen
	c.writePDURaw(0x00, flags, c.callID, body, 10, 6, byte(padLen), 1, sig)
	c.callID++

	// Read and reassemble possibly fragmented RESPONSE PDUs
	var out []byte
	for {
		resp := c.readPDU()
		if resp.pduType != 0x02 {
			c.t.Fatalf("expected RESPONSE (2), got type=%d", resp.pduType)
		}
		// Decrypt stub then decrypt verifier[4:12] in exact continuous RC4 stream order!
		stubEnc := resp.body[8:] // skip alloc_hint(4)+ctx_id(2)+cancel(1)+res(1)
		dec := make([]byte, len(stubEnc))
		c.sealS2C.XORKeyStream(dec, stubEnc)
		if len(resp.authVal) == 16 {
			var decSig [8]byte
			c.sealS2C.XORKeyStream(decSig[:], resp.authVal[4:12])
		}
		if int(resp.authPad) <= len(dec) {
			dec = dec[:len(dec)-int(resp.authPad)]
		}
		out = append(out, dec...)
		if resp.flags&0x02 != 0 {
			break
		}
	}
	return out
}

func (c *testDCOMClient) initCrypto(sessionKey []byte) {
	derive := func(magic string) []byte {
		h := md5.New()
		h.Write(sessionKey)
		h.Write([]byte(magic))
		h.Write([]byte{0})
		return h.Sum(nil)
	}
	c.signC2S = derive("session key to client-to-server signing key magic constant")
	c.signS2C = derive("session key to server-to-client signing key magic constant")
	c.sealC2S, _ = rc4.NewCipher(derive("session key to client-to-server sealing key magic constant"))
	c.sealS2C, _ = rc4.NewCipher(derive("session key to server-to-client sealing key magic constant"))
}

type testPDU struct {
	pduType byte
	flags   byte
	body    []byte
	authPad byte
	authVal []byte
}

func (c *testDCOMClient) writePDU(pduType, flags byte, callID uint32, body []byte, authType, authLevel byte, authCtx uint32, authVal []byte) {
	c.writePDURaw(pduType, flags, callID, body, authType, authLevel, 0, authCtx, authVal)
}

func (c *testDCOMClient) writePDURaw(pduType, flags byte, callID uint32, body []byte, authType, authLevel, authPad byte, authCtx uint32, authVal []byte) {
	c.t.Helper()
	var authTrailer []byte
	if len(authVal) > 0 {
		authTrailer = make([]byte, 8+len(authVal))
		authTrailer[0] = authType
		authTrailer[1] = authLevel
		authTrailer[2] = authPad
		binary.LittleEndian.PutUint32(authTrailer[4:8], authCtx)
		copy(authTrailer[8:], authVal)
	}
	fragLen := 16 + len(body) + len(authTrailer)
	hdr := make([]byte, 16)
	hdr[0] = 5
	hdr[2] = pduType
	hdr[3] = flags
	hdr[4] = 0x10
	binary.LittleEndian.PutUint16(hdr[8:10], uint16(fragLen))
	binary.LittleEndian.PutUint16(hdr[10:12], uint16(len(authVal)))
	binary.LittleEndian.PutUint32(hdr[12:16], callID)
	pkt := append(hdr, body...)
	pkt = append(pkt, authTrailer...)
	if _, err := c.conn.Write(pkt); err != nil {
		c.t.Fatalf("dcom write: %v", err)
	}
}

func (c *testDCOMClient) readPDU() testPDU {
	c.t.Helper()
	hdr := make([]byte, 16)
	if _, err := io.ReadFull(c.conn, hdr); err != nil {
		c.t.Fatalf("dcom read hdr: %v", err)
	}
	fragLen := int(binary.LittleEndian.Uint16(hdr[8:10]))
	authLen := int(binary.LittleEndian.Uint16(hdr[10:12]))
	rest := make([]byte, fragLen-16)
	if _, err := io.ReadFull(c.conn, rest); err != nil {
		c.t.Fatalf("dcom read body: %v", err)
	}
	p := testPDU{pduType: hdr[2], flags: hdr[3]}
	if authLen > 0 {
		bodyEnd := len(rest) - authLen - 8
		p.body = rest[:bodyEnd]
		p.authPad = rest[bodyEnd+2]
		p.authVal = rest[bodyEnd+8:]
	} else {
		p.body = rest
	}
	return p
}

func buildTestNTLMType1() []byte {
	b := make([]byte, 32)
	copy(b[0:8], "NTLMSSP\x00")
	binary.LittleEndian.PutUint32(b[8:12], 1)
	binary.LittleEndian.PutUint32(b[12:16], 0x60088215) // UNICODE|NTLM|SEAL|SIGN|KEYEXCH|EXTENDED_SESSIONSECURITY|128
	return b
}

func buildTestNTLMType3(user, pass, domain string, challenge []byte) ([]byte, []byte) {
	// NTLMv2 response with fixed client nonce & key exchange
	h := md4.New()
	h.Write(encodeTestUTF16LE(pass))
	ntHash := h.Sum(nil)

	hm := hmac.New(md5.New, ntHash)
	hm.Write(encodeTestUTF16LE(strings.ToUpper(user) + domain))
	ntlmv2Hash := hm.Sum(nil)

	// Minimal NTLMv2 client blob
	blob := make([]byte, 32)
	blob[0], blob[1] = 1, 1
	copy(blob[16:24], []byte{1, 2, 3, 4, 5, 6, 7, 8})
	hm2 := hmac.New(md5.New, ntlmv2Hash)
	hm2.Write(challenge)
	hm2.Write(blob)
	ntProofStr := hm2.Sum(nil)
	ntResp := append(ntProofStr, blob...)

	hm3 := hmac.New(md5.New, ntlmv2Hash)
	hm3.Write(ntProofStr)
	sessionBaseKey := hm3.Sum(nil)

	domB := encodeTestUTF16LE(domain)
	usrB := encodeTestUTF16LE(user)
	wksB := encodeTestUTF16LE("SCANNER")
	lmResp := make([]byte, 24)

	// No KEY_EXCH so exportedSessionKey == sessionBaseKey directly!
	flags := uint32(0x20088215) // UNICODE|NTLM|SEAL|SIGN|EXTENDED_SESSIONSECURITY|128 (without KEY_EXCH)

	hdrLen := 72
	off := hdrLen
	putSec := func(dst []byte, l, o int) {
		binary.LittleEndian.PutUint16(dst[0:2], uint16(l))
		binary.LittleEndian.PutUint16(dst[2:4], uint16(l))
		binary.LittleEndian.PutUint32(dst[4:8], uint32(o))
	}
	msg := make([]byte, hdrLen)
	copy(msg[0:8], "NTLMSSP\x00")
	binary.LittleEndian.PutUint32(msg[8:12], 3)
	putSec(msg[12:20], len(lmResp), off)
	off += len(lmResp)
	putSec(msg[20:28], len(ntResp), off)
	off += len(ntResp)
	putSec(msg[28:36], len(domB), off)
	off += len(domB)
	putSec(msg[36:44], len(usrB), off)
	off += len(usrB)
	putSec(msg[44:52], len(wksB), off)
	off += len(wksB)
	putSec(msg[52:60], 0, off)
	binary.LittleEndian.PutUint32(msg[60:64], flags)

	msg = append(msg, lmResp...)
	msg = append(msg, ntResp...)
	msg = append(msg, domB...)
	msg = append(msg, usrB...)
	msg = append(msg, wksB...)
	return msg, sessionBaseKey
}

func makeTestORPCTHIS() []byte {
	b := make([]byte, 32)
	binary.LittleEndian.PutUint16(b[0:2], 5)
	binary.LittleEndian.PutUint16(b[2:4], 7)
	return b
}

func buildTestRemoteCreateInstanceStub() []byte {
	var b []byte
	b = append(b, makeTestORPCTHIS()...)
	b = binary.LittleEndian.AppendUint32(b, 0) // pUnkOuter = NULL
	// pActProperties carrying CLSID_WbemLevel1Login
	b = append(b, clsidWbemLevel1LoginTest[:]...)
	b = append(b, uuidIWbemLevel1LoginTest[:]...)
	return b
}

func buildTestExecMethodInParams(cmdLine string) []byte {
	// Build a minimal MS-WMIO __PARAMETERS instance with CommandLine property inside an OBJREF_CUSTOM
	var inst []byte
	inst = append(inst, 0x78, 0x56, 0x34, 0x12) // signature 0x12345678 LE
	inst = binary.LittleEndian.AppendUint32(inst, 0)
	inst = append(inst, 0x02) // flags: instance
	// Minimal ClassPart + InstancePart carrying CommandLine as a heap string
	// Build a heap containing "__PARAMETERS\x00" and "CommandLine\x00" and cmdLine+"\x00"
	var heap []byte
	addStr := func(s string) uint32 {
		off := uint32(len(heap))
		heap = append(heap, 0x00) // ASCII flag
		heap = append(heap, []byte(s)...)
		heap = append(heap, 0x00)
		return off
	}
	clsNameOff := addStr("__PARAMETERS")
	propNameOff := addStr("CommandLine")
	cmdValOff := addStr(cmdLine)

	// ClassHeader (16 bytes): len(4) + reserved(1) + classNameRef(4) + ndTableLen(4) + derivationLen(4) ...
	// Actually put both UTF-16 and ASCII string directly using our helper:
	// Build valid ClassPart + InstancePart using exact MS-WMIO offsets:
	var classPart []byte
	classPart = binary.LittleEndian.AppendUint32(classPart, 0)          // length placeholder
	classPart = append(classPart, 0)                                   // reserved
	classPart = binary.LittleEndian.AppendUint32(classPart, clsNameOff)
	classPart = binary.LittleEndian.AppendUint32(classPart, 4) // ndTableLen = 4
	classPart = binary.LittleEndian.AppendUint32(classPart, 4) // derivationLen = 4
	classPart = binary.LittleEndian.AppendUint32(classPart, 4) // qualifiersLen = 4
	classPart = binary.LittleEndian.AppendUint32(classPart, 1) // propCount = 1
	// PropertyLookup (8 bytes): nameRef(4) + infoRef(4)
	propInfoOff := uint32(len(heap))
	// PropertyInfo (14 bytes): type(4)=8 (STRING) + declOrder(2)=0 + valOffset(4)=0 + origin(4)=0
	heap = binary.LittleEndian.AppendUint32(heap, 8) // CIM_STRING
	heap = binary.LittleEndian.AppendUint16(heap, 0)
	heap = binary.LittleEndian.AppendUint32(heap, 0) // valOffset = 0
	heap = binary.LittleEndian.AppendUint32(heap, 0)
	classPart = binary.LittleEndian.AppendUint32(classPart, propNameOff)
	classPart = binary.LittleEndian.AppendUint32(classPart, propInfoOff)
	classPart = append(classPart, 0, 0, 0, 0) // ndTable (4 bytes)
	classPart = binary.LittleEndian.AppendUint32(classPart, uint32(len(heap))|0x80000000)
	classPart = append(classPart, heap...)
	binary.LittleEndian.PutUint32(classPart[0:4], uint32(len(classPart)))

	// InstancePart
	var instHeap []byte
	valOff := uint32(len(instHeap))
	instHeap = append(instHeap, 0x00)
	instHeap = append(instHeap, []byte(cmdLine)...)
	instHeap = append(instHeap, 0x00)

	var instPart []byte
	instPart = binary.LittleEndian.AppendUint32(instPart, 0) // length placeholder
	instPart = append(instPart, 0)                           // flags
	instPart = binary.LittleEndian.AppendUint32(instPart, 0xFFFFFFFF)
	instPart = append(instPart, 0x00)                             // ndTable (1 byte for 1 prop, not null)
	instPart = binary.LittleEndian.AppendUint32(instPart, valOff) // value table: CommandLine ref
	instPart = binary.LittleEndian.AppendUint32(instPart, 4)      // InstanceQualifierSet (empty = 4 bytes)
	instPart = append(instPart, 0x01)                             // InstancePropQualifierSetFlag = 1 (none)
	instPart = binary.LittleEndian.AppendUint32(instPart, uint32(len(instHeap))|0x80000000)
	instPart = append(instPart, instHeap...)
	binary.LittleEndian.PutUint32(instPart[0:4], uint32(len(instPart)))

	inst = append(inst, classPart...)
	inst = append(inst, instPart...)
	binary.LittleEndian.PutUint32(inst[4:8], uint32(len(inst)-8))
	_ = cmdValOff

	// Wrap in minimal MEOW OBJREF_CUSTOM
	var objref []byte
	objref = append(objref, "MEOW"...)
	objref = binary.LittleEndian.AppendUint32(objref, 4) // OBJREF_CUSTOM
	objref = append(objref, make([]byte, 16)...)         // IID
	objref = append(objref, make([]byte, 16)...)         // CLSID
	objref = binary.LittleEndian.AppendUint32(objref, 0) // cbExtension
	objref = binary.LittleEndian.AppendUint32(objref, uint32(len(inst)+8))
	objref = binary.LittleEndian.AppendUint32(objref, 1)
	objref = binary.LittleEndian.AppendUint32(objref, uint32(len(inst)))
	objref = append(objref, inst...)
	return objref
}

func encodeTestFlaggedWordBlob(s string) []byte {
	u := utf16.Encode([]rune(s))
	var b []byte
	b = binary.LittleEndian.AppendUint32(b, 0x00020001)       // ptr
	b = binary.LittleEndian.AppendUint32(b, uint32(len(u)))   // conformant count
	b = binary.LittleEndian.AppendUint32(b, uint32(len(u)*2)) // cbSize
	b = binary.LittleEndian.AppendUint32(b, uint32(len(u)))   // cWords
	for _, c := range u {
		b = binary.LittleEndian.AppendUint16(b, c)
	}
	for len(b)%4 != 0 {
		b = append(b, 0)
	}
	return b
}

func extractMEOWIPID(t *testing.T, buf []byte) [16]byte {
	t.Helper()
	idx := bytes.Index(buf, []byte("MEOW"))
	if idx < 0 || idx+64 > len(buf) {
		t.Fatalf("response missing MEOW OBJREF (len=%d)", len(buf))
	}
	return bytesTo16(buf[idx+24+24 : idx+24+40])
}

func bytesTo16(b []byte) [16]byte {
	var out [16]byte
	copy(out[:], b)
	return out
}

func parseTestUUID(s string) [16]byte {
	var out [16]byte
	var d1 uint32
	var d2, d3 uint16
	var b [8]byte
	_, _ = fmt.Sscanf(s, "%08x-%04x-%04x-%02x%02x-%02x%02x%02x%02x%02x%02x",
		&d1, &d2, &d3, &b[0], &b[1], &b[2], &b[3], &b[4], &b[5], &b[6], &b[7])
	binary.LittleEndian.PutUint32(out[0:4], d1)
	binary.LittleEndian.PutUint16(out[4:6], d2)
	binary.LittleEndian.PutUint16(out[6:8], d3)
	copy(out[8:16], b[:])
	return out
}

func readUTF16Z(b []byte) string {
	var u []uint16
	for i := 0; i+1 < len(b); i += 2 {
		v := binary.LittleEndian.Uint16(b[i : i+2])
		if v == 0 {
			break
		}
		u = append(u, v)
	}
	return string(utf16.Decode(u))
}

func readConformantUTF16(b []byte, off int) (string, int) {
	if off+12 > len(b) {
		return "", len(b)
	}
	actual := int(binary.LittleEndian.Uint32(b[off+8 : off+12]))
	start := off + 12
	end := start + actual*2
	if end > len(b) {
		end = len(b)
	}
	s := readUTF16Z(b[start:end])
	for end%4 != 0 {
		end++
	}
	return s, end
}
