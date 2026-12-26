package windows_test

import (
	"archive/zip"
	"bytes"
	"context"
	"debug/pe"
	"encoding/base64"
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"net/http"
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
	"github.com/dustinnoe/simverse/internal/twins/devices/windows"
	"github.com/hirochachacha/go-smb2"
	"golang.org/x/crypto/ssh"
)

func TestSyntheticPEAndJARArtifacts(t *testing.T) {
	peBytes := windows.GeneratePEStub(windows.PEVersionInfo{
		FileVersion:      "118.0.5993.70",
		ProductVersion:   "118.0.5993.70",
		CompanyName:      "Google LLC",
		FileDescription:  "Google Chrome",
		OriginalFilename: "chrome.exe",
		ProductName:      "Google Chrome",
	})

	// Must parse cleanly with Go's stdlib debug/pe!
	f, err := pe.NewFile(bytes.NewReader(peBytes))
	if err != nil {
		t.Fatalf("debug/pe failed to parse synthetic PE stub: %v", err)
	}
	defer f.Close()

	rsrc := f.Section(".rsrc")
	if rsrc == nil {
		t.Fatalf("expected .rsrc section in synthetic PE")
	}
	rawRsrc, err := rsrc.Data()
	if err != nil {
		t.Fatalf("read .rsrc data: %v", err)
	}

	// Verify VS_FIXEDFILEINFO signature 0xFEEF04BD and FileVersion MS/LS (118.0.5993.70)
	sig := []byte{0xBD, 0x04, 0xEF, 0xFE}
	idx := bytes.Index(rawRsrc, sig)
	if idx < 0 {
		t.Fatalf("VS_FIXEDFILEINFO signature 0xFEEF04BD not found in .rsrc")
	}
	ms := binary.LittleEndian.Uint32(rawRsrc[idx+8 : idx+12])
	ls := binary.LittleEndian.Uint32(rawRsrc[idx+12 : idx+16])
	gotVer := fmt.Sprintf("%d.%d.%d.%d", ms>>16, ms&0xFFFF, ls>>16, ls&0xFFFF)
	if gotVer != "118.0.5993.70" {
		t.Fatalf("VS_FIXEDFILEINFO FileVersion = %q, want 118.0.5993.70", gotVer)
	}

	// Verify JAR generator includes Manifest, pom.properties, and JndiLookup.class
	jarBytes := windows.GenerateJARStub(windows.JARArtifact{
		Title:             "Apache Log4j Core",
		Version:           "2.14.1",
		GroupID:           "org.apache.logging.log4j",
		ArtifactID:        "log4j-core",
		IncludeJndiLookup: true,
	})
	zr, err := zip.NewReader(bytes.NewReader(jarBytes), int64(len(jarBytes)))
	if err != nil {
		t.Fatalf("archive/zip failed to open synthetic JAR: %v", err)
	}
	found := map[string]bool{}
	for _, zf := range zr.File {
		found[zf.Name] = true
	}
	for _, want := range []string{
		"META-INF/MANIFEST.MF",
		"META-INF/maven/org.apache.logging.log4j/log4j-core/pom.properties",
		"org/apache/logging/log4j/core/lookup/JndiLookup.class",
	} {
		if !found[want] {
			t.Fatalf("synthetic JAR missing entry %q; got %v", want, found)
		}
	}
}

func TestWindowsDedicatedIP_SSH_SMB_DCERPC_WinRM(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	st, err := store.Open(ctx, "sqlite://"+filepath.Join(t.TempDir(), "win.db"))
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	defer st.Close()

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

	// Start NetRouter with EnableNetRoute=false (simulating non-Linux host) and verify
	// Windows machines NEVER get alternate localhost fallback ports!
	nr := core.NewNetRouter(core.NetRouterConfig{
		CIDR:           netip.MustParsePrefix("10.10.0.0/16"),
		EnableNetRoute: false,
	}, reg, faults, st, ca, nil)
	if err := nr.Start(ctx); err != nil {
		t.Fatalf("start netrouter: %v", err)
	}
	defer nr.Shutdown()

	_, devSummaries := reg.Summaries()
	for _, ds := range devSummaries {
		if ds.Vendor == "windows" {
			if !ds.DedicatedIP {
				t.Fatalf("expected windows device %s to have DedicatedIP=true", ds.ID)
			}
			if len(ds.FallbackPorts) > 0 {
				t.Fatalf("windows device %s must not allocate alternate localhost fallback ports, got %v", ds.ID, ds.FallbackPorts)
			}
			if ds.ID == "ws01" && ds.ActivePorts["ssh"] != 22 {
				t.Fatalf("expected ws01 to advertise ssh:22, got %v", ds.ActivePorts)
			}
			if ds.ID == "ws02" && ds.ActivePorts["ssh"] != 0 {
				t.Fatalf("expected ws02 (SSH not installed) to NOT advertise ssh, got %v", ds.ActivePorts)
			}
		}
	}

	// Start Tier 2 Embedded WireGuard + gVisor Netstack on ephemeral UDP port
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
	defer wgSrv.Shutdown()

	tnet := wgSrv.Net()

	// --- 1. Verify ws02 (10.10.0.11) has NO SSH listener (TCP RST / error) while SMB :445 IS open ---
	t.Run("SSH_NotInstalled_Refused_On_DedicatedIP", func(t *testing.T) {
		dialCtx, dCancel := context.WithTimeout(ctx, 2*time.Second)
		defer dCancel()
		c, err := tnet.DialContext(dialCtx, "tcp", "10.10.0.11:22")
		if err == nil {
			_ = c.Close()
			t.Fatalf("expected TCP connection to 10.10.0.11:22 (SSH uninstalled) to fail, but it succeeded")
		}
		smbC, err := tnet.DialContext(dialCtx, "tcp", "10.10.0.11:445")
		if err != nil {
			t.Fatalf("expected TCP connection to 10.10.0.11:445 to succeed, got %v", err)
		}
		_ = smbC.Close()
	})

	// --- 2. Connect to ws01 (10.10.0.10:22) over real SSH client ---
	t.Run("Windows_OpenSSH_Commands_And_Dynamic_Stop", func(t *testing.T) {
		rawConn, err := tnet.DialContext(ctx, "tcp", "10.10.0.10:22")
		if err != nil {
			t.Fatalf("dial 10.10.0.10:22: %v", err)
		}
		sshCfg := &ssh.ClientConfig{
			User:            "Administrator",
			Auth:            []ssh.AuthMethod{ssh.Password("Password123!")},
			HostKeyCallback: ssh.InsecureIgnoreHostKey(),
			Timeout:         5 * time.Second,
		}
		cConn, chans, reqs, err := ssh.NewClientConn(rawConn, "10.10.0.10:22", sshCfg)
		if err != nil {
			t.Fatalf("ssh handshake to ws01: %v", err)
		}
		client := ssh.NewClient(cConn, chans, reqs)
		defer client.Close()

		if got := string(client.ServerVersion()); got != "SSH-2.0-OpenSSH_for_Windows_8.1" {
			t.Fatalf("unexpected SSH banner: %q", got)
		}

		out := mustSSHExec(t, client, `systeminfo`)
		if !strings.Contains(out, "Windows 10 Pro") || !strings.Contains(out, "KB5031356") {
			t.Fatalf("unexpected systeminfo output:\n%s", out)
		}

		jarOut := mustSSHExec(t, client, `dir C:\*.jar /s /b`)
		if !strings.Contains(jarOut, `C:\opt\billing-app\lib\log4j-core-2.14.1.jar`) {
			t.Fatalf("expected log4j JAR in dir /s /b output, got:\n%s", jarOut)
		}

		psOut := mustSSHExec(t, client, `powershell -NoProfile -Command "Get-ChildItem -Path C:\ -Recurse -Include *.jar | Select-String JndiLookup.class"`)
		if !strings.Contains(psOut, "JndiLookup.class") {
			t.Fatalf("expected PowerShell Log4j search to match JndiLookup.class, got:\n%s", psOut)
		}

		capOut := mustSSHExec(t, client, `Get-WindowsCapability -Online -Name OpenSSH.Server*`)
		if !strings.Contains(capOut, "Installed") {
			t.Fatalf("expected OpenSSH.Server capability Installed, got:\n%s", capOut)
		}

		// Interactive PTY shell session (simulating real `ssh Administrator@10.10.0.10` raw-mode client):
		// sends \r (not \n), backspace (0x7f), Ctrl+C (0x03), Up-arrow history (\x1b[A), and window-change.
		sess, err := client.NewSession()
		if err != nil {
			t.Fatalf("new interactive ssh session: %v", err)
		}
		defer sess.Close()

		if err := sess.RequestPty("xterm-256color", 24, 80, ssh.TerminalModes{}); err != nil {
			t.Fatalf("RequestPty: %v", err)
		}
		stdin, err := sess.StdinPipe()
		if err != nil {
			t.Fatalf("StdinPipe: %v", err)
		}
		stdout, err := sess.StdoutPipe()
		if err != nil {
			t.Fatalf("StdoutPipe: %v", err)
		}
		if err := sess.Shell(); err != nil {
			t.Fatalf("Shell: %v", err)
		}

		var outBuf bytes.Buffer
		outDone := make(chan struct{})
		go func() {
			_, _ = io.Copy(&outBuf, stdout)
			close(outDone)
		}()

		// Trigger a window-change while the shell is active to verify channel requests are drained.
		if err := sess.WindowChange(30, 100); err != nil {
			t.Fatalf("WindowChange: %v", err)
		}

		// Send interactive raw-mode keystrokes terminated with \r (CR), including backspace and Ctrl+C.
		script := strings.Join([]string{
			"dir\r",                                    // list C:\Users\Administrator
			"cd Desktop\r",                             // enter empty directory
			"dir\r",                                    // empty directory should list . and .. (not File Not Found)
			"cd..\r",                                   // shorthand cd..
			"cd\\\r",                                   // shorthand cd\
			"cd Program Files\r",                       // unquoted spaces in cd
			"dir\r",                                    // list C:\Program Files
			"cd C:\\Shares\\Finance\r",                 // jump to seeded share folder
			"diX\x7fr\r",                               // backspace correction -> "dir"
			"type db-backup-creds.txt\r",               // read seeded file (CRLF normalized)
			"badcmd\x03",                               // Ctrl+C cancels line without running badcmd
			"hostnam\x7fme\r",                          // backspace + complete -> "hostname"
			"\x1b[A\r",                                 // Up arrow recalls "hostname"
			"exit\r",                                   // clean shell exit
		}, "")
		if _, err := io.WriteString(stdin, script); err != nil {
			t.Fatalf("write interactive shell script: %v", err)
		}

		if err := sess.Wait(); err != nil {
			t.Fatalf("interactive shell Wait: %v", err)
		}
		<-outDone

		got := outBuf.String()
		for _, want := range []string{
			"Microsoft Windows [Version 10.0.19045.3636]",
			`C:\Users\Administrator>`,
			`Directory of C:\Users\Administrator\Desktop`,
			`0 File(s)`,
			`C:\Program Files>`,
			`Google`,
			`C:\Shares\Finance>`,
			`db-backup-creds.txt`,
			`DB_USER=svc_billing`,
			"^C\r\n",
			"WS01\r\n",
		} {
			if !strings.Contains(got, want) {
				t.Fatalf("interactive PTY output missing %q:\n%q", want, got)
			}
		}
		if strings.Contains(got, "'badcmd' is not recognized") {
			t.Fatalf("Ctrl+C did not cancel buffered line:\n%q", got)
		}
		if strings.Contains(got, "File Not Found") {
			t.Fatalf("unexpected File Not Found in interactive dir output:\n%q", got)
		}
	})

	// --- 3. Real SMB2/3 Client (go-smb2) on ws01 (10.10.0.10:445): C$, ADMIN$, Finance, PE + JAR inspection ---
	t.Run("SMB2_Shares_PE_Version_And_JAR_Inspection", func(t *testing.T) {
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
			t.Fatalf("smb2 dial ws01: %v", err)
		}
		defer sess.Logoff()

		// Mount ADMIN$ (maps to C:\Windows) and parse ntoskrnl.exe PE VS_VERSIONINFO!
		adminShare, err := sess.Mount("ADMIN$")
		if err != nil {
			t.Fatalf("mount ADMIN$: %v", err)
		}
		defer adminShare.Umount()

		ntosBytes, err := adminShare.ReadFile(`System32\ntoskrnl.exe`)
		if err != nil {
			t.Fatalf("read ADMIN$\\System32\\ntoskrnl.exe: %v", err)
		}
		peFile, err := pe.NewFile(bytes.NewReader(ntosBytes))
		if err != nil {
			t.Fatalf("parse ntoskrnl.exe over SMB: %v", err)
		}
		rsrcBytes, _ := peFile.Section(".rsrc").Data()
		peFile.Close()
		sigIdx := bytes.Index(rsrcBytes, []byte{0xBD, 0x04, 0xEF, 0xFE})
		if sigIdx < 0 {
			t.Fatalf("ntoskrnl.exe missing VS_FIXEDFILEINFO")
		}
		ms := binary.LittleEndian.Uint32(rsrcBytes[sigIdx+8 : sigIdx+12])
		ls := binary.LittleEndian.Uint32(rsrcBytes[sigIdx+12 : sigIdx+16])
		gotOSVer := fmt.Sprintf("%d.%d.%d.%d", ms>>16, ms&0xFFFF, ls>>16, ls&0xFFFF)
		if gotOSVer != "10.0.19045.3636" {
			t.Fatalf("ntoskrnl.exe FileVersion = %q, want 10.0.19045.3636", gotOSVer)
		}

		// Mount C$ and verify chrome.exe + log4j-core-2.14.1.jar
		cShare, err := sess.Mount("C$")
		if err != nil {
			t.Fatalf("mount C$: %v", err)
		}
		defer cShare.Umount()

		jarBytes, err := cShare.ReadFile(`opt\billing-app\lib\log4j-core-2.14.1.jar`)
		if err != nil {
			t.Fatalf("read log4j JAR over C$: %v", err)
		}
		if _, err := zip.NewReader(bytes.NewReader(jarBytes), int64(len(jarBytes))); err != nil {
			t.Fatalf("invalid ZIP/JAR read over SMB: %v", err)
		}

		// Mount custom Finance share and read seeded credentials file
		finShare, err := sess.Mount("Finance")
		if err != nil {
			t.Fatalf("mount Finance: %v", err)
		}
		defer finShare.Umount()
		credBytes, err := finShare.ReadFile("db-backup-creds.txt")
		if err != nil || !strings.Contains(string(credBytes), "svc_billing") {
			t.Fatalf("unexpected Finance\\db-backup-creds.txt: err=%v body=%q", err, string(credBytes))
		}
	})

	// --- 4. Credentialed Scan Flow over IPC$ Named Pipes (winreg + svcctl remote exec -> read ADMIN$\Temp) ---
	t.Run("IPC_Winreg_And_Svcctl_Remote_Command_Exec", func(t *testing.T) {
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

		// 4a. \pipe\winreg: Read HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\ProductName & UBR
		winregPipe, err := ipc.OpenFile("winreg", os.O_RDWR, 0)
		if err != nil {
			t.Fatalf("open \\pipe\\winreg: %v", err)
		}
		defer winregPipe.Close()

		rpcCall := func(pipe *smb2.File, pdu []byte) []byte {
			if _, err := pipe.Write(pdu); err != nil {
				t.Fatalf("pipe write: %v", err)
			}
			buf := make([]byte, 8192)
			n, err := pipe.Read(buf)
			if err != nil {
				t.Fatalf("pipe read: %v", err)
			}
			return buf[:n]
		}

		// Bind winreg
		bindResp := rpcCall(winregPipe, makeTestRPCBind(1))
		if len(bindResp) < 16 || bindResp[2] != 0x0C {
			t.Fatalf("expected BindAck (0x0C), got %x", bindResp)
		}

		// Opnum 2: OpenLocalMachine
		openHKLMResp := rpcCall(winregPipe, makeTestRPCRequest(2, 2, make([]byte, 12)))
		hklmHandle := openHKLMResp[24:44]
		if binary.LittleEndian.Uint32(openHKLMResp[44:48]) != 0 {
			t.Fatalf("OpenLocalMachine failed")
		}

		// Opnum 15: BaseRegOpenKey("SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion")
		var openKeyStub []byte
		openKeyStub = append(openKeyStub, hklmHandle...)
		openKeyStub = append(openKeyStub, encodeTestRPCUnicodeString(`SOFTWARE\Microsoft\Windows NT\CurrentVersion`)...)
		openKeyStub = binary.LittleEndian.AppendUint32(openKeyStub, 0)       // dwOptions
		openKeyStub = binary.LittleEndian.AppendUint32(openKeyStub, 0x20019) // KEY_READ
		cvResp := rpcCall(winregPipe, makeTestRPCRequest(3, 15, openKeyStub))
		cvHandle := cvResp[24:44]
		if rc := binary.LittleEndian.Uint32(cvResp[44:48]); rc != 0 {
			t.Fatalf("BaseRegOpenKey CurrentVersion failed: %d", rc)
		}

		// Opnum 17: BaseRegQueryValue("ProductName")
		var qvStub []byte
		qvStub = append(qvStub, cvHandle...)
		qvStub = append(qvStub, encodeTestRPCUnicodeString("ProductName")...)
		qvResp := rpcCall(winregPipe, makeTestRPCRequest(4, 17, qvStub))
		if !bytes.Contains(qvResp, encodeTestUTF16LE("Windows 10 Pro")) {
			t.Fatalf("BaseRegQueryValue(ProductName) did not contain 'Windows 10 Pro': %x", qvResp)
		}

		// 4b. \pipe\svcctl: Remote command execution via RCreateServiceW + RStartServiceW -> read ADMIN$\Temp
		svcPipe, err := ipc.OpenFile("svcctl", os.O_RDWR, 0)
		if err != nil {
			t.Fatalf("open \\pipe\\svcctl: %v", err)
		}
		defer svcPipe.Close()

		_ = rpcCall(svcPipe, makeTestRPCBind(10))

		// Opnum 15: ROpenSCManagerW
		scmResp := rpcCall(svcPipe, makeTestRPCRequest(11, 15, make([]byte, 12)))
		scmHandle := scmResp[24:44]
		if rc := binary.LittleEndian.Uint32(scmResp[44:48]); rc != 0 {
			t.Fatalf("ROpenSCManagerW failed: %d", rc)
		}

		// Opnum 12: RCreateServiceW running PowerShell -EncodedCommand to hunt Log4j JARs and redirect output!
		psCmd := `Get-ChildItem -Path C:\ -Recurse -Include *.jar | Select-String JndiLookup.class`
		encCmd := base64.StdEncoding.EncodeToString(encodeTestUTF16LE(psCmd))
		binPath := fmt.Sprintf(`cmd.exe /c powershell.exe -NoProfile -EncodedCommand %s > %%SystemRoot%%\Temp\scan_log4j_out.TMP 2>&1`, encCmd)

		var createStub []byte
		createStub = append(createStub, scmHandle...)
		createStub = append(createStub, encodeTestConformantStr("RemoteScanSvc")...)
		createStub = binary.LittleEndian.AppendUint32(createStub, 0) // lpDisplayName = NULL
		createStub = binary.LittleEndian.AppendUint32(createStub, 0xF01FF)
		createStub = binary.LittleEndian.AppendUint32(createStub, 0x10)
		createStub = binary.LittleEndian.AppendUint32(createStub, 3)
		createStub = binary.LittleEndian.AppendUint32(createStub, 1)
		createStub = append(createStub, encodeTestConformantStr(binPath)...)
		createResp := rpcCall(svcPipe, makeTestRPCRequest(12, 12, createStub))
		svcHandle := createResp[28:48] // 4-byte lpdwTagId + 20-byte SC_HANDLE
		if rc := binary.LittleEndian.Uint32(createResp[48:52]); rc != 0 {
			t.Fatalf("RCreateServiceW failed: %d", rc)
		}

		// Opnum 19: RStartServiceW -> executes command and writes C:\Windows\Temp\scan_log4j_out.TMP!
		var startStub []byte
		startStub = append(startStub, svcHandle...)
		startStub = binary.LittleEndian.AppendUint32(startStub, 0) // argc = 0
		startResp := rpcCall(svcPipe, makeTestRPCRequest(13, 19, startStub))
		if rc := binary.LittleEndian.Uint32(startResp[24:28]); rc != 0 {
			t.Fatalf("RStartServiceW failed: %d", rc)
		}

		// Read output file back over ADMIN$\Temp\scan_log4j_out.TMP
		adminShare, err := sess.Mount("ADMIN$")
		if err != nil {
			t.Fatalf("mount ADMIN$: %v", err)
		}
		defer adminShare.Umount()

		outBytes, err := adminShare.ReadFile(`Temp\scan_log4j_out.TMP`)
		if err != nil {
			t.Fatalf("read ADMIN$\\Temp\\scan_log4j_out.TMP: %v", err)
		}
		if !strings.Contains(string(outBytes), `log4j-core-2.14.1.jar`) || !strings.Contains(string(outBytes), `JndiLookup.class`) {
			t.Fatalf("expected Log4j detection output in temp file, got:\n%s", string(outBytes))
		}

		// Opnum 2: RDeleteService cleanup
		delResp := rpcCall(svcPipe, makeTestRPCRequest(14, 2, svcHandle))
		if rc := binary.LittleEndian.Uint32(delResp[24:28]); rc != 0 {
			t.Fatalf("RDeleteService failed: %d", rc)
		}

		// Verify live service control: stop sshd via svcctl -> TCP 10.10.0.10:22 closes immediately!
		var openSSHStub []byte
		openSSHStub = append(openSSHStub, scmHandle...)
		openSSHStub = append(openSSHStub, encodeTestConformantStr("sshd")...)
		openSSHStub = binary.LittleEndian.AppendUint32(openSSHStub, 0xF01FF)
		openSSHResp := rpcCall(svcPipe, makeTestRPCRequest(15, 16, openSSHStub))
		sshdHandle := openSSHResp[24:44]

		var stopStub []byte
		stopStub = append(stopStub, sshdHandle...)
		stopStub = binary.LittleEndian.AppendUint32(stopStub, 1) // SERVICE_CONTROL_STOP
		_ = rpcCall(svcPipe, makeTestRPCRequest(16, 1, stopStub))

		// Now 10.10.0.10:22 must reject TCP connections!
		dialCtx, dCancel := context.WithTimeout(ctx, 2*time.Second)
		defer dCancel()
		if c, err := tnet.DialContext(dialCtx, "tcp", "10.10.0.10:22"); err == nil {
			_ = c.Close()
			t.Fatalf("expected 10.10.0.10:22 to close immediately after stopping sshd via svcctl")
		}
	})

	// --- 5. WinRM (:5985 HTTP) over Dedicated Virtual IP ---
	t.Run("WinRM_Identify_And_Command_Execution", func(t *testing.T) {
		httpClient := &http.Client{
			Transport: &http.Transport{
				DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
					return tnet.DialContext(ctx, network, addr)
				},
			},
			Timeout: 5 * time.Second,
		}

		postSOAP := func(body string) string {
			req, _ := http.NewRequest(http.MethodPost, "http://10.10.0.10:5985/wsman", strings.NewReader(body))
			req.SetBasicAuth("Administrator", "Password123!")
			req.Header.Set("Content-Type", "application/soap+xml;charset=UTF-8")
			resp, err := httpClient.Do(req)
			if err != nil {
				t.Fatalf("winrm POST: %v", err)
			}
			defer resp.Body.Close()
			if resp.StatusCode != http.StatusOK {
				t.Fatalf("winrm status=%d", resp.StatusCode)
			}
			b, _ := io.ReadAll(resp.Body)
			return string(b)
		}

		// Identify
		idResp := postSOAP(`<s:Envelope xmlns:s="http://www.w3.org/2003/05/soap-envelope"><s:Body><wsmid:Identify xmlns:wsmid="http://schemas.dmtf.org/wbem/wsman/identity/1/wsmanidentity.xsd"/></s:Body></s:Envelope>`)
		if !strings.Contains(idResp, "OS: 10.0.19045") {
			t.Fatalf("unexpected WinRM Identify response:\n%s", idResp)
		}

		// Create Shell
		createResp := postSOAP(`<s:Envelope xmlns:s="http://www.w3.org/2003/05/soap-envelope" xmlns:a="http://schemas.xmlsoap.org/ws/2004/08/addressing"><s:Header><a:Action>http://schemas.xmlsoap.org/ws/2004/09/transfer/Create</a:Action><a:MessageID>uuid:1</a:MessageID></s:Header><s:Body/></s:Envelope>`)
		shellStart := strings.Index(createResp, "<rsp:ShellId>")
		shellEnd := strings.Index(createResp, "</rsp:ShellId>")
		if shellStart < 0 || shellEnd < 0 {
			t.Fatalf("missing ShellId in Create response:\n%s", createResp)
		}
		shellID := createResp[shellStart+len("<rsp:ShellId>") : shellEnd]

		// Execute Get-HotFix
		cmdResp := postSOAP(fmt.Sprintf(`<s:Envelope xmlns:s="http://www.w3.org/2003/05/soap-envelope" xmlns:a="http://schemas.xmlsoap.org/ws/2004/08/addressing" xmlns:w="http://schemas.dmtf.org/wbem/wsman/1/wsman.xsd" xmlns:rsp="http://schemas.microsoft.com/wbem/wsman/1/windows/shell"><s:Header><a:Action>http://schemas.microsoft.com/wbem/wsman/1/windows/shell/Command</a:Action><w:SelectorSet><w:Selector Name="ShellId">%s</w:Selector></w:SelectorSet></s:Header><s:Body><rsp:CommandLine><rsp:Command>Get-HotFix</rsp:Command></rsp:CommandLine></s:Body></s:Envelope>`, shellID))
		cmdStart := strings.Index(cmdResp, "<rsp:CommandId>")
		cmdEnd := strings.Index(cmdResp, "</rsp:CommandId>")
		cmdID := cmdResp[cmdStart+len("<rsp:CommandId>") : cmdEnd]

		// Receive stdout
		recvResp := postSOAP(fmt.Sprintf(`<s:Envelope xmlns:s="http://www.w3.org/2003/05/soap-envelope" xmlns:a="http://schemas.xmlsoap.org/ws/2004/08/addressing" xmlns:w="http://schemas.dmtf.org/wbem/wsman/1/wsman.xsd" xmlns:rsp="http://schemas.microsoft.com/wbem/wsman/1/windows/shell"><s:Header><a:Action>http://schemas.microsoft.com/wbem/wsman/1/windows/shell/Receive</a:Action><w:SelectorSet><w:Selector Name="ShellId">%s</w:Selector></w:SelectorSet></s:Header><s:Body><rsp:Receive><rsp:DesiredStream CommandId="%s">stdout stderr</rsp:DesiredStream></rsp:Receive></s:Body></s:Envelope>`, shellID, cmdID))
		marker := fmt.Sprintf(`<rsp:Stream Name="stdout" CommandId="%s">`, cmdID)
		sIdx := strings.Index(recvResp, marker)
		eIdx := strings.Index(recvResp[sIdx:], "</rsp:Stream>")
		b64 := recvResp[sIdx+len(marker) : sIdx+eIdx]
		decoded, _ := base64.StdEncoding.DecodeString(b64)
		if !strings.Contains(string(decoded), "KB5031356") {
			t.Fatalf("expected KB5031356 in WinRM Get-HotFix output, got:\n%s", string(decoded))
		}
	})

	// --- 6. Verify SMB Signing Required on ws02 (10.10.0.11:445) + srvsvc + RemoteRegistry start via svcctl ---
	t.Run("SMB_SigningRequired_Srvsvc_And_RemoteRegistry_Lifecycle", func(t *testing.T) {
		// Connect to hardened ws02 (signing_required=true) with go-smb2
		rawConn, err := tnet.DialContext(ctx, "tcp", "10.10.0.11:445")
		if err != nil {
			t.Fatalf("dial 10.10.0.11:445: %v", err)
		}
		defer rawConn.Close()

		d := &smb2.Dialer{
			Initiator: &smb2.NTLMInitiator{
				User:     "Administrator",
				Password: "HardenedPassword123!",
				Domain:   "CORP",
			},
		}
		sess, err := d.Dial(rawConn)
		if err != nil {
			t.Fatalf("smb2 dial ws02 (signing required): %v", err)
		}
		defer sess.Logoff()

		ipc, err := sess.Mount("IPC$")
		if err != nil {
			t.Fatalf("mount IPC$ on ws02: %v", err)
		}
		defer ipc.Umount()

		// Test \pipe\srvsvc NetrShareEnum (opnum 15) and NetrServerGetInfo (opnum 21)
		srvPipe, err := ipc.OpenFile("srvsvc", os.O_RDWR, 0)
		if err != nil {
			t.Fatalf("open \\pipe\\srvsvc: %v", err)
		}
		defer srvPipe.Close()

		rpcCall := func(pipe *smb2.File, pdu []byte) []byte {
			if _, err := pipe.Write(pdu); err != nil {
				t.Fatalf("pipe write: %v", err)
			}
			buf := make([]byte, 8192)
			n, err := pipe.Read(buf)
			if err != nil {
				t.Fatalf("pipe read: %v", err)
			}
			return buf[:n]
		}

		_ = rpcCall(srvPipe, makeTestRPCBind(1))
		shareResp := rpcCall(srvPipe, makeTestRPCRequest(2, 15, make([]byte, 24)))
		if !bytes.Contains(shareResp, encodeTestUTF16LE("ADMIN$")) || !bytes.Contains(shareResp, encodeTestUTF16LE("C$")) {
			t.Fatalf("NetrShareEnum missing ADMIN$ or C$")
		}

		var getInfoStub []byte
		getInfoStub = binary.LittleEndian.AppendUint32(getInfoStub, 0)   // ServerName = NULL
		getInfoStub = binary.LittleEndian.AppendUint32(getInfoStub, 101) // Level 101
		infoResp := rpcCall(srvPipe, makeTestRPCRequest(3, 21, getInfoStub))
		if !bytes.Contains(infoResp, encodeTestUTF16LE("WS02")) {
			t.Fatalf("NetrServerGetInfo missing WS02")
		}

		// Stop RemoteRegistry via svcctl, verify winreg returns ERROR_SERVICE_NOT_ACTIVE (1062),
		// then start RemoteRegistry again via svcctl and verify winreg succeeds.
		svcPipe, err := ipc.OpenFile("svcctl", os.O_RDWR, 0)
		if err != nil {
			t.Fatalf("open svcctl: %v", err)
		}
		defer svcPipe.Close()
		_ = rpcCall(svcPipe, makeTestRPCBind(20))
		scmResp := rpcCall(svcPipe, makeTestRPCRequest(21, 15, make([]byte, 12)))
		scmH := scmResp[24:44]

		var openRR []byte
		openRR = append(openRR, scmH...)
		openRR = append(openRR, encodeTestConformantStr("RemoteRegistry")...)
		openRR = binary.LittleEndian.AppendUint32(openRR, 0xF01FF)
		rrH := rpcCall(svcPipe, makeTestRPCRequest(22, 16, openRR))[24:44]

		// Stop RemoteRegistry
		var stopRR []byte
		stopRR = append(stopRR, rrH...)
		stopRR = binary.LittleEndian.AppendUint32(stopRR, 1) // SERVICE_CONTROL_STOP
		_ = rpcCall(svcPipe, makeTestRPCRequest(23, 1, stopRR))

		winregPipe, err := ipc.OpenFile("winreg", os.O_RDWR, 0)
		if err != nil {
			t.Fatalf("open winreg: %v", err)
		}
		defer winregPipe.Close()
		_ = rpcCall(winregPipe, makeTestRPCBind(30))
		stoppedResp := rpcCall(winregPipe, makeTestRPCRequest(31, 2, make([]byte, 12)))
		if rc := binary.LittleEndian.Uint32(stoppedResp[44:48]); rc != 1062 {
			t.Fatalf("expected ERROR_SERVICE_NOT_ACTIVE (1062) when RemoteRegistry stopped, got %d", rc)
		}

		// Start RemoteRegistry via svcctl -> winreg succeeds again!
		var startRR []byte
		startRR = append(startRR, rrH...)
		startRR = binary.LittleEndian.AppendUint32(startRR, 0)
		_ = rpcCall(svcPipe, makeTestRPCRequest(24, 19, startRR))

		startedResp := rpcCall(winregPipe, makeTestRPCRequest(32, 2, make([]byte, 12)))
		if rc := binary.LittleEndian.Uint32(startedResp[44:48]); rc != 0 {
			t.Fatalf("expected winreg OpenLocalMachine to succeed after starting RemoteRegistry, got %d", rc)
		}
	})
}

func mustSSHExec(t *testing.T, client *ssh.Client, cmd string) string {
	t.Helper()
	sess, err := client.NewSession()
	if err != nil {
		t.Fatalf("new ssh session: %v", err)
	}
	defer sess.Close()
	out, err := sess.CombinedOutput(cmd)
	if err != nil {
		t.Fatalf("ssh exec %q failed: %v (output=%s)", cmd, err, string(out))
	}
	return string(out)
}

func makeTestRPCBind(callID uint32) []byte {
	b := make([]byte, 72)
	b[0] = 5
	b[2] = 0x0B // Bind
	b[3] = 0x03
	b[4] = 0x10
	binary.LittleEndian.PutUint16(b[8:10], 72)
	binary.LittleEndian.PutUint32(b[12:16], callID)
	binary.LittleEndian.PutUint16(b[16:18], 4280)
	binary.LittleEndian.PutUint16(b[18:20], 4280)
	return b
}

func makeTestRPCRequest(callID uint32, opnum uint16, stub []byte) []byte {
	total := 24 + len(stub)
	b := make([]byte, total)
	b[0] = 5
	b[2] = 0x00 // Request
	b[3] = 0x03
	b[4] = 0x10
	binary.LittleEndian.PutUint16(b[8:10], uint16(total))
	binary.LittleEndian.PutUint32(b[12:16], callID)
	binary.LittleEndian.PutUint32(b[16:20], uint32(len(stub)))
	binary.LittleEndian.PutUint16(b[22:24], opnum)
	copy(b[24:], stub)
	return b
}

func encodeTestUTF16LE(s string) []byte {
	u := utf16.Encode([]rune(s))
	out := make([]byte, len(u)*2)
	for i, c := range u {
		binary.LittleEndian.PutUint16(out[i*2:i*2+2], c)
	}
	return out
}

func encodeTestConformantStr(s string) []byte {
	u := utf16.Encode([]rune(s))
	cnt := uint32(len(u) + 1)
	var b []byte
	b = binary.LittleEndian.AppendUint32(b, cnt)
	b = binary.LittleEndian.AppendUint32(b, 0)
	b = binary.LittleEndian.AppendUint32(b, cnt)
	for _, c := range u {
		b = binary.LittleEndian.AppendUint16(b, c)
	}
	b = binary.LittleEndian.AppendUint16(b, 0)
	for len(b)%4 != 0 {
		b = append(b, 0)
	}
	return b
}

func encodeTestRPCUnicodeString(s string) []byte {
	u := utf16.Encode([]rune(s))
	byteLen := uint16((len(u) + 1) * 2)
	var b []byte
	b = binary.LittleEndian.AppendUint16(b, byteLen)
	b = binary.LittleEndian.AppendUint16(b, byteLen)
	b = binary.LittleEndian.AppendUint32(b, 0x00020000)
	b = append(b, encodeTestConformantStr(s)...)
	return b
}
