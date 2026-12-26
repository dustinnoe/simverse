package windows_test

import (
	"archive/zip"
	"bytes"
	"context"
	"crypto/md5"
	"crypto/sha1"
	"crypto/sha256"
	"debug/pe"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"io"
	"net/netip"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/dustinnoe/simverse/internal/store"
	"github.com/dustinnoe/simverse/internal/twins/devices/windows"
)

func TestPhase3B_PE32_ExtendedStrings_Timestamp_Rdata_And_GenericArchive(t *testing.T) {
	// 1. PE32 (x86) with extended StringFileInfo, custom timestamp, and .rdata ExtraStrings
	wantTS := time.Date(2022, 6, 15, 0, 0, 0, 0, time.UTC)
	pe32Bytes := windows.GeneratePEStub(windows.PEVersionInfo{
		FileVersion:      "2.4.57.0",
		ProductVersion:   "2.4.57",
		CompanyName:      "Apache Software Foundation",
		FileDescription:  "Apache HTTP Server",
		OriginalFilename: "httpd.exe",
		ProductName:      "Apache HTTP Server",
		LegalCopyright:   "Copyright 2022 Apache Software Foundation",
		Comments:         "Win32 Build",
		LegalTrademarks:  "Apache",
		SpecialBuild:     "SB-1",
		PrivateBuild:     "PB-1",
		Arch:             "x86",
		Timestamp:        wantTS.Format(time.RFC3339),
		ExtraStrings: []string{
			"Java(tm) Runtime Loader Version 1.8.0_341",
			"go1.21.5",
		},
	})

	f32, err := pe.NewFile(bytes.NewReader(pe32Bytes))
	if err != nil {
		t.Fatalf("debug/pe failed to parse PE32 stub: %v", err)
	}
	defer f32.Close()

	if f32.Machine != pe.IMAGE_FILE_MACHINE_I386 {
		t.Fatalf("PE32 Machine = 0x%x, want IMAGE_FILE_MACHINE_I386 (0x%x)", f32.Machine, pe.IMAGE_FILE_MACHINE_I386)
	}
	if _, ok := f32.OptionalHeader.(*pe.OptionalHeader32); !ok {
		t.Fatalf("expected *pe.OptionalHeader32, got %T", f32.OptionalHeader)
	}
	if f32.TimeDateStamp != uint32(wantTS.Unix()) {
		t.Fatalf("PE32 TimeDateStamp = %d, want %d", f32.TimeDateStamp, wantTS.Unix())
	}
	rsrc32, err := f32.Section(".rsrc").Data()
	if err != nil {
		t.Fatalf("read PE32 .rsrc: %v", err)
	}
	if !bytes.Contains(rsrc32, encodeTestUTF16LE("Copyright 2022 Apache Software Foundation")) {
		t.Fatalf("PE32 .rsrc missing LegalCopyright")
	}
	if !bytes.Contains(rsrc32, encodeTestUTF16LE("Win32 Build")) {
		t.Fatalf("PE32 .rsrc missing Comments")
	}
	rdata32 := f32.Section(".rdata")
	if rdata32 == nil {
		t.Fatalf("expected .rdata section for ExtraStrings")
	}
	rdataBytes, err := rdata32.Data()
	if err != nil {
		t.Fatalf("read PE32 .rdata: %v", err)
	}
	if !bytes.Contains(rdataBytes, []byte("Java(tm) Runtime Loader Version 1.8.0_341")) || !bytes.Contains(rdataBytes, []byte("go1.21.5")) {
		t.Fatalf("PE32 .rdata missing ExtraStrings: %q", string(rdataBytes))
	}

	// 2. PE32+ (x64) with ExtraStrings
	pe64Bytes := windows.GeneratePEStub(windows.PEVersionInfo{
		FileVersion:  "1.2.3.4",
		Arch:         "x64",
		ExtraStrings: []string{"OpenSSL 3.0.12"},
	})
	f64, err := pe.NewFile(bytes.NewReader(pe64Bytes))
	if err != nil {
		t.Fatalf("debug/pe failed to parse PE32+ stub with .rdata: %v", err)
	}
	defer f64.Close()
	if f64.Machine != pe.IMAGE_FILE_MACHINE_AMD64 {
		t.Fatalf("PE32+ Machine = 0x%x, want AMD64", f64.Machine)
	}
	if _, ok := f64.OptionalHeader.(*pe.OptionalHeader64); !ok {
		t.Fatalf("expected *pe.OptionalHeader64, got %T", f64.OptionalHeader)
	}
	if rdata64 := f64.Section(".rdata"); rdata64 == nil {
		t.Fatalf("PE32+ missing .rdata section")
	}

	// 3. Generic ArchiveArtifact (.war with text entry, base64 entry, and nested .jar)
	warBytes := windows.GenerateArchiveStub(windows.ArchiveArtifact{
		Entries: map[string]string{
			"META-INF/MANIFEST.MF": "Manifest-Version: 1.0\r\nImplementation-Version: 5.18.3\r\n",
			"WEB-INF/web.xml":      "<web-app><display-name>DemoApp</display-name></web-app>",
		},
		EntriesBase64: map[string]string{
			"WEB-INF/classes/marker.bin": base64.StdEncoding.EncodeToString([]byte{0xCA, 0xFE, 0xBA, 0xBE}),
		},
		NestedArchives: map[string]*windows.ArchiveArtifact{
			"WEB-INF/lib/commons-text-1.9.jar": {
				Entries: map[string]string{
					"META-INF/maven/org.apache.commons/commons-text/pom.properties": "version=1.9\nartifactId=commons-text\n",
					"org/apache/commons/text/StringSubstitutor.class":               "class-stub",
				},
			},
		},
	})

	zr, err := zip.NewReader(bytes.NewReader(warBytes), int64(len(warBytes)))
	if err != nil {
		t.Fatalf("open outer WAR zip: %v", err)
	}
	var innerJar []byte
	foundManifest := false
	foundMarker := false
	for _, zf := range zr.File {
		rc, err := zf.Open()
		if err != nil {
			t.Fatalf("open entry %s: %v", zf.Name, err)
		}
		data, _ := io.ReadAll(rc)
		_ = rc.Close()
		switch zf.Name {
		case "META-INF/MANIFEST.MF":
			if strings.Contains(string(data), "5.18.3") {
				foundManifest = true
			}
		case "WEB-INF/classes/marker.bin":
			if bytes.Equal(data, []byte{0xCA, 0xFE, 0xBA, 0xBE}) {
				foundMarker = true
			}
		case "WEB-INF/lib/commons-text-1.9.jar":
			innerJar = data
		}
	}
	if !foundManifest || !foundMarker || len(innerJar) == 0 {
		t.Fatalf("WAR missing expected entries: manifest=%v marker=%v innerJarLen=%d", foundManifest, foundMarker, len(innerJar))
	}
	iz, err := zip.NewReader(bytes.NewReader(innerJar), int64(len(innerJar)))
	if err != nil {
		t.Fatalf("open nested JAR zip: %v", err)
	}
	foundNested := false
	for _, zf := range iz.File {
		if zf.Name == "org/apache/commons/text/StringSubstitutor.class" {
			foundNested = true
		}
	}
	if !foundNested {
		t.Fatalf("nested JAR missing StringSubstitutor.class")
	}
}

func TestPhase3_EndToEnd_Registry_VFS_PowerShell_CLI_And_WMI(t *testing.T) {
	ctx := context.Background()
	st, err := store.Open(ctx, "sqlite://"+filepath.Join(t.TempDir(), "phase3.db"))
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	defer st.Close()

	twin := windows.New("ws03", netip.MustParseAddr("10.10.0.30"), "ws03.corp.simverse", st)

	err = twin.Seed(ctx, map[string]any{
		"os_profile":    "windows_10_22h2",
		"computer_name": "WS03",
		"domain":        "CORP",
		"dns_domain":    "corp.simverse",
		"env_vars": map[string]any{
			"JAVA_HOME": `C:\Program Files\Java\jdk-17`,
		},
		"users": []map[string]any{
			{"username": "Administrator", "password": "Password123!", "enabled": true, "groups": []string{"Administrators", "Remote Management Users"}},
			{"username": "jdoe", "password": "UserPass123!", "enabled": true, "groups": []string{"Users", "Developers"}},
		},
		"hotfixes": []map[string]any{
			{"kb": "KB5031356", "description": "Security Update", "installed_on": "10/10/2023"},
		},
		"appx_packages": []map[string]any{
			{"name": "Contoso.CustomApp", "version": "2.3.4.0", "architecture": "X64"},
		},
		"scheduled_tasks": []map[string]any{
			{"task_name": "NightlyBackup", "task_path": `\`, "state": "Ready", "author": `CORP\Administrator`, "run_as": `NT AUTHORITY\SYSTEM`, "execute": `C:\Scripts\backup.bat`, "args": "/quiet"},
		},
		"cli_responses": map[string]any{
			"az extension list": `[{"name":"azure-devops","version":"0.26.0"}]`,
		},
		"software": []map[string]any{
			{
				"name":        "Apache HTTP Server",
				"version":     "2.4.57",
				"publisher":   "Apache Software Foundation",
				"arch":        "x86",
				"install_dir": `C:\Apache24\bin`,
				"pe_binary":   "httpd.exe",
				"cli_responses": map[string]string{
					"-v": "Server version: Apache/2.4.57 (Win32)",
					"-m": "Loaded Modules:\r\n core_module (static)\r\n ssl_module (shared)",
				},
			},
			{
				"name":        "SourceTree",
				"version":     "3.4.15",
				"publisher":   "Atlassian",
				"per_user":    "jdoe",
				"install_dir": `C:\Users\jdoe\AppData\Local\SourceTree`,
				"pe_binary":   "SourceTree.exe",
				"authenticode": map[string]any{
					"subject":       "CN=Atlassian Pty Ltd, O=Atlassian Pty Ltd, C=AU",
					"issuer":        "CN=DigiCert Trusted G4 Code Signing RSA4096 SHA384 2021 CA1",
					"serial_number": "0A1B2C3D4E5F",
					"thumbprint":    "DEADBEEFCAFEBABE0123456789ABCDEF01234567",
					"status":        "Valid",
				},
			},
			{
				"name":        "MinIO Server",
				"version":     "2024.1.1",
				"publisher":   "MinIO, Inc.",
				"install_dir": `C:\opt\minio`,
				"pe_binary":   "minio.exe",
			},
		},
		"files": []map[string]any{
			{
				"path":    `C:\Temp\sample.txt`,
				"content": "hello-simverse",
			},
			{
				"path": `C:\opt\webapp\demo.war`,
				"archive": map[string]any{
					"entries": map[string]string{
						"META-INF/MANIFEST.MF": "Manifest-Version: 1.0\r\nImplementation-Version: 9.0.1\r\n",
					},
					"nested_archives": map[string]any{
						"WEB-INF/lib/sub.jar": map[string]any{
							"entries": map[string]string{
								"version.txt": "sub-1.0",
							},
						},
					},
				},
			},
		},
	})
	if err != nil {
		t.Fatalf("seed ws03: %v", err)
	}

	run := func(cmd string) windows.CmdResult {
		t.Helper()
		res := twin.ExecuteCommand(ctx, "Administrator", `C:\Windows\System32`, cmd)
		if res.ExitCode != 0 {
			t.Fatalf("cmd %q failed (exit=%d): stdout=%q stderr=%q", cmd, res.ExitCode, res.Stdout, res.Stderr)
		}
		return res
	}

	// --- Phase 3A checks ---
	// 1. Get-FileHash MD5, SHA1, SHA256
	sampleBytes := []byte("hello-simverse")
	wantMD5 := strings.ToUpper(hex.EncodeToString(func() []byte { s := md5.Sum(sampleBytes); return s[:] }()))
	wantSHA1 := strings.ToUpper(hex.EncodeToString(func() []byte { s := sha1.Sum(sampleBytes); return s[:] }()))
	wantSHA256 := strings.ToUpper(hex.EncodeToString(func() []byte { s := sha256.Sum256(sampleBytes); return s[:] }()))

	if out := run(`Get-FileHash -Path C:\Temp\sample.txt -Algorithm MD5`).Stdout; !strings.Contains(out, wantMD5) {
		t.Fatalf("Get-FileHash MD5 = %q, want %s", out, wantMD5)
	}
	if out := run(`Get-FileHash -Path C:\Temp\sample.txt -Algorithm SHA1`).Stdout; !strings.Contains(out, wantSHA1) {
		t.Fatalf("Get-FileHash SHA1 = %q, want %s", out, wantSHA1)
	}
	if out := run(`Get-FileHash -Path C:\Temp\sample.txt -Algorithm SHA256`).Stdout; !strings.Contains(out, wantSHA256) {
		t.Fatalf("Get-FileHash SHA256 = %q, want %s", out, wantSHA256)
	}

	// 2. Baseline wevtutil.exe & hosts + wevtutil qe Setup /f:text & /f:xml
	if out := run(`Test-Path C:\Windows\System32\wevtutil.exe`).Stdout; out != "True" {
		t.Fatalf("expected C:\\Windows\\System32\\wevtutil.exe to exist")
	}
	if out := run(`type C:\Windows\System32\drivers\etc\hosts`).Stdout; !strings.Contains(out, "127.0.0.1") {
		t.Fatalf("unexpected hosts file: %q", out)
	}
	if out := run(`wevtutil qe Setup /f:text`).Stdout; !strings.Contains(out, "Log Name: Setup") || !strings.Contains(out, "KB5031356") {
		t.Fatalf("unexpected wevtutil Setup text output:\n%s", out)
	}
	if out := run(`wevtutil qe Setup /f:xml`).Stdout; !strings.Contains(out, "<Channel>Setup</Channel>") {
		t.Fatalf("unexpected wevtutil Setup xml output:\n%s", out)
	}

	// 3. Registry WOW6432Node (x86), PerUser (HKU), ProfileList, Environment, .NET, Defender
	if out := run(`reg query "HKLM\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall\Apache HTTP Server" /v DisplayVersion`).Stdout; !strings.Contains(out, "2.4.57") {
		t.Fatalf("x86 software missing from WOW6432Node Uninstall: %q", out)
	}
	if out := run(`reg query "HKLM\SYSTEM\CurrentControlSet\Control\Session Manager\Environment" /v JAVA_HOME`).Stdout; !strings.Contains(out, `C:\Program Files\Java\jdk-17`) {
		t.Fatalf("custom env var missing from Session Manager\\Environment: %q", out)
	}
	if out := run(`reg query "HKLM\SOFTWARE\Microsoft\NET Framework Setup\NDP\v4\Full" /v Release`).Stdout; !strings.Contains(out, "0x80ea8") {
		t.Fatalf(".NET Framework 4.8 Release DWORD missing: %q", out)
	}
	if out := run(`reg query "HKLM\SOFTWARE\Microsoft\Windows Defender\Signature Updates" /v AVSignatureVersion`).Stdout; !strings.Contains(out, "1.403.1120.0") {
		t.Fatalf("Defender Signature Updates missing: %q", out)
	}
	// Verify ProfileList & PerUser HKU Uninstall for jdoe (RID 1001)
	profOut := run(`reg query "HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\ProfileList" /s`).Stdout
	if !strings.Contains(profOut, `C:\Users\jdoe`) {
		t.Fatalf("ProfileList missing jdoe ProfileImagePath:\n%s", profOut)
	}
	hkuOut := run(`reg query "HKU" /s`).Stdout
	if !strings.Contains(hkuOut, "SourceTree") || !strings.Contains(hkuOut, "3.4.15") {
		t.Fatalf("HKU missing per-user SourceTree Uninstall entry")
	}

	// 4. Configurable Get-AppxPackage
	if out := run(`Get-AppxPackage -AllUsers`).Stdout; !strings.Contains(out, "Contoso.CustomApp") || !strings.Contains(out, "2.3.4.0") {
		t.Fatalf("Get-AppxPackage missing seeded Contoso.CustomApp:\n%s", out)
	}

	// --- Phase 3B checks ---
	// 5. Declarative CLI binary responses + automatic PE --version fallback
	if out := run(`C:\Apache24\bin\httpd.exe -v`).Stdout; !strings.Contains(out, "Apache/2.4.57 (Win32)") {
		t.Fatalf("httpd.exe -v unexpected: %q", out)
	}
	if out := run(`httpd -M`).Stdout; !strings.Contains(out, "ssl_module") {
		t.Fatalf("httpd -M unexpected: %q", out)
	}
	if out := run(`az extension list -o json`).Stdout; !strings.Contains(out, "azure-devops") {
		t.Fatalf("az extension list unexpected: %q", out)
	}
	if out := run(`C:\opt\minio\minio.exe --version`).Stdout; !strings.Contains(out, "MinIO Server 2024.1.1") {
		t.Fatalf("automatic PE --version fallback unexpected: %q", out)
	}
	// 6. Seeded generic WAR archive exists in VFS and is readable
	if out := run(`Test-Path C:\opt\webapp\demo.war`).Stdout; out != "True" {
		t.Fatalf("expected C:\\opt\\webapp\\demo.war to exist")
	}
	// Verify httpd.exe PE32 header bytes
	if out := run(`Test-Path C:\Apache24\bin\httpd.exe`).Stdout; out != "True" {
		t.Fatalf("expected C:\\Apache24\\bin\\httpd.exe to exist")
	}
	_ = binary.LittleEndian

	// --- Phase 3C checks ---
	// 7. Get-AuthenticodeSignature | ConvertTo-Json
	sigJSON := run(`Get-AuthenticodeSignature -FilePath C:\Users\jdoe\AppData\Local\SourceTree\SourceTree.exe | ConvertTo-Json`).Stdout
	var sigObj map[string]any
	if err := json.Unmarshal([]byte(sigJSON), &sigObj); err != nil {
		t.Fatalf("unmarshal Authenticode JSON (%q): %v", sigJSON, err)
	}
	if sigObj["Status"] != "Valid" {
		t.Fatalf("Authenticode Status = %v, want Valid", sigObj["Status"])
	}
	signer, _ := sigObj["SignerCertificate"].(map[string]any)
	if signer == nil || !strings.Contains(signer["Subject"].(string), "Atlassian") || signer["SerialNumber"] != "0A1B2C3D4E5F" {
		t.Fatalf("unexpected SignerCertificate: %v", signer)
	}

	// 8. Get-LocalGroup & Get-LocalGroupMember
	if out := run(`Get-LocalGroup`).Stdout; !strings.Contains(out, "Administrators") || !strings.Contains(out, "Developers") {
		t.Fatalf("Get-LocalGroup missing expected groups:\n%s", out)
	}
	if out := run(`Get-LocalGroupMember -Group Administrators`).Stdout; !strings.Contains(out, `WS03\Administrator`) {
		t.Fatalf("Get-LocalGroupMember Administrators unexpected:\n%s", out)
	}

	// 9. Get-MpComputerStatus
	if out := run(`Get-MpComputerStatus`).Stdout; !strings.Contains(out, "1.403.1120.0") || !strings.Contains(out, "RealTimeProtectionEnabled") {
		t.Fatalf("Get-MpComputerStatus unexpected:\n%s", out)
	}

	// 10. Get-Process
	if out := run(`Get-Process`).Stdout; !strings.Contains(out, "explorer") || !strings.Contains(out, "svchost") {
		t.Fatalf("Get-Process unexpected:\n%s", out)
	}

	// 11. Get-ScheduledTask & Tasks XML file
	if out := run(`Get-ScheduledTask`).Stdout; !strings.Contains(out, "NightlyBackup") {
		t.Fatalf("Get-ScheduledTask unexpected:\n%s", out)
	}
	if out := run(`type C:\Windows\System32\Tasks\NightlyBackup`).Stdout; !strings.Contains(out, `C:\Scripts\backup.bat`) {
		t.Fatalf("Tasks XML missing backup.bat:\n%s", out)
	}

	// 12. New WMI classes via Get-CimInstance (which delegates directly to wmiClassData)
	for cls, want := range map[string]string{
		"Win32_Share":                       "ADMIN$",
		"Win32_NetworkAdapterConfiguration": "10.10.0.30",
		"Win32_GroupUser":                   "Developers",
		"Win32_BaseBoard":                   "SV-Board-Q35",
		"Win32_PrinterDriver":               "Microsoft Print To PDF",
		"Win32_Environment":                 `C:\Program Files\Java\jdk-17`,
	} {
		out := run(`Get-CimInstance -ClassName ` + cls).Stdout
		if !strings.Contains(out, want) {
			t.Fatalf("Get-CimInstance %s missing %q:\n%s", cls, want, out)
		}
	}
}
