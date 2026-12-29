package arista

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/dustinnoe/simverse/internal/sshserver"
	"github.com/dustinnoe/simverse/internal/store"
	"github.com/gosnmp/gosnmp"
	"golang.org/x/crypto/ssh"
)

func newTestStore(t *testing.T) *store.Store {
	t.Helper()
	st, err := store.Open(context.Background(), "sqlite://"+filepath.Join(t.TempDir(), "arista.db"))
	if err != nil {
		t.Fatalf("open sqlite store: %v", err)
	}
	t.Cleanup(func() { _ = st.Close() })
	return st
}

func newSeededTwin(t *testing.T, id, ip, host string, cfg map[string]any) *Twin {
	t.Helper()
	tw := New(id, netip.MustParseAddr(ip), host, newTestStore(t))
	if err := tw.Seed(context.Background(), cfg); err != nil {
		t.Fatalf("seed %s: %v", id, err)
	}
	return tw
}

func dialTwinSSH(t *testing.T, tw *Twin, user, pass string) *ssh.Client {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)

	client, err := sshserver.DialPipe(ctx, tw.HandleSSH, &ssh.ClientConfig{
		User:            user,
		Auth:            []ssh.AuthMethod{ssh.Password(pass)},
		HostKeyCallback: func(_ string, _ net.Addr, _ ssh.PublicKey) error { return nil },
		Timeout:         3 * time.Second,
	})
	if err != nil {
		t.Fatalf("ssh dial: %v", err)
	}
	t.Cleanup(func() { _ = client.Close() })
	return client
}

func runSSHExec(t *testing.T, tw *Twin, user, pass, cmd string) (string, string, error) {
	t.Helper()
	client := dialTwinSSH(t, tw, user, pass)
	sess, err := client.NewSession()
	if err != nil {
		t.Fatalf("new session: %v", err)
	}
	defer sess.Close()
	var stdout, stderr bytes.Buffer
	sess.Stdout = &stdout
	sess.Stderr = &stderr
	err = sess.Run(cmd)
	return stdout.String(), stderr.String(), err
}

func runSSHPTY(t *testing.T, tw *Twin, user, pass, input string) (string, string) {
	t.Helper()
	client := dialTwinSSH(t, tw, user, pass)
	banner := string(client.ServerVersion())

	sess, err := client.NewSession()
	if err != nil {
		t.Fatalf("new session: %v", err)
	}
	defer sess.Close()
	if err := sess.RequestPty("xterm", 24, 120, ssh.TerminalModes{}); err != nil {
		t.Fatalf("request pty: %v", err)
	}
	stdin, err := sess.StdinPipe()
	if err != nil {
		t.Fatalf("stdin pipe: %v", err)
	}
	var out bytes.Buffer
	sess.Stdout = &out
	if err := sess.Shell(); err != nil {
		t.Fatalf("shell: %v", err)
	}
	_, _ = io.WriteString(stdin, input)
	_ = stdin.Close()
	_ = sess.Wait()
	return out.String(), banner
}

func snmpGet(t *testing.T, tw *Twin, community, oid string) gosnmp.SnmpPDU {
	t.Helper()
	reqBytes, err := (&gosnmp.SnmpPacket{
		Version:   gosnmp.Version2c,
		Community: community,
		PDUType:   gosnmp.GetRequest,
		RequestID: 1,
		Variables: []gosnmp.SnmpPDU{{Name: oid, Type: gosnmp.Null}},
	}).MarshalMsg()
	if err != nil {
		t.Fatalf("marshal snmp: %v", err)
	}
	respBytes, err := tw.HandleSNMP(context.Background(), reqBytes)
	if err != nil || len(respBytes) == 0 {
		t.Fatalf("HandleSNMP failed: err=%v len=%d", err, len(respBytes))
	}
	pkt, err := (&gosnmp.GoSNMP{Version: gosnmp.Version2c}).SnmpDecodePacket(respBytes)
	if err != nil || len(pkt.Variables) != 1 {
		t.Fatalf("decode snmp: err=%v vars=%d", err, len(pkt.Variables))
	}
	return pkt.Variables[0]
}

func pduString(pdu gosnmp.SnmpPDU) string {
	switch v := pdu.Value.(type) {
	case []byte:
		return string(v)
	case string:
		return v
	default:
		return ""
	}
}

func TestAristaProfiles_CLIAndBashAndSNMP(t *testing.T) {
	cliProfiles := []struct {
		profile   string
		wantModel string
		wantVer   string
		wantOID   string
	}{
		{"dcs-7050sx3-48yc8", "DCS-7050SX3-48YC8", "4.31.2F", ".1.3.6.1.4.1.30065.1.3011.7050.3282.48"},
		{"dcs-7280cr3-32p4", "DCS-7280CR3-32P4", "4.30.5M", ".1.3.6.1.4.1.30065.1.3011.7280.3282.32"},
		{"dcs-7060cx-32s", "DCS-7060CX-32S", "4.29.4M", ".1.3.6.1.4.1.30065.1.3011.7060.3282.32"},
		{"dcs-720xp-48y6", "CCS-720XP-48Y6", "4.31.1F", ".1.3.6.1.4.1.30065.1.3011.720.3282.48"},
		{"veos-lab", "vEOS-lab", "4.31.2F", ".1.3.6.1.4.1.30065.1.3011.1"},
	}

	for _, tc := range cliProfiles {
		t.Run(tc.profile, func(t *testing.T) {
			tw := newSeededTwin(t, "eos-"+tc.profile, "10.10.1.20", "eos-"+tc.profile+".net.simverse", map[string]any{
				"profile": tc.profile,
			})

			ver, _, err := runSSHExec(t, tw, "admin", "simverse", "show version")
			if err != nil {
				t.Fatalf("show version failed: %v", err)
			}
			if !strings.Contains(ver, "Arista "+tc.wantModel) || !strings.Contains(ver, "Software image version: "+tc.wantVer) {
				t.Errorf("unexpected show version:\n%s", ver)
			}

			if oidVal := pduString(snmpGet(t, tw, "public", ".1.3.6.1.2.1.1.2.0")); oidVal != tc.wantOID {
				t.Errorf("sysObjectID = %q, want %q", oidVal, tc.wantOID)
			}
			if desc := pduString(snmpGet(t, tw, "public", ".1.3.6.1.2.1.1.1.0")); !strings.Contains(desc, tc.wantVer) || !strings.Contains(desc, tc.wantModel) {
				t.Errorf("sysDescr = %q", desc)
			}
		})
	}

	t.Run("ceos-lab-bash", func(t *testing.T) {
		tw := newSeededTwin(t, "eos-ceos", "10.10.1.25", "eos-ceos.net.simverse", map[string]any{
			"profile": "ceos-lab",
		})
		uname, _, err := runSSHExec(t, tw, "admin", "simverse", "uname -a")
		if err != nil || !strings.Contains(uname, "Linux eos-ceos") {
			t.Fatalf("uname -a failed: err=%v out=%q", err, uname)
		}
		rel, _, err := runSSHExec(t, tw, "admin", "simverse", "cat /etc/Eos-release")
		if err != nil || strings.TrimSpace(rel) != "Arista Networks EOS 4.30.3M" {
			t.Fatalf("cat /etc/Eos-release = %q (err=%v)", rel, err)
		}
		prefdl, _, _ := runSSHExec(t, tw, "admin", "simverse", "cat /etc/prefdl")
		if !strings.Contains(prefdl, "Sku: cEOSLab") {
			t.Fatalf("cat /etc/prefdl = %q", prefdl)
		}
		pathOut, _, _ := runSSHExec(t, tw, "admin", "simverse", "echo $PATH")
		if !strings.Contains(pathOut, "/usr/bin") || strings.Contains(pathOut, "$PATH") {
			t.Fatalf("echo $PATH = %q", pathOut)
		}
		tzOut, _, _ := runSSHExec(t, tw, "admin", "simverse", "echo $TZ")
		if strings.TrimSpace(tzOut) != "" {
			t.Fatalf("unset echo $TZ = %q, want empty", tzOut)
		}
	})
}

func TestAristaSSH_ConfigPersistenceAndEAPI(t *testing.T) {
	tw := newSeededTwin(t, "leaf-01", "10.10.1.20", "leaf-01.net.simverse", map[string]any{
		"profile": "dcs-7050sx3-48yc8",
		"tls":     map[string]any{"appliance_cert": true},
	})

	ptyOut, _ := runSSHPTY(t, tw, "admin", "simverse", "configure terminal\rhostname dc1-leaf-01\rend\rshow hostname\rexit\r")
	if !strings.Contains(ptyOut, "dc1-leaf-01#") || !strings.Contains(ptyOut, "Hostname: dc1-leaf-01") {
		t.Fatalf("unexpected PTY output:\n%s", ptyOut)
	}

	body := `{"jsonrpc":"2.0","method":"runCmds","params":{"version":1,"cmds":["show version"]},"id":1}`
	req := httptest.NewRequest(http.MethodPost, "https://10.10.1.20/command-api", strings.NewReader(body))
	req.SetBasicAuth("admin", "simverse")
	rec := httptest.NewRecorder()
	tw.HandleHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("eAPI status = %d body=%s", rec.Code, rec.Body.String())
	}
	var rpcResp map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &rpcResp); err != nil || rpcResp["result"] == nil {
		t.Fatalf("unexpected eAPI JSON: %s", rec.Body.String())
	}

	rec = httptest.NewRecorder()
	tw.HandleHTTP(rec, httptest.NewRequest(http.MethodGet, "https://10.10.1.20/probe-missing-123", nil))
	if rec.Code != http.StatusNotFound || strings.Contains(rec.Body.String(), "probe-missing-123") {
		t.Fatalf("404 failed: %d %q", rec.Code, rec.Body.String())
	}

	cert, err := tw.DeviceTLSConfig(nil).GetCertificate(&tls.ClientHelloInfo{ServerName: "leaf-01.net.simverse"})
	if err != nil || cert == nil {
		t.Fatalf("TLS cert generation failed: %v", err)
	}
}
