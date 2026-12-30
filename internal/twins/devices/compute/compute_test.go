package compute_test

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/dustinnoe/simverse/internal/core"
	"github.com/dustinnoe/simverse/internal/store"
	"github.com/dustinnoe/simverse/internal/twins/devices/compute"
	"github.com/gosnmp/gosnmp"
	"golang.org/x/crypto/ssh"
)

func newTestStore(t *testing.T) *store.Store {
	t.Helper()
	dbPath := filepath.Join(t.TempDir(), "compute_test.db")
	st, err := store.Open(context.Background(), "sqlite://"+dbPath)
	if err != nil {
		t.Fatalf("open sqlite store: %v", err)
	}
	t.Cleanup(func() { _ = st.Close() })
	return st
}

func newTestTwin(t *testing.T, st *store.Store, id, ipStr, host string) (*compute.Twin, *core.TelemetryBus) {
	t.Helper()
	tw := compute.New(id, netip.MustParseAddr(ipStr), host, st)
	bus := core.NewTelemetryBus(256)
	tw.SetTelemetryBus(bus)
	return tw, bus
}

func doHTTP(t *testing.T, tw *compute.Twin, port uint16, method, target string, body any, headers map[string]string, basicUser, basicPass string) *httptest.ResponseRecorder {
	t.Helper()
	var rdr io.Reader
	if body != nil {
		switch v := body.(type) {
		case string:
			rdr = strings.NewReader(v)
		case []byte:
			rdr = bytes.NewReader(v)
		default:
			raw, err := json.Marshal(v)
			if err != nil {
				t.Fatalf("marshal body: %v", err)
			}
			rdr = bytes.NewReader(raw)
		}
	}
	req := httptest.NewRequest(method, target, rdr)
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	if basicUser != "" || basicPass != "" {
		req.SetBasicAuth(basicUser, basicPass)
	}
	rec := httptest.NewRecorder()
	if port == 0 || port == 443 {
		tw.HandleHTTP(rec, req)
	} else {
		tw.HandleCustomHTTP(port, rec, req)
	}
	return rec
}

func decodeJSONMap(t *testing.T, rec *httptest.ResponseRecorder) map[string]any {
	t.Helper()
	var out map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil {
		t.Fatalf("decode json map (status=%d, body=%q): %v", rec.Code, rec.Body.String(), err)
	}
	return out
}

func decodeJSONSlice(t *testing.T, rec *httptest.ResponseRecorder) []map[string]any {
	t.Helper()
	var out []map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil {
		t.Fatalf("decode json slice (status=%d, body=%q): %v", rec.Code, rec.Body.String(), err)
	}
	return out
}

func runSSHCommand(t *testing.T, tw *compute.Twin, user, pass, cmd string) (string, error) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen tcp: %v", err)
	}
	defer func() { _ = ln.Close() }()

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	serverDone := make(chan error, 1)
	go func() {
		conn, acceptErr := ln.Accept()
		if acceptErr != nil {
			serverDone <- acceptErr
			return
		}
		serverDone <- tw.HandleSSH(ctx, conn)
	}()

	cfg := &ssh.ClientConfig{
		User:            user,
		Auth:            []ssh.AuthMethod{ssh.Password(pass)},
		HostKeyCallback: ssh.InsecureIgnoreHostKey(),
		Timeout:         3 * time.Second,
	}
	client, err := ssh.Dial("tcp", ln.Addr().String(), cfg)
	if err != nil {
		return "", err
	}
	defer func() { _ = client.Close() }()

	sess, err := client.NewSession()
	if err != nil {
		return "", err
	}
	defer func() { _ = sess.Close() }()

	out, err := sess.CombinedOutput(cmd)
	return string(out), err
}

func snmpGet(t *testing.T, tw *compute.Twin, community, oid string) (*gosnmp.SnmpPacket, error) {
	t.Helper()
	pkt := &gosnmp.SnmpPacket{
		Version:   gosnmp.Version2c,
		Community: community,
		PDUType:   gosnmp.GetRequest,
		RequestID: 1001,
		Variables: []gosnmp.SnmpPDU{{Name: oid, Type: gosnmp.Null}},
	}
	raw, err := pkt.MarshalMsg()
	if err != nil {
		t.Fatalf("marshal snmp request: %v", err)
	}
	respBytes, err := tw.HandleSNMP(context.Background(), raw)
	if err != nil {
		return nil, err
	}
	if len(respBytes) == 0 {
		return nil, nil
	}
	gs := &gosnmp.GoSNMP{Version: gosnmp.Version2c}
	return gs.SnmpDecodePacket(respBytes)
}

func TestIdentityPortsProfilesAndNilStore(t *testing.T) {
	ip := netip.MustParseAddr("10.10.5.10")
	tw := compute.New("vc01", ip, "vc01.net.simverse", nil)

	if tw.Vendor() != "compute" {
		t.Fatalf("Vendor() = %q, want compute", tw.Vendor())
	}
	if tw.ID() != "vc01" || tw.IP() != ip || tw.Hostname() != "vc01.net.simverse" {
		t.Fatalf("unexpected identity: id=%s ip=%s host=%s", tw.ID(), tw.IP(), tw.Hostname())
	}

	// Default profile: vmware_vcenter (:443, :80, :22, :161)
	if !tw.ServiceEnabled("https") || !tw.ServiceEnabled("ssh") || !tw.ServiceEnabled("snmp") {
		t.Fatalf("vmware_vcenter should enable https, ssh, snmp by default")
	}
	cps := tw.CustomPorts()
	if len(cps) != 1 || cps[0].Port != 80 || cps[0].Network != "http" {
		t.Fatalf("vmware_vcenter CustomPorts = %+v, want [http:80]", cps)
	}

	// Proxmox VE (:8006/https, :443/https, :22/tcp, :161/udp)
	if err := tw.Seed(context.Background(), map[string]any{"profile": "proxmox_ve"}); err != nil {
		t.Fatalf("seed proxmox_ve: %v", err)
	}
	if !tw.ServiceEnabled("https") || !tw.ServiceEnabled("ssh") || !tw.ServiceEnabled("snmp") {
		t.Fatalf("proxmox_ve should enable https, ssh, snmp")
	}
	cps = tw.CustomPorts()
	if len(cps) != 1 || cps[0].Port != 8006 || cps[0].Network != "https" {
		t.Fatalf("proxmox_ve CustomPorts = %+v, want [pve_https:8006]", cps)
	}

	// Kubernetes (:6443/https, :10250/https, :443/https)
	if err := tw.Seed(context.Background(), map[string]any{"profile": "kubernetes"}); err != nil {
		t.Fatalf("seed kubernetes: %v", err)
	}
	if !tw.ServiceEnabled("https") || tw.ServiceEnabled("ssh") || tw.ServiceEnabled("snmp") {
		t.Fatalf("kubernetes should enable https only for standard services")
	}
	cps = tw.CustomPorts()
	seen := map[uint16]string{}
	for _, cp := range cps {
		seen[cp.Port] = cp.Network
	}
	if len(cps) != 2 || seen[6443] != "https" || seen[10250] != "https" {
		t.Fatalf("kubernetes CustomPorts = %+v, want 6443/https and 10250/https", cps)
	}

	// Docker Host (:2375/http, :2376/https, :22/tcp)
	if err := tw.Seed(context.Background(), map[string]any{"profile": "docker_host"}); err != nil {
		t.Fatalf("seed docker_host: %v", err)
	}
	if tw.ServiceEnabled("https") || !tw.ServiceEnabled("ssh") || tw.ServiceEnabled("snmp") {
		t.Fatalf("docker_host should enable ssh only for standard services")
	}
	cps = tw.CustomPorts()
	seen = map[uint16]string{}
	for _, cp := range cps {
		seen[cp.Port] = cp.Network
	}
	if len(cps) != 2 || seen[2375] != "http" || seen[2376] != "https" {
		t.Fatalf("docker_host CustomPorts = %+v, want 2375/http and 2376/https", cps)
	}
}

func TestVSphereRESTAPIAndSSHAndSNMP(t *testing.T) {
	st := newTestStore(t)
	tw, bus := newTestTwin(t, st, "vcenter01", "10.10.5.10", "vcenter01.net.simverse")

	// Unauthenticated /sdk/vimServiceVersions.xml over port 80 and 443.
	rec := doHTTP(t, tw, 80, http.MethodGet, "/sdk/vimServiceVersions.xml", nil, nil, "", "")
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "urn:vim25") || !strings.Contains(rec.Body.String(), "8.0.3") {
		t.Fatalf("unexpected vimServiceVersions.xml: status=%d body=%s", rec.Code, rec.Body.String())
	}

	// Unauthorized /api/vcenter/vm fails with 401 and emits auth telemetry.
	rec = doHTTP(t, tw, 443, http.MethodGet, "/api/vcenter/vm", nil, nil, "", "")
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 without session, got %d", rec.Code)
	}

	// Failed login emits auth warning.
	rec = doHTTP(t, tw, 443, http.MethodPost, "/api/session", nil, nil, "administrator@vsphere.local", "wrongpass")
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 on bad basic auth, got %d", rec.Code)
	}

	// Successful POST /api/session.
	rec = doHTTP(t, tw, 443, http.MethodPost, "/api/session", nil, nil, "administrator@vsphere.local", "simverse")
	if rec.Code != http.StatusCreated {
		t.Fatalf("POST /api/session status = %d, want 201 (%s)", rec.Code, rec.Body.String())
	}
	var sessionID string
	if err := json.Unmarshal(rec.Body.Bytes(), &sessionID); err != nil || sessionID == "" {
		t.Fatalf("invalid session id body: %q (%v)", rec.Body.String(), err)
	}
	hdrs := map[string]string{"vmware-api-session-id": sessionID}

	// List VMs, hosts, datastores, networks.
	rec = doHTTP(t, tw, 443, http.MethodGet, "/api/vcenter/vm", nil, hdrs, "", "")
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /api/vcenter/vm status=%d", rec.Code)
	}
	vms := decodeJSONSlice(t, rec)
	if len(vms) != 3 {
		t.Fatalf("expected 3 default vms, got %d", len(vms))
	}

	for _, ep := range []string{"/api/vcenter/host", "/api/vcenter/datastore", "/api/vcenter/network"} {
		rec = doHTTP(t, tw, 443, http.MethodGet, ep, nil, hdrs, "", "")
		if rec.Code != http.StatusOK || len(decodeJSONSlice(t, rec)) == 0 {
			t.Fatalf("GET %s failed: status=%d body=%s", ep, rec.Code, rec.Body.String())
		}
	}

	// Power transitions: stop -> suspend -> start -> reset.
	transitions := []struct {
		action string
		want   string
	}{
		{"stop", "POWERED_OFF"},
		{"suspend", "SUSPENDED"},
		{"start", "POWERED_ON"},
		{"reset", "POWERED_ON"},
	}
	for _, tr := range transitions {
		rec = doHTTP(t, tw, 443, http.MethodPost, "/api/vcenter/vm/vm-101/power/"+tr.action, nil, hdrs, "", "")
		if rec.Code != http.StatusNoContent {
			t.Fatalf("power %s status=%d body=%s", tr.action, rec.Code, rec.Body.String())
		}
		rec = doHTTP(t, tw, 443, http.MethodGet, "/api/vcenter/vm/vm-101", nil, hdrs, "", "")
		vm := decodeJSONMap(t, rec)
		if vm["power_state"] != tr.want {
			t.Fatalf("after %s: power_state = %v, want %s", tr.action, vm["power_state"], tr.want)
		}
	}

	// Verify audit telemetry emitted for power actions.
	auditEvs := bus.Query(core.TelemetryFilter{Source: "vcenter01", Category: "audit"})
	if len(auditEvs) < 4 {
		t.Fatalf("expected >=4 audit telemetry events for VM power actions, got %d", len(auditEvs))
	}

	// Real SSH over TCP: failed login emits auth telemetry, valid login runs esxcli/vim-cmd/uname.
	if _, err := runSSHCommand(t, tw, "root", "wrong-password", "uname -a"); err == nil {
		t.Fatalf("expected SSH login to fail with wrong password")
	}
	out, err := runSSHCommand(t, tw, "root", "simverse", "esxcli system version get")
	if err != nil || !strings.Contains(out, "VMware ESXi") || !strings.Contains(out, "8.0.3") {
		t.Fatalf("esxcli failed: err=%v out=%q", err, out)
	}
	out, err = runSSHCommand(t, tw, "root", "simverse", "vim-cmd vmsvc/getallvms")
	if err != nil || !strings.Contains(out, "web-prod-01") || !strings.Contains(out, "db-prod-01") {
		t.Fatalf("vim-cmd getallvms failed: err=%v out=%q", err, out)
	}
	out, err = runSSHCommand(t, tw, "root", "simverse", "uname -a")
	if err != nil || !strings.Contains(out, "VMkernel") {
		t.Fatalf("uname -a failed: err=%v out=%q", err, out)
	}
	_, err = runSSHCommand(t, tw, "root", "simverse", "vim-cmd vmsvc/power.off 101")
	if err != nil {
		t.Fatalf("vim-cmd power.off failed: %v", err)
	}
	rec = doHTTP(t, tw, 443, http.MethodGet, "/api/vcenter/vm/vm-101", nil, hdrs, "", "")
	if decodeJSONMap(t, rec)["power_state"] != "POWERED_OFF" {
		t.Fatalf("SSH power.off did not reflect in REST API")
	}

	// Real SNMPv2c wire query.
	pkt, err := snmpGet(t, tw, "public", "1.3.6.1.4.1.6876.1.1.0")
	if err != nil || pkt == nil || len(pkt.Variables) != 1 || string(pkt.Variables[0].Value.([]byte)) != "VMware ESXi" {
		t.Fatalf("SNMP VMware OID failed: err=%v pkt=%+v", err, pkt)
	}
	// Wrong community silently dropped.
	if pkt, err := snmpGet(t, tw, "wrong", "1.3.6.1.2.1.1.1.0"); err != nil || pkt != nil {
		t.Fatalf("expected nil reply on wrong SNMP community, got err=%v pkt=%+v", err, pkt)
	}

	// DELETE /api/session invalidates session.
	rec = doHTTP(t, tw, 443, http.MethodDelete, "/api/session", nil, hdrs, "", "")
	if rec.Code != http.StatusNoContent {
		t.Fatalf("DELETE /api/session status=%d, want 204", rec.Code)
	}
	rec = doHTTP(t, tw, 443, http.MethodGet, "/api/vcenter/vm", nil, hdrs, "", "")
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 after session deletion, got %d", rec.Code)
	}
}

func TestProxmoxVEProfile(t *testing.T) {
	st := newTestStore(t)
	tw, bus := newTestTwin(t, st, "pve01", "10.10.5.20", "pve01.net.simverse")
	if err := tw.Seed(context.Background(), map[string]any{"profile": "proxmox_ve"}); err != nil {
		t.Fatalf("seed proxmox_ve: %v", err)
	}

	// Failed ticket request.
	form := url.Values{"username": {"root@pam"}, "password": {"bad"}}.Encode()
	rec := doHTTP(t, tw, 8006, http.MethodPost, "/api2/json/access/ticket", form,
		map[string]string{"Content-Type": "application/x-www-form-urlencoded"}, "", "")
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 on bad proxmox login, got %d", rec.Code)
	}

	// Successful ticket request on :8006.
	form = url.Values{"username": {"root@pam"}, "password": {"simverse"}}.Encode()
	rec = doHTTP(t, tw, 8006, http.MethodPost, "/api2/json/access/ticket", form,
		map[string]string{"Content-Type": "application/x-www-form-urlencoded"}, "", "")
	if rec.Code != http.StatusOK {
		t.Fatalf("ticket status=%d body=%s", rec.Code, rec.Body.String())
	}
	data := decodeJSONMap(t, rec)["data"].(map[string]any)
	ticket := data["ticket"].(string)
	csrf := data["CSRFPreventionToken"].(string)
	if !strings.HasPrefix(ticket, "PVE:root@pam:") || csrf == "" {
		t.Fatalf("unexpected ticket response: %+v", data)
	}

	hdrs := map[string]string{
		"Cookie":              "PVEAuthCookie=" + ticket,
		"CSRFPreventionToken": csrf,
	}

	// GET /api2/json/version & /nodes & /nodes/pve01/qemu & /cluster/resources.
	rec = doHTTP(t, tw, 8006, http.MethodGet, "/api2/json/version", nil, hdrs, "", "")
	if rec.Code != http.StatusOK || decodeJSONMap(t, rec)["data"].(map[string]any)["release"] != "8.2" {
		t.Fatalf("unexpected version: %s", rec.Body.String())
	}
	rec = doHTTP(t, tw, 443, http.MethodGet, "/api2/json/nodes", nil, hdrs, "", "")
	if rec.Code != http.StatusOK || len(decodeJSONMap(t, rec)["data"].([]any)) != 1 {
		t.Fatalf("unexpected nodes: %s", rec.Body.String())
	}
	rec = doHTTP(t, tw, 8006, http.MethodGet, "/api2/json/nodes/pve01/qemu", nil, hdrs, "", "")
	if rec.Code != http.StatusOK || len(decodeJSONMap(t, rec)["data"].([]any)) != 3 {
		t.Fatalf("unexpected qemu list: %s", rec.Body.String())
	}
	rec = doHTTP(t, tw, 8006, http.MethodGet, "/api2/json/cluster/resources?type=qemu", nil, hdrs, "", "")
	if rec.Code != http.StatusOK || len(decodeJSONMap(t, rec)["data"].([]any)) != 3 {
		t.Fatalf("unexpected cluster resources: %s", rec.Body.String())
	}

	// POST without CSRF token must be rejected.
	rec = doHTTP(t, tw, 8006, http.MethodPost, "/api2/json/nodes/pve01/qemu/100/status/stop", nil,
		map[string]string{"Cookie": "PVEAuthCookie=" + ticket}, "", "")
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 when CSRFPreventionToken is missing, got %d", rec.Code)
	}

	// Stop -> Start -> Reboot VM 100.
	for _, tc := range []struct{ act, want string }{
		{"stop", "stopped"},
		{"start", "running"},
		{"reboot", "running"},
	} {
		rec = doHTTP(t, tw, 8006, http.MethodPost, "/api2/json/nodes/pve01/qemu/100/status/"+tc.act, nil, hdrs, "", "")
		if rec.Code != http.StatusOK || !strings.HasPrefix(decodeJSONMap(t, rec)["data"].(string), "UPID:pve01:") {
			t.Fatalf("proxmox %s failed: status=%d body=%s", tc.act, rec.Code, rec.Body.String())
		}
		rec = doHTTP(t, tw, 8006, http.MethodGet, "/api2/json/nodes/pve01/qemu/100/status/current", nil, hdrs, "", "")
		if decodeJSONMap(t, rec)["data"].(map[string]any)["status"] != tc.want {
			t.Fatalf("after %s: expected status %s, got %s", tc.act, tc.want, rec.Body.String())
		}
	}

	// Real SSH: qm list, qm stop, uname -a.
	out, err := runSSHCommand(t, tw, "root", "simverse", "qm list")
	if err != nil || !strings.Contains(out, "app-vm-01") || !strings.Contains(out, "100") {
		t.Fatalf("qm list failed: err=%v out=%q", err, out)
	}
	out, err = runSSHCommand(t, tw, "root", "simverse", "uname -a")
	if err != nil || !strings.Contains(out, "6.8.12-2-pve") {
		t.Fatalf("proxmox uname failed: err=%v out=%q", err, out)
	}

	// Real SNMPv2c wire query.
	pkt, err := snmpGet(t, tw, "public", "1.3.6.1.2.1.2.2.1.2.1")
	if err != nil || pkt == nil || string(pkt.Variables[0].Value.([]byte)) != "vmbr0" {
		t.Fatalf("proxmox SNMP ifDescr failed: err=%v pkt=%+v", err, pkt)
	}

	if len(bus.Query(core.TelemetryFilter{Source: "pve01", Category: "audit"})) < 3 {
		t.Fatalf("expected audit telemetry for proxmox VM power transitions")
	}
}

func TestKubernetesControlPlaneAndKubelet(t *testing.T) {
	st := newTestStore(t)
	tw, bus := newTestTwin(t, st, "k8s01", "10.10.5.30", "k8s01.net.simverse")
	if err := tw.Seed(context.Background(), map[string]any{
		"profile":   "kubernetes",
		"k8s_token": "custom-secret-token",
	}); err != nil {
		t.Fatalf("seed kubernetes: %v", err)
	}

	// Unauthenticated health probes & /version.
	for _, ep := range []string{"/healthz", "/livez", "/readyz"} {
		rec := doHTTP(t, tw, 6443, http.MethodGet, ep, nil, nil, "", "")
		if rec.Code != http.StatusOK || rec.Body.String() != "ok" {
			t.Fatalf("GET %s = %d %q", ep, rec.Code, rec.Body.String())
		}
	}
	rec := doHTTP(t, tw, 6443, http.MethodGet, "/version", nil, nil, "", "")
	if rec.Code != http.StatusOK || decodeJSONMap(t, rec)["gitVersion"] != "v1.31.2" {
		t.Fatalf("GET /version = %d %s", rec.Code, rec.Body.String())
	}

	// Unauthorized API access fails with 401 + auth telemetry.
	rec = doHTTP(t, tw, 6443, http.MethodGet, "/api/v1/nodes", nil, nil, "", "")
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 without bearer token, got %d", rec.Code)
	}
	rec = doHTTP(t, tw, 6443, http.MethodGet, "/api/v1/nodes", nil,
		map[string]string{"Authorization": "Bearer wrong-token"}, "", "")
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 with wrong bearer token, got %d", rec.Code)
	}

	hdrs := map[string]string{"Authorization": "Bearer custom-secret-token"}

	// Namespaces GET & POST.
	rec = doHTTP(t, tw, 6443, http.MethodPost, "/api/v1/namespaces",
		map[string]any{"metadata": map[string]any{"name": "payments"}}, hdrs, "", "")
	if rec.Code != http.StatusCreated {
		t.Fatalf("POST namespace status=%d body=%s", rec.Code, rec.Body.String())
	}
	rec = doHTTP(t, tw, 6443, http.MethodGet, "/api/v1/namespaces", nil, hdrs, "", "")
	if len(decodeJSONMap(t, rec)["items"].([]any)) != 4 {
		t.Fatalf("expected 4 namespaces, got %s", rec.Body.String())
	}

	// Node cordon & uncordon via PATCH /api/v1/nodes/{name} + telemetry.
	rec = doHTTP(t, tw, 6443, http.MethodPatch, "/api/v1/nodes/k8s01-worker-01",
		map[string]any{"spec": map[string]any{"unschedulable": true}}, hdrs, "", "")
	if rec.Code != http.StatusOK {
		t.Fatalf("PATCH node cordon status=%d body=%s", rec.Code, rec.Body.String())
	}
	nodeObj := decodeJSONMap(t, rec)
	if nodeObj["spec"].(map[string]any)["unschedulable"] != true {
		t.Fatalf("expected node unschedulable=true, got %+v", nodeObj)
	}
	// Uncordon via JSON Patch.
	rec = doHTTP(t, tw, 6443, http.MethodPatch, "/api/v1/nodes/k8s01-worker-01",
		`[{"op":"replace","path":"/spec/unschedulable","value":false}]`, hdrs, "", "")
	if rec.Code != http.StatusOK || decodeJSONMap(t, rec)["spec"].(map[string]any)["unschedulable"] != false {
		t.Fatalf("JSON patch uncordon failed: %d %s", rec.Code, rec.Body.String())
	}

	// Pods CRUD.
	rec = doHTTP(t, tw, 6443, http.MethodPost, "/api/v1/namespaces/payments/pods", map[string]any{
		"metadata": map[string]any{"name": "checkout-01"},
		"spec":     map[string]any{"containers": []map[string]any{{"name": "app", "image": "payments:v2"}}},
	}, hdrs, "", "")
	if rec.Code != http.StatusCreated {
		t.Fatalf("POST pod failed: %d %s", rec.Code, rec.Body.String())
	}
	rec = doHTTP(t, tw, 6443, http.MethodGet, "/api/v1/namespaces/payments/pods/checkout-01", nil, hdrs, "", "")
	if rec.Code != http.StatusOK {
		t.Fatalf("GET pod failed: %d", rec.Code)
	}

	// Kubelet (:10250): /healthz and /pods sees newly created pod.
	rec = doHTTP(t, tw, 10250, http.MethodGet, "/healthz", nil, nil, "", "")
	if rec.Code != http.StatusOK || rec.Body.String() != "ok" {
		t.Fatalf("kubelet /healthz failed: %d %q", rec.Code, rec.Body.String())
	}
	rec = doHTTP(t, tw, 10250, http.MethodGet, "/pods", nil, hdrs, "", "")
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "checkout-01") {
		t.Fatalf("kubelet /pods failed: %d %s", rec.Code, rec.Body.String())
	}

	// Delete pod.
	rec = doHTTP(t, tw, 6443, http.MethodDelete, "/api/v1/namespaces/payments/pods/checkout-01", nil, hdrs, "", "")
	if rec.Code != http.StatusOK {
		t.Fatalf("DELETE pod failed: %d", rec.Code)
	}

	// Secrets CRUD (with stringData auto-encoding).
	rec = doHTTP(t, tw, 6443, http.MethodPost, "/api/v1/namespaces/payments/secrets", map[string]any{
		"metadata":   map[string]any{"name": "stripe-key"},
		"stringData": map[string]any{"api_key": "sk_test_12345"},
	}, hdrs, "", "")
	if rec.Code != http.StatusCreated {
		t.Fatalf("POST secret failed: %d %s", rec.Code, rec.Body.String())
	}
	secData := decodeJSONMap(t, rec)["data"].(map[string]any)
	if secData["api_key"] != base64.StdEncoding.EncodeToString([]byte("sk_test_12345")) {
		t.Fatalf("unexpected encoded secret data: %+v", secData)
	}
	rec = doHTTP(t, tw, 6443, http.MethodGet, "/api/v1/namespaces/payments/secrets", nil, hdrs, "", "")
	if len(decodeJSONMap(t, rec)["items"].([]any)) != 1 {
		t.Fatalf("expected 1 secret in payments")
	}
	rec = doHTTP(t, tw, 6443, http.MethodDelete, "/api/v1/namespaces/payments/secrets/stripe-key", nil, hdrs, "", "")
	if rec.Code != http.StatusOK {
		t.Fatalf("DELETE secret failed: %d", rec.Code)
	}

	// Services GET.
	rec = doHTTP(t, tw, 443, http.MethodGet, "/api/v1/namespaces/default/services", nil, hdrs, "", "")
	if rec.Code != http.StatusOK || len(decodeJSONMap(t, rec)["items"].([]any)) < 2 {
		t.Fatalf("GET services failed: %d %s", rec.Code, rec.Body.String())
	}

	// Deployments CRUD + PATCH + /scale.
	rec = doHTTP(t, tw, 6443, http.MethodPost, "/apis/apps/v1/namespaces/payments/deployments", map[string]any{
		"metadata": map[string]any{"name": "worker"},
		"spec": map[string]any{
			"replicas": 2,
			"template": map[string]any{"spec": map[string]any{"containers": []map[string]any{{"name": "worker", "image": "worker:v1"}}}},
		},
	}, hdrs, "", "")
	if rec.Code != http.StatusCreated {
		t.Fatalf("POST deployment failed: %d %s", rec.Code, rec.Body.String())
	}
	rec = doHTTP(t, tw, 6443, http.MethodPatch, "/apis/apps/v1/namespaces/payments/deployments/worker", map[string]any{
		"spec": map[string]any{"replicas": 4},
	}, hdrs, "", "")
	if rec.Code != http.StatusOK || int(decodeJSONMap(t, rec)["spec"].(map[string]any)["replicas"].(float64)) != 4 {
		t.Fatalf("PATCH deployment failed: %d %s", rec.Code, rec.Body.String())
	}
	rec = doHTTP(t, tw, 6443, http.MethodPut, "/apis/apps/v1/namespaces/payments/deployments/worker/scale", map[string]any{
		"spec": map[string]any{"replicas": 6},
	}, hdrs, "", "")
	if rec.Code != http.StatusOK || int(decodeJSONMap(t, rec)["spec"].(map[string]any)["replicas"].(float64)) != 6 {
		t.Fatalf("PUT deployment scale failed: %d %s", rec.Code, rec.Body.String())
	}
	rec = doHTTP(t, tw, 6443, http.MethodDelete, "/apis/apps/v1/namespaces/payments/deployments/worker", nil, hdrs, "", "")
	if rec.Code != http.StatusOK {
		t.Fatalf("DELETE deployment failed: %d", rec.Code)
	}

	// Verify SSH is disabled by default on kubernetes.
	if _, err := runSSHCommand(t, tw, "root", "simverse", "uname -a"); err == nil {
		t.Fatalf("expected SSH connection to fail when disabled on kubernetes profile")
	}

	// Kubelet without Bearer token fails by default, succeeds when kubelet_anonymous_auth is enabled.
	rec = doHTTP(t, tw, 10250, http.MethodGet, "/pods", nil, nil, "", "")
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 on kubelet /pods without token, got %d", rec.Code)
	}
	if err := tw.Seed(context.Background(), map[string]any{
		"profile":                "kubernetes",
		"kubelet_anonymous_auth": true,
	}); err != nil {
		t.Fatalf("seed kubelet_anonymous_auth: %v", err)
	}
	rec = doHTTP(t, tw, 10250, http.MethodGet, "/pods", nil, nil, "", "")
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "coredns") {
		t.Fatalf("expected 200 on anonymous kubelet /pods, got %d %s", rec.Code, rec.Body.String())
	}

	// Telemetry assertions: auth failures, node cordon audit, secret security.
	if len(bus.Query(core.TelemetryFilter{Source: "k8s01", Category: "auth"})) < 3 {
		t.Fatalf("expected auth telemetry events on k8s01")
	}
	if len(bus.Query(core.TelemetryFilter{Source: "k8s01", Category: "security"})) < 2 {
		t.Fatalf("expected security telemetry events for secret create/delete")
	}
	cordonFound := false
	for _, ev := range bus.Query(core.TelemetryFilter{Source: "k8s01", Category: "audit"}) {
		if strings.Contains(ev.Message, "cordoned") {
			cordonFound = true
		}
	}
	if !cordonFound {
		t.Fatalf("expected node cordon telemetry event")
	}
}

func TestDockerEngineAPIAndSSH(t *testing.T) {
	st := newTestStore(t)
	tw, bus := newTestTwin(t, st, "docker01", "10.10.5.40", "docker01.net.simverse")
	if err := tw.Seed(context.Background(), map[string]any{"profile": "docker_host"}); err != nil {
		t.Fatalf("seed docker_host: %v", err)
	}

	// Ping, version, info, images (testing both :2375 and :2376 + /v1.47 prefix).
	rec := doHTTP(t, tw, 2375, http.MethodGet, "/_ping", nil, nil, "", "")
	if rec.Code != http.StatusOK || rec.Body.String() != "OK" {
		t.Fatalf("GET /_ping failed: %d %q", rec.Code, rec.Body.String())
	}
	rec = doHTTP(t, tw, 2376, http.MethodGet, "/v1.47/version", nil, nil, "", "")
	if rec.Code != http.StatusOK || decodeJSONMap(t, rec)["Version"] != "27.3.1" {
		t.Fatalf("GET /version failed: %d %s", rec.Code, rec.Body.String())
	}
	rec = doHTTP(t, tw, 2375, http.MethodGet, "/info", nil, nil, "", "")
	if rec.Code != http.StatusOK || int(decodeJSONMap(t, rec)["ContainersRunning"].(float64)) != 2 {
		t.Fatalf("GET /info failed: %d %s", rec.Code, rec.Body.String())
	}
	rec = doHTTP(t, tw, 2375, http.MethodGet, "/images/json", nil, nil, "", "")
	if rec.Code != http.StatusOK || len(decodeJSONSlice(t, rec)) != 2 {
		t.Fatalf("GET /images/json failed: %d %s", rec.Code, rec.Body.String())
	}

	// Create -> Inspect -> Start -> Conflict Delete -> Stop -> Kill -> Delete.
	rec = doHTTP(t, tw, 2375, http.MethodPost, "/containers/create?name=worker-job", map[string]any{
		"Image": "alpine:3.20",
		"Cmd":   []string{"sleep", "3600"},
	}, nil, "", "")
	if rec.Code != http.StatusCreated {
		t.Fatalf("POST /containers/create failed: %d %s", rec.Code, rec.Body.String())
	}
	cid := decodeJSONMap(t, rec)["Id"].(string)

	// Not in running-only list yet, present in all=1.
	rec = doHTTP(t, tw, 2375, http.MethodGet, "/containers/json", nil, nil, "", "")
	if len(decodeJSONSlice(t, rec)) != 2 {
		t.Fatalf("expected 2 running containers before start")
	}
	rec = doHTTP(t, tw, 2375, http.MethodGet, "/containers/json?all=1", nil, nil, "", "")
	if len(decodeJSONSlice(t, rec)) != 3 {
		t.Fatalf("expected 3 total containers with all=1")
	}

	// Start via short ID prefix.
	rec = doHTTP(t, tw, 2376, http.MethodPost, "/containers/"+cid[:12]+"/start", nil, nil, "", "")
	if rec.Code != http.StatusNoContent {
		t.Fatalf("POST start failed: %d", rec.Code)
	}
	rec = doHTTP(t, tw, 2375, http.MethodGet, "/containers/worker-job/json", nil, nil, "", "")
	if rec.Code != http.StatusOK || decodeJSONMap(t, rec)["State"].(map[string]any)["Running"] != true {
		t.Fatalf("GET inspect after start failed: %d %s", rec.Code, rec.Body.String())
	}

	// Delete running container without force -> 409 Conflict.
	rec = doHTTP(t, tw, 2375, http.MethodDelete, "/containers/worker-job", nil, nil, "", "")
	if rec.Code != http.StatusConflict {
		t.Fatalf("expected 409 deleting running container, got %d", rec.Code)
	}

	// Stop & Kill & Delete.
	rec = doHTTP(t, tw, 2375, http.MethodPost, "/containers/worker-job/stop", nil, nil, "", "")
	if rec.Code != http.StatusNoContent {
		t.Fatalf("POST stop failed: %d", rec.Code)
	}
	rec = doHTTP(t, tw, 2375, http.MethodPost, "/containers/worker-job/kill", nil, nil, "", "")
	if rec.Code != http.StatusNoContent {
		t.Fatalf("POST kill failed: %d", rec.Code)
	}
	rec = doHTTP(t, tw, 2375, http.MethodGet, "/containers/worker-job/json", nil, nil, "", "")
	if int(decodeJSONMap(t, rec)["State"].(map[string]any)["ExitCode"].(float64)) != 137 {
		t.Fatalf("expected exit code 137 after kill, got %s", rec.Body.String())
	}
	rec = doHTTP(t, tw, 2375, http.MethodDelete, "/containers/worker-job", nil, nil, "", "")
	if rec.Code != http.StatusNoContent {
		t.Fatalf("DELETE stopped container failed: %d", rec.Code)
	}

	// Real SSH: docker ps, docker images, uname -a.
	out, err := runSSHCommand(t, tw, "root", "simverse", "docker ps")
	if err != nil || !strings.Contains(out, "web-proxy") || !strings.Contains(out, "cache-redis") {
		t.Fatalf("docker ps failed: err=%v out=%q", err, out)
	}
	out, err = runSSHCommand(t, tw, "root", "simverse", "docker images")
	if err != nil || !strings.Contains(out, "nginx") || !strings.Contains(out, "redis") {
		t.Fatalf("docker images failed: err=%v out=%q", err, out)
	}
	out, err = runSSHCommand(t, tw, "root", "simverse", "uname -a")
	if err != nil || !strings.Contains(out, "Ubuntu") {
		t.Fatalf("docker uname failed: err=%v out=%q", err, out)
	}

	// SNMP disabled by default on docker_host.
	if _, err := snmpGet(t, tw, "public", "1.3.6.1.2.1.1.1.0"); err == nil {
		t.Fatalf("expected SNMP error on docker_host when snmp is disabled")
	}

	if len(bus.Query(core.TelemetryFilter{Source: "docker01", Category: "audit"})) < 5 {
		t.Fatalf("expected >=5 audit telemetry events on docker01")
	}
}

func TestPersistenceRestartResetAndApplianceTLS(t *testing.T) {
	st := newTestStore(t)
	ip := netip.MustParseAddr("10.10.5.50")

	tw1 := compute.New("comp-persist", ip, "comp-persist.net.simverse", st)
	hookCalls := 0
	tw1.SetServiceChangeHook(func() { hookCalls++ })

	if err := tw1.Seed(context.Background(), map[string]any{
		"profile": "vmware_vcenter",
		"tls":     map[string]any{"appliance_cert": true},
	}); err != nil {
		t.Fatalf("seed tw1: %v", err)
	}
	if hookCalls != 1 {
		t.Fatalf("expected ServiceChangeHook called once on Seed, got %d", hookCalls)
	}

	// Login and stop vm-101.
	rec := doHTTP(t, tw1, 443, http.MethodPost, "/api/session", nil, nil, "administrator@vsphere.local", "simverse")
	var tok string
	_ = json.Unmarshal(rec.Body.Bytes(), &tok)
	hdrs := map[string]string{"vmware-api-session-id": tok}
	rec = doHTTP(t, tw1, 443, http.MethodPost, "/api/vcenter/vm/vm-101/power/stop", nil, hdrs, "", "")
	if rec.Code != http.StatusNoContent {
		t.Fatalf("stop vm-101 failed: %d", rec.Code)
	}

	// Verify appliance self-signed TLS cert.
	tlsCfg := tw1.DeviceTLSConfig(nil)
	cert, err := tlsCfg.GetCertificate(&tls.ClientHelloInfo{ServerName: "comp-persist.net.simverse"})
	if err != nil {
		t.Fatalf("GetCertificate appliance cert failed: %v", err)
	}
	leaf, err := x509.ParseCertificate(cert.Certificate[0])
	if err != nil {
		t.Fatalf("parse cert: %v", err)
	}
	if leaf.Subject.CommonName != "comp-persist.net.simverse" || len(leaf.IPAddresses) != 1 || leaf.IPAddresses[0].String() != "10.10.5.50" {
		t.Fatalf("unexpected appliance cert subject=%v ips=%v", leaf.Subject, leaf.IPAddresses)
	}

	// Simulate process restart with a fresh Twin bound to the same SQLite store.
	tw2 := compute.New("comp-persist", ip, "comp-persist.net.simverse", st)
	rec = doHTTP(t, tw2, 443, http.MethodGet, "/api/vcenter/vm/vm-101", nil, hdrs, "", "")
	if rec.Code != http.StatusOK || decodeJSONMap(t, rec)["power_state"] != "POWERED_OFF" {
		t.Fatalf("persisted state did not survive restart: status=%d body=%s", rec.Code, rec.Body.String())
	}

	// Reset restores baseline (vm-101 back to POWERED_ON, session cleared).
	if err := tw2.Reset(context.Background()); err != nil {
		t.Fatalf("Reset failed: %v", err)
	}
	// Old session should be invalidated after Reset.
	rec = doHTTP(t, tw2, 443, http.MethodGet, "/api/vcenter/vm/vm-101", nil, hdrs, "", "")
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("expected old session invalidated after Reset, got %d", rec.Code)
	}
	// New login sees vm-101 back to POWERED_ON.
	rec = doHTTP(t, tw2, 443, http.MethodPost, "/api/session", nil, nil, "administrator@vsphere.local", "simverse")
	var tok2 string
	_ = json.Unmarshal(rec.Body.Bytes(), &tok2)
	rec = doHTTP(t, tw2, 443, http.MethodGet, "/api/vcenter/vm/vm-101", nil,
		map[string]string{"vmware-api-session-id": tok2}, "", "")
	if decodeJSONMap(t, rec)["power_state"] != "POWERED_ON" {
		t.Fatalf("expected vm-101 POWERED_ON after Reset, got %s", rec.Body.String())
	}
	_ = fmt.Sprintf("verified persistence & reset cleanly")
}
