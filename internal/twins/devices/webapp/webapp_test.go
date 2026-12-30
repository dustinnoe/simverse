package webapp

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

	"github.com/dustinnoe/simverse/internal/core"
	"github.com/dustinnoe/simverse/internal/store"
)

func openTestStore(t *testing.T) *store.Store {
	t.Helper()
	dbPath := filepath.Join(t.TempDir(), "webapp-test.db")
	st, err := store.Open(context.Background(), "sqlite://"+dbPath)
	if err != nil {
		t.Fatalf("open test store: %v", err)
	}
	t.Cleanup(func() { _ = st.Close() })
	return st
}

func startHTTPServer(t *testing.T, twin *Twin, port uint16) *httptest.Server {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		twin.HandleCustomHTTP(port, w, r)
	}))
	t.Cleanup(srv.Close)
	return srv
}

func TestConstructorNilStoreAndDefaultNginxProfile(t *testing.T) {
	ip := netip.MustParseAddr("10.10.4.10")
	twin := New("web01", ip, "", nil)

	if twin.ID() != "web01" {
		t.Fatalf("expected id web01, got %q", twin.ID())
	}
	if twin.Vendor() != "webapp" {
		t.Fatalf("expected vendor webapp, got %q", twin.Vendor())
	}
	if twin.IP() != ip {
		t.Fatalf("expected ip %s, got %s", ip, twin.IP())
	}
	if twin.Hostname() != "web01.net.simverse" {
		t.Fatalf("expected default hostname web01.net.simverse, got %q", twin.Hostname())
	}

	if !twin.ServiceEnabled("https") {
		t.Fatalf("expected standard https (:443) enabled by default")
	}
	if twin.ServiceEnabled("ssh") || twin.ServiceEnabled("snmp") {
		t.Fatalf("expected ssh and snmp disabled by default")
	}

	ports := twin.CustomPorts()
	if len(ports) != 1 || ports[0].Network != "http" || ports[0].Port != 80 {
		t.Fatalf("unexpected default custom ports: %+v", ports)
	}

	// Verify SSH and SNMP return errors cleanly.
	c1, c2 := net.Pipe()
	_ = c2.Close()
	if err := twin.HandleSSH(context.Background(), c1); err == nil {
		t.Fatalf("expected HandleSSH error")
	}
	if _, err := twin.HandleSNMP(context.Background(), []byte{0x30, 0x00}); err == nil {
		t.Fatalf("expected HandleSNMP error")
	}

	bus := core.NewTelemetryBus(100)
	twin.SetTelemetryBus(bus)

	srv := startHTTPServer(t, twin, 80)

	resp, err := http.Get(srv.URL + "/")
	if err != nil {
		t.Fatalf("GET /: %v", err)
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(resp.Body)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200, got %d", resp.StatusCode)
	}
	if got := resp.Header.Get("Server"); got != "nginx/1.26.2" {
		t.Fatalf("expected Server nginx/1.26.2, got %q", got)
	}
	if !strings.Contains(string(body), "Welcome to nginx!") {
		t.Fatalf("unexpected nginx root body: %s", string(body))
	}

	// /nginx_status
	stResp, err := http.Get(srv.URL + "/nginx_status")
	if err != nil {
		t.Fatalf("GET /nginx_status: %v", err)
	}
	stBody, _ := io.ReadAll(stResp.Body)
	_ = stResp.Body.Close()
	if stResp.StatusCode != http.StatusOK || !strings.Contains(string(stBody), "Active connections:") {
		t.Fatalf("unexpected /nginx_status: %d %s", stResp.StatusCode, string(stBody))
	}

	// /api/v1/health
	hResp, err := http.Get(srv.URL + "/api/v1/health")
	if err != nil {
		t.Fatalf("GET /api/v1/health: %v", err)
	}
	var health map[string]any
	_ = json.NewDecoder(hResp.Body).Decode(&health)
	_ = hResp.Body.Close()
	if health["status"] != "ok" || health["server"] != "nginx/1.26.2" {
		t.Fatalf("unexpected health payload: %+v", health)
	}

	// Optional :8080/http on nginx_app
	var hookCalls int
	twin.SetServiceChangeHook(func() { hookCalls++ })
	if err := twin.Seed(context.Background(), map[string]any{
		"profile":       "nginx_app",
		"alt_http_port": 8080,
	}); err != nil {
		t.Fatalf("seed nginx_app alt_http_port: %v", err)
	}
	if hookCalls != 1 {
		t.Fatalf("expected service change hook called once, got %d", hookCalls)
	}
	ports = twin.CustomPorts()
	if len(ports) != 2 || ports[0].Port != 80 || ports[1].Port != 8080 {
		t.Fatalf("expected ports 80 and 8080, got %+v", ports)
	}
}

func TestApachePHPWordPressProfile(t *testing.T) {
	ctx := context.Background()
	twin := New("wp01", netip.MustParseAddr("10.10.4.11"), "blog.net.simverse", nil)
	bus := core.NewTelemetryBus(100)
	twin.SetTelemetryBus(bus)

	if err := twin.Seed(ctx, map[string]any{
		"profile": "apache_php",
	}); err != nil {
		t.Fatalf("seed apache_php: %v", err)
	}

	srv := startHTTPServer(t, twin, 80)

	// Root page & headers
	resp, err := http.Get(srv.URL + "/")
	if err != nil {
		t.Fatalf("GET /: %v", err)
	}
	body, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if resp.Header.Get("Server") != "Apache/2.4.62 (Debian)" {
		t.Fatalf("unexpected Server header: %q", resp.Header.Get("Server"))
	}
	if resp.Header.Get("X-Powered-By") != "PHP/8.3.12" {
		t.Fatalf("unexpected X-Powered-By header: %q", resp.Header.Get("X-Powered-By"))
	}
	if !strings.Contains(string(body), "WordPress") {
		t.Fatalf("expected WordPress generator in HTML")
	}

	// /robots.txt
	rbResp, _ := http.Get(srv.URL + "/robots.txt")
	rbBody, _ := io.ReadAll(rbResp.Body)
	_ = rbResp.Body.Close()
	if !strings.Contains(string(rbBody), "Disallow: /wp-admin/") {
		t.Fatalf("unexpected robots.txt: %s", string(rbBody))
	}

	// /wp-json/wp/v2/users
	uResp, _ := http.Get(srv.URL + "/wp-json/wp/v2/users")
	var wpUsers []map[string]any
	_ = json.NewDecoder(uResp.Body).Decode(&wpUsers)
	_ = uResp.Body.Close()
	if len(wpUsers) < 2 || wpUsers[0]["slug"] != "admin" {
		t.Fatalf("unexpected wp users: %+v", wpUsers)
	}

	// /wp-login.php GET + failed POST + successful POST -> /wp-admin/
	gResp, _ := http.Get(srv.URL + "/wp-login.php")
	gBody, _ := io.ReadAll(gResp.Body)
	_ = gResp.Body.Close()
	if gResp.StatusCode != http.StatusOK || !strings.Contains(string(gBody), `name="log"`) {
		t.Fatalf("unexpected GET /wp-login.php: %d", gResp.StatusCode)
	}

	failResp, _ := http.Post(srv.URL+"/wp-login.php", "application/x-www-form-urlencoded", strings.NewReader("log=admin&pwd=wrong"))
	_ = failResp.Body.Close()
	if failResp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("expected 401 on wrong wp-login, got %d", failResp.StatusCode)
	}

	okResp, _ := http.Post(srv.URL+"/wp-login.php", "application/x-www-form-urlencoded", strings.NewReader("log=admin&pwd=simverse"))
	cookies := okResp.Cookies()
	_ = okResp.Body.Close()
	if okResp.StatusCode != http.StatusOK || len(cookies) == 0 {
		t.Fatalf("expected 200 and session cookie on wp-login, got %d cookies=%d", okResp.StatusCode, len(cookies))
	}

	// Use session cookie to access /wp-admin/
	req, _ := http.NewRequest(http.MethodGet, srv.URL+"/wp-admin/", nil)
	for _, c := range cookies {
		req.AddCookie(c)
	}
	admResp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("GET /wp-admin/: %v", err)
	}
	admBody, _ := io.ReadAll(admResp.Body)
	_ = admResp.Body.Close()
	if admResp.StatusCode != http.StatusOK || !strings.Contains(string(admBody), "WordPress Dashboard") {
		t.Fatalf("unexpected /wp-admin/: %d %s", admResp.StatusCode, string(admBody))
	}

	// /xmlrpc.php GET -> 405, POST system.listMethods, POST wp.getUsersBlogs fail + ok
	xGet, _ := http.Get(srv.URL + "/xmlrpc.php")
	_ = xGet.Body.Close()
	if xGet.StatusCode != http.StatusMethodNotAllowed {
		t.Fatalf("expected 405 on GET /xmlrpc.php, got %d", xGet.StatusCode)
	}

	xmlList := `<?xml version="1.0"?><methodCall><methodName>system.listMethods</methodName></methodCall>`
	xListResp, _ := http.Post(srv.URL+"/xmlrpc.php", "text/xml", strings.NewReader(xmlList))
	xListBody, _ := io.ReadAll(xListResp.Body)
	_ = xListResp.Body.Close()
	if !strings.Contains(string(xListBody), "wp.getUsersBlogs") {
		t.Fatalf("unexpected xmlrpc listMethods: %s", string(xListBody))
	}

	xmlBadAuth := `<?xml version="1.0"?><methodCall><methodName>wp.getUsersBlogs</methodName><params><param><value><string>admin</string></value></param><param><value><string>badpass</string></value></param></params></methodCall>`
	xBadResp, _ := http.Post(srv.URL+"/xmlrpc.php", "text/xml", strings.NewReader(xmlBadAuth))
	xBadBody, _ := io.ReadAll(xBadResp.Body)
	_ = xBadResp.Body.Close()
	if !strings.Contains(string(xBadBody), "Incorrect username or password") {
		t.Fatalf("expected xmlrpc auth fault, got %s", string(xBadBody))
	}

	// Verify security telemetry emitted for failed wp-login and failed xmlrpc
	secEvents := bus.Query(core.TelemetryFilter{Source: "wp01", Category: "security"})
	if len(secEvents) < 2 {
		t.Fatalf("expected at least 2 security events, got %d: %+v", len(secEvents), secEvents)
	}
}

func TestIISAspNetProfile(t *testing.T) {
	twin := New("iis01", netip.MustParseAddr("10.10.4.12"), "intranet.net.simverse", nil)
	if err := twin.Seed(context.Background(), map[string]any{
		"profile": "iis_aspnet",
	}); err != nil {
		t.Fatalf("seed iis_aspnet: %v", err)
	}

	srv := startHTTPServer(t, twin, 80)

	resp, err := http.Get(srv.URL + "/Default.aspx")
	if err != nil {
		t.Fatalf("GET /Default.aspx: %v", err)
	}
	body, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200, got %d", resp.StatusCode)
	}
	if resp.Header.Get("Server") != "Microsoft-IIS/10.0" {
		t.Fatalf("unexpected Server: %q", resp.Header.Get("Server"))
	}
	if resp.Header.Get("X-Powered-By") != "ASP.NET" {
		t.Fatalf("unexpected X-Powered-By: %q", resp.Header.Get("X-Powered-By"))
	}
	if resp.Header.Get("X-AspNet-Version") != "4.0.30319" {
		t.Fatalf("unexpected X-AspNet-Version: %q", resp.Header.Get("X-AspNet-Version"))
	}
	if !strings.Contains(string(body), "__VIEWSTATE") {
		t.Fatalf("expected __VIEWSTATE in Default.aspx")
	}

	stResp, _ := http.Get(srv.URL + "/api/v1/status")
	var stJSON map[string]any
	_ = json.NewDecoder(stResp.Body).Decode(&stJSON)
	_ = stResp.Body.Close()
	if stJSON["app_pool"] != "DefaultAppPool" {
		t.Fatalf("unexpected IIS status JSON: %+v", stJSON)
	}
}

func TestTomcatJavaProfile(t *testing.T) {
	ctx := context.Background()
	twin := New("tomcat01", netip.MustParseAddr("10.10.4.13"), "app.net.simverse", nil)
	bus := core.NewTelemetryBus(100)
	twin.SetTelemetryBus(bus)

	if err := twin.Seed(ctx, map[string]any{
		"profile": "tomcat_java",
	}); err != nil {
		t.Fatalf("seed tomcat_java: %v", err)
	}

	ports := twin.CustomPorts()
	if len(ports) != 1 || ports[0].Port != 8080 || ports[0].Network != "http" {
		t.Fatalf("expected tomcat default custom port 8080/http, got %+v", ports)
	}
	if !twin.ServiceEnabled("https") {
		t.Fatalf("expected https (:443) enabled on tomcat_java")
	}

	srv := startHTTPServer(t, twin, 8080)

	// Unauthenticated /manager/html -> 401 Basic Auth + security event
	resp, _ := http.Get(srv.URL + "/manager/html")
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("expected 401 on /manager/html, got %d", resp.StatusCode)
	}
	if !strings.Contains(resp.Header.Get("WWW-Authenticate"), `Basic realm="Tomcat Manager Application"`) {
		t.Fatalf("missing WWW-Authenticate header: %q", resp.Header.Get("WWW-Authenticate"))
	}

	// Authenticated /manager/html -> 200 + audit event
	req, _ := http.NewRequest(http.MethodGet, srv.URL+"/manager/html", nil)
	req.SetBasicAuth("admin", "simverse")
	mgrResp, _ := http.DefaultClient.Do(req)
	mgrBody, _ := io.ReadAll(mgrResp.Body)
	_ = mgrResp.Body.Close()
	if mgrResp.StatusCode != http.StatusOK || !strings.Contains(string(mgrBody), "Tomcat Web Application Manager") {
		t.Fatalf("unexpected /manager/html response: %d %s", mgrResp.StatusCode, string(mgrBody))
	}

	// Deploy a new app via /manager/html/deploy and verify in /manager/text/list
	depReq, _ := http.NewRequest(http.MethodPost, srv.URL+"/manager/html/deploy?path=/billing&displayName=BillingService", nil)
	depReq.SetBasicAuth("admin", "simverse")
	depResp, _ := http.DefaultClient.Do(depReq)
	_ = depResp.Body.Close()
	if depResp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 on deploy, got %d", depResp.StatusCode)
	}

	listReq, _ := http.NewRequest(http.MethodGet, srv.URL+"/manager/text/list", nil)
	listReq.SetBasicAuth("admin", "simverse")
	listResp, _ := http.DefaultClient.Do(listReq)
	listBody, _ := io.ReadAll(listResp.Body)
	_ = listResp.Body.Close()
	if !strings.Contains(string(listBody), "/billing:running:0:BillingService") {
		t.Fatalf("deployed app missing from /manager/text/list: %s", string(listBody))
	}

	// /api/v1/health
	hResp, _ := http.Get(srv.URL + "/api/v1/health")
	var health map[string]any
	_ = json.NewDecoder(hResp.Body).Decode(&health)
	_ = hResp.Body.Close()
	if health["status"] != "UP" {
		t.Fatalf("unexpected tomcat health: %+v", health)
	}

	secEvents := bus.Query(core.TelemetryFilter{Source: "tomcat01", Category: "security"})
	auditEvents := bus.Query(core.TelemetryFilter{Source: "tomcat01", Category: "audit"})
	if len(secEvents) == 0 || len(auditEvents) < 2 {
		t.Fatalf("expected security and audit telemetry, got sec=%d audit=%d", len(secEvents), len(auditEvents))
	}
}

func TestGrafanaDashProfile(t *testing.T) {
	ctx := context.Background()
	twin := New("graf01", netip.MustParseAddr("10.10.4.14"), "metrics.net.simverse", nil)
	bus := core.NewTelemetryBus(100)
	twin.SetTelemetryBus(bus)

	if err := twin.Seed(ctx, map[string]any{
		"profile": "grafana_dash",
		"users": []map[string]any{
			{"username": "admin", "password": "secret", "role": "admin", "api_key": "glsa_admin_token_123"},
			{"username": "viewer", "password": "viewpass", "role": "viewer", "api_key": "glsa_viewer_token_456"},
		},
	}); err != nil {
		t.Fatalf("seed grafana_dash: %v", err)
	}

	ports := twin.CustomPorts()
	if len(ports) != 1 || ports[0].Port != 3000 || ports[0].Network != "http" {
		t.Fatalf("expected grafana default port 3000/http, got %+v", ports)
	}

	srv := startHTTPServer(t, twin, 3000)

	// /api/health (unauthenticated)
	hResp, _ := http.Get(srv.URL + "/api/health")
	var health map[string]any
	_ = json.NewDecoder(hResp.Body).Decode(&health)
	_ = hResp.Body.Close()
	if health["database"] != "ok" || health["version"] != "11.3.1" {
		t.Fatalf("unexpected grafana health: %+v", health)
	}

	// /api/search with Bearer API key
	sReq, _ := http.NewRequest(http.MethodGet, srv.URL+"/api/search?tag=prod", nil)
	sReq.Header.Set("Authorization", "Bearer glsa_admin_token_123")
	sResp, _ := http.DefaultClient.Do(sReq)
	var searchRes []map[string]any
	_ = json.NewDecoder(sResp.Body).Decode(&searchRes)
	_ = sResp.Body.Close()
	if sResp.StatusCode != http.StatusOK || len(searchRes) != 1 || searchRes[0]["uid"] != "infra-overview" {
		t.Fatalf("unexpected /api/search: %d %+v", sResp.StatusCode, searchRes)
	}

	// GET /api/dashboards/uid/infra-overview with Basic Auth
	dReq, _ := http.NewRequest(http.MethodGet, srv.URL+"/api/dashboards/uid/infra-overview", nil)
	dReq.SetBasicAuth("admin", "secret")
	dResp, _ := http.DefaultClient.Do(dReq)
	var dash map[string]any
	_ = json.NewDecoder(dResp.Body).Decode(&dash)
	_ = dResp.Body.Close()
	if dResp.StatusCode != http.StatusOK || dash["dashboard"] == nil {
		t.Fatalf("unexpected dashboard response: %d %+v", dResp.StatusCode, dash)
	}

	// POST /api/dashboards/db create new dashboard
	newDashPayload := `{"dashboard":{"uid":"k8s-pods","title":"Kubernetes Pods","tags":["k8s"]},"folderTitle":"Platform"}`
	cReq, _ := http.NewRequest(http.MethodPost, srv.URL+"/api/dashboards/db", strings.NewReader(newDashPayload))
	cReq.Header.Set("Authorization", "Bearer glsa_admin_token_123")
	cReq.Header.Set("Content-Type", "application/json")
	cResp, _ := http.DefaultClient.Do(cReq)
	_ = cResp.Body.Close()
	if cResp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 creating dashboard, got %d", cResp.StatusCode)
	}

	// Verify newly created dashboard is returned
	getNewReq, _ := http.NewRequest(http.MethodGet, srv.URL+"/api/dashboards/uid/k8s-pods", nil)
	getNewReq.Header.Set("Authorization", "Bearer glsa_admin_token_123")
	getNewResp, _ := http.DefaultClient.Do(getNewReq)
	_ = getNewResp.Body.Close()
	if getNewResp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 fetching created dashboard, got %d", getNewResp.StatusCode)
	}

	// GET /api/datasources + POST /api/datasources
	dsReq, _ := http.NewRequest(http.MethodGet, srv.URL+"/api/datasources", nil)
	dsReq.Header.Set("Authorization", "Bearer glsa_admin_token_123")
	dsResp, _ := http.DefaultClient.Do(dsReq)
	var dsList []map[string]any
	_ = json.NewDecoder(dsResp.Body).Decode(&dsList)
	_ = dsResp.Body.Close()
	if len(dsList) < 2 {
		t.Fatalf("expected default datasources, got %+v", dsList)
	}

	// /api/org/users: viewer should get 403, admin gets 200
	vReq, _ := http.NewRequest(http.MethodGet, srv.URL+"/api/org/users", nil)
	vReq.Header.Set("Authorization", "Bearer glsa_viewer_token_456")
	vResp, _ := http.DefaultClient.Do(vReq)
	_ = vResp.Body.Close()
	if vResp.StatusCode != http.StatusForbidden {
		t.Fatalf("expected 403 for non-admin on /api/org/users, got %d", vResp.StatusCode)
	}

	aReq, _ := http.NewRequest(http.MethodGet, srv.URL+"/api/org/users", nil)
	aReq.Header.Set("Authorization", "Bearer glsa_admin_token_123")
	aResp, _ := http.DefaultClient.Do(aReq)
	var orgUsers []map[string]any
	_ = json.NewDecoder(aResp.Body).Decode(&orgUsers)
	_ = aResp.Body.Close()
	if aResp.StatusCode != http.StatusOK || len(orgUsers) != 2 {
		t.Fatalf("unexpected /api/org/users: %d %+v", aResp.StatusCode, orgUsers)
	}
}

func TestJenkinsCIProfileAndStatefulBuilds(t *testing.T) {
	ctx := context.Background()
	st := openTestStore(t)
	twin := New("ci01", netip.MustParseAddr("10.10.4.15"), "jenkins.net.simverse", st)
	bus := core.NewTelemetryBus(100)
	twin.SetTelemetryBus(bus)

	if err := twin.Seed(ctx, map[string]any{
		"profile": "jenkins_ci",
	}); err != nil {
		t.Fatalf("seed jenkins_ci: %v", err)
	}

	ports := twin.CustomPorts()
	if len(ports) != 1 || ports[0].Port != 8080 {
		t.Fatalf("expected jenkins port 8080, got %+v", ports)
	}

	srv := startHTTPServer(t, twin, 8080)

	// /api/json + X-Jenkins header
	apiResp, err := http.Get(srv.URL + "/api/json")
	if err != nil {
		t.Fatalf("GET /api/json: %v", err)
	}
	var rootAPI map[string]any
	_ = json.NewDecoder(apiResp.Body).Decode(&rootAPI)
	_ = apiResp.Body.Close()
	if apiResp.Header.Get("X-Jenkins") != "2.479.1" {
		t.Fatalf("expected X-Jenkins 2.479.1, got %q", apiResp.Header.Get("X-Jenkins"))
	}
	if rootAPI["mode"] != "NORMAL" {
		t.Fatalf("unexpected /api/json: %+v", rootAPI)
	}

	// /crumbIssuer/api/json
	crResp, _ := http.Get(srv.URL + "/crumbIssuer/api/json")
	var crumb map[string]any
	_ = json.NewDecoder(crResp.Body).Decode(&crumb)
	_ = crResp.Body.Close()
	if crumb["crumbRequestField"] != "Jenkins-Crumb" || crumb["crumb"] == "" {
		t.Fatalf("unexpected crumbIssuer response: %+v", crumb)
	}

	// POST /job/deploy-prod/build without auth -> 401 + security event
	noAuthResp, _ := http.Post(srv.URL+"/job/deploy-prod/build", "", nil)
	_ = noAuthResp.Body.Close()
	if noAuthResp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("expected 401 on unauthenticated build trigger, got %d", noAuthResp.StatusCode)
	}

	// POST /job/deploy-prod/buildWithParameters with Basic Auth -> 201 Created + build #2 + audit event
	bReq, _ := http.NewRequest(http.MethodPost, srv.URL+"/job/deploy-prod/buildWithParameters?ENV=staging&TAG=v2.1.0", nil)
	bReq.SetBasicAuth("admin", "simverse")
	bResp, err := http.DefaultClient.Do(bReq)
	if err != nil {
		t.Fatalf("POST build: %v", err)
	}
	var buildResult map[string]any
	_ = json.NewDecoder(bResp.Body).Decode(&buildResult)
	_ = bResp.Body.Close()
	if bResp.StatusCode != http.StatusCreated {
		t.Fatalf("expected 201 Created, got %d", bResp.StatusCode)
	}
	if int(buildResult["build_number"].(float64)) != 2 {
		t.Fatalf("expected build_number 2, got %+v", buildResult)
	}

	// Inspect /job/deploy-prod/api/json and /job/deploy-prod/2/consoleText
	jResp, _ := http.Get(srv.URL + "/job/deploy-prod/api/json")
	var jobAPI map[string]any
	_ = json.NewDecoder(jResp.Body).Decode(&jobAPI)
	_ = jResp.Body.Close()
	if int(jobAPI["nextBuildNumber"].(float64)) != 3 {
		t.Fatalf("expected nextBuildNumber 3, got %+v", jobAPI)
	}

	conResp, _ := http.Get(srv.URL + "/job/deploy-prod/2/consoleText")
	conBody, _ := io.ReadAll(conResp.Body)
	_ = conResp.Body.Close()
	if !strings.Contains(string(conBody), "Started by user admin") || !strings.Contains(string(conBody), "staging") {
		t.Fatalf("unexpected consoleText: %s", string(conBody))
	}

	// Verify audit telemetry for build trigger
	auditEvents := bus.Query(core.TelemetryFilter{Source: "ci01", Category: "audit"})
	if len(auditEvents) == 0 || !strings.Contains(auditEvents[0].Message, "deploy-prod #2") {
		t.Fatalf("expected jenkins build audit event, got %+v", auditEvents)
	}

	// Persistence check: create a brand new Twin pointing at the same SQLite store
	reloaded := New("ci01", netip.MustParseAddr("10.10.4.15"), "jenkins.net.simverse", st)
	srv2 := startHTTPServer(t, reloaded, 8080)
	rResp, _ := http.Get(srv2.URL + "/job/deploy-prod/2/api/json")
	var persistedBuild map[string]any
	_ = json.NewDecoder(rResp.Body).Decode(&persistedBuild)
	_ = rResp.Body.Close()
	if rResp.StatusCode != http.StatusOK || int(persistedBuild["number"].(float64)) != 2 {
		t.Fatalf("persisted build #2 not found after reload: %d %+v", rResp.StatusCode, persistedBuild)
	}
}

func TestCustomHeadersAuthRoutesPersistenceAndReset(t *testing.T) {
	ctx := context.Background()
	st := openTestStore(t)
	twin := New("custom01", netip.MustParseAddr("10.10.4.20"), "api.net.simverse", st)
	bus := core.NewTelemetryBus(100)
	twin.SetTelemetryBus(bus)

	if err := twin.Seed(ctx, map[string]any{
		"profile":       "nginx_app",
		"server_header": "CustomEdgeProxy/3.0",
		"powered_by":    "SimverseGW",
		"extra_headers": map[string]any{
			"X-Env":       "staging",
			"X-Request-A": "enabled",
		},
		"http_port":    8000,
		"https_port":   8443,
		"enable_http":  true,
		"enable_https": true,
		"users": []map[string]any{
			{"username": "alice", "password": "pw1", "role": "admin", "api_key": "key-alice"},
			{"username": "bob", "password": "pw2", "role": "user", "api_key": "key-bob"},
		},
		"routes": []map[string]any{
			{
				"method":       "GET",
				"path":         "/api/v2/banner",
				"status":       202,
				"content_type": "application/json",
				"body":         `{"banner":"hello-custom"}`,
				"headers":      map[string]any{"X-Route-Tag": "v2"},
			},
			{
				"method":       "GET",
				"path":         "/api/v2/secret",
				"status":       200,
				"content_type": "application/json",
				"body":         `{"secret":"top-secret"}`,
				"require_auth": true,
			},
		},
	}); err != nil {
		t.Fatalf("seed custom01: %v", err)
	}

	// Custom HTTPS port (8443 != 443) -> ServiceEnabled("https") is false, CustomPorts has 8000/http & 8443/https
	if twin.ServiceEnabled("https") {
		t.Fatalf("expected standard :443 https disabled when https_port=8443")
	}
	ports := twin.CustomPorts()
	if len(ports) != 2 || ports[0].Port != 8000 || ports[0].Network != "http" || ports[1].Port != 8443 || ports[1].Network != "https" {
		t.Fatalf("unexpected custom ports: %+v", ports)
	}

	srv := startHTTPServer(t, twin, 8000)

	// Custom route + global headers
	bResp, err := http.Get(srv.URL + "/api/v2/banner")
	if err != nil {
		t.Fatalf("GET /api/v2/banner: %v", err)
	}
	bBody, _ := io.ReadAll(bResp.Body)
	_ = bResp.Body.Close()
	if bResp.StatusCode != http.StatusAccepted {
		t.Fatalf("expected 202, got %d", bResp.StatusCode)
	}
	if bResp.Header.Get("Server") != "CustomEdgeProxy/3.0" ||
		bResp.Header.Get("X-Powered-By") != "SimverseGW" ||
		bResp.Header.Get("X-Env") != "staging" ||
		bResp.Header.Get("X-Route-Tag") != "v2" {
		t.Fatalf("unexpected headers: %+v", bResp.Header)
	}
	if string(bBody) != `{"banner":"hello-custom"}` {
		t.Fatalf("unexpected body: %s", string(bBody))
	}

	// Protected custom route without auth -> 401
	sUnauth, _ := http.Get(srv.URL + "/api/v2/secret")
	_ = sUnauth.Body.Close()
	if sUnauth.StatusCode != http.StatusUnauthorized {
		t.Fatalf("expected 401 on protected route, got %d", sUnauth.StatusCode)
	}

	// Session login via POST /login -> cookie -> protected route + /api/v1/me -> logout -> rejected
	badLogin, _ := http.Post(srv.URL+"/login", "application/json", strings.NewReader(`{"username":"alice","password":"wrong"}`))
	_ = badLogin.Body.Close()
	if badLogin.StatusCode != http.StatusUnauthorized {
		t.Fatalf("expected 401 on bad login, got %d", badLogin.StatusCode)
	}

	goodLogin, _ := http.Post(srv.URL+"/login", "application/json", strings.NewReader(`{"username":"alice","password":"pw1"}`))
	loginCookies := goodLogin.Cookies()
	_ = goodLogin.Body.Close()
	if goodLogin.StatusCode != http.StatusOK || len(loginCookies) == 0 {
		t.Fatalf("expected 200 + session cookie on login, got %d", goodLogin.StatusCode)
	}

	secReq, _ := http.NewRequest(http.MethodGet, srv.URL+"/api/v2/secret", nil)
	secReq.AddCookie(loginCookies[0])
	secResp, _ := http.DefaultClient.Do(secReq)
	secBody, _ := io.ReadAll(secResp.Body)
	_ = secResp.Body.Close()
	if secResp.StatusCode != http.StatusOK || !strings.Contains(string(secBody), "top-secret") {
		t.Fatalf("expected 200 with session cookie, got %d %s", secResp.StatusCode, string(secBody))
	}

	// Dynamic runtime route creation via POST /api/v1/routes (admin auth via Bearer API key)
	newRoute := `{"method":"GET","path":"/api/v2/dynamic","status":200,"body":"{\"live\":true}"}`
	rReq, _ := http.NewRequest(http.MethodPost, srv.URL+"/api/v1/routes", bytes.NewBufferString(newRoute))
	rReq.Header.Set("Authorization", "Bearer key-alice")
	rReq.Header.Set("Content-Type", "application/json")
	rResp, _ := http.DefaultClient.Do(rReq)
	_ = rResp.Body.Close()
	if rResp.StatusCode != http.StatusCreated {
		t.Fatalf("expected 201 on dynamic route creation, got %d", rResp.StatusCode)
	}

	// Reload from SQLite store and verify dynamic route survived restart
	reloaded := New("custom01", netip.MustParseAddr("10.10.4.20"), "api.net.simverse", st)
	srv2 := startHTTPServer(t, reloaded, 8000)
	dynResp, _ := http.Get(srv2.URL + "/api/v2/dynamic")
	dynBody, _ := io.ReadAll(dynResp.Body)
	_ = dynResp.Body.Close()
	if dynResp.StatusCode != http.StatusOK || !strings.Contains(string(dynBody), `"live":true`) {
		t.Fatalf("dynamic route did not persist: %d %s", dynResp.StatusCode, string(dynBody))
	}

	// Logout clears session
	loReq, _ := http.NewRequest(http.MethodPost, srv2.URL+"/logout", nil)
	loReq.AddCookie(loginCookies[0])
	loResp, _ := http.DefaultClient.Do(loReq)
	_ = loResp.Body.Close()

	afterLoReq, _ := http.NewRequest(http.MethodGet, srv2.URL+"/api/v2/secret", nil)
	afterLoReq.AddCookie(loginCookies[0])
	afterLoResp, _ := http.DefaultClient.Do(afterLoReq)
	_ = afterLoResp.Body.Close()
	if afterLoResp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("expected 401 after logout, got %d", afterLoResp.StatusCode)
	}

	// Reset restores baseline nginx_app state and wipes custom routes
	var resetHooks int
	reloaded.SetServiceChangeHook(func() { resetHooks++ })
	if err := reloaded.Reset(ctx); err != nil {
		t.Fatalf("Reset: %v", err)
	}
	if resetHooks != 1 {
		t.Fatalf("expected service change hook on Reset")
	}
	if !reloaded.ServiceEnabled("https") {
		t.Fatalf("expected baseline https (:443) restored after Reset")
	}
	postResetResp, _ := http.Get(srv2.URL + "/api/v2/dynamic")
	_ = postResetResp.Body.Close()
	if postResetResp.StatusCode != http.StatusNotFound {
		t.Fatalf("expected 404 for custom route after Reset, got %d", postResetResp.StatusCode)
	}
	if postResetResp.Header.Get("Server") != "nginx/1.26.2" {
		t.Fatalf("expected baseline Server header after Reset, got %q", postResetResp.Header.Get("Server"))
	}
}

func TestTLSCertAndMinVersionNegotiation(t *testing.T) {
	ctx := context.Background()
	ip := netip.MustParseAddr("10.10.4.30")
	twin := New("tls01", ip, "secure.net.simverse", nil)

	// 1. Self-signed appliance cert with custom subject_cn and min_version 1.3
	if err := twin.Seed(ctx, map[string]any{
		"profile": "nginx_app",
		"tls": map[string]any{
			"appliance_cert": true,
			"subject_cn":     "portal.corp.internal",
			"min_version":    "1.3",
		},
	}); err != nil {
		t.Fatalf("seed tls 1.3: %v", err)
	}

	tlsCfg := twin.DeviceTLSConfig(nil)
	if tlsCfg.MinVersion != tls.VersionTLS13 {
		t.Fatalf("expected MinVersion TLS 1.3, got 0x%x", tlsCfg.MinVersion)
	}

	rawLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	tlsLn := tls.NewListener(rawLn, tlsCfg)
	httpSrv := &http.Server{
		Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			twin.HandleHTTP(w, r)
		}),
	}
	go func() { _ = httpSrv.Serve(tlsLn) }()
	t.Cleanup(func() { _ = httpSrv.Close() })

	// TLS 1.2 client should be rejected when min_version is 1.3.
	client12 := &http.Client{
		Transport: &http.Transport{
			TLSClientConfig: &tls.Config{
				InsecureSkipVerify: true,
				MaxVersion:         tls.VersionTLS12,
			},
		},
	}
	if _, err := client12.Get("https://" + rawLn.Addr().String() + "/api/v1/health"); err == nil {
		t.Fatalf("expected TLS 1.2 client to fail against min_version 1.3")
	}

	// TLS 1.3 client should succeed and observe custom SubjectCN and IP SAN.
	client13 := &http.Client{
		Transport: &http.Transport{
			TLSClientConfig: &tls.Config{
				InsecureSkipVerify: true,
				MinVersion:         tls.VersionTLS13,
			},
		},
	}
	resp, err := client13.Get("https://" + rawLn.Addr().String() + "/api/v1/health")
	if err != nil {
		t.Fatalf("TLS 1.3 GET failed: %v", err)
	}
	_ = resp.Body.Close()
	if resp.TLS == nil || len(resp.TLS.PeerCertificates) == 0 {
		t.Fatalf("missing TLS peer certificate")
	}
	leaf := resp.TLS.PeerCertificates[0]
	if leaf.Subject.CommonName != "portal.corp.internal" {
		t.Fatalf("expected Subject CN portal.corp.internal, got %q", leaf.Subject.CommonName)
	}
	if len(leaf.IPAddresses) == 0 || leaf.IPAddresses[0].String() != "10.10.4.30" {
		t.Fatalf("expected IP SAN 10.10.4.30, got %+v", leaf.IPAddresses)
	}

	// 2. Re-seed with min_version 1.0 (legacy TLS testing) and verify TLS 1.0 handshake succeeds
	// dynamically via GetConfigForClient without restarting the listener.
	if err := twin.Seed(ctx, map[string]any{
		"profile": "iis_aspnet",
		"tls": map[string]any{
			"appliance_cert": true,
			"subject_cn":     "legacy.corp.internal",
			"min_version":    "1.0",
		},
	}); err != nil {
		t.Fatalf("seed tls 1.0: %v", err)
	}

	client10 := &http.Client{
		Transport: &http.Transport{
			TLSClientConfig: &tls.Config{
				InsecureSkipVerify: true,
				MinVersion:         tls.VersionTLS10,
				MaxVersion:         tls.VersionTLS10,
				CipherSuites:       legacyAndStandardCipherSuites(),
			},
		},
	}
	resp10, err := client10.Get("https://" + rawLn.Addr().String() + "/api/health")
	if err != nil {
		t.Fatalf("TLS 1.0 GET failed: %v", err)
	}
	_ = resp10.Body.Close()
	if resp10.TLS == nil || resp10.TLS.Version != tls.VersionTLS10 {
		t.Fatalf("expected negotiated TLS 1.0, got %+v", resp10.TLS)
	}
	if resp10.TLS.PeerCertificates[0].Subject.CommonName != "legacy.corp.internal" {
		t.Fatalf("expected updated CN legacy.corp.internal, got %q", resp10.TLS.PeerCertificates[0].Subject.CommonName)
	}
}

func TestPortTogglesWildcardRoutesAndAdditionalMutations(t *testing.T) {
	ctx := context.Background()
	twin := New("edge01", netip.MustParseAddr("10.10.4.40"), "edge.net.simverse", nil)
	bus := core.NewTelemetryBus(100)
	twin.SetTelemetryBus(bus)

	// Disable HTTPS, keep HTTP on 8081 with wildcard route.
	if err := twin.Seed(ctx, map[string]any{
		"profile":      "nginx_app",
		"http_port":    8081,
		"enable_http":  true,
		"enable_https": false,
		"routes": []map[string]any{
			{
				"method":       "*",
				"path":         "/static/*",
				"status":       200,
				"content_type": "text/plain; charset=utf-8",
				"body":         "static-asset",
			},
		},
	}); err != nil {
		t.Fatalf("seed edge01: %v", err)
	}

	if twin.ServiceEnabled("https") {
		t.Fatalf("expected https disabled")
	}
	ports := twin.CustomPorts()
	if len(ports) != 1 || ports[0].Port != 8081 || ports[0].Network != "http" {
		t.Fatalf("expected single http port 8081, got %+v", ports)
	}

	srv := startHTTPServer(t, twin, 8081)

	// Wildcard route match
	wResp, _ := http.Get(srv.URL + "/static/js/app.bundle.js")
	wBody, _ := io.ReadAll(wResp.Body)
	_ = wResp.Body.Close()
	if wResp.StatusCode != http.StatusOK || string(wBody) != "static-asset" {
		t.Fatalf("wildcard route mismatch: %d %q", wResp.StatusCode, string(wBody))
	}

	// X-API-Key authentication on /api/v1/me and DELETE /api/v1/routes
	meReq, _ := http.NewRequest(http.MethodGet, srv.URL+"/api/v1/me", nil)
	meReq.Header.Set("X-API-Key", "sv-admin-key-edge01")
	meResp, _ := http.DefaultClient.Do(meReq)
	var me map[string]any
	_ = json.NewDecoder(meResp.Body).Decode(&me)
	_ = meResp.Body.Close()
	if meResp.StatusCode != http.StatusOK || me["username"] != "admin" {
		t.Fatalf("unexpected /api/v1/me response: %d %+v", meResp.StatusCode, me)
	}

	delReq, _ := http.NewRequest(http.MethodDelete, srv.URL+"/api/v1/routes?path=/static/*", nil)
	delReq.Header.Set("X-API-Key", "sv-admin-key-edge01")
	delResp, _ := http.DefaultClient.Do(delReq)
	_ = delResp.Body.Close()
	if delResp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 deleting route, got %d", delResp.StatusCode)
	}

	afterDel, _ := http.Get(srv.URL + "/static/js/app.bundle.js")
	_ = afterDel.Body.Close()
	if afterDel.StatusCode != http.StatusNotFound {
		t.Fatalf("expected 404 after deleting wildcard route, got %d", afterDel.StatusCode)
	}

	// Verify fallback TLS config delegation when appliance_cert is false.
	fallbackCalled := false
	stubCert := &tls.Certificate{}
	fallback := &tls.Config{
		GetCertificate: func(*tls.ClientHelloInfo) (*tls.Certificate, error) {
			fallbackCalled = true
			return stubCert, nil
		},
	}
	fallbackCfg := twin.DeviceTLSConfig(fallback)
	if fallbackCfg == nil {
		t.Fatalf("expected non-nil TLS config")
	}
	cert, err := fallbackCfg.GetCertificate(&tls.ClientHelloInfo{ServerName: "edge.net.simverse"})
	if err != nil || cert != stubCert || !fallbackCalled {
		t.Fatalf("expected fallback CA cert delegation, got err=%v called=%v", err, fallbackCalled)
	}
}

