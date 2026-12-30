package compute

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"
)

func (t *Twin) handleK8sAPIHTTP(w http.ResponseWriter, r *http.Request) {
	path := strings.TrimSuffix(r.URL.Path, "/")
	if path == "" {
		path = "/"
	}

	// Health probes are unauthenticated.
	switch path {
	case "/healthz", "/livez", "/readyz":
		if r.Method == http.MethodGet {
			w.Header().Set("Content-Type", "text/plain; charset=utf-8")
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte("ok"))
			return
		}
	case "/version":
		if r.Method == http.MethodGet {
			// If Authorization is supplied, validate it; otherwise allow discovery.
			if strings.TrimSpace(r.Header.Get("Authorization")) != "" && !t.authenticateK8sBearer(r) {
				t.emitTelemetry("auth", "warn", "kubernetes",
					"Kubernetes API invalid Bearer token on /version",
					map[string]any{"path": path, "remote_addr": r.RemoteAddr})
				writeK8sStatus(w, http.StatusUnauthorized, "Unauthorized", "Unauthorized")
				return
			}
			t.mu.Lock()
			st := t.loadStateLocked(r.Context())
			t.mu.Unlock()
			gitVer := st.ProductVersion
			if !strings.HasPrefix(gitVer, "v") {
				gitVer = "v" + gitVer
			}
			major, minor := "1", "31"
			trimmed := strings.TrimPrefix(gitVer, "v")
			if parts := strings.Split(trimmed, "."); len(parts) >= 2 {
				major, minor = parts[0], parts[1]
			}
			writeJSON(w, http.StatusOK, map[string]any{
				"major":      major,
				"minor":      minor,
				"gitVersion": gitVer,
				"gitCommit":  st.Build,
				"buildDate":  "2024-10-22T20:20:00Z",
				"goVersion":  "go1.23.2",
				"compiler":   "gc",
				"platform":   "linux/amd64",
			})
			return
		}
	}

	// All /api/* and /apis/* endpoints require Bearer token authentication.
	if !t.authenticateK8sBearer(r) {
		t.emitTelemetry("auth", "warn", "kubernetes",
			fmt.Sprintf("Kubernetes API unauthorized request to %s %s", r.Method, r.URL.Path),
			map[string]any{"method": r.Method, "path": r.URL.Path, "remote_addr": r.RemoteAddr})
		writeK8sStatus(w, http.StatusUnauthorized, "Unauthorized", "Unauthorized")
		return
	}

	switch {
	case path == "/api/v1/namespaces":
		switch r.Method {
		case http.MethodGet:
			t.handleK8sListNamespaces(w, r)
		case http.MethodPost:
			t.handleK8sCreateNamespace(w, r)
		default:
			writeK8sStatus(w, http.StatusMethodNotAllowed, "MethodNotAllowed", "method not allowed")
		}

	case path == "/api/v1/nodes":
		if r.Method == http.MethodGet {
			t.handleK8sListNodes(w, r)
		} else {
			writeK8sStatus(w, http.StatusMethodNotAllowed, "MethodNotAllowed", "method not allowed")
		}

	case strings.HasPrefix(path, "/api/v1/nodes/"):
		nodeName := strings.TrimPrefix(path, "/api/v1/nodes/")
		switch r.Method {
		case http.MethodGet:
			t.handleK8sGetNode(w, r, nodeName)
		case http.MethodPatch:
			t.handleK8sPatchNode(w, r, nodeName)
		default:
			writeK8sStatus(w, http.StatusMethodNotAllowed, "MethodNotAllowed", "method not allowed")
		}

	case path == "/api/v1/pods" && r.Method == http.MethodGet:
		t.handleK8sListPods(w, r, "")

	case strings.HasPrefix(path, "/api/v1/namespaces/"):
		t.handleK8sNamespacedCore(w, r, strings.TrimPrefix(path, "/api/v1/namespaces/"))

	case strings.HasPrefix(path, "/apis/apps/v1/namespaces/"):
		t.handleK8sNamespacedApps(w, r, strings.TrimPrefix(path, "/apis/apps/v1/namespaces/"))

	default:
		writeK8sStatus(w, http.StatusNotFound, "NotFound", fmt.Sprintf("the server could not find the requested resource (%s)", path))
	}
}

func (t *Twin) handleKubeletHTTP(w http.ResponseWriter, r *http.Request) {
	path := strings.TrimSuffix(r.URL.Path, "/")
	if path == "" {
		path = "/"
	}

	if path == "/healthz" && r.Method == http.MethodGet {
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("ok"))
		return
	}

	if path == "/pods" && r.Method == http.MethodGet {
		t.mu.Lock()
		st := t.loadStateLocked(r.Context())
		anon := st.KubeletAnonymousAuth
		t.mu.Unlock()

		if !anon && !t.authenticateK8sBearer(r) {
			t.emitTelemetry("auth", "warn", "kubelet",
				"Kubelet unauthorized request to GET /pods",
				map[string]any{"path": path, "remote_addr": r.RemoteAddr})
			writeK8sStatus(w, http.StatusUnauthorized, "Unauthorized", "Unauthorized")
			return
		}
		t.handleK8sListPods(w, r, "")
		return
	}

	writeK8sStatus(w, http.StatusNotFound, "NotFound", fmt.Sprintf("kubelet endpoint %s not found", path))
}

func (t *Twin) authenticateK8sBearer(r *http.Request) bool {
	hdr := strings.TrimSpace(r.Header.Get("Authorization"))
	if !strings.HasPrefix(hdr, "Bearer ") {
		return false
	}
	token := strings.TrimSpace(strings.TrimPrefix(hdr, "Bearer "))
	if token == "" {
		return false
	}
	t.mu.Lock()
	expected := t.loadStateLocked(r.Context()).effectiveK8sToken()
	t.mu.Unlock()
	return token == expected
}

func (t *Twin) handleK8sListNamespaces(w http.ResponseWriter, r *http.Request) {
	t.mu.Lock()
	st := t.loadStateLocked(r.Context())
	t.mu.Unlock()

	items := make([]map[string]any, 0, len(st.K8sNamespaces))
	for _, ns := range st.K8sNamespaces {
		items = append(items, k8sNamespaceObj(ns))
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"apiVersion": "v1",
		"kind":       "NamespaceList",
		"items":      items,
	})
}

func (t *Twin) handleK8sCreateNamespace(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Metadata K8sObjectMeta `json:"metadata"`
	}
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
		writeK8sStatus(w, http.StatusBadRequest, "BadRequest", "invalid JSON payload")
		return
	}
	name := strings.TrimSpace(body.Metadata.Name)
	if name == "" {
		writeK8sStatus(w, http.StatusUnprocessableEntity, "Invalid", "metadata.name is required")
		return
	}

	t.mu.Lock()
	st := t.loadStateLocked(r.Context())
	for _, existing := range st.K8sNamespaces {
		if existing.Metadata.Name == name {
			t.mu.Unlock()
			writeK8sStatus(w, http.StatusConflict, "AlreadyExists", fmt.Sprintf("namespaces %q already exists", name))
			return
		}
	}
	ns := K8sNamespace{
		Metadata: K8sObjectMeta{
			Name:              name,
			UID:               deterministicUUID(t.id, "ns-"+name),
			Labels:            body.Metadata.Labels,
			Annotations:       body.Metadata.Annotations,
			CreationTimestamp: time.Now().UTC().Format(time.RFC3339),
		},
		Phase: "Active",
	}
	st.K8sNamespaces = append(st.K8sNamespaces, ns)
	err := t.saveStateLocked(r.Context(), st)
	t.mu.Unlock()
	if err != nil {
		writeK8sStatus(w, http.StatusInternalServerError, "InternalError", err.Error())
		return
	}

	t.emitTelemetry("audit", "info", "kubernetes",
		fmt.Sprintf("Kubernetes namespace %q created", name),
		map[string]any{"resource": "namespaces", "action": "create", "name": name})
	writeJSON(w, http.StatusCreated, k8sNamespaceObj(ns))
}

func (t *Twin) handleK8sListNodes(w http.ResponseWriter, r *http.Request) {
	t.mu.Lock()
	st := t.loadStateLocked(r.Context())
	t.mu.Unlock()

	items := make([]map[string]any, 0, len(st.K8sNodes))
	for _, n := range st.K8sNodes {
		items = append(items, k8sNodeObj(n))
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"apiVersion": "v1",
		"kind":       "NodeList",
		"items":      items,
	})
}

func (t *Twin) handleK8sGetNode(w http.ResponseWriter, r *http.Request, name string) {
	t.mu.Lock()
	st := t.loadStateLocked(r.Context())
	t.mu.Unlock()
	for _, n := range st.K8sNodes {
		if n.Metadata.Name == name {
			writeJSON(w, http.StatusOK, k8sNodeObj(n))
			return
		}
	}
	writeK8sStatus(w, http.StatusNotFound, "NotFound", fmt.Sprintf("nodes %q not found", name))
}

func (t *Twin) handleK8sPatchNode(w http.ResponseWriter, r *http.Request, name string) {
	raw, err := io.ReadAll(r.Body)
	if err != nil {
		writeK8sStatus(w, http.StatusBadRequest, "BadRequest", "failed reading patch body")
		return
	}

	t.mu.Lock()
	st := t.loadStateLocked(r.Context())
	idx := -1
	for i, n := range st.K8sNodes {
		if n.Metadata.Name == name {
			idx = i
			break
		}
	}
	if idx < 0 {
		t.mu.Unlock()
		writeK8sStatus(w, http.StatusNotFound, "NotFound", fmt.Sprintf("nodes %q not found", name))
		return
	}

	prevUnsched := st.K8sNodes[idx].Unschedulable
	unschedChanged := false

	trimmed := strings.TrimSpace(string(raw))
	if strings.HasPrefix(trimmed, "[") {
		// RFC 6902 JSON Patch
		var ops []struct {
			Op    string `json:"op"`
			Path  string `json:"path"`
			Value any    `json:"value"`
		}
		if err := json.Unmarshal(raw, &ops); err != nil {
			t.mu.Unlock()
			writeK8sStatus(w, http.StatusBadRequest, "BadRequest", "invalid JSON patch")
			return
		}
		for _, op := range ops {
			if op.Path == "/spec/unschedulable" {
				if v, ok := op.Value.(bool); ok {
					st.K8sNodes[idx].Unschedulable = v
					unschedChanged = true
				}
			}
		}
	} else {
		// Strategic Merge Patch / Merge Patch
		var patch struct {
			Metadata *struct {
				Labels      map[string]string `json:"labels"`
				Annotations map[string]string `json:"annotations"`
			} `json:"metadata"`
			Spec *struct {
				Unschedulable *bool `json:"unschedulable"`
			} `json:"spec"`
		}
		if err := json.Unmarshal(raw, &patch); err != nil {
			t.mu.Unlock()
			writeK8sStatus(w, http.StatusBadRequest, "BadRequest", "invalid merge patch")
			return
		}
		if patch.Spec != nil && patch.Spec.Unschedulable != nil {
			st.K8sNodes[idx].Unschedulable = *patch.Spec.Unschedulable
			unschedChanged = true
		}
		if patch.Metadata != nil {
			if len(patch.Metadata.Labels) > 0 {
				if st.K8sNodes[idx].Metadata.Labels == nil {
					st.K8sNodes[idx].Metadata.Labels = make(map[string]string)
				}
				for k, v := range patch.Metadata.Labels {
					st.K8sNodes[idx].Metadata.Labels[k] = v
				}
			}
			if len(patch.Metadata.Annotations) > 0 {
				if st.K8sNodes[idx].Metadata.Annotations == nil {
					st.K8sNodes[idx].Metadata.Annotations = make(map[string]string)
				}
				for k, v := range patch.Metadata.Annotations {
					st.K8sNodes[idx].Metadata.Annotations[k] = v
				}
			}
		}
	}

	updated := st.K8sNodes[idx]
	err = t.saveStateLocked(r.Context(), st)
	t.mu.Unlock()
	if err != nil {
		writeK8sStatus(w, http.StatusInternalServerError, "InternalError", err.Error())
		return
	}

	if unschedChanged {
		verb := "uncordoned"
		sev := "info"
		if updated.Unschedulable {
			verb = "cordoned"
			sev = "warn"
		}
		t.emitTelemetry("audit", sev, "kubernetes",
			fmt.Sprintf("Kubernetes node %q %s (spec.unschedulable: %v -> %v)", name, verb, prevUnsched, updated.Unschedulable),
			map[string]any{
				"resource":               "nodes",
				"action":                 verb,
				"node":                   name,
				"previous_unschedulable": prevUnsched,
				"unschedulable":          updated.Unschedulable,
			})
	} else {
		t.emitTelemetry("audit", "info", "kubernetes",
			fmt.Sprintf("Kubernetes node %q patched", name),
			map[string]any{"resource": "nodes", "action": "patch", "node": name})
	}

	writeJSON(w, http.StatusOK, k8sNodeObj(updated))
}

func (t *Twin) handleK8sNamespacedCore(w http.ResponseWriter, r *http.Request, subpath string) {
	parts := strings.Split(subpath, "/")
	if len(parts) < 2 {
		// GET /api/v1/namespaces/{ns}
		if len(parts) == 1 && r.Method == http.MethodGet {
			t.mu.Lock()
			st := t.loadStateLocked(r.Context())
			t.mu.Unlock()
			for _, ns := range st.K8sNamespaces {
				if ns.Metadata.Name == parts[0] {
					writeJSON(w, http.StatusOK, k8sNamespaceObj(ns))
					return
				}
			}
			writeK8sStatus(w, http.StatusNotFound, "NotFound", fmt.Sprintf("namespaces %q not found", parts[0]))
			return
		}
		writeK8sStatus(w, http.StatusNotFound, "NotFound", "resource not found")
		return
	}

	ns := parts[0]
	resource := parts[1]

	switch resource {
	case "pods":
		if len(parts) == 2 {
			switch r.Method {
			case http.MethodGet:
				t.handleK8sListPods(w, r, ns)
			case http.MethodPost:
				t.handleK8sCreatePod(w, r, ns)
			default:
				writeK8sStatus(w, http.StatusMethodNotAllowed, "MethodNotAllowed", "method not allowed")
			}
			return
		}
		if len(parts) == 3 {
			switch r.Method {
			case http.MethodGet:
				t.handleK8sGetPod(w, r, ns, parts[2])
			case http.MethodDelete:
				t.handleK8sDeletePod(w, r, ns, parts[2])
			default:
				writeK8sStatus(w, http.StatusMethodNotAllowed, "MethodNotAllowed", "method not allowed")
			}
			return
		}

	case "secrets":
		if len(parts) == 2 {
			switch r.Method {
			case http.MethodGet:
				t.handleK8sListSecrets(w, r, ns)
			case http.MethodPost:
				t.handleK8sCreateSecret(w, r, ns)
			default:
				writeK8sStatus(w, http.StatusMethodNotAllowed, "MethodNotAllowed", "method not allowed")
			}
			return
		}
		if len(parts) == 3 {
			switch r.Method {
			case http.MethodGet:
				t.handleK8sGetSecret(w, r, ns, parts[2])
			case http.MethodDelete:
				t.handleK8sDeleteSecret(w, r, ns, parts[2])
			default:
				writeK8sStatus(w, http.StatusMethodNotAllowed, "MethodNotAllowed", "method not allowed")
			}
			return
		}

	case "services":
		if len(parts) == 2 && r.Method == http.MethodGet {
			t.handleK8sListServices(w, r, ns)
			return
		}
		if len(parts) == 3 && r.Method == http.MethodGet {
			t.handleK8sGetService(w, r, ns, parts[2])
			return
		}
	}

	writeK8sStatus(w, http.StatusNotFound, "NotFound", fmt.Sprintf("resource %q not found", resource))
}

func (t *Twin) handleK8sListPods(w http.ResponseWriter, r *http.Request, ns string) {
	t.mu.Lock()
	st := t.loadStateLocked(r.Context())
	t.mu.Unlock()

	items := make([]map[string]any, 0)
	for _, pod := range st.K8sPods {
		if ns != "" && pod.Metadata.Namespace != ns {
			continue
		}
		items = append(items, k8sPodObj(pod))
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"apiVersion": "v1",
		"kind":       "PodList",
		"items":      items,
	})
}

func (t *Twin) handleK8sCreatePod(w http.ResponseWriter, r *http.Request, ns string) {
	var body struct {
		Metadata K8sObjectMeta `json:"metadata"`
		Spec     struct {
			NodeName   string         `json:"nodeName"`
			Containers []K8sContainer `json:"containers"`
		} `json:"spec"`
	}
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
		writeK8sStatus(w, http.StatusBadRequest, "BadRequest", "invalid JSON payload")
		return
	}
	name := strings.TrimSpace(body.Metadata.Name)
	if name == "" {
		writeK8sStatus(w, http.StatusUnprocessableEntity, "Invalid", "metadata.name is required")
		return
	}

	t.mu.Lock()
	st := t.loadStateLocked(r.Context())
	for _, existing := range st.K8sPods {
		if existing.Metadata.Namespace == ns && existing.Metadata.Name == name {
			t.mu.Unlock()
			writeK8sStatus(w, http.StatusConflict, "AlreadyExists", fmt.Sprintf("pods %q already exists", name))
			return
		}
	}
	nodeName := body.Spec.NodeName
	if nodeName == "" {
		for _, n := range st.K8sNodes {
			if !n.Unschedulable {
				nodeName = n.Metadata.Name
				break
			}
		}
		if nodeName == "" && len(st.K8sNodes) > 0 {
			nodeName = st.K8sNodes[0].Metadata.Name
		}
	}
	octet := st.K8sNextPodOctet
	if octet < 10 || octet > 250 {
		octet = 20
	}
	st.K8sNextPodOctet = octet + 1

	containers := body.Spec.Containers
	if len(containers) == 0 {
		containers = []K8sContainer{{Name: "main", Image: "busybox:latest"}}
	}
	pod := K8sPod{
		Metadata: K8sObjectMeta{
			Name:              name,
			Namespace:         ns,
			UID:               deterministicUUID(t.id, fmt.Sprintf("pod-%s-%s", ns, name)),
			Labels:            body.Metadata.Labels,
			Annotations:       body.Metadata.Annotations,
			CreationTimestamp: time.Now().UTC().Format(time.RFC3339),
		},
		NodeName:   nodeName,
		PodIP:      fmt.Sprintf("10.244.1.%d", octet),
		Phase:      "Running",
		Containers: containers,
	}
	st.K8sPods = append(st.K8sPods, pod)
	err := t.saveStateLocked(r.Context(), st)
	t.mu.Unlock()
	if err != nil {
		writeK8sStatus(w, http.StatusInternalServerError, "InternalError", err.Error())
		return
	}

	t.emitTelemetry("audit", "info", "kubernetes",
		fmt.Sprintf("Kubernetes pod %s/%s created on node %s", ns, name, nodeName),
		map[string]any{"resource": "pods", "action": "create", "namespace": ns, "name": name, "node": nodeName})
	writeJSON(w, http.StatusCreated, k8sPodObj(pod))
}

func (t *Twin) handleK8sGetPod(w http.ResponseWriter, r *http.Request, ns, name string) {
	t.mu.Lock()
	st := t.loadStateLocked(r.Context())
	t.mu.Unlock()
	for _, pod := range st.K8sPods {
		if pod.Metadata.Namespace == ns && pod.Metadata.Name == name {
			writeJSON(w, http.StatusOK, k8sPodObj(pod))
			return
		}
	}
	writeK8sStatus(w, http.StatusNotFound, "NotFound", fmt.Sprintf("pods %q not found", name))
}

func (t *Twin) handleK8sDeletePod(w http.ResponseWriter, r *http.Request, ns, name string) {
	t.mu.Lock()
	st := t.loadStateLocked(r.Context())
	idx := -1
	for i, pod := range st.K8sPods {
		if pod.Metadata.Namespace == ns && pod.Metadata.Name == name {
			idx = i
			break
		}
	}
	if idx < 0 {
		t.mu.Unlock()
		writeK8sStatus(w, http.StatusNotFound, "NotFound", fmt.Sprintf("pods %q not found", name))
		return
	}
	deleted := st.K8sPods[idx]
	st.K8sPods = append(st.K8sPods[:idx], st.K8sPods[idx+1:]...)
	err := t.saveStateLocked(r.Context(), st)
	t.mu.Unlock()
	if err != nil {
		writeK8sStatus(w, http.StatusInternalServerError, "InternalError", err.Error())
		return
	}

	t.emitTelemetry("audit", "warn", "kubernetes",
		fmt.Sprintf("Kubernetes pod %s/%s deleted", ns, name),
		map[string]any{"resource": "pods", "action": "delete", "namespace": ns, "name": name})
	writeJSON(w, http.StatusOK, k8sPodObj(deleted))
}

func (t *Twin) handleK8sListSecrets(w http.ResponseWriter, r *http.Request, ns string) {
	t.mu.Lock()
	st := t.loadStateLocked(r.Context())
	t.mu.Unlock()

	items := make([]map[string]any, 0)
	for _, sec := range st.K8sSecrets {
		if sec.Metadata.Namespace != ns {
			continue
		}
		items = append(items, k8sSecretObj(sec))
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"apiVersion": "v1",
		"kind":       "SecretList",
		"items":      items,
	})
}

func (t *Twin) handleK8sGetSecret(w http.ResponseWriter, r *http.Request, ns, name string) {
	t.mu.Lock()
	st := t.loadStateLocked(r.Context())
	t.mu.Unlock()
	for _, sec := range st.K8sSecrets {
		if sec.Metadata.Namespace == ns && sec.Metadata.Name == name {
			writeJSON(w, http.StatusOK, k8sSecretObj(sec))
			return
		}
	}
	writeK8sStatus(w, http.StatusNotFound, "NotFound", fmt.Sprintf("secrets %q not found", name))
}

func (t *Twin) handleK8sCreateSecret(w http.ResponseWriter, r *http.Request, ns string) {
	var body struct {
		Metadata   K8sObjectMeta     `json:"metadata"`
		Type       string            `json:"type"`
		Data       map[string]string `json:"data"`
		StringData map[string]string `json:"stringData"`
	}
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
		writeK8sStatus(w, http.StatusBadRequest, "BadRequest", "invalid JSON payload")
		return
	}
	name := strings.TrimSpace(body.Metadata.Name)
	if name == "" {
		writeK8sStatus(w, http.StatusUnprocessableEntity, "Invalid", "metadata.name is required")
		return
	}

	t.mu.Lock()
	st := t.loadStateLocked(r.Context())
	for _, existing := range st.K8sSecrets {
		if existing.Metadata.Namespace == ns && existing.Metadata.Name == name {
			t.mu.Unlock()
			writeK8sStatus(w, http.StatusConflict, "AlreadyExists", fmt.Sprintf("secrets %q already exists", name))
			return
		}
	}
	data := make(map[string]string, len(body.Data)+len(body.StringData))
	for k, v := range body.Data {
		data[k] = v
	}
	for k, v := range body.StringData {
		data[k] = base64.StdEncoding.EncodeToString([]byte(v))
	}
	secType := body.Type
	if secType == "" {
		secType = "Opaque"
	}
	sec := K8sSecret{
		Metadata: K8sObjectMeta{
			Name:              name,
			Namespace:         ns,
			UID:               deterministicUUID(t.id, fmt.Sprintf("sec-%s-%s", ns, name)),
			Labels:            body.Metadata.Labels,
			Annotations:       body.Metadata.Annotations,
			CreationTimestamp: time.Now().UTC().Format(time.RFC3339),
		},
		Type: secType,
		Data: data,
	}
	st.K8sSecrets = append(st.K8sSecrets, sec)
	err := t.saveStateLocked(r.Context(), st)
	t.mu.Unlock()
	if err != nil {
		writeK8sStatus(w, http.StatusInternalServerError, "InternalError", err.Error())
		return
	}

	t.emitTelemetry("security", "info", "kubernetes",
		fmt.Sprintf("Kubernetes secret %s/%s created", ns, name),
		map[string]any{"resource": "secrets", "action": "create", "namespace": ns, "name": name, "type": secType})
	writeJSON(w, http.StatusCreated, k8sSecretObj(sec))
}

func (t *Twin) handleK8sDeleteSecret(w http.ResponseWriter, r *http.Request, ns, name string) {
	t.mu.Lock()
	st := t.loadStateLocked(r.Context())
	idx := -1
	for i, sec := range st.K8sSecrets {
		if sec.Metadata.Namespace == ns && sec.Metadata.Name == name {
			idx = i
			break
		}
	}
	if idx < 0 {
		t.mu.Unlock()
		writeK8sStatus(w, http.StatusNotFound, "NotFound", fmt.Sprintf("secrets %q not found", name))
		return
	}
	st.K8sSecrets = append(st.K8sSecrets[:idx], st.K8sSecrets[idx+1:]...)
	err := t.saveStateLocked(r.Context(), st)
	t.mu.Unlock()
	if err != nil {
		writeK8sStatus(w, http.StatusInternalServerError, "InternalError", err.Error())
		return
	}

	t.emitTelemetry("security", "warn", "kubernetes",
		fmt.Sprintf("Kubernetes secret %s/%s deleted", ns, name),
		map[string]any{"resource": "secrets", "action": "delete", "namespace": ns, "name": name})
	writeJSON(w, http.StatusOK, map[string]any{
		"apiVersion": "v1",
		"kind":       "Status",
		"status":     "Success",
		"details":    map[string]any{"name": name, "kind": "secrets"},
	})
}

func (t *Twin) handleK8sListServices(w http.ResponseWriter, r *http.Request, ns string) {
	t.mu.Lock()
	st := t.loadStateLocked(r.Context())
	t.mu.Unlock()

	items := make([]map[string]any, 0)
	for _, svc := range st.K8sServices {
		if svc.Metadata.Namespace != ns {
			continue
		}
		items = append(items, k8sServiceObj(svc))
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"apiVersion": "v1",
		"kind":       "ServiceList",
		"items":      items,
	})
}

func (t *Twin) handleK8sGetService(w http.ResponseWriter, r *http.Request, ns, name string) {
	t.mu.Lock()
	st := t.loadStateLocked(r.Context())
	t.mu.Unlock()
	for _, svc := range st.K8sServices {
		if svc.Metadata.Namespace == ns && svc.Metadata.Name == name {
			writeJSON(w, http.StatusOK, k8sServiceObj(svc))
			return
		}
	}
	writeK8sStatus(w, http.StatusNotFound, "NotFound", fmt.Sprintf("services %q not found", name))
}

func (t *Twin) handleK8sNamespacedApps(w http.ResponseWriter, r *http.Request, subpath string) {
	parts := strings.Split(subpath, "/")
	if len(parts) < 2 || parts[1] != "deployments" {
		writeK8sStatus(w, http.StatusNotFound, "NotFound", "apps/v1 resource not found")
		return
	}
	ns := parts[0]

	// /apis/apps/v1/namespaces/{ns}/deployments
	if len(parts) == 2 {
		switch r.Method {
		case http.MethodGet:
			t.handleK8sListDeployments(w, r, ns)
		case http.MethodPost:
			t.handleK8sCreateDeployment(w, r, ns)
		default:
			writeK8sStatus(w, http.StatusMethodNotAllowed, "MethodNotAllowed", "method not allowed")
		}
		return
	}

	name := parts[2]
	// /apis/apps/v1/namespaces/{ns}/deployments/{name}
	if len(parts) == 3 {
		switch r.Method {
		case http.MethodGet:
			t.handleK8sGetDeployment(w, r, ns, name)
		case http.MethodPatch:
			t.handleK8sPatchDeployment(w, r, ns, name)
		case http.MethodDelete:
			t.handleK8sDeleteDeployment(w, r, ns, name)
		default:
			writeK8sStatus(w, http.StatusMethodNotAllowed, "MethodNotAllowed", "method not allowed")
		}
		return
	}

	// /apis/apps/v1/namespaces/{ns}/deployments/{name}/scale
	if len(parts) == 4 && parts[3] == "scale" {
		switch r.Method {
		case http.MethodGet:
			t.handleK8sGetDeploymentScale(w, r, ns, name)
		case http.MethodPut, http.MethodPatch:
			t.handleK8sUpdateDeploymentScale(w, r, ns, name)
		default:
			writeK8sStatus(w, http.StatusMethodNotAllowed, "MethodNotAllowed", "method not allowed")
		}
		return
	}

	writeK8sStatus(w, http.StatusNotFound, "NotFound", "deployment subresource not found")
}

func (t *Twin) handleK8sListDeployments(w http.ResponseWriter, r *http.Request, ns string) {
	t.mu.Lock()
	st := t.loadStateLocked(r.Context())
	t.mu.Unlock()

	items := make([]map[string]any, 0)
	for _, d := range st.K8sDeployments {
		if d.Metadata.Namespace != ns {
			continue
		}
		items = append(items, k8sDeploymentObj(d))
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"apiVersion": "apps/v1",
		"kind":       "DeploymentList",
		"items":      items,
	})
}

func (t *Twin) handleK8sCreateDeployment(w http.ResponseWriter, r *http.Request, ns string) {
	var body struct {
		Metadata K8sObjectMeta `json:"metadata"`
		Spec     struct {
			Replicas *int `json:"replicas"`
			Selector *struct {
				MatchLabels map[string]string `json:"matchLabels"`
			} `json:"selector"`
			Template struct {
				Spec struct {
					Containers []K8sContainer `json:"containers"`
				} `json:"spec"`
			} `json:"template"`
		} `json:"spec"`
	}
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
		writeK8sStatus(w, http.StatusBadRequest, "BadRequest", "invalid JSON payload")
		return
	}
	name := strings.TrimSpace(body.Metadata.Name)
	if name == "" {
		writeK8sStatus(w, http.StatusUnprocessableEntity, "Invalid", "metadata.name is required")
		return
	}

	t.mu.Lock()
	st := t.loadStateLocked(r.Context())
	for _, existing := range st.K8sDeployments {
		if existing.Metadata.Namespace == ns && existing.Metadata.Name == name {
			t.mu.Unlock()
			writeK8sStatus(w, http.StatusConflict, "AlreadyExists", fmt.Sprintf("deployments.apps %q already exists", name))
			return
		}
	}
	replicas := 1
	if body.Spec.Replicas != nil {
		replicas = *body.Spec.Replicas
	}
	var sel map[string]string
	if body.Spec.Selector != nil && len(body.Spec.Selector.MatchLabels) > 0 {
		sel = body.Spec.Selector.MatchLabels
	} else {
		sel = map[string]string{"app": name}
	}
	containers := body.Spec.Template.Spec.Containers
	if len(containers) == 0 {
		containers = []K8sContainer{{Name: name, Image: "nginx:1.27-alpine"}}
	}
	dep := K8sDeployment{
		Metadata: K8sObjectMeta{
			Name:              name,
			Namespace:         ns,
			UID:               deterministicUUID(t.id, fmt.Sprintf("dep-%s-%s", ns, name)),
			Labels:            body.Metadata.Labels,
			Annotations:       body.Metadata.Annotations,
			CreationTimestamp: time.Now().UTC().Format(time.RFC3339),
		},
		Replicas:   replicas,
		Selector:   sel,
		Containers: containers,
	}
	st.K8sDeployments = append(st.K8sDeployments, dep)
	err := t.saveStateLocked(r.Context(), st)
	t.mu.Unlock()
	if err != nil {
		writeK8sStatus(w, http.StatusInternalServerError, "InternalError", err.Error())
		return
	}

	t.emitTelemetry("audit", "info", "kubernetes",
		fmt.Sprintf("Kubernetes deployment %s/%s created (replicas=%d)", ns, name, replicas),
		map[string]any{"resource": "deployments", "action": "create", "namespace": ns, "name": name, "replicas": replicas})
	writeJSON(w, http.StatusCreated, k8sDeploymentObj(dep))
}

func (t *Twin) handleK8sGetDeployment(w http.ResponseWriter, r *http.Request, ns, name string) {
	t.mu.Lock()
	st := t.loadStateLocked(r.Context())
	t.mu.Unlock()
	for _, d := range st.K8sDeployments {
		if d.Metadata.Namespace == ns && d.Metadata.Name == name {
			writeJSON(w, http.StatusOK, k8sDeploymentObj(d))
			return
		}
	}
	writeK8sStatus(w, http.StatusNotFound, "NotFound", fmt.Sprintf("deployments.apps %q not found", name))
}

func (t *Twin) handleK8sPatchDeployment(w http.ResponseWriter, r *http.Request, ns, name string) {
	var patch struct {
		Metadata *struct {
			Labels map[string]string `json:"labels"`
		} `json:"metadata"`
		Spec *struct {
			Replicas *int `json:"replicas"`
			Template *struct {
				Spec *struct {
					Containers []K8sContainer `json:"containers"`
				} `json:"spec"`
			} `json:"template"`
		} `json:"spec"`
	}
	if err := json.NewDecoder(r.Body).Decode(&patch); err != nil {
		writeK8sStatus(w, http.StatusBadRequest, "BadRequest", "invalid JSON patch")
		return
	}

	t.mu.Lock()
	st := t.loadStateLocked(r.Context())
	idx := -1
	for i, d := range st.K8sDeployments {
		if d.Metadata.Namespace == ns && d.Metadata.Name == name {
			idx = i
			break
		}
	}
	if idx < 0 {
		t.mu.Unlock()
		writeK8sStatus(w, http.StatusNotFound, "NotFound", fmt.Sprintf("deployments.apps %q not found", name))
		return
	}
	if patch.Metadata != nil && len(patch.Metadata.Labels) > 0 {
		if st.K8sDeployments[idx].Metadata.Labels == nil {
			st.K8sDeployments[idx].Metadata.Labels = make(map[string]string)
		}
		for k, v := range patch.Metadata.Labels {
			st.K8sDeployments[idx].Metadata.Labels[k] = v
		}
	}
	if patch.Spec != nil {
		if patch.Spec.Replicas != nil {
			st.K8sDeployments[idx].Replicas = *patch.Spec.Replicas
		}
		if patch.Spec.Template != nil && patch.Spec.Template.Spec != nil && len(patch.Spec.Template.Spec.Containers) > 0 {
			st.K8sDeployments[idx].Containers = patch.Spec.Template.Spec.Containers
		}
	}
	updated := st.K8sDeployments[idx]
	err := t.saveStateLocked(r.Context(), st)
	t.mu.Unlock()
	if err != nil {
		writeK8sStatus(w, http.StatusInternalServerError, "InternalError", err.Error())
		return
	}

	t.emitTelemetry("audit", "info", "kubernetes",
		fmt.Sprintf("Kubernetes deployment %s/%s patched (replicas=%d)", ns, name, updated.Replicas),
		map[string]any{"resource": "deployments", "action": "patch", "namespace": ns, "name": name, "replicas": updated.Replicas})
	writeJSON(w, http.StatusOK, k8sDeploymentObj(updated))
}

func (t *Twin) handleK8sDeleteDeployment(w http.ResponseWriter, r *http.Request, ns, name string) {
	t.mu.Lock()
	st := t.loadStateLocked(r.Context())
	idx := -1
	for i, d := range st.K8sDeployments {
		if d.Metadata.Namespace == ns && d.Metadata.Name == name {
			idx = i
			break
		}
	}
	if idx < 0 {
		t.mu.Unlock()
		writeK8sStatus(w, http.StatusNotFound, "NotFound", fmt.Sprintf("deployments.apps %q not found", name))
		return
	}
	st.K8sDeployments = append(st.K8sDeployments[:idx], st.K8sDeployments[idx+1:]...)
	err := t.saveStateLocked(r.Context(), st)
	t.mu.Unlock()
	if err != nil {
		writeK8sStatus(w, http.StatusInternalServerError, "InternalError", err.Error())
		return
	}

	t.emitTelemetry("audit", "warn", "kubernetes",
		fmt.Sprintf("Kubernetes deployment %s/%s deleted", ns, name),
		map[string]any{"resource": "deployments", "action": "delete", "namespace": ns, "name": name})
	writeJSON(w, http.StatusOK, map[string]any{
		"apiVersion": "v1",
		"kind":       "Status",
		"status":     "Success",
		"details":    map[string]any{"name": name, "group": "apps", "kind": "deployments"},
	})
}

func (t *Twin) handleK8sGetDeploymentScale(w http.ResponseWriter, r *http.Request, ns, name string) {
	t.mu.Lock()
	st := t.loadStateLocked(r.Context())
	t.mu.Unlock()
	for _, d := range st.K8sDeployments {
		if d.Metadata.Namespace == ns && d.Metadata.Name == name {
			writeJSON(w, http.StatusOK, k8sScaleObj(d))
			return
		}
	}
	writeK8sStatus(w, http.StatusNotFound, "NotFound", fmt.Sprintf("deployments.apps %q not found", name))
}

func (t *Twin) handleK8sUpdateDeploymentScale(w http.ResponseWriter, r *http.Request, ns, name string) {
	var body struct {
		Spec struct {
			Replicas *int `json:"replicas"`
		} `json:"spec"`
	}
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil || body.Spec.Replicas == nil {
		writeK8sStatus(w, http.StatusBadRequest, "BadRequest", "spec.replicas is required")
		return
	}

	t.mu.Lock()
	st := t.loadStateLocked(r.Context())
	idx := -1
	for i, d := range st.K8sDeployments {
		if d.Metadata.Namespace == ns && d.Metadata.Name == name {
			idx = i
			break
		}
	}
	if idx < 0 {
		t.mu.Unlock()
		writeK8sStatus(w, http.StatusNotFound, "NotFound", fmt.Sprintf("deployments.apps %q not found", name))
		return
	}
	prev := st.K8sDeployments[idx].Replicas
	st.K8sDeployments[idx].Replicas = *body.Spec.Replicas
	updated := st.K8sDeployments[idx]
	err := t.saveStateLocked(r.Context(), st)
	t.mu.Unlock()
	if err != nil {
		writeK8sStatus(w, http.StatusInternalServerError, "InternalError", err.Error())
		return
	}

	t.emitTelemetry("audit", "info", "kubernetes",
		fmt.Sprintf("Kubernetes deployment %s/%s scaled (%d -> %d)", ns, name, prev, updated.Replicas),
		map[string]any{
			"resource":          "deployments/scale",
			"action":            "scale",
			"namespace":         ns,
			"name":              name,
			"previous_replicas": prev,
			"replicas":          updated.Replicas,
		})
	writeJSON(w, http.StatusOK, k8sScaleObj(updated))
}

func k8sNamespaceObj(ns K8sNamespace) map[string]any {
	return map[string]any{
		"apiVersion": "v1",
		"kind":       "Namespace",
		"metadata":   ns.Metadata,
		"status":     map[string]any{"phase": ns.Phase},
	}
}

func k8sNodeObj(n K8sNode) map[string]any {
	readyStatus := "True"
	if !n.Ready {
		readyStatus = "False"
	}
	return map[string]any{
		"apiVersion": "v1",
		"kind":       "Node",
		"metadata":   n.Metadata,
		"spec": map[string]any{
			"unschedulable": n.Unschedulable,
		},
		"status": map[string]any{
			"addresses": []map[string]any{
				{"type": "InternalIP", "address": n.InternalIP},
				{"type": "Hostname", "address": n.Metadata.Name},
			},
			"capacity": map[string]any{
				"cpu":    n.CPU,
				"memory": n.Memory,
				"pods":   "110",
			},
			"conditions": []map[string]any{
				{"type": "Ready", "status": readyStatus},
			},
			"nodeInfo": map[string]any{
				"kubeletVersion":          n.KubeletVersion,
				"osImage":                 n.OSImage,
				"kernelVersion":           n.KernelVersion,
				"containerRuntimeVersion": n.ContainerRuntime,
				"operatingSystem":         "linux",
				"architecture":            "amd64",
			},
		},
	}
}

func k8sPodObj(p K8sPod) map[string]any {
	return map[string]any{
		"apiVersion": "v1",
		"kind":       "Pod",
		"metadata":   p.Metadata,
		"spec": map[string]any{
			"nodeName":   p.NodeName,
			"containers": p.Containers,
		},
		"status": map[string]any{
			"phase": p.Phase,
			"podIP": p.PodIP,
		},
	}
}

func k8sSecretObj(s K8sSecret) map[string]any {
	return map[string]any{
		"apiVersion": "v1",
		"kind":       "Secret",
		"metadata":   s.Metadata,
		"type":       s.Type,
		"data":       s.Data,
	}
}

func k8sServiceObj(s K8sService) map[string]any {
	return map[string]any{
		"apiVersion": "v1",
		"kind":       "Service",
		"metadata":   s.Metadata,
		"spec": map[string]any{
			"type":      s.Type,
			"clusterIP": s.ClusterIP,
			"selector":  s.Selector,
			"ports":     s.Ports,
		},
	}
}

func k8sDeploymentObj(d K8sDeployment) map[string]any {
	return map[string]any{
		"apiVersion": "apps/v1",
		"kind":       "Deployment",
		"metadata":   d.Metadata,
		"spec": map[string]any{
			"replicas": d.Replicas,
			"selector": map[string]any{"matchLabels": d.Selector},
			"template": map[string]any{
				"metadata": map[string]any{"labels": d.Selector},
				"spec": map[string]any{
					"containers": d.Containers,
				},
			},
		},
		"status": map[string]any{
			"replicas":          d.Replicas,
			"readyReplicas":     d.Replicas,
			"availableReplicas": d.Replicas,
			"updatedReplicas":   d.Replicas,
		},
	}
}

func k8sScaleObj(d K8sDeployment) map[string]any {
	return map[string]any{
		"apiVersion": "autoscaling/v1",
		"kind":       "Scale",
		"metadata":   d.Metadata,
		"spec":       map[string]any{"replicas": d.Replicas},
		"status":     map[string]any{"replicas": d.Replicas},
	}
}

func writeK8sStatus(w http.ResponseWriter, code int, reason, message string) {
	writeJSON(w, code, map[string]any{
		"apiVersion": "v1",
		"kind":       "Status",
		"status":     "Failure",
		"message":    message,
		"reason":     reason,
		"code":       code,
	})
}
