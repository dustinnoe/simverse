package compute

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"time"
)

const dockerAPIVersion = "1.47"

func (t *Twin) handleDockerHTTP(w http.ResponseWriter, r *http.Request) {
	t.mu.Lock()
	ver := t.loadStateLocked(r.Context()).ProductVersion
	t.mu.Unlock()

	w.Header().Set("Api-Version", dockerAPIVersion)
	w.Header().Set("Server", fmt.Sprintf("Docker/%s (linux)", ver))

	path := stripDockerVersionPrefix(r.URL.Path)
	path = strings.TrimSuffix(path, "/")
	if path == "" {
		path = "/"
	}

	switch {
	case path == "/_ping" && (r.Method == http.MethodGet || r.Method == http.MethodHead):
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		w.WriteHeader(http.StatusOK)
		if r.Method == http.MethodGet {
			_, _ = w.Write([]byte("OK"))
		}

	case path == "/version" && r.Method == http.MethodGet:
		t.handleDockerVersion(w, r)

	case path == "/info" && r.Method == http.MethodGet:
		t.handleDockerInfo(w, r)

	case path == "/containers/json" && r.Method == http.MethodGet:
		t.handleDockerListContainers(w, r)

	case path == "/containers/create" && r.Method == http.MethodPost:
		t.handleDockerCreateContainer(w, r)

	case strings.HasPrefix(path, "/containers/"):
		t.handleDockerContainerSubpath(w, r, strings.TrimPrefix(path, "/containers/"))

	case path == "/images/json" && r.Method == http.MethodGet:
		t.handleDockerListImages(w, r)

	default:
		writeJSON(w, http.StatusNotFound, map[string]any{"message": "page not found"})
	}
}

func stripDockerVersionPrefix(p string) string {
	// Support optional /v1.xx prefix used by Docker CLI and SDKs.
	if !strings.HasPrefix(p, "/v") {
		return p
	}
	rest := p[2:]
	slash := strings.IndexByte(rest, '/')
	if slash <= 0 {
		return p
	}
	verSeg := rest[:slash]
	if strings.Contains(verSeg, ".") {
		for _, ch := range verSeg {
			if (ch < '0' || ch > '9') && ch != '.' {
				return p
			}
		}
		return rest[slash:]
	}
	return p
}

func (t *Twin) handleDockerVersion(w http.ResponseWriter, r *http.Request) {
	t.mu.Lock()
	st := t.loadStateLocked(r.Context())
	t.mu.Unlock()

	writeJSON(w, http.StatusOK, map[string]any{
		"Platform": map[string]any{"Name": "Docker Engine - Community"},
		"Components": []map[string]any{
			{"Name": "Engine", "Version": st.ProductVersion},
			{"Name": "containerd", "Version": "1.7.22"},
			{"Name": "runc", "Version": "1.1.14"},
		},
		"Version":       st.ProductVersion,
		"ApiVersion":    dockerAPIVersion,
		"MinAPIVersion": "1.24",
		"GitCommit":     st.Build,
		"GoVersion":     "go1.22.7",
		"Os":            "linux",
		"Arch":          "amd64",
		"KernelVersion": "6.8.0-45-generic",
		"BuildTime":     "2024-09-20T11:41:00.000000000+00:00",
	})
}

func (t *Twin) handleDockerInfo(w http.ResponseWriter, r *http.Request) {
	t.mu.Lock()
	st := t.loadStateLocked(r.Context())
	t.mu.Unlock()

	running, stopped := 0, 0
	for _, c := range st.DockerContainers {
		if c.State == "running" {
			running++
		} else {
			stopped++
		}
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"ID":                st.DockerEngineID,
		"Containers":        len(st.DockerContainers),
		"ContainersRunning": running,
		"ContainersPaused":  0,
		"ContainersStopped": stopped,
		"Images":            len(st.DockerImages),
		"Driver":            "overlay2",
		"OSType":            "linux",
		"Architecture":      "x86_64",
		"OperatingSystem":   "Ubuntu 24.04.1 LTS",
		"KernelVersion":     "6.8.0-45-generic",
		"NCPU":              8,
		"MemTotal":          int64(34359738368),
		"Name":              st.Hostname,
		"ServerVersion":     st.ProductVersion,
	})
}

func (t *Twin) handleDockerListContainers(w http.ResponseWriter, r *http.Request) {
	t.mu.Lock()
	st := t.loadStateLocked(r.Context())
	t.mu.Unlock()

	qAll := strings.ToLower(strings.TrimSpace(r.URL.Query().Get("all")))
	includeAll := qAll == "1" || qAll == "true"

	out := make([]map[string]any, 0, len(st.DockerContainers))
	for _, c := range st.DockerContainers {
		if !includeAll && c.State != "running" {
			continue
		}
		ports := c.Ports
		if ports == nil {
			ports = []DockerPort{}
		}
		labels := c.Labels
		if labels == nil {
			labels = map[string]string{}
		}
		out = append(out, map[string]any{
			"Id":      c.ID,
			"Names":   []string{"/" + c.Name},
			"Image":   c.Image,
			"ImageID": c.ImageID,
			"Command": c.Command,
			"Created": c.Created,
			"State":   c.State,
			"Status":  c.Status,
			"Ports":   ports,
			"Labels":  labels,
		})
	}
	writeJSON(w, http.StatusOK, out)
}

func (t *Twin) handleDockerCreateContainer(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Image  string            `json:"Image"`
		Cmd    []string          `json:"Cmd"`
		Env    []string          `json:"Env"`
		Labels map[string]string `json:"Labels"`
	}
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"message": "invalid JSON payload"})
		return
	}
	img := strings.TrimSpace(body.Image)
	if img == "" {
		writeJSON(w, http.StatusBadRequest, map[string]any{"message": "Image is required"})
		return
	}

	t.mu.Lock()
	st := t.loadStateLocked(r.Context())
	seq := st.DockerNextSeq
	if seq <= 0 {
		seq = len(st.DockerContainers) + 1
	}
	st.DockerNextSeq = seq + 1

	name := strings.TrimPrefix(strings.TrimSpace(r.URL.Query().Get("name")), "/")
	if name == "" {
		name = fmt.Sprintf("container-%d", seq)
	}
	for _, existing := range st.DockerContainers {
		if existing.Name == name {
			t.mu.Unlock()
			writeJSON(w, http.StatusConflict, map[string]any{
				"message": fmt.Sprintf("Conflict. The container name %q is already in use.", "/"+name),
			})
			return
		}
	}

	cid := deterministicDockerID(t.id, "ctr", name, fmt.Sprintf("%d", seq))
	imgID := "sha256:" + deterministicDockerID(t.id, "img", img)
	for _, existingImg := range st.DockerImages {
		for _, tag := range existingImg.RepoTags {
			if tag == img {
				imgID = existingImg.ID
				break
			}
		}
	}
	cmdStr := strings.Join(body.Cmd, " ")
	if cmdStr == "" {
		cmdStr = "/bin/sh"
	}
	ctr := DockerContainer{
		ID:        cid,
		Name:      name,
		Image:     img,
		ImageID:   imgID,
		Command:   cmdStr,
		Cmd:       body.Cmd,
		Env:       body.Env,
		Labels:    body.Labels,
		Created:   time.Now().UTC().Unix(),
		State:     "created",
		Status:    "Created",
		IPAddress: fmt.Sprintf("172.17.0.%d", 10+(seq%200)),
	}
	st.DockerContainers = append(st.DockerContainers, ctr)
	err := t.saveStateLocked(r.Context(), st)
	t.mu.Unlock()
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]any{"message": err.Error()})
		return
	}

	t.emitTelemetry("audit", "info", "docker",
		fmt.Sprintf("Docker container %q (%s) created from image %s", name, cid[:12], img),
		map[string]any{"action": "create", "container_id": cid, "name": name, "image": img})

	writeJSON(w, http.StatusCreated, map[string]any{
		"Id":       cid,
		"Warnings": []string{},
	})
}

func (t *Twin) handleDockerContainerSubpath(w http.ResponseWriter, r *http.Request, subpath string) {
	parts := strings.Split(subpath, "/")
	key := parts[0]

	// DELETE /containers/{id}
	if len(parts) == 1 && r.Method == http.MethodDelete {
		qForce := strings.ToLower(strings.TrimSpace(r.URL.Query().Get("force")))
		force := qForce == "1" || qForce == "true"

		t.mu.Lock()
		st := t.loadStateLocked(r.Context())
		idx := findDockerContainerIdx(st.DockerContainers, key)
		if idx < 0 {
			t.mu.Unlock()
			writeJSON(w, http.StatusNotFound, map[string]any{"message": fmt.Sprintf("No such container: %s", key)})
			return
		}
		ctr := st.DockerContainers[idx]
		if ctr.State == "running" && !force {
			t.mu.Unlock()
			writeJSON(w, http.StatusConflict, map[string]any{
				"message": fmt.Sprintf("You cannot remove a running container %s. Stop the container before attempting removal or force remove", ctr.ID),
			})
			return
		}
		st.DockerContainers = append(st.DockerContainers[:idx], st.DockerContainers[idx+1:]...)
		err := t.saveStateLocked(r.Context(), st)
		t.mu.Unlock()
		if err != nil {
			writeJSON(w, http.StatusInternalServerError, map[string]any{"message": err.Error()})
			return
		}

		t.emitTelemetry("audit", "warn", "docker",
			fmt.Sprintf("Docker container %q (%s) removed (force=%v)", ctr.Name, ctr.ID[:12], force),
			map[string]any{"action": "delete", "container_id": ctr.ID, "name": ctr.Name, "force": force})
		w.WriteHeader(http.StatusNoContent)
		return
	}

	if len(parts) != 2 {
		writeJSON(w, http.StatusNotFound, map[string]any{"message": "page not found"})
		return
	}

	action := parts[1]
	if action == "json" && r.Method == http.MethodGet {
		t.mu.Lock()
		st := t.loadStateLocked(r.Context())
		t.mu.Unlock()
		idx := findDockerContainerIdx(st.DockerContainers, key)
		if idx < 0 {
			writeJSON(w, http.StatusNotFound, map[string]any{"message": fmt.Sprintf("No such container: %s", key)})
			return
		}
		c := st.DockerContainers[idx]
		writeJSON(w, http.StatusOK, map[string]any{
			"Id":      c.ID,
			"Created": time.Unix(c.Created, 0).UTC().Format(time.RFC3339),
			"Name":    "/" + c.Name,
			"Image":   c.ImageID,
			"State": map[string]any{
				"Status":     c.State,
				"Running":    c.State == "running",
				"Paused":     false,
				"Restarting": false,
				"Pid":        c.PID,
				"ExitCode":   c.ExitCode,
				"StartedAt":  c.StartedAt,
				"FinishedAt": c.FinishedAt,
			},
			"Config": map[string]any{
				"Hostname": c.ID[:12],
				"Image":    c.Image,
				"Cmd":      c.Cmd,
				"Env":      c.Env,
				"Labels":   c.Labels,
			},
			"NetworkSettings": map[string]any{
				"IPAddress": c.IPAddress,
			},
		})
		return
	}

	if r.Method == http.MethodPost && (action == "start" || action == "stop" || action == "kill") {
		_, err := t.applyDockerContainerAction(r.Context(), key, action, "docker")
		if err != nil {
			if strings.Contains(err.Error(), "No such container") {
				writeJSON(w, http.StatusNotFound, map[string]any{"message": err.Error()})
				return
			}
			writeJSON(w, http.StatusInternalServerError, map[string]any{"message": err.Error()})
			return
		}
		w.WriteHeader(http.StatusNoContent)
		return
	}

	writeJSON(w, http.StatusNotFound, map[string]any{"message": "page not found"})
}

func (t *Twin) applyDockerContainerAction(ctx context.Context, key, action, protocol string) (DockerContainer, error) {
	t.mu.Lock()
	st := t.loadStateLocked(ctx)
	idx := findDockerContainerIdx(st.DockerContainers, key)
	if idx < 0 {
		t.mu.Unlock()
		return DockerContainer{}, fmt.Errorf("No such container: %s", key)
	}

	now := time.Now().UTC().Format(time.RFC3339)
	prevState := st.DockerContainers[idx].State
	severity := "info"
	switch action {
	case "start":
		st.DockerContainers[idx].State = "running"
		st.DockerContainers[idx].Status = "Up Less than a second"
		st.DockerContainers[idx].ExitCode = 0
		st.DockerContainers[idx].StartedAt = now
		if st.DockerContainers[idx].PID == 0 {
			st.DockerContainers[idx].PID = 2200 + idx
		}
	case "stop":
		severity = "warn"
		st.DockerContainers[idx].State = "exited"
		st.DockerContainers[idx].Status = "Exited (0) Less than a second ago"
		st.DockerContainers[idx].ExitCode = 0
		st.DockerContainers[idx].PID = 0
		st.DockerContainers[idx].FinishedAt = now
	case "kill":
		severity = "warn"
		st.DockerContainers[idx].State = "exited"
		st.DockerContainers[idx].Status = "Exited (137) Less than a second ago"
		st.DockerContainers[idx].ExitCode = 137
		st.DockerContainers[idx].PID = 0
		st.DockerContainers[idx].FinishedAt = now
	}
	updated := st.DockerContainers[idx]
	err := t.saveStateLocked(ctx, st)
	t.mu.Unlock()
	if err != nil {
		return DockerContainer{}, err
	}

	t.emitTelemetry("audit", severity, protocol,
		fmt.Sprintf("Docker container %q (%s) action %s (%s -> %s)",
			updated.Name, updated.ID[:12], action, prevState, updated.State),
		map[string]any{
			"action":         action,
			"container_id":   updated.ID,
			"name":           updated.Name,
			"previous_state": prevState,
			"state":          updated.State,
		})
	return updated, nil
}

func (t *Twin) handleDockerListImages(w http.ResponseWriter, r *http.Request) {
	t.mu.Lock()
	st := t.loadStateLocked(r.Context())
	t.mu.Unlock()

	out := make([]map[string]any, 0, len(st.DockerImages))
	for _, img := range st.DockerImages {
		labels := img.Labels
		if labels == nil {
			labels = map[string]string{}
		}
		out = append(out, map[string]any{
			"Id":          img.ID,
			"ParentId":    "",
			"RepoTags":    img.RepoTags,
			"RepoDigests": []string{},
			"Created":     img.Created,
			"Size":        img.Size,
			"SharedSize":  -1,
			"Containers":  -1,
			"Labels":      labels,
		})
	}
	writeJSON(w, http.StatusOK, out)
}

func findDockerContainerIdx(ctrs []DockerContainer, key string) int {
	k := strings.TrimPrefix(strings.TrimSpace(key), "/")
	if k == "" {
		return -1
	}
	for i, c := range ctrs {
		if c.ID == k || c.Name == k {
			return i
		}
	}
	for i, c := range ctrs {
		if len(k) >= 4 && strings.HasPrefix(c.ID, k) {
			return i
		}
	}
	return -1
}
