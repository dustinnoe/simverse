/* Simverse Interactive Cyber-Range Simulator, Live Release Sync & Landing Script */
(() => {
  "use strict";

  // ---------------------------------------------------------
  // 0. Automatic Latest Pre-Release / Release Tag Sync (GitHub API)
  // ---------------------------------------------------------
  const GITHUB_REPO = "dustinnoe/simverse";
  const RELEASE_CACHE_KEY = "simverse_latest_release_v1";
  const RELEASE_CACHE_TTL_MS = 10 * 60 * 1000; // 10 minutes

  function applyReleaseTag(tag, htmlUrl) {
    if (!tag || typeof tag !== "string") return;
    const cleanTag = tag.trim();
    if (!cleanTag) return;
    const targetUrl = htmlUrl || `https://github.com/${GITHUB_REPO}/releases/tag/${encodeURIComponent(cleanTag)}`;

    document.querySelectorAll("[data-release-tag]").forEach(el => {
      el.textContent = cleanTag;
    });
    document.querySelectorAll("[data-release-link]").forEach(el => {
      el.setAttribute("href", targetUrl);
    });
    const meta = document.querySelector('meta[name="simverse-release"]');
    if (meta) meta.setAttribute("content", cleanTag);
  }

  async function syncLatestReleaseTag() {
    // 1. Check sessionStorage cache first to stay polite to GitHub unauthenticated rate limits
    try {
      const raw = sessionStorage.getItem(RELEASE_CACHE_KEY);
      if (raw) {
        const cached = JSON.parse(raw);
        if (cached && cached.tag && Date.now() - cached.ts < RELEASE_CACHE_TTL_MS) {
          applyReleaseTag(cached.tag, cached.url);
          return;
        }
      }
    } catch {
      // sessionStorage may be unavailable in private/sandboxed contexts
    }

    // 2. Query GitHub Releases (?per_page=1 includes pre-releases, unlike /releases/latest)
    try {
      let tag = "";
      let url = "";

      const relResp = await fetch(`https://api.github.com/repos/${GITHUB_REPO}/releases?per_page=1`, {
        headers: { Accept: "application/vnd.github+json" }
      });
      if (relResp.ok) {
        const releases = await relResp.json();
        if (Array.isArray(releases) && releases.length > 0 && releases[0].tag_name) {
          tag = releases[0].tag_name;
          url = releases[0].html_url || "";
        }
      }

      // Fallback to tags endpoint if no release objects were returned
      if (!tag) {
        const tagResp = await fetch(`https://api.github.com/repos/${GITHUB_REPO}/tags?per_page=1`, {
          headers: { Accept: "application/vnd.github+json" }
        });
        if (tagResp.ok) {
          const tags = await tagResp.json();
          if (Array.isArray(tags) && tags.length > 0 && tags[0].name) {
            tag = tags[0].name;
            url = `https://github.com/${GITHUB_REPO}/releases/tag/${encodeURIComponent(tag)}`;
          }
        }
      }

      if (tag) {
        applyReleaseTag(tag, url);
        try {
          sessionStorage.setItem(RELEASE_CACHE_KEY, JSON.stringify({ tag, url, ts: Date.now() }));
        } catch {
          // Ignore storage quota errors
        }
      }
    } catch {
      // Offline or rate-limited: keep the build-stamped fallback tag in index.html
    }
  }

  syncLatestReleaseTag();

  // ---------------------------------------------------------
  // 1. Tactical Blueprint Canvas (Subtle Packet Traces)
  // ---------------------------------------------------------
  const canvas = document.getElementById("range-canvas");
  if (canvas) {
    const ctx = canvas.getContext("2d");
    let w = 0, h = 0;
    const grid = 48;
    const traces = [];

    function resize() {
      w = canvas.width = window.innerWidth;
      h = canvas.height = window.innerHeight;
    }
    resize();
    window.addEventListener("resize", resize);

    for (let i = 0; i < 12; i++) {
      traces.push({
        horiz: i % 2 === 0,
        line: Math.floor(Math.random() * 24) * grid,
        pos: Math.random() * 1200,
        speed: 0.7 + Math.random() * 1.1,
        len: 42 + Math.random() * 68,
        color: i % 3 === 0 ? "rgba(129,140,248,0.38)" : "rgba(163,230,53,0.34)"
      });
    }

    function tick() {
      ctx.clearRect(0, 0, w, h);
      ctx.strokeStyle = "rgba(255,255,255,0.028)";
      ctx.lineWidth = 1;
      for (let x = 0; x < w; x += grid) {
        ctx.beginPath(); ctx.moveTo(x + 0.5, 0); ctx.lineTo(x + 0.5, h); ctx.stroke();
      }
      for (let y = 0; y < h; y += grid) {
        ctx.beginPath(); ctx.moveTo(0, y + 0.5); ctx.lineTo(w, y + 0.5); ctx.stroke();
      }

      for (const t of traces) {
        t.pos += t.speed;
        ctx.strokeStyle = t.color;
        ctx.lineWidth = 1.6;
        ctx.beginPath();
        if (t.horiz) {
          if (t.pos - t.len > w) { t.pos = -20; t.line = Math.floor(Math.random() * (h / grid + 1)) * grid; }
          ctx.moveTo(t.pos - t.len, t.line + 0.5);
          ctx.lineTo(t.pos, t.line + 0.5);
        } else {
          if (t.pos - t.len > h) { t.pos = -20; t.line = Math.floor(Math.random() * (w / grid + 1)) * grid; }
          ctx.moveTo(t.line + 0.5, t.pos - t.len);
          ctx.lineTo(t.line + 0.5, t.pos);
        }
        ctx.stroke();
      }
      requestAnimationFrame(tick);
    }
    requestAnimationFrame(tick);
  }

  // ---------------------------------------------------------
  // 2. Interactive Cyber-Range Topology & Packet Simulator
  // ---------------------------------------------------------
  const NODES = {
    soar:   { id: "soar",   title: "Automation Client", sub: "ansible / curl / ssh", x: 35,  y: 180, w: 138, h: 68, kind: "client", metric: "Workflow Ready" },
    dns:    { id: "dns",    title: "Split-DNS + CA", sub: "*.simverse :53",       x: 225, y: 80,  w: 150, h: 68, kind: "core",   metric: "ECDSA P-256" },
    wg:     { id: "wg",     title: "TUN / WireGuard", sub: "10.10.0.0/16 L3/L2",  x: 225, y: 280, w: 150, h: 68, kind: "core",   metric: "gVisor netstack" },
    github: { id: "github", title: "GitHub Twin",    sub: "github.simverse",      x: 445, y: 36,  w: 158, h: 62, kind: "saas",   metric: "PAT: ACTIVE" },
    jira:   { id: "jira",   title: "Jira Twin",      sub: "jira.simverse",        x: 445, y: 112, w: 158, h: 62, kind: "saas",   metric: "SEC-404: To Do" },
    slack:  { id: "slack",  title: "Slack Twin",     sub: "slack.simverse",       x: 445, y: 188, w: 158, h: 62, kind: "saas",   metric: "#secops: 1 msg" },
    fw01:   { id: "fw01",   title: "Palo Alto fw01", sub: "10.10.0.1 :443/:22",   x: 445, y: 274, w: 158, h: 62, kind: "dev",    metric: "Rules: 1 allow" },
    sw01:   { id: "sw01",   title: "Cisco IOS sw01", sub: "10.10.0.2 :22/:161",   x: 445, y: 350, w: 158, h: 62, kind: "dev",    metric: "Gi1/0/2: UP" },
    store:  { id: "store",  title: "State Store",    sub: "SQLite / Postgres",    x: 655, y: 180, w: 138, h: 68, kind: "store",  metric: "Snapshots: 1" }
  };

  const LINKS = [
    ["soar", "dns"], ["soar", "wg"],
    ["dns", "github"], ["dns", "jira"], ["dns", "slack"],
    ["wg", "fw01"], ["wg", "sw01"],
    ["github", "store"], ["jira", "store"], ["slack", "store"],
    ["fw01", "store"], ["sw01", "store"]
  ];

  const NODE_DETAILS = {
    soar:   { Endpoint: "Host Workstation / CI Runner", DNS: "Windows NRPT (.simverse -> 127.0.0.1)", Trust: "SSL_CERT_FILE=simverse-ca.pem", Tunnel: "Direct Local TUN (-enable-tun) or WireGuard" },
    dns:    { Protocol: "UDP/TCP :53 (miekg/dns)", TLS: "Auto Root CA + Dynamic SNI + Appliance Certs", SaaS: "*.simverse -> 127.0.0.1", Reverse: "in-addr.arpa PTR for all hops & devices" },
    wg:     { Stack: "Direct Local TUN or wireguard-go + gVisor", Topology: "Userspace L3/L2 forwarding, TTL & FIFO latency", CIDR: "10.10.0.0/16", Fallback: "127.0.0.1:22000+ when unprivileged" },
    github: { Host: "https://github.simverse", APIs: "Repos, Issues, PRs, Tokens, Webhooks", Seed: "acme/payments-api + tok-leaked-42", Store: "twin_records (github)" },
    jira:   { Host: "https://jira.simverse", APIs: "Projects, Issues, Transitions, JQL", Seed: "SEC-404 (P1 Critical)", Store: "twin_records (jira)" },
    slack:  { Host: "https://slack.simverse", APIs: "conversations.*, chat.*, admin.users.revoke", Seed: "#secops, U00000099", Store: "twin_records (slack)" },
    fw01:   { IP: "10.10.0.1 (fw01.net.simverse)", Protocols: "PAN-OS XML API (:443), SSH (:22), SNMP (:161)", Sync: "Shared candidate/running rule store", Profiles: "22 profiles (PA, VM-Series, Panorama, WF)" },
    sw01:   { IP: "10.10.0.2 (sw01.net.simverse)", Protocols: "Cisco SSH (:22), SNMPv1/v2c (:161), WebUI", Sync: "SSH shutdown updates live ifAdminStatus", Profiles: "10 OS families, 22 profiles (IOS to WLC)" },
    store:  { Default: "sqlite:///var/lib/simverse/state.db", Scale: "postgres://user:pass@db:5432/simverse", Features: "UUIDv7 PKs, Audit Log, Atomic Snapshots", Admin: "POST /_admin/snapshot & /_admin/rollback" }
  };

  const DRILLS = {
    containment: [
      {
        from: "soar", via: "dns", to: "github", proto: "https", method: "POST",
        host: "github.simverse", path: "/applications/tokens/revoke", status: 200, ms: 6,
        metric: "PAT: REVOKED", note: "Revoked compromised CI token tok-leaked-42",
        cli: "$ curl -sk -X POST https://github.simverse/applications/tokens/revoke \\\n  -d '{\"id\":\"tok-leaked-42\"}'\n{\"revoked\":true,\"token\":{\"id\":\"tok-leaked-42\",\"revoked\":true}}"
      },
      {
        from: "soar", via: "dns", to: "jira", proto: "https", method: "POST",
        host: "jira.simverse", path: "/rest/api/3/issue/SEC-404/transitions", status: 204, ms: 5,
        metric: "SEC-404: In Progress", note: "Transitioned P1 incident ticket SEC-404",
        cli: "$ curl -sk -X POST https://jira.simverse/rest/api/3/issue/SEC-404/transitions \\\n  -d '{\"transition\":{\"name\":\"In Progress\"}}'\nHTTP/1.1 204 No Content"
      },
      {
        from: "soar", via: "wg", to: "fw01", proto: "https", method: "POST",
        host: "10.10.0.1", path: "/api/?type=config&action=set&commit=1", status: 200, ms: 9,
        metric: "Rules: +deny C2", note: "Pushed & committed PAN-OS deny rule for 198.51.100.44",
        cli: "admin@fw01> show running security-policy\n\"block-c2-198\" { from trust; to untrust; destination 198.51.100.44; action deny; }\nConfiguration committed successfully (job 1)"
      },
      {
        from: "soar", via: "wg", to: "sw01", proto: "ssh", method: "EXEC",
        host: "10.10.0.2", path: "interface Gi1/0/2; shutdown (SNMP verified)", status: 200, ms: 12,
        metric: "Gi1/0/2: DOWN", note: "Isolated switch port via SSH; SNMP ifAdminStatus.2 = 2",
        cli: "sw01(config-if)# shutdown\n%LINK-5-CHANGED: Interface GigabitEthernet1/0/2, changed state to administratively down\n$ snmpget -v2c -c public 10.10.0.2 .1.3.6.1.2.1.2.2.1.7.2\nIF-MIB::ifAdminStatus.2 = INTEGER: down(2)"
      },
      {
        from: "soar", via: "dns", to: "slack", proto: "https", method: "POST",
        host: "slack.simverse", path: "/api/chat.postMessage (#secops)", status: 200, ms: 4,
        metric: "#secops: 2 msgs", note: "Posted containment summary to #secops",
        cli: "$ curl -sk -X POST https://slack.simverse/api/chat.postMessage \\\n  -d '{\"channel\":\"secops\",\"text\":\"Contained SEC-404: PAT revoked, C2 blocked, Gi1/0/2 isolated\"}'\n{\"ok\":true,\"channel\":\"C00000001\"}"
      }
    ],
    chaos: [
      {
        from: "soar", via: "dns", to: "github", proto: "https", method: "GET",
        host: "github.simverse", path: "/repos/acme/payments-api/issues", status: 200, ms: 18,
        metric: "Latency Test", note: "Querying repository issues under chaos profile",
        cli: "# Enable chaos toggles above (Jira 429 / GitHub +450ms / fw01 Drop) to watch live fault responses!"
      },
      {
        from: "soar", via: "dns", to: "jira", proto: "https", method: "GET",
        host: "jira.simverse", path: "/rest/api/3/search?jql=project=SEC", status: 200, ms: 7,
        metric: "JQL Search", note: "Evaluating Jira rate-limit retry behavior",
        cli: "$ curl -s -X POST http://127.0.0.1:9090/_admin/faults \\\n  -d '{\"twin\":\"jira\",\"http_status\":429,\"latency_ms\":150}'"
      },
      {
        from: "soar", via: "wg", to: "fw01", proto: "ssh", method: "CONNECT",
        host: "10.10.0.1", path: "/ssh (PAN-OS CLI probe)", status: 200, ms: 11,
        metric: "SSH Probe", note: "Testing L4 connection drop resilience on fw01",
        cli: "$ curl -s -X POST http://127.0.0.1:9090/_admin/faults \\\n  -d '{\"twin\":\"fw01\",\"drop_packet\":true}'"
      }
    ],
    snapshot: [
      {
        from: "soar", via: "dns", to: "store", proto: "http", method: "POST",
        host: "admin.simverse", path: "/_admin/snapshot?name=baseline", status: 200, ms: 3,
        metric: "Snap: baseline", note: "Captured atomic SQLite snapshot across all twins",
        cli: "$ curl -s -X POST http://127.0.0.1:9090/_admin/snapshot -d '{\"name\":\"baseline\"}'\n{\"status\":\"saved\",\"snapshot\":{\"name\":\"baseline\",\"record_count\":14}}"
      },
      {
        from: "soar", via: "dns", to: "github", proto: "https", method: "DELETE",
        host: "github.simverse", path: "/user/tokens/tok-leaked-42", status: 200, ms: 5,
        metric: "PAT: REVOKED", note: "Executed destructive token revocation mutation",
        cli: "$ curl -sk -X DELETE https://github.simverse/user/tokens/tok-leaked-42\n{\"id\":\"tok-leaked-42\",\"revoked\":true}"
      },
      {
        from: "soar", via: "wg", to: "fw01", proto: "https", method: "POST",
        host: "10.10.0.1", path: "/api/?type=config&action=set", status: 200, ms: 8,
        metric: "Rules: +deny C2", note: "Staged & committed firewall deny rule",
        cli: "admin@fw01# set rulebase security rules block-c2 action deny\nadmin@fw01# commit"
      },
      {
        from: "soar", via: "dns", to: "store", proto: "http", method: "POST",
        host: "admin.simverse", path: "/_admin/rollback?name=baseline", status: 200, ms: 4,
        metric: "Restored: 14 recs", note: "Rolled back all twin tables to pre-attack baseline",
        rollback: true,
        cli: "$ curl -s -X POST http://127.0.0.1:9090/_admin/rollback -d '{\"name\":\"baseline\"}'\n{\"status\":\"rolled_back\",\"snapshot\":{\"name\":\"baseline\",\"record_count\":14}}"
      }
    ]
  };

  let activeDrill = "containment";
  let stepIndex = 0;
  let playing = false;
  let timerId = null;
  let selectedNode = "fw01";
  let auditCount = 0;

  const svgZones = document.getElementById("svg-zones");
  const svgLinks = document.getElementById("svg-links");
  const svgPackets = document.getElementById("svg-packets");
  const svgNodes = document.getElementById("svg-nodes");
  const auditList = document.getElementById("audit-list");
  const auditEmpty = document.getElementById("audit-empty");
  const auditCounter = document.getElementById("audit-counter");
  const cliStream = document.getElementById("cli-stream");
  const nodeDetail = document.getElementById("node-detail");
  const yamlPreview = document.getElementById("yaml-preview");
  const simState = document.getElementById("sim-state");
  const simStateText = document.getElementById("sim-state-text");

  const faultJira429 = document.getElementById("fault-jira-429");
  const faultGhLatency = document.getElementById("fault-gh-latency");
  const faultFwDrop = document.getElementById("fault-fw-drop");

  function el(tag, attrs = {}) {
    const n = document.createElementNS("http://www.w3.org/2000/svg", tag);
    for (const [k, v] of Object.entries(attrs)) n.setAttribute(k, v);
    return n;
  }

  function linkPath(aId, bId) {
    const a = NODES[aId], b = NODES[bId];
    const x1 = a.x + a.w, y1 = a.y + a.h / 2;
    const x2 = b.x, y2 = b.y + b.h / 2;
    const mx = (x1 + x2) / 2;
    return `M ${x1} ${y1} C ${mx} ${y1}, ${mx} ${y2}, ${x2} ${y2}`;
  }

  function renderTopology() {
    svgZones.innerHTML = "";
    svgLinks.innerHTML = "";
    svgNodes.innerHTML = "";

    const zones = [
      { x: 425, y: 14, w: 198, h: 248, cls: "zone-saas", label: "SAAS TWINS (*.simverse)" },
      { x: 425, y: 266, w: 198, h: 162, cls: "zone-dev", label: "DEVICE CIDR (10.10.0.0/16)" }
    ];
    for (const z of zones) {
      svgZones.appendChild(el("rect", { x: z.x, y: z.y, width: z.w, height: z.h, rx: 6, class: `zone-box ${z.cls}` }));
      const t = el("text", { x: z.x + 10, y: z.y + 15, class: `zone-title ${z.cls}` });
      t.textContent = z.label;
      svgZones.appendChild(t);
    }

    for (const [a, b] of LINKS) {
      const p = el("path", {
        id: `link-${a}-${b}`,
        d: linkPath(a, b),
        class: "topo-link",
        "marker-end": "url(#mk-muted)"
      });
      svgLinks.appendChild(p);
    }

    for (const n of Object.values(NODES)) {
      const g = el("g", { id: `node-${n.id}`, class: "topo-node" + (n.id === selectedNode ? " selected" : "") });
      g.appendChild(el("rect", { x: n.x, y: n.y, width: n.w, height: n.h, rx: 6, class: "node-bg" }));
      const title = el("text", { x: n.x + 11, y: n.y + 22, class: "node-title" });
      title.textContent = n.title;
      g.appendChild(title);

      const sub = el("text", { x: n.x + 11, y: n.y + 38, class: "node-sub" });
      sub.textContent = n.sub;
      g.appendChild(sub);

      const metric = el("text", { id: `metric-${n.id}`, x: n.x + 11, y: n.y + 53, class: "node-metric" });
      metric.textContent = n.metric;
      g.appendChild(metric);

      g.addEventListener("click", () => {
        selectedNode = n.id;
        document.querySelectorAll(".topo-node").forEach(node => node.classList.remove("selected"));
        g.classList.add("selected");
        renderNodeInspector(n.id);
      });
      svgNodes.appendChild(g);
    }
    renderNodeInspector(selectedNode);
  }

  function renderNodeInspector(id) {
    const n = NODES[id];
    const info = NODE_DETAILS[id] || {};
    let html = `<div class="node-kv"><div class="node-kv-head"><strong>${n.title}</strong><span style="color:#a1a1aa">${n.sub}</span></div>`;
    for (const [k, v] of Object.entries(info)) {
      html += `<div class="node-kv-row"><span>${k}</span><span>${v}</span></div>`;
    }
    const curMetric = document.getElementById(`metric-${id}`)?.textContent || n.metric;
    html += `<div class="node-kv-row"><span>Live State</span><span style="color:#bef264">${curMetric}</span></div></div>`;
    nodeDetail.innerHTML = html;
  }

  function setStatus(state, text) {
    simState.setAttribute("data-state", state);
    simStateText.textContent = text;
  }

  function animatePacket(linkId, color) {
    const pathEl = document.getElementById(linkId);
    if (!pathEl) return;
    const len = pathEl.getTotalLength();
    const dot = el("circle", { r: 4.5, fill: color });
    svgPackets.appendChild(dot);
    const start = performance.now();
    const dur = 520;
    function frame(now) {
      const p = Math.min(1, (now - start) / dur);
      const pt = pathEl.getPointAtLength(len * p);
      dot.setAttribute("cx", pt.x);
      dot.setAttribute("cy", pt.y);
      if (p < 1) requestAnimationFrame(frame);
      else dot.remove();
    }
    requestAnimationFrame(frame);
  }

  function resetRange() {
    if (timerId) { clearTimeout(timerId); timerId = null; }
    playing = false;
    stepIndex = 0;
    auditCount = 0;
    auditCounter.textContent = "0";
    auditList.innerHTML = "";
    auditEmpty.style.display = "block";
    cliStream.textContent = "# Waiting for drill execution...\n";
    document.getElementById("btn-play-text").textContent = "Execute Drill";
    setStatus("idle", "STANDBY");

    document.querySelectorAll(".topo-link").forEach(l => {
      l.setAttribute("class", "topo-link");
      l.setAttribute("marker-end", "url(#mk-muted)");
    });
    for (const n of Object.values(NODES)) {
      const g = document.getElementById(`node-${n.id}`);
      if (g) g.classList.remove("hit-ok", "hit-wg", "hit-fault");
      const m = document.getElementById(`metric-${n.id}`);
      if (m) m.textContent = n.metric;
    }
    renderNodeInspector(selectedNode);
  }

  function runSingleStep() {
    const steps = DRILLS[activeDrill];
    if (stepIndex >= steps.length) {
      playing = false;
      document.getElementById("btn-play-text").textContent = "Replay Drill";
      setStatus("done", "COMPLETE");
      return false;
    }

    const raw = steps[stepIndex++];
    const step = { ...raw };
    let faulted = false;

    if (step.to === "jira" && faultJira429.checked) {
      step.status = 429;
      step.ms += 140;
      step.note = "FAULT INJECTED: HTTP 429 Too Many Requests (X-Simverse-Fault)";
      step.metric = "FAULT: 429";
      step.cli = "HTTP/1.1 429 Too Many Requests\nX-Simverse-Fault: status=429\n{\"error\":\"Too Many Requests\",\"twin\":\"jira\",\"faulted\":true}";
      faulted = true;
    } else if (step.to === "github" && faultGhLatency.checked) {
      step.ms += 450;
      step.note += " [FAULT: +450ms latency]";
    } else if (step.to === "fw01" && faultFwDrop.checked) {
      step.status = 503;
      step.note = "FAULT INJECTED: L4 packet drop on 10.10.0.1 (connection reset)";
      step.metric = "FAULT: DROP";
      step.cli = "ssh: connect to host 10.10.0.1 port 22: Connection reset by peer [drop_packet]";
      faulted = true;
    }

    const isWG = step.via === "wg";
    const cls = faulted ? "active-orange" : (isWG ? "active-indigo" : "active-lime");
    const mk = faulted ? "url(#mk-orange)" : (isWG ? "url(#mk-indigo)" : "url(#mk-lime)");
    const pktColor = faulted ? "#f97316" : (isWG ? "#818cf8" : "#a3e635");

    const leg1 = `link-${step.from}-${step.via}`;
    const leg2 = `link-${step.via}-${step.to}`;
    const leg3 = `link-${step.to}-store`;

    for (const lid of [leg1, leg2, leg3]) {
      const elLink = document.getElementById(lid);
      if (elLink) {
        elLink.setAttribute("class", `topo-link ${cls}`);
        elLink.setAttribute("marker-end", mk);
        animatePacket(lid, pktColor);
      }
    }

    const targetNode = document.getElementById(`node-${step.to}`);
    if (targetNode) {
      targetNode.classList.remove("hit-ok", "hit-wg", "hit-fault");
      targetNode.classList.add(faulted ? "hit-fault" : (isWG ? "hit-wg" : "hit-ok"));
    }
    const targetMetric = document.getElementById(`metric-${step.to}`);
    if (targetMetric && step.metric) targetMetric.textContent = step.metric;

    if (step.rollback) {
      document.getElementById("metric-github").textContent = "PAT: ACTIVE";
      document.getElementById("metric-fw01").textContent = "Rules: 1 allow";
      document.getElementById("node-github").classList.remove("hit-ok", "hit-fault");
      document.getElementById("node-fw01").classList.remove("hit-wg", "hit-fault");
    }

    auditEmpty.style.display = "none";
    auditCount++;
    auditCounter.textContent = String(auditCount);

    const li = document.createElement("li");
    li.className = "audit-item" + (faulted ? " status-fault" : (isWG ? " proto-wg" : ""));
    li.innerHTML = `
      <div class="audit-row-top">
        <span class="audit-method">${step.proto.toUpperCase()} ${step.method} &middot; ${step.host}</span>
        <span class="audit-status">${step.status} &middot; ${step.ms}ms</span>
      </div>
      <div class="audit-path">${step.path}</div>
      <div class="audit-note">${step.note}</div>
    `;
    auditList.prepend(li);

    cliStream.textContent = (cliStream.textContent.startsWith("# Waiting") ? "" : cliStream.textContent + "\n\n") + step.cli;
    cliStream.scrollTop = cliStream.scrollHeight;

    setStatus(faulted ? "faulted" : "running", faulted ? "FAULT HIT" : "EXECUTING");
    renderNodeInspector(selectedNode);

    if (stepIndex >= steps.length) {
      playing = false;
      document.getElementById("btn-play-text").textContent = "Replay Drill";
      setStatus(faulted ? "faulted" : "done", faulted ? "COMPLETE (FAULTED)" : "COMPLETE");
    }
    return true;
  }

  function startPlayback() {
    if (stepIndex >= DRILLS[activeDrill].length) resetRange();
    playing = true;
    document.getElementById("btn-play-text").textContent = "Running...";
    function next() {
      if (!playing) return;
      const more = runSingleStep();
      if (more && playing) timerId = setTimeout(next, 920);
    }
    next();
  }

  document.getElementById("btn-play").addEventListener("click", startPlayback);
  document.getElementById("btn-step").addEventListener("click", () => {
    playing = false;
    if (timerId) clearTimeout(timerId);
    if (stepIndex >= DRILLS[activeDrill].length) resetRange();
    runSingleStep();
  });
  document.getElementById("btn-reset").addEventListener("click", resetRange);

  document.getElementById("hero-launch-sim").addEventListener("click", () => {
    document.getElementById("range").scrollIntoView({ behavior: "smooth" });
    setTimeout(() => { resetRange(); startPlayback(); }, 350);
  });

  document.querySelectorAll(".drill-tab").forEach(btn => {
    btn.addEventListener("click", () => {
      document.querySelectorAll(".drill-tab").forEach(b => {
        b.classList.remove("active");
        b.setAttribute("aria-selected", "false");
      });
      btn.classList.add("active");
      btn.setAttribute("aria-selected", "true");
      activeDrill = btn.dataset.drill;
      if (activeDrill === "chaos") {
        faultJira429.checked = true;
        faultFwDrop.checked = true;
      } else {
        faultJira429.checked = false;
        faultGhLatency.checked = false;
        faultFwDrop.checked = false;
      }
      resetRange();
    });
  });

  document.querySelectorAll(".console-tab").forEach(btn => {
    btn.addEventListener("click", () => {
      document.querySelectorAll(".console-tab").forEach(b => b.classList.remove("active"));
      document.querySelectorAll(".console-panel").forEach(p => p.classList.remove("active"));
      btn.classList.add("active");
      document.getElementById(`tab-${btn.dataset.tab}`).classList.add("active");
    });
  });

  // ---------------------------------------------------------
  // 3. Twin Fleet Category Filter
  // ---------------------------------------------------------
  document.querySelectorAll("[data-twin-filter]").forEach(btn => {
    btn.addEventListener("click", () => {
      const filter = btn.dataset.twinFilter;
      document.querySelectorAll("[data-twin-filter]").forEach(b => {
        b.classList.remove("active");
        b.setAttribute("aria-selected", "false");
      });
      btn.classList.add("active");
      btn.setAttribute("aria-selected", "true");

      document.querySelectorAll("#twin-grid .twin-card").forEach(card => {
        const cat = card.dataset.category;
        const show = filter === "all" || cat === filter || cat === "all-always";
        card.style.display = show ? "" : "none";
      });
    });
  });

  // ---------------------------------------------------------
  // 4. Interactive Enterprise Multi-Hop Topology & Traceroute Explorer
  // ---------------------------------------------------------
  const TRACE_PROFILES = {
    dmz: {
      dstName: "web-dmz01.dmz.simverse",
      dstIP: "10.10.10.20",
      vlan: "VLAN 10 (dmz)",
      initTTL: "64 (Linux / Ubuntu 24.04)",
      hops: [
        { name: "fw-edge01", role: "L3 FW", vendor: "Palo Alto", ip: "10.10.254.1", ptr: "fw-edge01.net.simverse", ttlDec: true, rtt: 1.1 },
        { name: "sw-dmz01",  role: "L2 SW", vendor: "Cisco IOS", ip: "VLAN 10",     ptr: "transparent L2 switch",  ttlDec: false, rtt: 0.3 },
        { name: "web-dmz01", role: "HOST",  vendor: "Linux v1",  ip: "10.10.10.20", ptr: "web-dmz01.dmz.simverse", ttlDec: true, rtt: 1.7 }
      ],
      note: "Traffic enters fw-edge01, traverses sw-dmz01 transparently at L2 (TTL unchanged), and reaches web-dmz01 in 2 L3 hops."
    },
    corp: {
      dstName: "ws-corp01.corp.simverse",
      dstIP: "10.10.20.20",
      vlan: "VLAN 20 (corp-lan)",
      initTTL: "128 (Windows 11)",
      hops: [
        { name: "fw-edge01",  role: "L3 FW",  vendor: "Palo Alto", ip: "10.10.254.1", ptr: "fw-edge01.net.simverse",  ttlDec: true, rtt: 1.0 },
        { name: "rtr-core01", role: "L3 RTR", vendor: "Cisco IOS", ip: "10.10.250.2", ptr: "rtr-core01.net.simverse", ttlDec: true, rtt: 3.1 },
        { name: "rtr-hq01",   role: "L3 RTR", vendor: "Cisco IOS", ip: "10.10.250.6", ptr: "rtr-hq01.net.simverse",   ttlDec: true, rtt: 5.2 },
        { name: "sw-corp01",  role: "L2 SW",  vendor: "Cisco IOS", ip: "VLAN 20",     ptr: "transparent L2 switch",   ttlDec: false, rtt: 0.3 },
        { name: "ws-corp01",  role: "HOST",   vendor: "Windows v1", ip: "10.10.20.20", ptr: "ws-corp01.corp.simverse", ttlDec: true, rtt: 6.1 }
      ],
      note: "Windows endpoints stamp replies with initial TTL 128 before decrementing across return hops, matching real Windows OS fingerprinting."
    },
    db: {
      dstName: "db01.prod.simverse",
      dstIP: "10.10.40.20",
      vlan: "VLAN 40 (prod-db)",
      initTTL: "64 (Linux / RHEL 9)",
      hops: [
        { name: "fw-edge01",  role: "L3 FW",  vendor: "Palo Alto", ip: "10.10.254.1",  ptr: "fw-edge01.net.simverse",  ttlDec: true, rtt: 1.0 },
        { name: "rtr-core01", role: "L3 RTR", vendor: "Cisco IOS", ip: "10.10.250.2",  ptr: "rtr-core01.net.simverse", ttlDec: true, rtt: 3.1 },
        { name: "fw-dc01",    role: "L3 FW",  vendor: "Fortinet",  ip: "10.10.250.10", ptr: "fw-dc01.net.simverse",    ttlDec: true, rtt: 4.9 },
        { name: "rtr-dc01",   role: "L3 RTR", vendor: "Juniper",   ip: "10.10.250.14", ptr: "rtr-dc01.net.simverse",   ttlDec: true, rtt: 6.2 },
        { name: "sw-db01",    role: "L2 SW",  vendor: "Arista EOS", ip: "VLAN 40",     ptr: "transparent L2 switch",   ttlDec: false, rtt: 0.2 },
        { name: "db01",       role: "HOST",   vendor: "Linux v1",  ip: "10.10.40.20",  ptr: "db01.prod.simverse",      ttlDec: true, rtt: 7.0 }
      ],
      note: "Traverses a multi-vendor spine: Palo Alto edge firewall -> Cisco core -> Fortinet DC firewall -> Juniper DC router -> Arista L2 switch -> RHEL 9 DB host."
    },
    branch: {
      dstName: "ws-branch01.branch.simverse",
      dstIP: "10.10.50.20",
      vlan: "VLAN 50 (branch-west)",
      initTTL: "128 (Windows 10)",
      hops: [
        { name: "fw-edge01",    role: "L3 FW",  vendor: "Palo Alto", ip: "10.10.254.1",  ptr: "fw-edge01.net.simverse",    ttlDec: true, rtt: 1.0 },
        { name: "rtr-core01",   role: "L3 RTR", vendor: "Cisco IOS", ip: "10.10.250.2",  ptr: "rtr-core01.net.simverse",   ttlDec: true, rtt: 3.1 },
        { name: "rtr-wan01",    role: "L3 RTR", vendor: "Cisco IOS", ip: "10.10.250.18", ptr: "rtr-wan01.net.simverse",    ttlDec: true, rtt: 5.4 },
        { name: "rtr-branch01", role: "L3 RTR", vendor: "Juniper",   ip: "10.10.250.22", ptr: "rtr-branch01.net.simverse", ttlDec: true, rtt: 29.8 },
        { name: "sw-branch01",  role: "L2 SW",  vendor: "HPE Aruba", ip: "VLAN 50",      ptr: "transparent L2 switch",     ttlDec: false, rtt: 0.5 },
        { name: "ws-branch01",  role: "HOST",   vendor: "Windows v1", ip: "10.10.50.20", ptr: "ws-branch01.branch.simverse", ttlDec: true, rtt: 31.4 }
      ],
      failoverHops: [
        { name: "fw-edge01",    role: "L3 FW",  vendor: "Palo Alto", ip: "10.10.254.1",  ptr: "fw-edge01.net.simverse",    ttlDec: true, rtt: 1.0 },
        { name: "rtr-core01",   role: "L3 RTR", vendor: "Cisco IOS", ip: "10.10.250.2",  ptr: "rtr-core01.net.simverse",   ttlDec: true, rtt: 3.1 },
        { name: "rtr-hq01",     role: "L3 RTR", vendor: "Cisco IOS", ip: "10.10.250.6",  ptr: "rtr-hq01.net.simverse",     ttlDec: true, rtt: 5.2, backup: true },
        { name: "rtr-wan01",    role: "L3 RTR", vendor: "Cisco IOS", ip: "10.10.250.26", ptr: "rtr-wan01.net.simverse",    ttlDec: true, rtt: 14.8, backup: true },
        { name: "rtr-branch01", role: "L3 RTR", vendor: "Juniper",   ip: "10.10.250.22", ptr: "rtr-branch01.net.simverse", ttlDec: true, rtt: 39.2 },
        { name: "sw-branch01",  role: "L2 SW",  vendor: "HPE Aruba", ip: "VLAN 50",      ptr: "transparent L2 switch",     ttlDec: false, rtt: 0.5 },
        { name: "ws-branch01",  role: "HOST",   vendor: "Windows v1", ip: "10.10.50.20", ptr: "ws-branch01.branch.simverse", ttlDec: true, rtt: 40.9 }
      ],
      note: "Primary WAN path uses core-to-wan (cost 10). Toggle 'Down Link: core-to-wan' to watch Simverse recompute FIBs and fail over through rtr-hq01 (cost 100).",
      failoverNote: "FAILOVER ACTIVE: PATCH /_admin/network/links/core-to-wan {\"state\":\"down\"} triggered automatic weighted shortest-path rerouting via rtr-hq01 <-> rtr-wan01 (10.10.250.24/30, cost 100)."
    }
  };

  let activeTrace = "db";
  const hopTrack = document.getElementById("hop-track");
  const traceOutput = document.getElementById("trace-output");
  const traceSummaryRoute = document.getElementById("trace-summary-route");
  const traceSummaryTTL = document.getElementById("trace-summary-ttl");
  const traceNote = document.getElementById("trace-note");
  const topoFailover = document.getElementById("topo-failover");
  const topoLatency = document.getElementById("topo-latency");

  function renderTraceExplorer() {
    const prof = TRACE_PROFILES[activeTrace];
    if (!prof || !hopTrack) return;

    const useFailover = Boolean(topoFailover.checked && prof.failoverHops);
    const hops = useFailover ? prof.failoverHops : prof.hops;
    const withLatency = topoLatency.checked;

    const l3Count = hops.filter(h => h.ttlDec).length;
    const l2Count = hops.filter(h => !h.ttlDec).length;
    traceSummaryRoute.textContent = `${l3Count} L3 HOPS · ${l2Count} L2 SWITCH · ${prof.vlan}` + (useFailover ? " · BACKUP WAN" : "");
    traceSummaryTTL.textContent = `ENDPOINT INIT TTL: ${prof.initTTL}`;
    traceNote.textContent = useFailover ? prof.failoverNote : prof.note;

    hopTrack.innerHTML = "";
    hops.forEach((hop, idx) => {
      const card = document.createElement("div");
      card.className = "hop-node" + (!hop.ttlDec ? " hop-l2" : "") + (hop.backup ? " hop-backup" : "") + (hop.role === "HOST" ? " hop-dst" : "");
      card.innerHTML = `
        <div class="hop-role">${hop.role} &middot; ${hop.vendor}</div>
        <div class="hop-name">${hop.name}</div>
        <div class="hop-ip mono">${hop.ip}</div>
      `;
      hopTrack.appendChild(card);

      if (idx < hops.length - 1) {
        const arrow = document.createElement("div");
        arrow.className = "hop-arrow" + (hop.backup ? " hop-arrow-backup" : "");
        arrow.setAttribute("aria-hidden", "true");
        arrow.textContent = "→";
        hopTrack.appendChild(arrow);
      }
    });

    const lines = [];
    if (useFailover) {
      lines.push(`# Cut primary transit link via Control Plane:`);
      lines.push(`$ curl -s -X PATCH http://127.0.0.1:9090/_admin/network/links/core-to-wan -d '{"state":"down"}'`);
      lines.push(`{"id":"core-to-wan","state":"down","fibs_recomputed":true}\n`);
    }
    if (!withLatency) {
      lines.push(`# Zero-delay mode enabled (POST /_admin/network/latency {"enabled":false}):`);
    }
    lines.push(`$ traceroute ${prof.dstIP}`);
    lines.push(`traceroute to ${prof.dstName} (${prof.dstIP}), 30 hops max, 60 byte packets`);

    let hopNum = 1;
    for (const h of hops) {
      if (!h.ttlDec) continue;
      const r1 = withLatency ? h.rtt.toFixed(1) : "0.1";
      const r2 = withLatency ? (h.rtt + 0.1).toFixed(1) : "0.1";
      const r3 = withLatency ? Math.max(0.2, h.rtt - 0.1).toFixed(1) : "0.1";
      const marker = h.backup ? "  [backup cost=100]" : "";
      lines.push(` ${hopNum}  ${h.ptr} (${h.ip})  ${r1} ms  ${r2} ms  ${r3} ms${marker}`);
      hopNum++;
    }
    traceOutput.textContent = lines.join("\n");
  }

  document.querySelectorAll("[data-trace]").forEach(btn => {
    btn.addEventListener("click", () => {
      document.querySelectorAll("[data-trace]").forEach(b => b.classList.remove("active"));
      btn.classList.add("active");
      activeTrace = btn.dataset.trace;
      renderTraceExplorer();
    });
  });

  if (topoFailover) {
    topoFailover.addEventListener("change", () => {
      if (topoFailover.checked && activeTrace !== "branch") {
        activeTrace = "branch";
        document.querySelectorAll("[data-trace]").forEach(b => {
          b.classList.toggle("active", b.dataset.trace === "branch");
        });
      }
      renderTraceExplorer();
    });
  }
  if (topoLatency) {
    topoLatency.addEventListener("change", renderTraceExplorer);
  }
  renderTraceExplorer();

  // ---------------------------------------------------------
  // 5. Code Compare & Quickstart Snippets
  // ---------------------------------------------------------
  const YAML_TOPOLOGY = `name: enterprise-network
reset_first: true
prune_devices: true

network:
  latency: { enabled: true, scale: 1.0, default_hop_ms: 0.5 }
  ingress: { device: fw-edge01, interface: ethernet1/1, ip: 10.10.254.1/24 }
  routing: { mode: auto }

  subnets:
    - id: dmz
      cidr: 10.10.10.0/24
      vlan: 10
      gateway: { device: fw-edge01, interface: ethernet1/3, ip: 10.10.10.1 }
      switch:  { device: sw-dmz01, uplink_port: GigabitEthernet1/0/1, latency_ms: 0.3 }
    - id: prod-db
      cidr: 10.10.40.0/24
      vlan: 40
      gateway: { device: rtr-dc01, interface: GigabitEthernet0/0/2, ip: 10.10.40.1 }
      switch:  { device: sw-db01, uplink_port: Ethernet1/1, latency_ms: 0.2 }

  links:
    - id: core-to-wan
      cidr: 10.10.250.16/30
      a: { device: rtr-core01, interface: Gi0/0/3, ip: 10.10.250.17 }
      b: { device: rtr-wan01,  interface: Gi0/0/0, ip: 10.10.250.18 }
      latency_ms: 1.0
      cost: 10
    - id: hq-to-wan-backup
      cidr: 10.10.250.24/30
      a: { device: rtr-hq01,  interface: Gi0/0/2, ip: 10.10.250.25 }
      b: { device: rtr-wan01, interface: Gi0/0/2, ip: 10.10.250.26 }
      latency_ms: 4.5
      cost: 100`;

  const YAML_SCENARIO = `name: incident-response-leaked-pat
reset_first: true

saas:
  github:
    repos:
      - owner: acme
        name: payments-api
        collaborators: [alice, svc-build-compromised]
    tokens:
      - id: tok-leaked-42
        owner: svc-build-compromised
        token: ghp_sim_LEAKED_SECRET_424242
  jira:
    issues:
      - key: SEC-404
        summary: "P1: Compromised PAT & C2 egress"
        priority: Critical
  slack:
    channels:
      - name: secops

devices:
  - id: fw01
    vendor: paloalto
    ip: 10.10.0.1
    hostname: fw01.net.simverse
  - id: sw01
    vendor: cisco_ios
    ip: 10.10.0.2
    hostname: sw01.net.simverse`;

  const LEFT_SNIPPETS = {
    topology: YAML_TOPOLOGY,
    scenario: YAML_SCENARIO,
    interfaces: `// SaaSTwin handles HTTP/HTTPS traffic routed by Host/SNI (50 built-in).
type SaaSTwin interface {
    Name() string
    Hostnames() []string
    Handler() http.Handler
    Seed(ctx context.Context, data map[string]any) error
    Reset(ctx context.Context) error
}

// DeviceTwin handles L4/L7 traffic on a dedicated IP in 10.10.0.0/16 (21 classes).
type DeviceTwin interface {
    ID() string
    Vendor() string
    IP() netip.Addr
    Hostname() string // Registered in embedded DNS (+ PTR)
    HandleSSH(ctx context.Context, conn net.Conn) error
    HandleSNMP(ctx context.Context, pdu []byte) ([]byte, error)
    HandleHTTP(w http.ResponseWriter, r *http.Request)
}

// CustomPortsTwin binds arbitrary TCP, UDP, HTTP, or HTTPS ports
// (PostgreSQL, Redis, LDAP, MQTT, Modbus, IPMI, IPP, SIP, K8s, etc.).
type CustomPortsTwin interface {
    CustomPorts() []CustomPort
}

// TelemetryAware connects any twin to the live cross-twin TelemetryBus.
type TelemetryAware interface {
    SetTelemetryBus(bus *TelemetryBus)
}`,
    compose: `services:
  simverse:
    image: ghcr.io/dustinnoe/simverse:alpha
    container_name: simversed
    cap_add: [NET_ADMIN]
    ports:
      - "80:8080"           # HTTP SaaS twins
      - "443:8443"          # HTTPS SaaS twins (Dynamic CA)
      - "9090:9090"         # /_admin control plane
      - "53:53/udp"         # Embedded *.simverse DNS + PTR
      - "51820:51820/udp"   # WireGuard 10.10.0.0/16
    environment:
      - SIMVERSE_TLD=simverse
      - SIMVERSE_DEVICE_CIDR=10.10.0.0/16
      - SIMVERSE_DSN=sqlite:///var/lib/simverse/state.db
      - SIMVERSE_SCENARIO=/etc/simverse/scenarios/examples/enterprise-network.yaml`
  };

  const RIGHT_SNIPPETS = {
    admin: `# Control Plane API (:9090 or https://admin.simverse)
GET    /_admin/health                # Version, TUN/WG status, twin counts
GET    /_admin/twins                 # All 71 twins, IPs, active & fallback ports
POST   /_admin/twins/devices         # Hot-load any of 21 device classes
DELETE /_admin/twins/devices/{id}    # Cleanly unload IP, routes & state
POST   /_admin/seed                  # Load YAML/JSON scenario & topology
GET    /_admin/events?category=ics   # Query live cross-twin TelemetryBus
GET    /_admin/network               # Inspect subnets, links & device FIBs
GET    /_admin/network/trace?dst=IP  # Deterministic hop-by-hop path trace
PATCH  /_admin/network/links/{id}    # Cut/restore link & recompute FIBs
POST   /_admin/network/latency       # Toggle or scale FIFO link latency
POST   /_admin/faults                # Inject latency, 429/500, or drops
POST   /_admin/snapshot | /rollback  # Atomic cross-twin checkpoints
GET    /_admin/audit?twin=fw01       # Assert on recorded traffic`,
    wg: `# Generated automatically by GET /_admin/wg-client.conf
[Interface]
PrivateKey = <auto-generated-curve25519-client-key>
Address = 10.10.254.2/32

[Peer]
PublicKey = <simversed-server-pubkey>
Endpoint = 127.0.0.1:51820
AllowedIPs = 10.10.0.0/16
PersistentKeepalive = 25`,
    verify: `# 1. Seed the full 21-class enterprise range (IoT, ICS, DB, AD, K8s, Cloud, SIEM)
curl -s -X POST http://127.0.0.1:9090/_admin/seed \\
  --data-binary @examples/scenarios/full-enterprise-range.yaml

# 2. Query PostgreSQL / Redis / LDAP / Modbus / Redfish directly on virtual IPs
psql "postgres://postgres:simverse@10.10.6.10:5432/simverse" -c "SELECT version();"
ldapsearch -x -H ldap://10.10.7.10 -b "DC=corp,DC=simverse" "(objectClass=user)"

# 3. Inspect cross-twin telemetry streamed automatically into the SIEM twin
curl -s "http://127.0.0.1:9090/_admin/events?limit=10"
curl -s -H "Authorization: Bearer simverse-siem-token" \\
  "https://siem.simverse/api/v1/events?limit=10"`
  };

  const QS_SNIPPETS = {
    docker: `# Option A — Pull & start the prebuilt container from GHCR
docker compose -f docker-compose.release.yml up -d

# Option B — Native binary with Direct Local TUN (no WireGuard client needed; run elevated)
./simversed -enable-tun -scenario examples/scenarios/enterprise-network.yaml

# Inspect version, TUN/WireGuard status, and active twins
curl http://127.0.0.1:9090/_admin/health`,
    windows: `# Run in elevated PowerShell to route ONLY *.simverse to Simverse
.\\scripts\\onboard-windows.ps1 -ServerIP 127.0.0.1 -TLD simverse

# Trust the auto-generated Root CA for CLI tools / Python / Go
$env:SSL_CERT_FILE = "$PWD\\simverse-ca.pem"`,
    wireguard: `# Option A — Direct Local OS TUN (Wintun / /dev/net/tun / utun):
# Just pass -enable-tun to simversed; 10.10.0.0/16 is routed directly with zero client setup!

# Option B — Embedded WireGuard (ideal for Docker Desktop or remote cloud VMs):
curl http://127.0.0.1:9090/_admin/wg-client.conf -o simverse-wg.conf
# Import simverse-wg.conf in WireGuard, then reach any device or subnet directly:
traceroute 10.10.40.20
ssh admin@10.10.1.10 "show version"`,
    test: `# Load the 5-subnet routed enterprise network (or network-devices.yaml / windows-endpoints.yaml)
curl -X POST http://127.0.0.1:9090/_admin/seed --data-binary @examples/scenarios/enterprise-network.yaml

# Trace route via API, toggle latency off for high-speed CI runs, or reset cleanly
curl "http://127.0.0.1:9090/_admin/network/trace?dst=10.10.40.20"
curl -X POST http://127.0.0.1:9090/_admin/network/latency -d '{"enabled":false}'
curl -X POST http://127.0.0.1:9090/_admin/reset`
  };

  const codeLeft = document.getElementById("code-left");
  const codeRight = document.getElementById("code-right");
  const qsCode = document.getElementById("qs-code");

  yamlPreview.textContent = YAML_SCENARIO;
  codeLeft.textContent = LEFT_SNIPPETS.topology;
  codeRight.textContent = RIGHT_SNIPPETS.admin;
  qsCode.textContent = QS_SNIPPETS.docker;

  document.querySelectorAll("[data-left]").forEach(btn => {
    btn.addEventListener("click", () => {
      document.querySelectorAll("[data-left]").forEach(b => b.classList.remove("active"));
      btn.classList.add("active");
      codeLeft.textContent = LEFT_SNIPPETS[btn.dataset.left];
    });
  });

  document.querySelectorAll("[data-right]").forEach(btn => {
    btn.addEventListener("click", () => {
      document.querySelectorAll("[data-right]").forEach(b => b.classList.remove("active"));
      btn.classList.add("active");
      codeRight.textContent = RIGHT_SNIPPETS[btn.dataset.right];
    });
  });

  document.querySelectorAll("[data-qs]").forEach(btn => {
    btn.addEventListener("click", () => {
      document.querySelectorAll("[data-qs]").forEach(b => b.classList.remove("active"));
      btn.classList.add("active");
      qsCode.textContent = QS_SNIPPETS[btn.dataset.qs];
    });
  });

  // Copy buttons + toast
  const toast = document.getElementById("toast");
  let toastTimer = null;
  function showToast(msg) {
    toast.textContent = msg;
    toast.classList.add("show");
    clearTimeout(toastTimer);
    toastTimer = setTimeout(() => toast.classList.remove("show"), 1800);
  }

  document.querySelectorAll("[data-copy-target]").forEach(btn => {
    btn.addEventListener("click", async () => {
      const target = document.getElementById(btn.dataset.copyTarget);
      if (!target) return;
      try {
        await navigator.clipboard.writeText(target.textContent.trim());
        showToast("Copied to clipboard");
      } catch {
        showToast("Copy unavailable in this context");
      }
    });
  });

  renderTopology();
  resetRange();
})();
