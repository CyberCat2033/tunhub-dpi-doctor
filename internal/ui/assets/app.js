(() => {
  "use strict";

  const params = new URLSearchParams(window.location.search);
  const TOKEN_KEY = "tunhub_dpi_token_" + (window.location.port || "default");
  let authToken = params.get("token") || "";
  const SESSION_PARAM = params.get("session") === "1";
  if (authToken) {
    try {
      window.sessionStorage.setItem(TOKEN_KEY, authToken);
    } catch {}
    const cleanUrl = SESSION_PARAM ? "/?session=1" : "/";
    window.history.replaceState(null, "", cleanUrl);
  } else {
    try {
      authToken = window.sessionStorage.getItem(TOKEN_KEY) || "";
    } catch {}
  }
  const AUTH_TOKEN = authToken;

  const RING_CIRCUMFERENCE = 2 * Math.PI * 50;
  const PRESET_ORDER = ["ru", "cn", "ir", "global"];

  const STATUS_LABELS = {
    ok: { text: "OK", tone: "ok" },
    clean: { text: "Clean", tone: "ok" },
    fake_ip: { text: "Fake-IP VPN", tone: "warn" },
    fake_ip_only: { text: "Fake-IP Only", tone: "warn" },
    doh_blocked: { text: "DoH unavailable", tone: "warn" },
    poisoned: { text: "DNS discrepancy", tone: "bad" },
    nxdomain_hijack: { text: "NXDOMAIN discrepancy", tone: "bad" },
    udp_reply: { text: "UDP reply only", tone: "warn" },
    short: { text: "Short response", tone: "warn" },
    incomplete: { text: "Incomplete", tone: "warn" },
    tls_reset: { text: "TLS closed / reset", tone: "bad" },
    tls_timeout: { text: "TLS Timeout", tone: "bad" },
    tcp_blocked: { text: "TCP unavailable", tone: "bad" },
    tcp_reset: { text: "TCP Reset", tone: "bad" },
    mitm_cert: { text: "Certificate error", tone: "bad" },
    tls_alert: { text: "TLS Alert", tone: "bad" },
    cutoff_16kb: { text: "16–32 KiB interruption", tone: "bad" },
    throttled: { text: "Throttled", tone: "warn" },
    blocked: { text: "Blocked", tone: "bad" },
    udp_blocked: { text: "No QUIC reply", tone: "bad" },
    icmp_unreachable: { text: "ICMP Rejected", tone: "bad" },
    ssrf_blocked: { text: "SSRF Blocked", tone: "warn" },
    error: { text: "Error", tone: "warn" },
  };

  const VERDICT_BADGE = {
    go: "Baseline passed",
    caution: "Caution",
    blocked: "Blocked",
  };

  const state = {
    meta: null,
    presets: [],
    activePreset: "ru",
    filter: "all",
    scanning: false,
    abortCtrl: null,
    customAbortCtrl: null,
    pingTimer: null,
    report: null,
    live: { dns: [], tls: [], stream: [], quic: [] },
    selectedIdx: 0,
    expandedKeys: new Set(),
    snackTimer: null,
  };

  function statusMeta(status) {
    return Object.hasOwn(STATUS_LABELS, status)
      ? STATUS_LABELS[status]
      : { text: status || "n/a", tone: "info" };
  }

  function verdictLabel(status) {
    return Object.hasOwn(VERDICT_BADGE, status) ? VERDICT_BADGE[status] : String(status ?? "");
  }

  function mdCell(val) {
    return String(val ?? "")
      .replace(/\\/g, "\\\\")
      .replace(/\|/g, "\\|")
      .replace(/\r?\n/g, " ");
  }

  const $ = (id) => document.getElementById(id);

  function esc(str) {
    return String(str ?? "")
      .replace(/&/g, "&amp;")
      .replace(/</g, "&lt;")
      .replace(/>/g, "&gt;")
      .replace(/"/g, "&quot;")
      .replace(/'/g, "&#39;");
  }

  function showSnack(msg) {
    const el = $("snackbar");
    el.textContent = msg;
    el.hidden = false;
    clearTimeout(state.snackTimer);
    state.snackTimer = setTimeout(() => {
      el.hidden = true;
    }, 3400);
  }

  async function apiFetch(path, opts = {}) {
    const headers = Object.assign(
      { Authorization: "Bearer " + AUTH_TOKEN },
      opts.headers || {}
    );
    return fetch(path, Object.assign({}, opts, { headers }));
  }

  function initTheme() {
    let saved = null;
    try {
      saved = window.localStorage.getItem("dpi-doctor-theme");
    } catch {}
    if (saved === "light") {
      document.documentElement.setAttribute("data-theme", "light");
    }
    updateThemeIcon();
  }

  function toggleTheme() {
    const root = document.documentElement;
    const isLight = root.getAttribute("data-theme") === "light";
    if (isLight) {
      root.removeAttribute("data-theme");
      try {
        window.localStorage.setItem("dpi-doctor-theme", "dark");
      } catch {}
    } else {
      root.setAttribute("data-theme", "light");
      try {
        window.localStorage.setItem("dpi-doctor-theme", "light");
      } catch {}
    }
    updateThemeIcon();
  }

  function updateThemeIcon() {
    const isLight = document.documentElement.getAttribute("data-theme") === "light";
    $("themeIcon").innerHTML = isLight
      ? '<path d="M21 12.79A9 9 0 1 1 11.21 3 7 7 0 0 0 21 12.79z"/>'
      : '<circle cx="12" cy="12" r="4"/><path d="M12 2v2M12 20v2M4.93 4.93l1.41 1.41M17.66 17.66l1.41 1.41M2 12h2M20 12h2M6.34 17.66l-1.41 1.41M19.07 4.93l-1.41 1.41"/>';
  }

  function renderPresets() {
    const wrap = $("presetPills");
    wrap.innerHTML = "";
    state.presets.forEach((p, idx) => {
      const btn = document.createElement("button");
      btn.type = "button";
      btn.setAttribute("role", "radio");
      btn.setAttribute("aria-checked", String(p.id === state.activePreset));
      btn.dataset.preset = p.id;
      btn.title = `${p.label} (Key ${idx + 1})`;
      btn.textContent = p.label;
      btn.addEventListener("click", () => selectPreset(p.id, true));
      wrap.appendChild(btn);
    });
    const active = state.presets.find((p) => p.id === state.activePreset);
    $("presetDesc").textContent = active ? active.description : "";
  }

  function selectPreset(id, autoRun) {
    if (!state.presets.some((p) => p.id === id)) return;
    state.activePreset = id;
    renderPresets();
    if (autoRun) {
      startProbeRun();
    }
  }

  function setRouteBanner(route) {
    const banner = $("routeBanner");
    banner.className = "route-banner " + (route.mode || "direct");
    $("routeText").textContent = route.banner || "Direct ISP route detected.";
  }

  function setScoreGauge(score, label, summary, tone) {
    const numEl = $("scoreNum");
    const arcEl = $("scoreArc");
    const ringEl = $("scoreRing");
    const pillEl = $("scoreLabel");
    if (score == null) {
      numEl.textContent = "--";
      arcEl.style.strokeDashoffset = String(RING_CIRCUMFERENCE);
      ringEl.dataset.tone = "idle";
      pillEl.className = "status-pill";
      pillEl.textContent = label || "Scanning...";
    } else {
      numEl.textContent = String(score);
      const offset = RING_CIRCUMFERENCE * (1 - Math.max(0, Math.min(100, score)) / 100);
      arcEl.style.strokeDashoffset = offset.toFixed(2);
      ringEl.dataset.tone = tone;
      pillEl.className = "status-pill " + tone;
      pillEl.textContent = label;
    }
    if (summary) {
      $("heroSummary").textContent = summary;
    }
  }

  function scoreTone(report) {
    if (!report) return "idle";
    if (report.route && report.route.fakeIpDetected) return "warn";
    if (report.score >= 85) return "ok";
    if (report.score >= 60) return "warn";
    return "bad";
  }

  function resetRadar(scanning) {
    const panel = $("radarPanel");
    panel.classList.toggle("scanning", scanning);
    $("scanChip").className = "scan-chip " + (scanning ? "scanning" : "");
    $("scanChip").textContent = scanning ? "Scanning..." : "Idle";
    $("hubStatus").textContent = scanning ? "SCAN" : "IDLE";

    ["dns", "tls", "stream", "quic", "latency"].forEach((id) => {
      const node = $("node-" + id);
      const wire = $("wire-" + id);
      node.classList.remove("ok", "warn", "bad", "scanning");
      wire.classList.remove("ok", "warn", "bad", "scanning");
      if (scanning) {
        node.classList.add("scanning");
        wire.classList.add("scanning");
        $("pscore-" + id).textContent = "...";
      } else {
        $("pscore-" + id).textContent = "--";
      }
    });
  }

  function updateRadarPillar(pillar) {
    if (!pillar || !pillar.id) return;
    const node = $("node-" + pillar.id);
    const wire = $("wire-" + pillar.id);
    if (!node || !wire) return;
    node.classList.remove("ok", "warn", "bad", "scanning");
    wire.classList.remove("ok", "warn", "bad", "scanning");
    if (pillar.status && pillar.status !== "idle") {
      node.classList.add(pillar.status);
      wire.classList.add(pillar.status);
    }
    $("pscore-" + pillar.id).textContent = String(pillar.score) + "%";
    $("psub-" + pillar.id).textContent = pillar.headline || "";
  }

  function setProgress(pct, text) {
    $("progressFill").style.width = Math.max(0, Math.min(100, pct)) + "%";
    $("progressText").textContent = text;
  }

  function setRunButtonState(scanning) {
    state.scanning = scanning;
    const btn = $("btnRun");
    $("btnRunLabel").textContent = scanning ? "Stop Probe" : "Run Live Probe";
    $("btnRunIcon").innerHTML = scanning
      ? '<rect x="6" y="6" width="12" height="12" rx="2"/>'
      : '<polygon points="6 4 20 12 6 20 6 4"/>';
    btn.classList.toggle("tonal", scanning);
    btn.classList.toggle("primary", !scanning);
  }

  async function startProbeRun() {
    if (state.abortCtrl) {
      state.abortCtrl.abort();
      state.abortCtrl = null;
    }

    const ctrl = new AbortController();
    state.abortCtrl = ctrl;
    state.report = null;
    state.live = { dns: [], tls: [], stream: [], quic: [] };
    state.selectedIdx = 0;
    state.expandedKeys.clear();

    setRunButtonState(true);
    resetRadar(true);
    setProgress(3, "3%");
    setScoreGauge(null, "Scanning...", "Streaming live DNS, TLS SNI, 16–64 KB stream, and QUIC/UDP probes...", "idle");
    $("verdictsGrid").innerHTML = '<p class="empty-hint">Evaluating transport protocol compatibility as probes arrive...</p>';
    $("advisoriesList").innerHTML = '<p class="empty-hint">Computing ISP and TunHub configuration advisories...</p>';
    renderFindings();

    try {
      const resp = await apiFetch("/api/probe/stream", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ preset: state.activePreset }),
        signal: ctrl.signal,
      });
      if (!resp.ok || !resp.body) {
        throw new Error(`Probe stream failed (HTTP ${resp.status})`);
      }

      const reader = resp.body.getReader();
      const decoder = new TextDecoder();
      let buffer = "";

      while (true) {
        const { done, value } = await reader.read();
        if (state.abortCtrl !== ctrl) return;
        if (done) break;
        buffer += decoder.decode(value, { stream: true });

        let splitIdx;
        while ((splitIdx = buffer.indexOf("\n\n")) !== -1) {
          const frame = buffer.slice(0, splitIdx);
          buffer = buffer.slice(splitIdx + 2);
          handleSSEFrame(frame);
        }
      }
      if (state.abortCtrl !== ctrl) return;
      if (buffer.trim()) {
        handleSSEFrame(buffer);
      }
    } catch (err) {
      if (state.abortCtrl !== ctrl) return;
      if (err.name === "AbortError") {
        $("radarPanel").classList.remove("scanning");
        $("scanChip").className = "scan-chip";
        $("scanChip").textContent = "Stopped";
        $("hubStatus").textContent = "STOP";
        setProgress(0, "Stopped");
      } else {
        showSnack(err.message || "Probe stream error");
        resetRadar(false);
        setProgress(0, "Error");
      }
    } finally {
      if (state.abortCtrl !== ctrl) return;
      state.abortCtrl = null;
      setRunButtonState(false);
    }
  }

  function handleSSEFrame(frame) {
    let evName = "message";
    const dataLines = [];
    for (const line of frame.split("\n")) {
      if (line.startsWith("event:")) {
        evName = line.slice(6).trim();
      } else if (line.startsWith("data:")) {
        dataLines.push(line.slice(5).trim());
      }
    }
    if (dataLines.length === 0) return;

    let payload;
    try {
      payload = JSON.parse(dataLines.join("\n"));
    } catch {
      return;
    }

    if (typeof payload.progress === "number") {
      setProgress(payload.progress, payload.progress + "%");
    }

    switch (evName) {
      case "route":
        if (payload.data) setRouteBanner(payload.data);
        break;
      case "item":
        if (payload.pillar && Object.hasOwn(state.live, payload.pillar) && payload.data) {
          state.live[payload.pillar].push(payload.data);
          renderFindings();
        }
        break;
      case "pillar":
        if (payload.data) updateRadarPillar(payload.data);
        break;
      case "complete":
        if (payload.data) applyCompleteReport(payload.data);
        break;
      case "error":
        showSnack(payload.message || "Probe failed");
        break;
    }
  }

  function applyCompleteReport(report) {
    state.report = report;
    state.live = {
      dns: report.dns || [],
      tls: report.tls || [],
      stream: report.stream || [],
      quic: report.quic || [],
    };
    $("radarPanel").classList.remove("scanning");
    $("scanChip").className = "scan-chip done";
    $("scanChip").textContent = `${report.durationMs || 0} ms`;
    $("hubStatus").textContent = String(report.score);
    setProgress(100, "Done");

    if (report.route) setRouteBanner(report.route);
    setScoreGauge(report.score, report.scoreLabel, report.summary, scoreTone(report));
    $("heroHeadline").textContent = `${report.presetLabel} Diagnostic Report`;
    $("runMeta").textContent = `Completed in ${report.durationMs || 0} ms · ${new Date(report.timestamp).toLocaleTimeString()}`;

    (report.pillars || []).forEach(updateRadarPillar);
    renderVerdicts(report.protocols || []);
    renderAdvisories(report.advisories || []);
    renderFindings();
  }

  function renderVerdicts(protocols) {
    const grid = $("verdictsGrid");
    if (!protocols.length) {
      grid.innerHTML = '<p class="empty-hint">Run a probe to compute transport protocol verdicts.</p>';
      return;
    }
    grid.innerHTML = protocols
      .map((p) => {
        const badge = verdictLabel(p.status);
        const nodesHtml = (p.userNodes || [])
          .map(
            (n) =>
              `<span class="node-pill ${n.coreCompatible ? "" : "incompat"}" title="${esc(n.label)} · ${n.coreCompatible ? "Compatible" : "Incompatible with active core"}">${esc(n.name)}${n.coreCompatible ? "" : " !"}</span>`
          )
          .join("");
        return `
          <article class="verdict-card ${esc(p.status)}">
            <div class="verdict-top">
              <div>
                <h3>${esc(p.name)}</h3>
                <div class="verdict-transport">${esc(p.transport)}</div>
              </div>
              <span class="verdict-badge ${esc(p.status)}">${esc(badge)}</span>
            </div>
            <div class="verdict-summary">${esc(p.summary)}</div>
            <div class="verdict-detail">${esc(p.detail)}</div>
            ${nodesHtml ? `<div class="node-pills">${nodesHtml}</div>` : ""}
          </article>`;
      })
      .join("");
  }

  function renderAdvisories(advisories) {
    const list = $("advisoriesList");
    if (!advisories.length) {
      list.innerHTML = '<p class="empty-hint">Advisories appear after probes finish.</p>';
      return;
    }
    list.innerHTML = advisories
      .map(
        (a) => `
        <div class="advisory ${esc(a.severity)}">
          <div class="advisory-title">${esc(a.title)}</div>
          <p>${esc(a.detail)}</p>
          ${a.action ? `<div class="advisory-action">→ ${esc(a.action)}</div>` : ""}
        </div>`
      )
      .join("");
  }

  function collectFindings() {
    const rows = [];
    (state.live.dns || []).forEach((d, i) => {
      rows.push({
        key: `dns:${d.domain}:${i}`,
        pillar: "dns",
        pillarLabel: "DNS",
        target: d.domain,
        status: d.status,
        metric: `${d.systemMs || 0}ms / DoH ${d.dohMs || 0}ms`,
        detail: d.detail,
        kvs: [
          ["System IPs", (d.systemIps || []).join(", ") || "none"],
          ["DoH IPs", (d.dohIps || []).join(", ") || "none"],
          ["DoH Provider", d.dohProvider || "unreachable"],
          ["TLS Cert Check", d.certVerified ? "Verified regional CDN" : "Not needed / failed"],
        ],
      });
    });
    (state.live.tls || []).forEach((t, i) => {
      rows.push({
        key: `tls:${t.target}:${i}`,
        pillar: "tls",
        pillarLabel: "TLS SNI",
        target: t.target + (t.isBaseline ? " · baseline" : ""),
        status: t.status,
        metric: t.status === "ok" ? `${t.totalMs} ms (${t.tlsVersion || "TLS"})` : `TCP ${t.tcpMs}ms · TLS ${t.tlsMs}ms`,
        detail: t.detail,
        kvs: [
          ["Resolved IP", t.resolvedIp ? `${t.resolvedIp} (${t.ipSource || "dns"})` : "n/a"],
          ["TCP / TLS Latency", `${t.tcpMs || 0} ms / ${t.tlsMs || 0} ms`],
          ["Protocol & ALPN", `${t.tlsVersion || "n/a"} / ${t.alpn || "n/a"}`],
          ["Certificate CN", t.certSubject || "n/a"],
        ],
      });
    });
    (state.live.stream || []).forEach((s, i) => {
      rows.push({
        key: `stream:${s.host}:${i}`,
        pillar: "stream",
        pillarLabel: "16-64KB",
        target: `${s.label} (${s.host})`,
        status: s.status,
        metric: s.speedKbps ? `${s.speedKbps.toFixed(1)} KB/s` : `${s.largeBytes || 0} B`,
        detail: s.detail,
        kvs: [
          ["Resolved IP", s.resolvedIp || "n/a"],
          ["1 KiB Probe", `${s.smallBytes || 0} B in ${s.smallMs || 0} ms`],
          ["64 KiB Probe", `${s.largeBytes || 0} / ${s.targetBytes || 65536} B in ${s.largeMs || 0} ms`],
          ["Throughput", `${(s.speedKbps || 0).toFixed(1)} KB/s`],
        ],
      });
    });
    (state.live.quic || []).forEach((q, i) => {
      rows.push({
        key: `quic:${q.host}:${q.port}:${i}`,
        pillar: "quic",
        pillarLabel: "QUIC/UDP",
        target: `${q.host}:${q.port}`,
        status: q.status,
        metric: ["ok", "udp_reply"].includes(q.status) ? `${q.rttMs} ms` : "No reply",
        detail: q.detail,
        kvs: [
          ["Resolved IP", q.resolvedIp || "n/a"],
          ["Reply Type", q.replyType || "none"],
          ["Advertised Versions", (q.versions || []).join(", ") || "none"],
          ["UDP RTT", ["ok", "udp_reply"].includes(q.status) ? `${q.rttMs} ms` : "timeout / rejected"],
        ],
      });
    });

    if (state.filter === "all") return rows;
    return rows.filter((r) => r.pillar === state.filter);
  }

  function renderFindings() {
    const list = $("findingsList");
    const rows = collectFindings();
    if (!rows.length) {
      list.innerHTML = `<p class="empty-hint">${state.scanning ? "Waiting for live probe telemetry..." : "No findings for this filter yet."}</p>`;
      return;
    }
    if (state.selectedIdx >= rows.length) state.selectedIdx = rows.length - 1;
    if (state.selectedIdx < 0) state.selectedIdx = 0;

    list.innerHTML = rows
      .map((row, idx) => {
        const st = statusMeta(row.status);
        const expanded = state.expandedKeys.has(row.key);
        const selected = idx === state.selectedIdx;
        const kvsHtml = expanded
          ? `<div class="finding-body">
               <div class="finding-detail-copy">${esc(row.detail)}</div>
               <div class="kv-grid">
                 ${row.kvs.map(([k, v]) => `<div class="kv"><span>${esc(k)}</span><code>${esc(v)}</code></div>`).join("")}
               </div>
             </div>`
          : "";
        return `
          <div class="finding-row ${selected ? "selected" : ""} ${expanded ? "expanded" : ""}" data-idx="${idx}" data-key="${esc(row.key)}" role="option" aria-selected="${selected}">
            <button type="button" class="finding-head" aria-expanded="${expanded}">
              <span class="pillar-tag">${esc(row.pillarLabel)}</span>
              <span class="finding-target">${esc(row.target)}</span>
              <span class="status-pill ${esc(st.tone)}">${esc(st.text)}</span>
              <span class="finding-metric">${esc(row.metric)}</span>
              <span class="finding-chev" aria-hidden="true">▸</span>
            </button>
            ${kvsHtml}
          </div>`;
      })
      .join("");

    list.querySelectorAll(".finding-row").forEach((el) => {
      const idx = Number(el.dataset.idx);
      const key = el.dataset.key;
      el.addEventListener("mouseenter", () => {
        if (state.selectedIdx !== idx) {
          state.selectedIdx = idx;
          syncSelectionClasses();
        }
      });
      el.querySelector(".finding-head").addEventListener("click", () => {
        state.selectedIdx = idx;
        toggleExpand(key);
      });
    });
  }

  function syncSelectionClasses() {
    const els = $("findingsList").querySelectorAll(".finding-row");
    els.forEach((el, idx) => {
      const isSel = idx === state.selectedIdx;
      el.classList.toggle("selected", isSel);
      el.setAttribute("aria-selected", String(isSel));
    });
  }

  function moveSelection(delta) {
    const rows = collectFindings();
    if (!rows.length) return;
    state.selectedIdx = (state.selectedIdx + delta + rows.length) % rows.length;
    syncSelectionClasses();
    const selEl = $("findingsList").querySelector(`.finding-row[data-idx="${state.selectedIdx}"]`);
    if (selEl) {
      selEl.scrollIntoView({ block: "nearest", behavior: "smooth" });
      const head = selEl.querySelector(".finding-head");
      if (head) head.focus({ preventScroll: true });
    }
  }

  function toggleExpand(key) {
    if (state.expandedKeys.has(key)) {
      state.expandedKeys.delete(key);
    } else {
      state.expandedKeys.add(key);
    }
    renderFindings();
    const selEl = $("findingsList").querySelector(`.finding-row[data-idx="${state.selectedIdx}"]`);
    if (selEl) {
      const head = selEl.querySelector(".finding-head");
      if (head) head.focus({ preventScroll: true });
    }
  }

  function toggleSelectedFinding() {
    const rows = collectFindings();
    if (!rows.length || !rows[state.selectedIdx]) return;
    toggleExpand(rows[state.selectedIdx].key);
  }

  function setFilter(filter) {
    state.filter = filter;
    state.selectedIdx = 0;
    $("filterTabs").querySelectorAll("button").forEach((btn) => {
      const active = btn.dataset.filter === filter;
      btn.classList.toggle("active", active);
      btn.setAttribute("aria-selected", String(active));
    });
    renderFindings();
  }

  async function runCustomProbe(rawTarget) {
    const target = (rawTarget || $("customInput").value || "").trim();
    if (!target) {
      showSnack("Enter a domain or host:port first");
      return;
    }
    if (state.customAbortCtrl) {
      state.customAbortCtrl.abort();
      state.customAbortCtrl = null;
    }
    const ctrl = new AbortController();
    state.customAbortCtrl = ctrl;

    $("customInput").value = target;
    $("btnCustomTest").disabled = true;
    $("customOutput").innerHTML = `<p class="empty-hint">Testing <code>${esc(target)}</code> across DNS, TLS SNI, QUIC/UDP, and 64 KiB stream...</p>`;

    try {
      const resp = await apiFetch("/api/probe/custom", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ target }),
        signal: ctrl.signal,
      });
      if (state.customAbortCtrl !== ctrl) return;
      if (resp.status === 401) {
        handleAuthExpired();
        return;
      }
      const data = await resp.json().catch(() => ({}));
      if (state.customAbortCtrl !== ctrl) return;
      if (!resp.ok) {
        const label =
          data.code === "ssrf_blocked"
            ? "SSRF Guard Blocked"
            : data.code === "too_many_requests"
              ? "Too Many Requests"
              : "Invalid Target";
        $("customOutput").innerHTML = `
          <div class="advisory warn">
            <div class="advisory-title">${esc(label)}: <code>${esc(target)}</code></div>
            <p>${esc(data.error || "Target rejected")}</p>
          </div>`;
        return;
      }
      renderCustomResult(data);
    } catch (err) {
      if (state.customAbortCtrl !== ctrl || err.name === "AbortError") return;
      $("customOutput").innerHTML = `<div class="advisory critical"><div class="advisory-title">Custom probe error</div><p>${esc(err.message)}</p></div>`;
    } finally {
      if (state.customAbortCtrl !== ctrl) return;
      state.customAbortCtrl = null;
      $("btnCustomTest").disabled = false;
    }
  }

  function renderCustomResult(res) {
    if (res.error) {
      const cls = res.ipClass === "fake_ip" ? "warn" : "critical";
      const title = res.ipClass === "fake_ip" ? "Active TUN / Fake-IP VPN Detected" : "Probe Unreachable";
      $("customOutput").innerHTML = `
        <div class="advisory ${cls}">
          <div class="advisory-title">${esc(title)} · <code>${esc(res.target)}</code></div>
          <p>${esc(res.error)}</p>
        </div>`;
      return;
    }

    const fmtStatus = (s) => {
      const m = statusMeta(s);
      return `<span class="status-pill ${esc(m.tone)}">${esc(m.text)}</span>`;
    };

    const cards = [];
    if (res.dns) {
      cards.push(`
        <div class="custom-metric">
          <strong>DNS</strong>
          <span>${fmtStatus(res.dns.status)}</span>
          <small>${esc(res.dns.detail)}</small>
        </div>`);
    }
    if (res.tls) {
      cards.push(`
        <div class="custom-metric">
          <strong>TLS SNI · :${esc(res.port)}</strong>
          <span>${fmtStatus(res.tls.status)} ${res.tls.totalMs ? esc(res.tls.totalMs + " ms") : ""}</span>
          <small>${esc(res.tls.detail)}</small>
        </div>`);
    }
    if (res.quic) {
      cards.push(`
        <div class="custom-metric">
          <strong>QUIC / UDP · :${esc(res.port)}</strong>
          <span>${fmtStatus(res.quic.status)} ${res.quic.status === "ok" ? esc(res.quic.rttMs + " ms") : ""}</span>
          <small>${esc(res.quic.detail)}</small>
        </div>`);
    }
    if (res.stream) {
      cards.push(`
        <div class="custom-metric">
          <strong>64 KiB Stream</strong>
          <span>${fmtStatus(res.stream.status)} ${res.stream.speedKbps ? esc(res.stream.speedKbps.toFixed(1) + " KB/s") : ""}</span>
          <small>${esc(res.stream.detail)}</small>
        </div>`);
    }

    $("customOutput").innerHTML = `
      <div class="row">
        <strong><code>${esc(res.host)}:${esc(res.port)}</code></strong>
        <span class="muted-note">Resolved IP: <code>${esc(res.resolvedIp || "n/a")}</code></span>
      </div>
      <div class="custom-grid">${cards.join("")}</div>`;
  }

  function exportReport(format) {
    if (!state.report) {
      showSnack("Run a probe first before exporting");
      return;
    }
    const r = state.report;
    let content, mime, ext;
    if (format === "md") {
      content = formatMarkdownReport(r);
      mime = "text/markdown;charset=utf-8";
      ext = "md";
    } else {
      content = JSON.stringify(r, null, 2);
      mime = "application/json;charset=utf-8";
      ext = "json";
    }
    const blob = new Blob([content], { type: mime });
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = `tunhub-dpi-doctor-${r.id || "report"}.${ext}`;
    document.body.appendChild(a);
    a.click();
    a.remove();
    setTimeout(() => URL.revokeObjectURL(url), 1000);
    showSnack(`Exported ${ext.toUpperCase()} report`);
  }

  function formatMarkdownReport(r) {
    const lines = [
      `# TunHub DPI Doctor Report`,
      ``,
      `- **Timestamp:** ${r.timestamp}`,
      `- **Preset:** ${r.presetLabel} (\`${r.preset}\`)`,
      `- **ISP Health Score:** ${r.score}/100 (${r.scoreLabel})`,
      `- **Route:** ${r.route ? r.route.banner : "Unknown"}`,
      r.targetCore ? `- **TunHub Target Core:** \`${r.targetCore}\`` : null,
      ``,
      `## Protocol Verdicts`,
      `| Protocol | Transport | Verdict | Summary |`,
      `| --- | --- | --- | --- |`,
      ...(r.protocols || []).map((p) => `| ${mdCell(p.name)} | ${mdCell(p.transport)} | **${mdCell(verdictLabel(p.status))}** | ${mdCell(p.summary)} |`),
      ``,
      `## Advisories`,
      ...(r.advisories || []).map((a) => `- **[${mdCell(String(a.severity || "").toUpperCase())}] ${mdCell(a.title)}**: ${mdCell(a.detail)}${a.action ? ` _Action:_ ${mdCell(a.action)}` : ""}`),
      ``,
      `## TLS SNI Probes`,
      `| Target | IP | Status | Latency | Detail |`,
      `| --- | --- | --- | --- | --- |`,
      ...(r.tls || []).map((t) => `| ${mdCell(t.target)} | ${mdCell(t.resolvedIp || "-")} | ${mdCell(t.status)} | ${mdCell(t.totalMs + " ms")} | ${mdCell(t.detail)} |`),
      ``,
      `## QUIC / UDP 443 Probes`,
      `| Host | IP | Status | RTT | Versions |`,
      `| --- | --- | --- | --- | --- |`,
      ...(r.quic || []).map((q) => `| ${mdCell(q.host + ":" + q.port)} | ${mdCell(q.resolvedIp || "-")} | ${mdCell(q.status)} | ${mdCell(["ok", "udp_reply"].includes(q.status) ? q.rttMs + " ms" : "-")} | ${mdCell((q.versions || []).join(", ") || "-")} |`),
    ].filter((x) => x !== null);
    return lines.join("\n") + "\n";
  }

  async function openHistoryDialog() {
    const dlg = $("historyDialog");
    const list = $("historyList");
    list.innerHTML = '<p class="empty-hint">Loading cached reports...</p>';
    dlg.showModal();
    try {
      const resp = await apiFetch("/api/history");
      if (resp.status === 401) {
        dlg.close();
        handleAuthExpired();
        return;
      }
      if (!resp.ok) {
        list.innerHTML = `<p class="empty-hint">Unable to load report history (HTTP ${esc(resp.status)}).</p>`;
        return;
      }
      const data = await resp.json();
      const entries = data.entries || [];
      if (!entries.length) {
        list.innerHTML = '<p class="empty-hint">No cached reports yet. Run a live probe to save one.</p>';
        return;
      }
      list.innerHTML = "";
      entries.forEach((e) => {
        const btn = document.createElement("button");
        btn.type = "button";
        btn.className = "history-item";
        btn.innerHTML = `
          <div>
            <strong>${esc(e.presetLabel)} · Score ${esc(e.score)}</strong>
            <small>${esc(new Date(e.timestamp).toLocaleString())} · ${esc(e.scoreLabel)}${e.mockMode ? " · Simulated" : ""}</small>
          </div>
          <span class="status-pill ${e.score >= 85 ? "ok" : e.score >= 60 ? "warn" : "bad"}">${esc(e.score)}</span>`;
        btn.addEventListener("click", async () => {
          try {
            const r = await apiFetch("/api/history/" + encodeURIComponent(e.id));
            if (r.status === 401) {
              dlg.close();
              handleAuthExpired();
              return;
            }
            if (!r.ok) {
              showSnack(`Unable to load cached report (HTTP ${r.status})`);
              return;
            }
            const full = await r.json();
            if (state.abortCtrl) {
              state.abortCtrl.abort();
              state.abortCtrl = null;
            }
            setRunButtonState(false);
            if (full.preset && state.presets.some((p) => p.id === full.preset)) {
              state.activePreset = full.preset;
              renderPresets();
            }
            applyCompleteReport(full);
            dlg.close();
            showSnack("Loaded cached report " + e.id);
          } catch {
            showSnack("Unable to load cached report");
          }
        });
        list.appendChild(btn);
      });
    } catch {
      list.innerHTML = '<p class="empty-hint">Unable to load report history.</p>';
    }
  }

  function wireEvents() {
    $("btnRun").addEventListener("click", () => {
      if (state.scanning && state.abortCtrl) {
        state.abortCtrl.abort();
      } else {
        startProbeRun();
      }
    });
    $("btnTheme").addEventListener("click", toggleTheme);
    $("btnExportJson").addEventListener("click", () => exportReport("json"));
    $("btnExportMd").addEventListener("click", () => exportReport("md"));
    $("btnHelp").addEventListener("click", () => $("helpDialog").showModal());
    $("btnHistory").addEventListener("click", openHistoryDialog);

    document.querySelectorAll("[data-close]").forEach((btn) => {
      btn.addEventListener("click", () => $(btn.dataset.close).close());
    });
    document.querySelectorAll("dialog").forEach((dlg) => {
      dlg.addEventListener("click", (e) => {
        if (e.target === dlg) dlg.close();
      });
    });

    $("filterTabs").querySelectorAll("button").forEach((btn) => {
      btn.addEventListener("click", () => setFilter(btn.dataset.filter));
    });

    document.querySelectorAll(".p-node").forEach((node) => {
      const pick = () => setFilter(node.dataset.pillar || "all");
      node.addEventListener("click", pick);
      node.addEventListener("keydown", (e) => {
        if (e.key === "Enter" || e.key === " ") {
          e.preventDefault();
          pick();
        }
      });
    });

    $("customForm").addEventListener("submit", (e) => {
      e.preventDefault();
      runCustomProbe();
    });
    $("quickChips").querySelectorAll("button").forEach((chip) => {
      chip.addEventListener("click", () => runCustomProbe(chip.dataset.host));
    });

    window.addEventListener("keydown", (e) => {
      const activeTag = document.activeElement ? document.activeElement.tagName : "";
      const inInput = activeTag === "INPUT" || activeTag === "TEXTAREA";

      if (e.key === "Escape") {
        if (inInput) {
          document.activeElement.blur();
        }
        return;
      }
      if (inInput || e.ctrlKey || e.metaKey || e.altKey) return;
      if (document.querySelector("dialog[open]")) return;

      switch (e.key) {
        case "r":
        case "R":
          e.preventDefault();
          $("btnRun").click();
          break;
        case "1":
        case "2":
        case "3":
        case "4":
          e.preventDefault();
          selectPreset(PRESET_ORDER[Number(e.key) - 1], true);
          break;
        case "/":
          e.preventDefault();
          $("customInput").focus();
          $("customInput").select();
          break;
        case "j":
        case "ArrowDown":
          e.preventDefault();
          moveSelection(1);
          break;
        case "k":
        case "ArrowUp":
          e.preventDefault();
          moveSelection(-1);
          break;
        case "Enter":
          if (activeTag === "BODY" || activeTag === "DIV") {
            e.preventDefault();
            toggleSelectedFinding();
          }
          break;
        case "e":
          e.preventDefault();
          exportReport("json");
          break;
        case "E":
          e.preventDefault();
          exportReport("md");
          break;
        case "t":
        case "T":
          e.preventDefault();
          toggleTheme();
          break;
        case "h":
        case "H":
          e.preventDefault();
          openHistoryDialog();
          break;
        case "?":
          e.preventDefault();
          $("helpDialog").showModal();
          break;
      }
    });
  }

  function handleAuthExpired() {
    try {
      window.sessionStorage.removeItem(TOKEN_KEY);
    } catch {}
    if (state.pingTimer) {
      clearInterval(state.pingTimer);
      state.pingTimer = null;
    }
    if (state.abortCtrl) {
      state.abortCtrl.abort();
      state.abortCtrl = null;
    }
    if (state.customAbortCtrl) {
      state.customAbortCtrl.abort();
      state.customAbortCtrl = null;
    }
    setRunButtonState(false);
    $("modeBadge").className = "mode-badge";
    $("modeBadge").textContent = "Session Expired";
    setRouteBanner({
      mode: "fake_ip_vpn",
      banner: "Session token expired or backend restarted — reopen TunHub DPI Doctor from TunHub or launcher to start a fresh session.",
    });
    showSnack("Session expired (HTTP 401) — reopen the app to reconnect");
  }

  async function boot() {
    initTheme();
    wireEvents();

    // Keepalive ping keeps companion server alive while browser tab remains open.
    state.pingTimer = setInterval(async () => {
      try {
        const r = await apiFetch("/api/ping");
        if (r.status === 401) {
          handleAuthExpired();
        }
      } catch {}
    }, 30000);

    try {
      const resp = await apiFetch("/api/meta");
      if (resp.status === 401) {
        handleAuthExpired();
        return;
      }
      if (!resp.ok) {
        throw new Error(`Authentication failed (HTTP ${resp.status})`);
      }
      const meta = await resp.json();
      state.meta = meta;
      state.presets = meta.presets || [];
      renderPresets();

      const badge = $("modeBadge");
      if (meta.session && meta.session.active) {
        badge.className = "mode-badge session";
        badge.textContent = `TunHub Session · ${meta.session.targetCore}`;
        const pill = $("sessionPill");
        pill.hidden = false;
        const count = (meta.session.proxies || []).length;
        pill.textContent = `${meta.session.targetCore} · ${count} server${count === 1 ? "" : "s"}${meta.session.baseTemplate && meta.session.baseTemplate.present ? " · base.yml" : ""}`;
      } else if (meta.mockMode) {
        badge.className = "mode-badge mock";
        badge.textContent = "Simulated Probes";
      } else {
        badge.className = "mode-badge";
        badge.textContent = `Standalone · v${meta.version || "1.0.0"}`;
      }

      // Start an immediate probe run on open so live telemetry lights up right away.
      startProbeRun();
    } catch (err) {
      $("modeBadge").textContent = "Disconnected";
      showSnack(err.message || "Could not connect to local DPI Doctor backend");
    }
  }

  boot();
})();
