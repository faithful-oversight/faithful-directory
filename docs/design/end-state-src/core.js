/* Faithful Directory — end-state preview core: state, shell, navigation, components, shared actions. */
(function () {
  const FD = window.FD;
  const D = FD.data;

  /* ---------------- Icons (stroke icons, 24px grid) ---------------- */
  const P = {
    home: '<path d="M3 11l9-7 9 7v9a1 1 0 0 1-1 1h-5v-6H9v6H4a1 1 0 0 1-1-1z"/>',
    inbox: '<path d="M22 12h-6l-2 3h-4l-2-3H2"/><path d="M5.5 5h13L22 12v6a2 2 0 0 1-2 2H4a2 2 0 0 1-2-2v-6z"/>',
    check: '<path d="M20 6L9 17l-5-5"/>',
    checksq: '<rect x="3" y="3" width="18" height="18" rx="3"/><path d="M8 12l3 3 5-6"/>',
    headset: '<path d="M4 13v-1a8 8 0 0 1 16 0v1"/><rect x="3" y="13" width="4" height="7" rx="1.5"/><rect x="17" y="13" width="4" height="7" rx="1.5"/>',
    grid: '<rect x="3" y="3" width="7" height="7" rx="1.5"/><rect x="14" y="3" width="7" height="7" rx="1.5"/><rect x="3" y="14" width="7" height="7" rx="1.5"/><rect x="14" y="14" width="7" height="7" rx="1.5"/>',
    users: '<circle cx="9" cy="8" r="3.5"/><path d="M2.5 20c.8-3.5 3.4-5.5 6.5-5.5s5.7 2 6.5 5.5"/><circle cx="17" cy="9" r="2.5"/><path d="M17 14.5c2.3.2 4 1.8 4.5 4.5"/>',
    user: '<circle cx="12" cy="8" r="4"/><path d="M4 21c1.4-4 4.4-6 8-6s6.6 2 8 6"/>',
    intent: '<path d="M14 3H6a2 2 0 0 0-2 2v14a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2V9z"/><path d="M14 3v6h6M8 13h8M8 17h5"/>',
    flight: '<path d="M22 2L11 13"/><path d="M22 2l-7 20-4-9-9-4z"/>',
    shield: '<path d="M12 2l8 3.5v6c0 5-3.4 9.3-8 10.5C7.4 20.8 4 16.5 4 11.5v-6z"/><path d="M9 12l2 2 4-4"/>',
    zap: '<path d="M13 2L4 14h7l-1 8 9-12h-7z"/>',
    evidence: '<rect x="3" y="4" width="7" height="6" rx="1.5"/><rect x="14" y="4" width="7" height="6" rx="1.5"/><rect x="8.5" y="14" width="7" height="6" rx="1.5"/><path d="M10 7h4M7 10l3 4M17 10l-3 4"/>',
    chart: '<path d="M3 20h18M6 16v-5M11 16V6M16 16v-8M21 16v-3"/>',
    server: '<rect x="3" y="4" width="18" height="7" rx="1.5"/><rect x="3" y="13" width="18" height="7" rx="1.5"/><path d="M7 7.5h.01M7 16.5h.01"/>',
    lock: '<rect x="4" y="11" width="16" height="10" rx="2"/><path d="M8 11V7a4 4 0 0 1 8 0v4"/>',
    plug: '<path d="M9 2v6M15 2v6M6 8h12v4a6 6 0 0 1-12 0zM12 18v4"/>',
    pulse: '<path d="M3 12h4l2-6 4 12 2-6h6"/>',
    gear: '<circle cx="12" cy="12" r="3"/><path d="M19.4 15a1.7 1.7 0 0 0 .3 1.8l.1.1a2 2 0 1 1-2.8 2.8l-.1-.1a1.7 1.7 0 0 0-1.8-.3 1.7 1.7 0 0 0-1 1.5V21a2 2 0 1 1-4 0v-.1a1.7 1.7 0 0 0-1.1-1.5 1.7 1.7 0 0 0-1.8.3l-.1.1a2 2 0 1 1-2.8-2.8l.1-.1a1.7 1.7 0 0 0 .3-1.8 1.7 1.7 0 0 0-1.5-1H3a2 2 0 1 1 0-4h.1a1.7 1.7 0 0 0 1.5-1.1 1.7 1.7 0 0 0-.3-1.8l-.1-.1a2 2 0 1 1 2.8-2.8l.1.1a1.7 1.7 0 0 0 1.8.3H9a1.7 1.7 0 0 0 1-1.5V3a2 2 0 1 1 4 0v.1a1.7 1.7 0 0 0 1 1.5 1.7 1.7 0 0 0 1.8-.3l.1-.1a2 2 0 1 1 2.8 2.8l-.1.1a1.7 1.7 0 0 0-.3 1.8V9a1.7 1.7 0 0 0 1.5 1H21a2 2 0 1 1 0 4h-.1a1.7 1.7 0 0 0-1.5 1z"/>',
    search: '<circle cx="11" cy="11" r="7"/><path d="M20 20l-3.5-3.5"/>',
    panel: '<rect x="3" y="4" width="18" height="16" rx="2"/><path d="M9 4v16"/>',
    x: '<path d="M18 6L6 18M6 6l12 12"/>',
    plus: '<path d="M12 5v14M5 12h14"/>',
    alert: '<path d="M10.3 3.9L1.8 18a2 2 0 0 0 1.7 3h17a2 2 0 0 0 1.7-3L13.7 3.9a2 2 0 0 0-3.4 0z"/><path d="M12 9v4M12 17h.01"/>',
    info: '<circle cx="12" cy="12" r="9"/><path d="M12 11v5M12 8h.01"/>',
    undo: '<path d="M3 7v6h6"/><path d="M21 17a9 9 0 0 0-15-6.7L3 13"/>',
    play: '<path d="M6 4l14 8-14 8z"/>',
    pause: '<path d="M7 4h4v16H7zM13 4h4v16h-4z"/>',
    key: '<circle cx="7.5" cy="15.5" r="4.5"/><path d="M10.7 12.3L21 2M16 7l3 3M18 5l2 2"/>',
    link: '<path d="M10 13a5 5 0 0 0 7.5.5l3-3a5 5 0 0 0-7-7l-1.7 1.7"/><path d="M14 11a5 5 0 0 0-7.5-.5l-3 3a5 5 0 0 0 7 7l1.7-1.7"/>',
    branch: '<circle cx="6" cy="5" r="2.5"/><circle cx="6" cy="19" r="2.5"/><circle cx="18" cy="8" r="2.5"/><path d="M6 7.5v9M18 10.5c0 4-6 3-11 6"/>',
    clock: '<circle cx="12" cy="12" r="9"/><path d="M12 7v5l3 3"/>',
    sun: '<circle cx="12" cy="12" r="4"/><path d="M12 2v2M12 20v2M4.9 4.9l1.4 1.4M17.7 17.7l1.4 1.4M2 12h2M20 12h2M4.9 19.1l1.4-1.4M17.7 6.3l1.4-1.4"/>',
    moon: '<path d="M21 12.8A9 9 0 1 1 11.2 3a7 7 0 0 0 9.8 9.8z"/>',
    more: '<circle cx="5" cy="12" r="1.5"/><circle cx="12" cy="12" r="1.5"/><circle cx="19" cy="12" r="1.5"/>',
    bell: '<path d="M18 8a6 6 0 0 0-12 0c0 7-3 9-3 9h18s-3-2-3-9M13.7 21a2 2 0 0 1-3.4 0"/>',
    sparkle: '<path d="M12 3l1.8 5.2L19 10l-5.2 1.8L12 17l-1.8-5.2L5 10l5.2-1.8z"/>',
    arrow: '<path d="M5 12h14M13 6l6 6-6 6"/>',
    chev: '<path d="M6 9l6 6 6-6"/>',
  };
  /* Faithful Oversight mark (the same rings as the website's favicon.svg), recolored with the accent token. */
  FD.markSvg = () => '<svg viewBox="0 0 40 40" fill="none" stroke="currentColor" role="img" aria-label="Faithful Directory"><circle cx="20" cy="20" r="15" stroke-width="1.6"/><circle cx="20" cy="20" r="9.5" stroke-width="1.4" opacity=".65"/><circle cx="20" cy="20" r="3.2" fill="currentColor" stroke="none"/></svg>';
  FD.icon = (n, cls) => `<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"${cls ? ` class="${cls}"` : ""}>${P[n] || P.info}</svg>`;

  /* ---------------- Helpers ---------------- */
  const esc = (s) => String(s == null ? "" : s).replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));
  FD.esc = esc;
  FD.person = (id) => D.people.find((p) => p.id === id) || { id, name: id, title: "", dept: "", tier: 2, groups: [], accounts: [], risk: [] };
  FD.pkg = (id) => D.packages.find((p) => p.id === id);
  FD.intent = (id) => D.intents.find((i) => i.id === id);
  FD.flight = (id) => FD.state.flights.find((f) => f.id === id);
  FD.initials = (name) => name.split(/[\s-]+/).map((w) => w[0]).join("").slice(0, 2).toUpperCase();
  FD.now = () => { const d = new Date(); return d.toTimeString().slice(0, 5); };

  /* ---------------- Preferences (per user; server-side in the product) ---------------- */
  const PREF_KEY = "fd-preview-prefs";
  const defaults = { dock: "left", collapsed: false, theme: "dark", density: "comfortable" };
  function loadPrefs() {
    try {
      const saved = JSON.parse(localStorage.getItem(PREF_KEY) || "{}");
      // An earlier build let people pick an accent. The accent is now always brass, so drop the obsolete key.
      if (saved && typeof saved === "object" && "accent" in saved) { delete saved.accent; try { localStorage.setItem(PREF_KEY, JSON.stringify(saved)); } catch (e) { /* keep going */ } }
      const p = Object.assign({}, defaults, saved); delete p.accent; return p;
    } catch (e) { return Object.assign({}, defaults); }
  }
  function savePrefs() { try { localStorage.setItem(PREF_KEY, JSON.stringify(FD.state.prefs)); } catch (e) { /* storage unavailable: keep in memory */ } }

  /* ---------------- State ---------------- */
  FD.state = {
    role: "admin", view: "overview", arg: null, prefs: loadPrefs(),
    requests: JSON.parse(JSON.stringify(D.requests)),
    flights: JSON.parse(JSON.stringify(D.flights)),
    driftFixed: {}, seq: 24116, ledgerSeq: 1284551, traces: {}, ui: {}
  };
  // ui: free-form per-view UI state (selected tab, selected item). Views use FD.ui.get/set.
  FD.uiState = { get: (k, d) => (k in FD.state.ui ? FD.state.ui[k] : d), set: (k, v) => { FD.state.ui[k] = v; FD.render(); } };

  /* ---------------- Roles and navigation ---------------- */
  FD.sections = {
    my: { label: "My access", icon: "home", grp: "Me" },
    requests: { label: "Requests", icon: "inbox", grp: "Me" },
    decisions: { label: "Decisions", icon: "checksq", grp: "Work" },
    cases: { label: "Cases", icon: "headset", grp: "Work" },
    overview: { label: "Overview", icon: "grid", grp: "Work" },
    people: { label: "People & objects", icon: "users", grp: "Directory" },
    intent: { label: "Intent", icon: "intent", grp: "Govern" },
    flights: { label: "Flights", icon: "flight", grp: "Govern" },
    posture: { label: "Posture", icon: "shield", grp: "Govern" },
    automation: { label: "Automation", icon: "zap", grp: "Govern" },
    evidence: { label: "Evidence", icon: "evidence", grp: "Assure" },
    briefing: { label: "Briefing", icon: "chart", grp: "Assure" },
    platform: { label: "Platform", icon: "server", grp: "Platform" },
    certs: { label: "Certificates", icon: "lock", grp: "Platform" },
    connectors: { label: "Connectors", icon: "plug", grp: "Platform" },
    siem: { label: "SIEM delivery", icon: "pulse", grp: "Platform" },
    settings: { label: "Settings", icon: "gear", grp: null }
  };
  FD.roleCfg = {
    employee: { home: "my", views: ["my", "requests"], tabs: ["my", "requests"] },
    approver: { home: "decisions", views: ["my", "requests", "decisions"], tabs: ["decisions", "my", "requests"] },
    helpdesk: { home: "cases", views: ["my", "requests", "cases", "people"], tabs: ["cases", "people", "my", "requests"] },
    admin: { home: "overview", views: ["my", "requests", "decisions", "cases", "overview", "people", "intent", "flights", "posture", "automation", "evidence", "briefing", "platform", "certs", "connectors", "siem"], tabs: ["overview", "people", "flights", "intent"] },
    security: { home: "posture", views: ["my", "requests", "overview", "people", "intent", "flights", "posture", "evidence", "siem"], tabs: ["posture", "intent", "flights", "evidence"] },
    auditor: { home: "evidence", views: ["my", "requests", "people", "intent", "flights", "posture", "evidence"], tabs: ["evidence", "intent", "flights", "posture"], readOnly: true },
    leader: { home: "briefing", views: ["my", "requests", "briefing", "posture", "intent"], tabs: ["briefing", "posture", "intent", "my"], readOnly: true },
    operator: { home: "platform", views: ["my", "requests", "overview", "flights", "platform", "certs", "connectors", "siem"], tabs: ["platform", "flights", "certs", "connectors"] }
  };
  FD.role = () => D.roles.find((r) => r.id === FD.state.role);
  FD.can = (what) => { const c = FD.roleCfg[FD.state.role]; if (what === "change") return !c.readOnly; return c.views.includes(what); };
  FD.me = () => { const r = FD.role(); return D.people.find((p) => p.name === r.who) || { id: r.id, name: r.who, dept: "IT", title: r.label, tier: 2, groups: [], accounts: [], risk: [] }; };

  /* ---------------- Registry ---------------- */
  FD.views = {};
  FD.view = (id, def) => { FD.views[id] = def; };
  FD.actions = {};
  FD.action = (name, fn) => { FD.actions[name] = fn; };

  /* ---------------- UI components ---------------- */
  const ui = (FD.ui = {});
  ui.page = (o) => `<div class="ph"><div>${o.crumb ? `<div class="crumb">${o.crumb}</div>` : ""}<h1>${o.title}</h1>${o.sub ? `<p>${o.sub}</p>` : ""}</div>${o.actions ? `<div class="acts">${o.actions}</div>` : ""}</div>`;
  ui.card = (o, body) => `<section class="card ${o.cls || ""}">${o.title ? `<div class="ch">${o.icon ? `<div class="ic">${FD.icon(o.icon)}</div>` : ""}<div><h2>${o.title}</h2>${o.sub ? `<p>${o.sub}</p>` : ""}</div>${o.right ? `<div class="r">${o.right}</div>` : ""}</div>` : ""}${body}</section>`;
  ui.btn = (label, act, o = {}) => `<button class="btn ${o.kind || ""} ${o.sm ? "sm" : ""}" ${act ? `data-act="${act}"` : ""} ${o.arg != null ? `data-arg="${esc(o.arg)}"` : ""} ${o.go ? `data-go="${o.go}"` : ""} ${o.disabled ? "disabled" : ""} ${o.title ? `title="${esc(o.title)}"` : ""}>${o.icon ? FD.icon(o.icon) : ""}${label}</button>`;
  ui.pill = (text, kind) => `<span class="pill ${kind || ""}">${text}</span>`;
  ui.stat = (o) => `<section class="card stat"><div class="l">${o.icon ? `<span class="ic">${FD.icon(o.icon)}</span>` : ""}${o.label}</div><div class="v ${o.cls || ""}">${o.value}</div>${o.sub ? `<div class="d">${o.sub}</div>` : ""}</section>`;
  /* Evidence roles open the trace in Evidence. Other roles get a link only for a real request they may see
     (their own, or one waiting on them), which opens its scoped trace on Requests. Any other correlation
     (flight, help desk, SIEM) stays at its source and shows as plain text, never a link to a page that cannot match it. */
  ui.trace = (id) => {
    if (FD.can("evidence")) return `<a class="idlink" href="#/evidence/${id}" title="Open the trace for ${id}">${id}</a>`;
    const r = FD.state.requests.find((x) => x.id === id);
    if (r && FD.can("requests") && (r.who === FD.me().id || r.approver === FD.role().who)) return `<a class="idlink" href="#/requests/${id}" title="Open the trace for ${id}">${id}</a>`;
    return `<span class="mono" title="Correlation ID ${id}">${id}</span>`;
  };
  ui.intentLink = (id) => (id ? `<a class="idlink" href="#/intent/${id}">${id}</a>` : "");
  ui.flightLink = (id) => `<a class="idlink" href="#/flights/${id}">${id}</a>`;
  ui.av = (name, size) => `<span class="av" style="${size ? `width:${size}px;height:${size}px;font-size:${Math.max(12, Math.round(size / 2.7))}px` : ""}">${FD.initials(name)}</span>`;
  ui.table = (heads, rows, o = {}) => `<div class="tw" role="region" tabindex="0" aria-label="${o.label || "Table, scrolls sideways when narrow"}"><table class="t"><thead><tr>${heads.map((h) => `<th>${h}</th>`).join("")}</tr></thead><tbody>${rows.join("")}</tbody></table></div>`;
  ui.kv = (pairs) => `<dl class="kv">${pairs.map(([k, v]) => `<dt>${k}</dt><dd>${v}</dd>`).join("")}</dl>`;
  ui.banner = (html, kind, icon) => `<div class="banner ${kind || ""}">${FD.icon(icon || (kind === "crit" || kind === "warn" ? "alert" : "info"))}<div>${html}</div></div>`;
  ui.bar = (pct, kind) => `<div class="bar ${kind || ""}"><i style="width:${Math.max(0, Math.min(100, pct))}%"></i></div>`;
  /* Tabs follow the WAI-ARIA APG tabs pattern (automatic activation). Every tab has a tabpanel; only the selected one
     has content, because the view redraws on a change. Roving tabindex; arrow keys, Home and End are handled in the
     keydown listener below. Pass the panel body as the fourth argument. */
  ui.tabs = (key, items, cur, body = "") => {
    const k = key.replace(/[^a-z0-9]+/gi, "-");
    return `<div class="tabs" role="tablist">${items.map(([id, label]) => `<button role="tab" id="tab-${k}-${id}" class="${id === cur ? "on" : ""}" aria-selected="${id === cur}" aria-controls="tp-${k}-${id}" tabindex="${id === cur ? 0 : -1}" data-act="ui.set" data-arg="${key}|${id}">${label}</button>`).join("")}</div>` +
      items.map(([id]) => id === cur ? `<div role="tabpanel" id="tp-${k}-${id}" aria-labelledby="tab-${k}-${id}" tabindex="0">${body}</div>` : `<div role="tabpanel" id="tp-${k}-${id}" aria-labelledby="tab-${k}-${id}" hidden></div>`).join("");
  };
  /* Segmented control: a labelled group of toggle buttons that expose aria-pressed. Give it a label. */
  ui.seg = (key, items, cur, label = "") => `<div class="seg" role="group" ${label ? `aria-label="${esc(label)}"` : ""}>${items.map(([id, label2]) => `<button class="${id === cur ? "on" : ""}" aria-pressed="${id === cur}" data-act="ui.set" data-arg="${key}|${id}">${label2}</button>`).join("")}</div>`;
  ui.empty = (text) => `<div class="empty">${text}</div>`;
  ui.sevPill = (s) => ({ crit: ui.pill("Critical", "crit"), warn: ui.pill("High", "warn"), info: ui.pill("Medium", "info"), ok: ui.pill("Low", "ok") }[s] || ui.pill(s));
  const stageNames = [["draft", "Draft"], ["canary", "Canary"], ["observe", "Observe"], ["promoted", "Promoted"]];
  ui.stages = (stage) => {
    if (stage === "rolledback") return `<div class="stages"><div class="stage done"><i>✓</i>Draft</div><span class="sep done"></span><div class="stage done"><i>✓</i>Canary</div><span class="sep"></span><div class="stage bad"><i>↺</i>Rolled back</div></div>`;
    const idx = stageNames.findIndex((s) => s[0] === stage);
    return `<div class="stages">${stageNames.map(([id, n], i) => `${i ? `<span class="sep ${i <= idx ? "done" : ""}"></span>` : ""}<div class="stage ${i < idx || stage === "promoted" ? "done" : i === idx ? "now" : ""}"><i>${i < idx || stage === "promoted" ? "✓" : i + 1}</i>${n}</div>`).join("")}</div>`;
  };
  ui.stagePill = (stage) => ({ draft: ui.pill("Draft"), canary: ui.pill("Canary", "acc"), observe: ui.pill("Observing", "info"), promoted: ui.pill("Promoted", "ok"), rolledback: ui.pill("Rolled back", "crit"), held: ui.pill("Held", "warn") }[stage] || ui.pill(stage));
  ui.gates = (gates) => gates.map((g) => `<div class="gate"><span>${g.l}</span><span class="val ${g.s === "crit" ? "crit" : g.s === "warn" ? "warn" : ""}">${g.v} <small>/ ${g.lim}</small></span><div class="gbar"><i class="${g.s}" style="width:${Math.max(3, g.p)}%"></i></div></div>`).join("");
  ui.statusPill = (s) => ({ ok: ui.pill("Healthy", "ok"), warn: ui.pill("Attention", "warn"), crit: ui.pill("Failing", "crit") }[s] || ui.pill(s));
  ui.syn = () => `<span class="demo"><span class="demo-full">Preview · synthetic data</span><span class="demo-short" aria-hidden="true">Preview</span></span>`;

  /* ---------------- Traces (one correlation ID across the whole lifecycle) ---------------- */
  FD.addTrace = (id, step) => { (FD.state.traces[id] = FD.state.traces[id] || []).push(Object.assign({ t: FD.now() }, step)); };
  FD.getTrace = (id) => FD.state.traces[id] || [];
  FD.nextId = () => "FD-" + ++FD.state.seq;
  FD.nextLedger = () => ++FD.state.ledgerSeq;
  // Seed a finished trace so the auditor view has history before the walkthrough.
  [["FD-24096", [
    { t: "Nov 14 10:02", kind: "request", text: "Priya Shah requested Finance Reports (read)", sub: "Reason: month-end close · INT-021" },
    { t: "Nov 14 10:31", kind: "decision", text: "Daniel Ortiz approved", sub: "Note: “Needed for close.” · policy INT-021 v7" },
    { t: "Nov 14 10:31", kind: "flight", text: "Flight FLT-1811 promoted", sub: "Add pshah to FIN-Reports-RO · one step" },
    { t: "Nov 14 10:31", kind: "readback", text: "Directory read back: membership present on hq-dc01, hq-dc04", sub: "Verified" },
    { t: "Nov 14 10:31", kind: "ledger", text: "Ledger #1279302 sealed", sub: "Checkpoint signed 10:35" },
    { t: "Nov 14 10:31", kind: "siem", text: "OCSF Account Change delivered", sub: "Splunk, Sentinel, CrowdStrike: delivered" }
  ]]].forEach(([id, steps]) => { FD.state.traces[id] = steps; });

  /* ---------------- Shared actions (the walkthrough) ---------------- */
  FD.submitRequest = (pkgId, reason) => {
    const p = FD.pkg(pkgId); const me = FD.me(); const id = FD.nextId();
    FD.state.requests.unshift({ id, who: me.id, pkg: pkgId, reason: reason || "", status: "pending", approver: p.owner, at: "Just now", fresh: true });
    FD.addTrace(id, { kind: "request", text: `${me.name} requested ${p.name}`, sub: `Reason: ${reason || "none given"} · ${p.intent}` });
    FD.toast(`Request ${id} sent to ${p.owner}. You'll see each step here.`);
    return id;
  };
  FD.decide = (reqId, approve, note) => {
    const r = FD.state.requests.find((x) => x.id === reqId); if (!r) return;
    const p = FD.pkg(r.pkg); const who = FD.person(r.who); const me = FD.role().who;
    if (!approve) {
      r.status = "rejected"; r.note = note;
      FD.addTrace(reqId, { kind: "decision", text: `${me} rejected`, sub: `Note: “${note || "No note"}” · no directory change`, state: "bad" });
      FD.toast(`Rejected. ${who.name} is told why. Nothing changed in the directory.`); return;
    }
    const fid = "FLT-" + (1843 + FD.state.flights.filter((f) => f.fresh).length);
    r.status = "active"; r.note = note; r.flight = fid; r.expires = "Feb 20, 2027";
    FD.state.flights.unshift({ id: fid, fresh: true, kind: "directory", title: `Add ${who.name} to ${p.group}`, scope: "1 membership · one-step flight", stage: "promoted", intent: p.intent, trace: reqId, started: "Just now", by: me,
      summary: `Approved by ${me}. One membership, so the flight runs in a single step and is verified by reading the directory back.`, gates: [{ l: "Read-back", v: "match", lim: "match", p: 100, s: "ok" }] });
    const led = FD.nextLedger();
    FD.addTrace(reqId, { kind: "decision", text: `${me} approved`, sub: `Note: “${note || "Approved"}” · ${p.intent} v7 · not self-approved` });
    FD.addTrace(reqId, { kind: "flight", text: `Flight ${fid} promoted`, sub: `Add ${who.id} to ${p.group} · expires in ${p.expiry}` });
    FD.addTrace(reqId, { kind: "readback", text: "Directory read back: membership present on hq-dc01, hq-dc04", sub: "Verified" });
    FD.addTrace(reqId, { kind: "ledger", text: `Ledger #${led} sealed`, sub: "Hash-chained; next signed checkpoint in 4 min" });
    FD.addTrace(reqId, { kind: "siem", text: "OCSF Account Change delivered", sub: "Splunk, Sentinel, CrowdStrike: delivered · Elastic: queued (backlog)" });
    FD.toast(`Approved. ${fid} added the membership and the directory confirmed it.`);
  };
  FD.stageDriftFix = (intentId) => {
    const it = FD.intent(intentId); if (!it || !it.drift) return;
    const id = FD.nextId(); const fid = "FLT-" + (1850 + Object.keys(FD.state.driftFixed).length);
    FD.state.driftFixed[intentId] = fid;
    FD.state.flights.unshift({ id: fid, fresh: true, kind: "posture", title: it.drift.fix, scope: it.drift.objects.join(" · "), stage: "canary", intent: intentId, trace: id, started: "Just now", by: FD.role().who,
      summary: "Applied to the canary object first. Watching for help desk resets that should have been allowed and for authentication errors.",
      gates: [{ l: "Denied resets that should be allowed", v: "0", lim: "0", p: 4, s: "ok" }, { l: "Auth failure change", v: "+0.0%", lim: "+1.0%", p: 3, s: "ok" }, { l: "Replication", v: "8 s", lim: "60 s", p: 13, s: "ok" }] });
    FD.addTrace(id, { kind: "request", text: `${FD.role().who} staged a drift fix for ${intentId}`, sub: it.drift.fix });
    FD.addTrace(id, { kind: "flight", text: `Flight ${fid} in canary`, sub: "Watch window 15 min · automatic rollback armed", state: "now" });
    FD.toast(`Staged as ${fid}. It starts on a canary and rolls back on its own if a gate fails.`);
    return fid;
  };
  FD.setStage = (fid, stage) => {
    const f = FD.flight(fid); if (!f) return; f.stage = stage;
    if (f.trace) FD.addTrace(f.trace, stage === "rolledback" ? { kind: "flight", text: `Flight ${fid} rolled back`, sub: "Previous state restored and read back", state: "bad" } : { kind: "flight", text: `Flight ${fid} ${stage === "promoted" ? "promoted to all objects" : "moved to " + stage}`, sub: stage === "promoted" ? "All gates held · read back verified" : "" });
    if (stage === "promoted" && f.intent && FD.state.driftFixed[f.intent] === fid) { const it = FD.intent(f.intent); if (it) it.drift = null; }
  };

  /* ---------------- Built-in actions ---------------- */
  FD.action("go", (arg) => FD.go(arg));
  FD.action("ui.set", (arg) => { const [k, v] = arg.split("|"); FD.uiState.set(k, v); });
  FD.action("pref", (arg) => { const [k, v] = arg.split("|"); FD.state.prefs[k] = v === "true" ? true : v === "false" ? false : v; savePrefs(); applyPrefs(); FD.render(); });
  FD.action("nav.collapse", () => { FD.state.prefs.collapsed = !FD.state.prefs.collapsed; savePrefs(); applyPrefs(); FD.render(); });
  FD.action("role.open", () => openRoleModal());
  FD.action("role.set", (arg) => { FD.state.role = arg; closeOverlay(); FD.go(FD.roleCfg[arg].home); FD.toast(`Viewing as ${FD.role().label}. Navigation shows only what this role may use.`); });
  FD.action("palette", () => openPalette());
  FD.action("overlay.close", () => closeOverlay());
  FD.action("nav.more", (arg) => {
    ov().innerHTML = `<div class="palette" role="dialog" aria-label="More sections"><div class="in">${FD.icon("more")}<b>More sections</b><button class="iconbtn" style="margin-left:auto" data-act="overlay.close" aria-label="Close">${FD.icon("x")}</button></div><div class="body">${arg.split(",").map((id) => `<button class="po" data-go="${id}">${FD.icon(FD.sections[id].icon)}<span>${FD.sections[id].label}</span><span class="r">${FD.sections[id].grp}</span></button>`).join("")}</div></div>`;
    ov().classList.add("on");
  });
  FD.action("more.open", () => { document.getElementById("msheet").classList.add("on"); });
  FD.action("more.close", () => { document.getElementById("msheet").classList.remove("on"); });
  FD.action("flight.promote", (fid) => { FD.setStage(fid, "promoted"); FD.toast(`${fid} promoted. Every object is done and read back.`); FD.render(); });
  FD.action("flight.observe", (fid) => { FD.setStage(fid, "observe"); FD.toast(`${fid} passed canary. Now observing before promotion.`); FD.render(); });
  FD.action("flight.rollback", (fid) => { FD.setStage(fid, "rolledback"); FD.toast(`${fid} rolled back. The previous state is restored and verified.`); FD.render(); });
  FD.action("flight.hold", (fid) => { const f = FD.flight(fid); f.held = !f.held; FD.toast(f.held ? `${fid} is held. Nothing moves until you resume.` : `${fid} resumed.`); FD.render(); });
  FD.action("drift.stage", (iid) => { const fid = FD.stageDriftFix(iid); FD.go("flights/" + fid); });
  FD.action("toast", (msg) => FD.toast(msg));

  /* ---------------- Router ---------------- */
  FD.go = (path) => { const h = "#/" + path; if (location.hash === h) { FD.render(); } else { location.hash = h; } };
  function parse() {
    const h = location.hash.replace(/^#\/?/, ""); const [v, ...rest] = h.split("/");
    let view = v || FD.roleCfg[FD.state.role].home; const arg = rest.length ? decodeURIComponent(rest.join("/")) : null;
    if (view !== "settings" && !FD.roleCfg[FD.state.role].views.includes(view)) view = FD.roleCfg[FD.state.role].home;
    FD.state.view = view; FD.state.arg = arg;
  }

  /* ---------------- Shell ---------------- */
  function applyPrefs() {
    const p = FD.state.prefs; const b = document.body;
    b.className = `dock-${p.dock} theme-${p.theme} density-${p.density} ${p.collapsed && (p.dock === "left" || p.dock === "right") ? "nav-collapsed" : ""}`;
  }
  function navHtml() {
    const cfg = FD.roleCfg[FD.state.role]; let grp = null; let out = "";
    const horiz = FD.state.prefs.dock === "top" || FD.state.prefs.dock === "bottom";
    let items = cfg.views.slice(), extra = [];
    if (horiz && items.length > 7) {
      const keep = cfg.tabs.concat(items).filter((v, i, a) => a.indexOf(v) === i).slice(0, 6);
      if (!keep.includes(FD.state.view) && items.includes(FD.state.view)) keep[5] = FD.state.view;
      extra = items.filter((v) => !keep.includes(v)); items = items.filter((v) => keep.includes(v));
    }
    const badges = { decisions: FD.state.requests.filter((r) => r.status === "pending" && (FD.state.role === "admin" || r.approver === FD.role().who)).length, cases: D.cases.length, intent: D.intents.filter((i) => i.drift).length, flights: FD.state.flights.filter((f) => ["canary", "observe"].includes(f.stage)).length };
    items.forEach((id) => {
      const s = FD.sections[id];
      if (s.grp !== grp) { grp = s.grp; out += `<div class="navgrp">${grp}</div>`; }
      out += `<button class="navitem ${FD.state.view === id ? "on" : ""}" data-go="${id}" title="${s.label}">${FD.icon(s.icon)}<span>${s.label}</span>${badges[id] ? `<em class="badge">${badges[id]}</em>` : ""}</button>`;
    });
    if (extra.length) out += `<button class="navitem" data-act="nav.more" data-arg="${extra.join(",")}" title="More sections">${FD.icon("more")}<span>More</span></button>`;
    const p = FD.state.prefs; const side = p.dock === "left" || p.dock === "right";
    return `<div class="brand"><div class="mark">${FD.markSvg()}</div><div><b>Faithful Directory</b><small>by Faithful Oversight</small></div></div>
      <div class="navscroll">${out}</div>
      <div class="navfoot"><button class="navitem ${FD.state.view === "settings" ? "on" : ""}" data-go="settings" title="Settings">${FD.icon("gear")}<span class="lbl">Settings</span></button>
      ${side ? `<button class="iconbtn" data-act="nav.collapse" title="${p.collapsed ? "Expand" : "Collapse"} navigation ([)">${FD.icon("panel")}</button>` : `<button class="iconbtn" data-go="settings" title="Settings">${FD.icon("gear")}</button>`}</div>`;
  }
  function topHtml() {
    const r = FD.role(); const lab = D.connectors.some((c) => c.status === "warn");
    return `<div class="brandmini"><span class="mark">${FD.markSvg()}</span><span class="bm-text">Faithful Directory</span></div>
      <button class="cmd" data-act="palette">${FD.icon("search")}<span>Search people, intents, flights — or say what you need</span><kbd>Ctrl K</kbd></button>
      <div class="topr">${FD.ui.syn()}<span class="envpill" title="${lab ? "lab domain replication is lagging" : "All connectors healthy"}"><span class="dot pulse" style="${lab ? "background:var(--warn)" : ""}"></span>harborview.example · 3 domains</span>
      <button class="iconbtn" title="Notifications" data-act="toast" data-arg="Notifications: 2 decisions waiting, 1 flight observing.">${FD.icon("bell")}</button>
      <button class="rolebtn" data-act="role.open" title="Switch the role this preview shows">${FD.ui.av(r.who)}<div><b>${r.who}</b><small>${r.label} ▾</small></div></button></div>`;
  }
  function tabsHtml() {
    const cfg = FD.roleCfg[FD.state.role]; const prim = cfg.tabs.slice(0, 4);
    const rest = cfg.views.filter((v) => !prim.includes(v));
    return { bar: prim.map((id) => `<button class="${FD.state.view === id ? "on" : ""}" data-go="${id}">${FD.icon(FD.sections[id].icon)}<span>${FD.sections[id].label.split(" ")[0]}</span></button>`).join("") + `<button data-act="more.open">${FD.icon("more")}<span>More</span></button>`,
      sheet: `<div class="sh"><div class="pg">More</div>${rest.concat(["settings"]).map((id) => `<button class="po" data-go="${id}">${FD.icon(FD.sections[id].icon)}${FD.sections[id].label}</button>`).join("")}</div>` };
  }
  FD.render = () => {
    parse(); applyPrefs();
    const v = FD.views[FD.state.view];
    document.getElementById("nav").innerHTML = navHtml();
    document.getElementById("top").innerHTML = topHtml();
    const t = tabsHtml(); document.getElementById("mtabs").innerHTML = t.bar; document.getElementById("msheet").innerHTML = t.sheet;
    let html;
    try { html = v ? v.render(FD.state) : FD.ui.empty("This screen is not in the preview yet."); }
    catch (e) { console.error(e); html = FD.ui.banner(`This screen failed to draw: ${esc(e.message)}`, "crit"); }
    const el = document.getElementById("view"); el.innerHTML = html;
    if (v && v.mount) { try { v.mount(el, FD.state); } catch (e) { console.error(e); } }
    document.title = `${(FD.sections[FD.state.view] || {}).label || ""} · Faithful Directory`;
  };

  /* ---------------- Overlays: role, palette ---------------- */
  const ov = () => document.getElementById("overlay");
  function closeOverlay() { ov().classList.remove("on"); ov().innerHTML = ""; }
  function openRoleModal() {
    ov().innerHTML = `<div class="modal" role="dialog" aria-label="View as"><div class="mh"><h3>View the preview as…</h3><button class="iconbtn" style="margin-left:auto" data-act="overlay.close" aria-label="Close">${FD.icon("x")}</button></div>
      <div class="mb"><p class="mute" style="margin-bottom:12px;font-size:13px">In the product nobody switches roles: the server shows each person only what they may use. This switch exists so you can see every experience.</p>
      <div class="rolegrid">${D.roles.map((r) => `<button class="roleopt ${r.id === FD.state.role ? "on" : ""}" data-act="role.set" data-arg="${r.id}">${FD.ui.av(r.who)}<div><b>${r.label}</b><small>${r.who} · ${r.hint}</small></div></button>`).join("")}</div></div></div>`;
    ov().classList.add("on");
  }
  let palSel = 0;
  function paletteResults(q) {
    q = q.trim().toLowerCase(); const out = [];
    const want = /need|access|request|want|get|budget|folder|report|vpn|tableau/.test(q);
    if (q && want) D.packages.filter((p) => p.keywords.some((k) => q.includes(k)) || q.includes(p.name.toLowerCase())).forEach((p) => out.push({ g: "Access you can request", icon: "inbox", label: `${p.name}`, r: `${p.rights} · owner ${p.owner}`, go: `my/${p.id}` }));
    if (/phone|lost|mfa|authenticator/.test(q)) out.push({ g: "Get help", icon: "key", label: "New or lost phone: re-enroll sign-in methods", r: "Recovery flow", go: "my/recovery" });
    if (/unlock|locked|reset/.test(q) && FD.can("cases")) out.push({ g: "Help desk", icon: "headset", label: "Open the lockout case for Marcus Lee", r: "C-5521", go: "cases/C-5521" });
    D.people.filter((p) => q && (p.name.toLowerCase().includes(q) || p.id.includes(q))).forEach((p) => FD.can("people") && out.push({ g: "People", icon: "user", label: p.name, r: `${p.title} · Tier ${p.tier}`, go: `people/${p.id}` }));
    D.intents.filter((i) => q && (i.id.toLowerCase().includes(q) || i.sentence.toLowerCase().includes(q))).forEach((i) => FD.can("intent") && out.push({ g: "Intent", icon: "intent", label: `${i.id} · ${i.sentence.slice(0, 64)}…`, r: i.drift ? "drift" : `v${i.version}`, go: `intent/${i.id}` }));
    FD.state.flights.filter((f) => q && (f.id.toLowerCase().includes(q) || f.title.toLowerCase().includes(q))).forEach((f) => FD.can("flights") && out.push({ g: "Flights", icon: "flight", label: `${f.id} · ${f.title}`, r: f.stage, go: `flights/${f.id}` }));
    if (/^fd-\d+/.test(q) && FD.can("evidence")) out.push({ g: "Trace", icon: "evidence", label: `Open trace ${q.toUpperCase()}`, r: "Evidence", go: `evidence/${q.toUpperCase()}` });
    FD.roleCfg[FD.state.role].views.concat(["settings"]).forEach((id) => { const s = FD.sections[id]; if (!q || s.label.toLowerCase().includes(q)) out.push({ g: "Go to", icon: s.icon, label: s.label, r: "", go: id }); });
    if (q && !out.length) out.push({ g: "No match", icon: "info", label: `Nothing matches “${q}”. Try a person, an intent ID, a flight, or “I need access to…”.`, r: "", go: null });
    return out;
  }
  function drawPalette(q) {
    const res = paletteResults(q); let g = null; palSel = Math.min(palSel, res.length - 1);
    document.getElementById("palbody").innerHTML = res.map((o, i) => `${o.g !== g ? `<div class="pg">${(g = o.g)}</div>` : ""}<button class="po ${i === palSel ? "on" : ""}" ${o.go ? `data-go="${o.go}"` : ""} data-pi="${i}">${FD.icon(o.icon)}<span>${esc(o.label)}</span><span class="r">${esc(o.r)}</span></button>`).join("") +
      `<p class="dim" style="font-size:12px;padding:10px">Matching here is deterministic. An optional AI assistant (off by default) can turn free text into a proposed plan, which still goes through preview, intent and approval.</p>`;
  }
  function openPalette() {
    ov().innerHTML = `<div class="palette" role="dialog" aria-label="Command bar"><div class="in">${FD.icon("search")}<input id="palin" placeholder="Try “I need access to the budget folder”, “INT-014”, “Marcus”, “FD-24096”" autocomplete="off"><kbd>Esc</kbd></div><div class="body" id="palbody"></div></div>`;
    ov().classList.add("on"); palSel = 0; drawPalette("");
    const inp = document.getElementById("palin"); inp.focus();
    inp.addEventListener("input", () => { palSel = 0; drawPalette(inp.value); });
    inp.addEventListener("keydown", (e) => {
      const items = document.querySelectorAll("#palbody .po");
      if (e.key === "ArrowDown") { palSel = Math.min(items.length - 1, palSel + 1); drawPalette(inp.value); e.preventDefault(); }
      if (e.key === "ArrowUp") { palSel = Math.max(0, palSel - 1); drawPalette(inp.value); e.preventDefault(); }
      if (e.key === "Enter") { const it = items[palSel]; if (it && it.dataset.go) { closeOverlay(); FD.go(it.dataset.go); } }
    });
  }

  /* ---------------- Toast ---------------- */
  let tt; FD.toast = (msg) => { const t = document.getElementById("toast"); t.textContent = msg; t.classList.add("on"); clearTimeout(tt); tt = setTimeout(() => t.classList.remove("on"), 3400); };

  /* ---------------- Events ---------------- */
  document.addEventListener("click", (e) => {
    if (e.target.closest(".skip")) { e.preventDefault(); const v = document.getElementById("view"); v.focus(); v.scrollIntoView(); return; }
    const go = e.target.closest("[data-go]");
    if (go) { e.preventDefault(); closeOverlay(); document.getElementById("msheet").classList.remove("on"); FD.go(go.dataset.go); return; }
    const a = e.target.closest("[data-act]");
    if (a && !a.disabled) { const fn = FD.actions[a.dataset.act]; if (fn) {
        e.preventDefault(); const had = document.activeElement === a;
        fn(a.dataset.arg, a, e);
        /* The view redraws on most actions, which would drop keyboard focus. Put it back on the same control. */
        if (had && !document.contains(a) && (document.activeElement === document.body || !document.activeElement)) {
          const same = [...document.querySelectorAll("[data-act]")].find((x) => x.dataset.act === a.dataset.act && x.dataset.arg === a.dataset.arg);
          if (same) same.focus();
        }
      } else console.warn("No action", a.dataset.act); return; }
    if (e.target.id === "overlay") closeOverlay();
    if (e.target.id === "msheet") document.getElementById("msheet").classList.remove("on");
  });
  document.addEventListener("keydown", (e) => {
    const tab = e.target.closest && e.target.closest('[role="tab"]');
    if (tab && !e.ctrlKey && !e.metaKey && !e.altKey && ["ArrowLeft", "ArrowRight", "Home", "End"].includes(e.key)) {
      const tabs = [...tab.parentElement.querySelectorAll('[role="tab"]')]; const i = tabs.indexOf(tab);
      const next = e.key === "Home" ? tabs[0] : e.key === "End" ? tabs[tabs.length - 1] : tabs[(i + (e.key === "ArrowRight" ? 1 : tabs.length - 1)) % tabs.length];
      e.preventDefault(); const id = next.id; next.click();
      const again = document.getElementById(id); if (again) again.focus();
      return;
    }
    if ((e.ctrlKey || e.metaKey) && e.key.toLowerCase() === "k") { e.preventDefault(); openPalette(); }
    else if (e.key === "Escape") { closeOverlay(); document.getElementById("msheet").classList.remove("on"); }
    else if (e.key === "[" && !/INPUT|TEXTAREA|SELECT/.test(document.activeElement.tagName)) FD.actions["nav.collapse"]();
  });
  window.addEventListener("hashchange", () => { FD.render(); window.scrollTo(0, 0); });
  FD.start = () => { FD.render(); };
})();
