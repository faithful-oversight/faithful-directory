/* Faithful Directory — Evidence (auditor home): trace, ledger, evidence packs, access reviews. */
(function () {
  const FD = window.FD; const esc = FD.esc; const ui = FD.ui;

  /* ---------- Shared helpers (also used by the SIEM view) ---------- */
  const fnv = (s, seed) => { let h = 0x811c9dc5 ^ seed; for (let i = 0; i < s.length; i++) { h ^= s.charCodeAt(i); h = Math.imul(h, 0x01000193) >>> 0; } return h >>> 0; };
  const hash = (s) => { let o = ""; for (let i = 0; i < 8; i++) o += fnv(String(s), i * 7919 + 13).toString(16).padStart(8, "0"); return o; };
  const short = (h) => h.slice(0, 8) + "…" + h.slice(-4);
  const num = (n) => Number(n).toLocaleString("en-US");
  const idNum = (id) => parseInt(String(id).replace(/\D/g, ""), 10) || 0;
  const MONTHS = { Jan: "01", Feb: "02", Mar: "03", Apr: "04", May: "05", Jun: "06", Jul: "07", Aug: "08", Sep: "09", Oct: "10", Nov: "11", Dec: "12" };
  const isoTime = (t) => {
    let m = String(t || "").match(/^([A-Z][a-z]{2}) (\d+) (\d\d:\d\d)/);
    if (m) return `2026-${MONTHS[m[1]] || "11"}-${m[2].padStart(2, "0")}T${m[3]}:07Z`;
    m = String(t || "").match(/^(\d\d:\d\d)$/);
    return `2026-11-22T${m ? m[1] : "09:00"}:07Z`;
  };

  // Highlighted JSON for .code blocks.
  const hl = (obj) => JSON.stringify(obj, null, 2).replace(/("(?:[^"\\]|\\.)*")(\s*:)?|\b(true|false|null)\b|(-?\d+(?:\.\d+)?)/g, (m, str, colon, lit, n) => {
    if (str) return colon ? `<span class="k">${esc(str)}</span>${colon}` : `<span class="s">${esc(str)}</span>`;
    return `<span class="n">${esc(m)}</span>`;
  });

  const find = {
    req: (id) => FD.state.requests.find((r) => r.id === id),
    flight: (id) => FD.state.flights.find((f) => f.trace === id)
  };
  const ledgerOf = (id) => { for (const s of FD.getTrace(id)) { const m = /Ledger #(\d+)/.exec(s.text || ""); if (m) return +m[1]; } return null; };
  const intentOf = (id) => {
    const r = find.req(id); const f = find.flight(id);
    if (f && f.intent) return f.intent;
    if (r) { const p = FD.pkg(r.pkg); if (p) return p.intent; }
    for (const s of FD.getTrace(id)) { const m = /INT-\d+/.exec((s.sub || "") + " " + (s.text || "")); if (m) return m[0]; }
    return null;
  };
  const traceIds = () => Object.keys(FD.state.traces).sort((a, b) => idNum(b) - idNum(a));
  const hasBad = (id) => FD.getTrace(id).some((s) => s.state === "bad");

  // A sample OCSF event for any trace.
  function ocsf(id) {
    const steps = FD.getTrace(id); const r = find.req(id); const f = find.flight(id); const first = steps[0] || {};
    const dec = steps.find((s) => s.kind === "decision" && /approved|rejected/.test(s.text));
    const rejected = steps.some((s) => s.kind === "decision" && /rejected/.test(s.text));
    const bad = hasBad(id);
    const actor = dec ? dec.text.replace(/ (approved|rejected).*$/, "") : (f && f.by && f.by !== "automatic" && f.by !== "HR event" ? f.by : "Faithful Directory");
    const who = r ? FD.person(r.who) : null;
    const pk = r ? FD.pkg(r.pkg) : null;
    let userName = who ? who.name : ((/^(.+?) (requested|called|borrowed)/.exec(first.text || "") || [])[1] || null);
    const led = ledgerOf(id); const intent = intentOf(id); const it = intent ? FD.intent(intent) : null;
    const grpMatch = steps.map((s) => (s.sub || "")).join(" ").match(/to ([A-Za-z0-9-]+)(?: ·|$)/);
    const group = pk ? pk.group : (grpMatch ? grpMatch[1] : null);
    const ev = {
      class_name: "Account Change", class_uid: 3001,
      activity_name: pk ? "Add member" : (f && f.kind === "certificate" ? "Update credential" : "Update"),
      status: rejected || bad ? "Failure" : "Success",
      time: isoTime(first.t),
      message: first.text || "",
      actor: { user: { name: actor, type: actor === "Faithful Directory" ? "System" : "User" } },
      user: userName ? { name: userName, uid: who ? who.id + "@hq.harborview.example" : undefined } : undefined,
      group: group ? { name: group, domain: "hq.harborview.example" } : undefined,
      metadata: { product: { name: "Faithful Directory", version: "1.4.1" }, correlation_uid: id, uid: led ? "led-" + led : "led-pending" },
      unmapped: { intent_id: intent || undefined, intent_version: it ? it.version : undefined, flight_id: f ? f.id : undefined, ledger: led ? { seq: led, hash: short(hash("block" + led)), prev: short(hash("block" + (led - 1))) } : { seq: null, note: "not sealed yet" } }
    };
    return JSON.parse(JSON.stringify(ev));
  }
  FD.evx = { hash, short, num, hl, ocsf, traceIds, ledgerOf, intentOf, hasBad };

  /* ---------- Seed traces so the auditor has history before the walkthrough ---------- */
  const seed = {
    "FD-24102": [
      { t: "08:51", kind: "request", text: "Tom Baker requested Field VPN", sub: "Reason: Trade show in Denver next week · INT-021" },
      { t: "08:51", kind: "decision", text: "Waiting for Mara Chen", sub: "No change has been made to the directory", state: "pend" }
    ],
    "FD-24110": [
      { t: "07:58", kind: "request", text: "Alicia Nguyen requested Finance Budget (read)", sub: "Reason: Plant-B budget review · INT-021" },
      { t: "07:58", kind: "decision", text: "Waiting for Daniel Ortiz", sub: "No change has been made to the directory", state: "pend" }
    ],
    "FD-24099": [
      { t: "09:03", kind: "request", text: "Marcus Lee called the help desk: locked out", sub: "Case C-5521 · INT-014" },
      { t: "09:05", kind: "decision", text: "Jules Okonkwo approved", sub: "Caller verified by push · INT-014 v12 allows unlock for Tier 2 · not self-approved" },
      { t: "09:05", kind: "flight", text: "Unlock applied (one step)", sub: "mlee on hq-dc01 · lockout counter cleared" },
      { t: "09:05", kind: "readback", text: "Directory read back: account unlocked on hq-dc01, hq-dc04", sub: "Verified" },
      { t: "09:05", kind: "ledger", text: "Ledger #1284538 sealed", sub: "Hash-chained" },
      { t: "09:05", kind: "siem", text: "OCSF Account Change delivered", sub: "Splunk, Sentinel, CrowdStrike: delivered · Elastic: queued (backlog)" }
    ],
    "FD-24097": [
      { t: "09:08", kind: "request", text: "Owen Blake asked to borrow Domain Admin for 30 min", sub: "Reason: DC patching window · INT-002" },
      { t: "09:10", kind: "decision", text: "Sam Whitaker and Mara Chen approved", sub: "Two approvals from Security, as INT-002 v9 requires" },
      { t: "09:12", kind: "flight", text: "Elevation started, ends 09:42", sub: "Added oblake to Domain Admins for 30 min · SOC notified in real time" },
      { t: "09:12", kind: "readback", text: "Directory read back: membership present on hq-dc01, hq-dc04", sub: "Verified · removal scheduled" },
      { t: "09:12", kind: "ledger", text: "Ledger #1284544 sealed", sub: "Hash-chained" },
      { t: "09:12", kind: "siem", text: "OCSF Account Change delivered to SOC", sub: "Tier 0 routing: real time · Elastic: queued (backlog)" }
    ],
    "FD-24095": [
      { t: "08:57", kind: "siem", text: "Change detected: AdminSDHolder modified outside Faithful Directory", sub: "Event 5136 on hq-dc02 · actor not a known Faithful Directory identity" },
      { t: "08:57", kind: "flight", text: "Flight FLT-1841 promoted", sub: "Reverted the ACL to the state INT-002 describes · one step" },
      { t: "08:58", kind: "readback", text: "Directory read back: ACL matches on hq-dc01, hq-dc04", sub: "Verified" },
      { t: "08:58", kind: "ledger", text: "Ledger #1284531 sealed", sub: "Hash-chained" },
      { t: "08:58", kind: "siem", text: "OCSF Account Change delivered", sub: "Owner notified · Elastic: queued (backlog)" }
    ],
    "FD-24093": [
      { t: "08:40", kind: "flight", text: "Certificate renewal started for directory.harborview.example", sub: "ACME against internal step-ca · no downtime expected" },
      { t: "08:40", kind: "readback", text: "New certificate answering on node-1, node-2, node-3", sub: "Chain and SAN verified" },
      { t: "08:40", kind: "ledger", text: "Ledger #1284519 sealed", sub: "Hash-chained" }
    ],
    "FD-24090": [
      { t: "06:00", kind: "flight", text: "Flight FLT-1840 started: Faithful Directory 1.4.2", sub: "Signature and provenance verified before install" },
      { t: "06:02", kind: "flight", text: "node-3 runs 1.4.2 with 10% of traffic", sub: "Watch window 15 min · automatic rollback armed", state: "now" }
    ],
    "FD-24088": [
      { t: "07:20", kind: "request", text: "Mara Chen staged: expire plant passwords that never expire", sub: "4 of 23 accounts · INT-014" },
      { t: "07:30", kind: "flight", text: "Flight FLT-1842 in canary", sub: "Lockout rate 0.4% of 2.0% limit", state: "now" }
    ],
    "FD-24079": [
      { t: "Nov 21 22:00", kind: "flight", text: "Flight FLT-1839 started: renew the NPS certificate", sub: "Issued by Harborview Issuing CA through the Windows agent" },
      { t: "Nov 21 22:04", kind: "readback", text: "RADIUS authentication answering with the new certificate", sub: "Probe from Plant-A: 22 ms" },
      { t: "Nov 21 22:04", kind: "flight", text: "Observing: old certificate stays valid for overlap", sub: "71 h left in the overlap window", state: "now" }
    ],
    "FD-24051": [
      { t: "Nov 19 14:02", kind: "request", text: "Sam Whitaker staged: remove unconstrained delegation from APP-07", sub: "Finding F-101" },
      { t: "Nov 19 14:10", kind: "flight", text: "Flight FLT-1831 in canary", sub: "Setting removed on APP-07$" },
      { t: "Nov 19 14:16", kind: "flight", text: "Gate failed: auth failure change +4.8% (limit +2.0%)", sub: "Payroll service errors: 212 (limit 50)", state: "bad" },
      { t: "Nov 19 14:16", kind: "flight", text: "Flight FLT-1831 rolled back automatically", sub: "Previous state restored and read back · nobody paged", state: "bad" },
      { t: "Nov 19 14:17", kind: "ledger", text: "Ledger #1281877 sealed", sub: "Hash-chained" }
    ],
    "FD-24040": [
      { t: "Nov 18 08:00", kind: "request", text: "Workday event: Andre Okafor starts in Finance", sub: "INT-030 birthright rule" },
      { t: "Nov 18 08:03", kind: "flight", text: "Flight FLT-1828 promoted", sub: "Account in AD, synced to Okta and Entra · 6 groups · mailbox" },
      { t: "Nov 18 08:03", kind: "readback", text: "Directory read back: account and 6 memberships present", sub: "Verified" },
      { t: "Nov 18 08:03", kind: "ledger", text: "Ledger #1280644 sealed", sub: "Hash-chained" },
      { t: "Nov 18 08:03", kind: "siem", text: "OCSF Account Change delivered", sub: "Splunk, Sentinel, CrowdStrike: delivered" }
    ]
  };
  Object.keys(seed).forEach((id) => { if (!FD.state.traces[id]) FD.state.traces[id] = seed[id]; });

  /* ---------- Static content ---------- */
  const packs = [
    { id: "sox", name: "SOX ITGC: user access", scope: "FY27 · Jul 1 2026 to Jun 30 2027", covers: "Provisioning, removal, privileged access, periodic review", rows: "3,412 requests · 1,206 removals · 4 reviews" },
    { id: "soc2", name: "SOC 2 CC6.1 to CC6.3", scope: "Type II window · Jan 1 to Dec 31", covers: "Logical access, registration, removal and review", rows: "3,412 requests · 58 leavers · 4 reviews" },
    { id: "nist", name: "NIST 800-53 AC-2 and AC-6", scope: "Moderate baseline", covers: "Account management, least privilege, privileged accounts", rows: "23 Tier 0 accounts · 0 standing members" },
    { id: "pop", name: "Population reconciliation", scope: "HR vs Active Directory vs Okta", covers: "People with no account, accounts with no person, mismatched status", rows: "48,213 identities compared · powered by pakad" }
  ];
  const reviews = [
    { name: "Q4 privileged access", pct: 82, kind: "", reviewers: 11, items: 214, overdue: 2, due: "Dec 6", note: "175 of 214 reviewed · 9 removals so far" },
    { name: "Finance app entitlements", pct: 100, kind: "ok", reviewers: 6, items: 388, overdue: 0, due: "Closed Nov 18", note: "388 of 388 reviewed · 31 removals applied and read back" },
    { name: "Service account ownership", pct: 47, kind: "warn", reviewers: 9, items: 1723, overdue: 6, due: "Nov 30", note: "810 of 1,723 owners confirmed · 913 still open" }
  ];

  const steps = { request: ["inbox", "Request"], decision: ["checksq", "Decision"], flight: ["flight", "Flight"], readback: ["search", "Read-back"], ledger: ["link", "Ledger"], siem: ["pulse", "SIEM"] };

  /* ---------- Tabs ---------- */
  function traceList(cur) {
    const ids = traceIds();
    return `<div class="list">${ids.map((id) => {
      const st = FD.getTrace(id); const f = st[0] || {};
      return `<div class="li click ${id === cur ? "sel" : ""}" data-go="evidence/${id}" role="link" tabindex="0"><span class="sev ${hasBad(id) ? "crit" : st.some((s) => s.state === "now" || s.state === "pend") ? "info" : "ok"}"></span><div class="t"><b class="mono">${id}</b><small>${esc(f.text || "")}</small></div></div>`;
    }).join("")}</div>`;
  }
  function traceDetail(id) {
    const st = FD.getTrace(id);
    if (!st.length) return ui.card({}, ui.empty("No trace with that ID. Traces exist for every request, decision and flight."));
    const r = find.req(id); const f = find.flight(id); const intent = intentOf(id); const it = intent ? FD.intent(intent) : null;
    const bad = st.find((s) => s.state === "bad");
    const tl = `<div class="trace">${st.map((s) => {
      const k = steps[s.kind] || ["info", s.kind];
      return `<div class="tr ${s.state || ""}"><b>${FD.icon(k[0]).replace("<svg", '<svg style="width:14px;height:14px;vertical-align:-2px;margin-right:6px;color:var(--dim)"')}${esc(s.text)}</b> <span class="mono mute" style="font-size:12px;white-space:nowrap">${esc(s.t)}</span><small>${esc(s.sub || "")}</small></div>`;
    }).join("")}</div>`;
    const links = [];
    if (r) links.push(["Request", `${ui.trace(r.id)} · ${esc(FD.person(r.who).name)} asked for ${esc((FD.pkg(r.pkg) || {}).name || r.pkg)} ${ui.pill(r.status === "active" ? "Active" : r.status === "pending" ? "Waiting" : r.status === "rejected" ? "Rejected" : esc(r.status), r.status === "active" ? "ok" : r.status === "rejected" ? "crit" : "info")}`]);
    if (f) links.push(["Flight", `${ui.flightLink(f.id)} · ${esc(f.title)} ${ui.stagePill(f.stage)}`]);
    if (it) links.push(["Allowed by", `${ui.intentLink(it.id)} v${it.version} · ${esc(it.sentence)}`]);
    else if (intent) links.push(["Allowed by", ui.intentLink(intent)]);
    const led = ledgerOf(id);
    if (led) links.push(["Ledger entry", `<span class="mono">#${num(led)}</span> · hash <span class="mono">${short(hash("block" + led))}</span>`]);
    const body = [
      bad ? ui.banner(`<b>A step in this trace did not succeed.</b> ${esc(bad.text)}. ${esc(bad.sub || "")}`, "crit") : "",
      ui.card({ title: "Linked records", icon: "link", cls: bad ? "mt" : "" }, links.length ? ui.kv(links) : `<p class="mute">No request or flight is linked to this ID.</p>`),
      `<div class="grid mt">` +
        ui.card({ title: `Trace ${id}`, sub: "Every step, in order, under one correlation ID", icon: "evidence", right: hasBad(id) ? ui.pill("Contains a failed step", "crit") : st.some((s) => s.state === "pend") ? ui.pill("Waiting", "info") : st.some((s) => s.state === "now") ? ui.pill("In progress", "acc") : ui.pill("Complete", "ok") }, tl) +
        ui.card({ title: "Sample OCSF event", sub: "What the SIEM receives. The correlation ID is the same everywhere.", icon: "pulse" }, `<div class="code" role="region" tabindex="0" aria-label="Sample OCSF event for ${esc(id)}">${hl(ocsf(id))}</div>`) + `</div>`
    ];
    return body.join("");
  }
  function tabTrace(state) {
    const ids = traceIds(); const cur = state.arg || ids.find((i) => ledgerOf(i)) || ids[0];
    return `<div class="grid g-side">
      <div>${ui.card({ title: "Find a trace", sub: "Search by FD-number" }, `<div style="display:flex;gap:8px;flex-wrap:wrap"><label class="input" style="flex:1;min-width:150px">${FD.icon("search")}<input id="ev-q" placeholder="FD-24117" aria-label="Trace ID" autocomplete="off" value="${esc(state.arg || "")}"></label>${ui.btn("Open", "evidence.search", { kind: "p" })}</div>`)}
      ${ui.card({ title: "Known traces", sub: `${ids.length} shown, newest first`, cls: "mt" }, traceList(cur))}</div>
      <div>${traceDetail(cur)}</div></div>`;
  }
  function tabLedger() {
    const n = FD.state.ledgerSeq; const labels = ["Account Change · membership added", "Flight promoted · read-back verified", "Help desk unlock · INT-014", "Certificate renewal observed"];
    const blocks = [0, 1, 2, 3].map((i) => {
      const seq = n - 3 + i; const h = hash("block" + seq); const p = hash("block" + (seq - 1));
      const last = i === 3;
      return `<div style="min-width:182px;flex:none;border:1px solid ${last ? "var(--acc)" : "var(--line2)"};border-radius:12px;padding:12px;background:var(--surface2)">
        <div class="mono" style="font-weight:600">#${num(seq)}</div><div class="mute" style="font-size:12.5px;margin:2px 0 8px">${labels[i]}</div>
        <div class="mono" style="font-size:12px"><span class="dim">hash</span> ${short(h)}<br><span class="dim">prev</span> ${short(p)}</div></div>`;
    });
    const chain = `<div style="display:flex;align-items:center;gap:6px;overflow-x:auto;padding:2px 2px 10px" tabindex="0" aria-label="Last four ledger entries">${blocks.join(`<span class="dim" aria-hidden="true" style="flex:none">${FD.icon("arrow").replace("<svg", '<svg style="width:16px;height:16px"')}</span>`)}
      <span class="dim" aria-hidden="true" style="flex:none">${FD.icon("arrow").replace("<svg", '<svg style="width:16px;height:16px"')}</span>
      <div style="min-width:196px;flex:none;border:1px dashed var(--ok);border-radius:12px;padding:12px;background:var(--ok-soft)"><div style="font-weight:600">${FD.icon("shield").replace("<svg", '<svg style="width:15px;height:15px;vertical-align:-3px;margin-right:6px;color:var(--ok)"')}Signed checkpoint</div><div class="mute" style="font-size:12.5px;margin:2px 0 8px">09:00 · covers up to #${num(n - 9)}</div><div class="mono" style="font-size:12px"><span class="mute">root</span> ${short(hash("root" + (n - 9)))}<br><span class="mute">sig</span> ${short(hash("sig" + (n - 9)))}</div></div></div>`;
    return ui.card({ title: "Ledger", sub: "Each entry holds the hash of the one before it. Change one and every later hash stops matching.", icon: "link", right: ui.btn("Verify chain", "evidence.verify", { kind: "p", sm: true, icon: "check" }) }, chain) +
      `<div class="grid g2 mt">${ui.card({ title: "What verification checks", icon: "shield" }, `<ul style="padding-left:18px;display:grid;gap:6px"><li>No gaps in the sequence from #1 to #${num(n)}.</li><li>Every entry's hash matches its content and the previous hash.</li><li>Checkpoint signatures are valid. Latest: 09:00.</li><li>It also runs offline: <span class="mono">fdirctl audit verify</span></li></ul>`)}
      ${ui.banner("<b>The limit.</b> Anyone who holds the signing key could rewrite history after the last external anchor and re-sign it. That is why checkpoints are also anchored outside Faithful Directory, in the object archive with object lock. The gap is the time since the last anchor.", "warn")}</div>`;
  }
  function tabPacks() {
    return ui.banner("Packs are produced from the ledger and the directory. The same data produces the same pack, byte for byte, so a second run can be compared to the first.", "") +
      `<div class="grid g2 mt">${packs.map((p) => ui.card({ title: p.name, sub: p.scope, icon: "evidence", right: ui.btn("Generate", "evidence.pack", { arg: p.id, sm: true, kind: "p" }) }, `<p class="mute" style="font-size:13px">${esc(p.covers)}</p><p class="mono" style="font-size:12px;margin-top:8px">${esc(p.rows)}</p>`)).join("")}</div>`;
  }
  function tabReviews() {
    const rows = reviews.map((c) => `<tr><td><b>${c.name}</b><div class="mute" style="font-size:12px">${c.note}</div></td><td style="min-width:150px"><div style="display:flex;align-items:center;gap:8px"><div style="flex:1">${ui.bar(c.pct, c.kind)}</div><span class="mono">${c.pct}%</span></div></td><td>${c.reviewers}</td><td>${c.overdue ? ui.pill(c.overdue + " overdue", "warn") : ui.pill("None overdue", "ok")}</td><td>${c.due}</td></tr>`);
    return ui.card({ title: "Access review campaigns", sub: "Powered by shaar. Reviewers decide in Decisions; every answer is a ledger entry.", icon: "checksq" }, ui.table(["Campaign", "Progress", "Reviewers", "Overdue", "Due"], rows));
  }

  FD.view("evidence", {
    render(state) {
      if (state.arg && FD.state.ui["ev.arg"] !== state.arg) { FD.state.ui["ev.arg"] = state.arg; FD.state.ui["ev.tab"] = "trace"; }
      if (!state.arg) FD.state.ui["ev.arg"] = null;
      const tab = FD.uiState.get("ev.tab", "trace");
      const body = { trace: tabTrace, ledger: tabLedger, packs: tabPacks, reviews: tabReviews }[tab] || tabTrace;
      return ui.page({ crumb: "Assure", title: "Show me what happened, and why.", sub: "Every request, decision, flight and event shares one ID. Nothing here can be changed from this screen." }) +
        (state.role === "auditor" ? ui.banner("Read-only session for Helen Cho · time-boxed until Dec 5 · scope FY27 SOX ITGC", "") + `<div style="height:14px"></div>` : "") +
        ui.tabs("ev.tab", [["trace", "Trace"], ["ledger", "Ledger"], ["packs", "Evidence packs"], ["reviews", "Access reviews"]], tab, body(state));
    },
    mount(el) { const q = el.querySelector("#ev-q"); if (q) q.addEventListener("keydown", (e) => { if (e.key === "Enter") FD.actions["evidence.search"](); }); }
  });

  FD.action("evidence.search", () => {
    const q = document.getElementById("ev-q"); if (!q) return;
    let v = q.value.trim().toUpperCase(); if (!v) return;
    if (/^\d+$/.test(v)) v = "FD-" + v;
    FD.state.ui["ev.tab"] = "trace"; FD.go("evidence/" + encodeURIComponent(v));
  });
  FD.action("evidence.verify", () => FD.toast(`Chain verified: ${num(FD.state.ledgerSeq)} entries, no gaps, signatures valid at checkpoint 09:00. Verification is also available offline with fdirctl audit verify.`));
  FD.action("evidence.pack", (id) => { const p = packs.find((x) => x.id === id); FD.toast(`${p.name}: signed archive with CSV, PDF summary and manifest. Running it again gives the same bytes.`); });
})();
