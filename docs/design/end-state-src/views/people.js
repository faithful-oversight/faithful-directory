/* Faithful Directory — People and objects (identity explorer). View id: people */
(function () {
  const FD = window.FD;
  const esc = (s) => FD.esc(s);
  const ui = () => FD.ui;

  /* ---------- Synthetic object data (groups, computers) ---------- */
  const GROUPS = [
    { id: "FIN-Budget-RO", owner: "Daniel Ortiz", members: 14, tier: 2, domain: "hq", scope: "Global security", intent: "INT-021", note: "Backs the Finance Budget (read) package. Members expire after 90 days.", changed: "Nov 14" },
    { id: "FIN-Reports-RO", owner: "Daniel Ortiz", members: 31, tier: 2, domain: "hq", scope: "Global security", intent: "INT-021", note: "Backs Finance Reports (read). Members expire after 180 days.", changed: "Nov 14" },
    { id: "VPN-Users", owner: "Mara Chen", members: 2904, tier: 2, domain: "hq", scope: "Global security", intent: "INT-021", note: "Corporate VPN. Membership comes from department and site.", changed: "Nov 18" },
    { id: "MFG-PlantB", owner: "Rosa Brooks", members: 212, tier: 2, domain: "plant", scope: "Global security", intent: "INT-030", note: "Birthright group for Plant-B manufacturing staff.", changed: "Nov 18" },
    { id: "IT-Ops-Legacy", owner: "Not set", members: 37, tier: 1, domain: "hq", scope: "Global security", intent: null, note: "Unused for 311 days. Nested into Server-Local-Admins, which grants local admin on 12 servers.", changed: "Before the ledger", warn: true },
    { id: "HD-Operators", owner: "Sam Whitaker", members: 11, tier: 1, domain: "hq", scope: "Global security", intent: "INT-014", note: "Help desk operators. Still holds Reset Password on OU=Admins (see INT-014 drift).", changed: "Nov 02", warn: true },
    { id: "Print-Operators", owner: "Mara Chen", members: 3, tier: 1, domain: "plant", scope: "Domain local", intent: "INT-008", note: "Includes svc-print-plantb.", changed: "Sep 18" },
    { id: "Domain Admins", owner: "Sam Whitaker", members: 0, tier: 0, domain: "hq", scope: "Global security", intent: "INT-002", note: "No permanent human members. People borrow it for up to 4 hours with two approvals.", changed: "Today 09:12" }
  ];
  const COMPUTERS = [
    { id: "HV-LT-0412", kind: "Laptop", os: "Windows 11 23H2", ou: "OU=Laptops,OU=Marketing", tier: 2, laps: "Rotated 3 days ago", bitlocker: "Escrowed", user: "Tom Baker", seen: "Today 08:44" },
    { id: "HV-LT-0388", kind: "Laptop", os: "Windows 11 23H2", ou: "OU=Laptops,OU=Finance", tier: 2, laps: "Rotated 11 days ago", bitlocker: "Escrowed", user: "Priya Shah", seen: "Today 07:42" },
    { id: "HV-WS-0731", kind: "Workstation", os: "Windows 10 22H2", ou: "OU=Workstations,OU=Sales", tier: 2, laps: "No LAPS password on record", bitlocker: "Not escrowed", user: "Marcus Lee", seen: "Yesterday 17:12", warn: true },
    { id: "APP-07", kind: "Server", os: "Windows Server 2019", ou: "OU=Servers,OU=Payroll", tier: 1, laps: "Rotated 6 days ago", bitlocker: "n/a", user: "Service: payroll", seen: "Today 09:15", crit: true, note: "Unconstrained delegation (F-101). An earlier fix, FLT-1831, was rolled back." },
    { id: "PLANTB-PRN01", kind: "Server", os: "Windows Server 2016", ou: "OU=Servers,OU=Plant-B", tier: 1, laps: "Rotated 20 days ago", bitlocker: "n/a", user: "Service: svc-print-plantb", seen: "Today 09:10" },
    { id: "HQ-DC01", kind: "Domain controller", os: "Windows Server 2022", ou: "OU=Domain Controllers", tier: 0, laps: "n/a (DSRM managed separately)", bitlocker: "Escrowed", user: "none", seen: "Today 09:18" }
  ];

  /* ---------- Effective-access graph specs (name, flags) ---------- */
  const ACCESS = {
    pshah: { direct: ["FIN-All", "FIN-Reports-RO", "VPN-Users"], nested: ["FIN-Staff", "BI-Viewers"], res: ["Finance share (read)", "Power BI Finance (viewer)", "Corporate VPN"],
      edges: [["FIN-All", "FIN-Staff"], ["FIN-Reports-RO", "BI-Viewers"], ["FIN-Staff", "Finance share (read)"], ["BI-Viewers", "Power BI Finance (viewer)"], ["VPN-Users", "Corporate VPN"]] },
    dortiz: { direct: ["FIN-All", "FIN-Budget-Owners", "FIN-Approvers", "VPN-Users"], nested: ["FIN-Staff", "Budget-Admins"], res: ["Finance share (read)", "Budget share (modify)", "Approver role in requests", "Corporate VPN"],
      edges: [["FIN-All", "FIN-Staff"], ["FIN-Budget-Owners", "Budget-Admins"], ["FIN-Staff", "Finance share (read)"], ["Budget-Admins", "Budget share (modify)"], ["FIN-Approvers", "Approver role in requests"], ["VPN-Users", "Corporate VPN"]] },
    mlee: { direct: ["SALES-All", "CRM-Users", "VPN-Users"], nested: ["SALES-Field"], res: ["CRM (standard user)", "Sales share (modify)", "Corporate VPN"],
      edges: [["SALES-All", "SALES-Field"], ["CRM-Users", "CRM (standard user)"], ["SALES-Field", "Sales share (modify)"], ["VPN-Users", "Corporate VPN"]] },
    anguyen: { direct: ["MFG-PlantB", "Shift-Calendar", "VPN-Plant"], nested: ["MFG-All"], res: ["Plant-B line systems", "Shift calendar (edit)", "Plant VPN"],
      edges: [["MFG-PlantB", "MFG-All"], ["MFG-All", "Plant-B line systems"], ["Shift-Calendar", "Shift calendar (edit)"], ["VPN-Plant", "Plant VPN"]] },
    oblake: { direct: ["IT-Admins", "PAW-Users"], nested: ["Tier0-Eligible", "PAW-Fleet-Admins"], res: ["Admin on PAW fleet", "Domain Admins, up to 4 h, 2 approvals"], dash: ["Domain Admins, up to 4 h, 2 approvals"],
      edges: [["IT-Admins", "Tier0-Eligible"], ["PAW-Users", "PAW-Fleet-Admins"], ["PAW-Fleet-Admins", "Admin on PAW fleet"], ["Tier0-Eligible", "Domain Admins, up to 4 h, 2 approvals"]] },
    tbaker: { direct: ["MKT-All", "IT-Ops-Legacy"], nested: ["MKT-Shared", "Server-Local-Admins"], res: ["Marketing share (modify)", "Local admin on 12 servers"], bad: ["IT-Ops-Legacy", "Server-Local-Admins", "Local admin on 12 servers"],
      edges: [["MKT-All", "MKT-Shared"], ["IT-Ops-Legacy", "Server-Local-Admins"], ["MKT-Shared", "Marketing share (modify)"], ["Server-Local-Admins", "Local admin on 12 servers"]] },
    "svc-print-plantb": { direct: ["Print-Operators"], nested: ["Plant-Print-Admins"], res: ["Print spooler on PLANTB-PRN01", "Log on locally (PLANTB-PRN01)"], bad: ["Log on locally (PLANTB-PRN01)"],
      edges: [["Print-Operators", "Plant-Print-Admins"], ["Plant-Print-Admins", "Print spooler on PLANTB-PRN01"], ["Print-Operators", "Log on locally (PLANTB-PRN01)"]] },
    kwu: { direct: ["SALES-All", "SALES-Approvers"], nested: ["SALES-Field"], res: ["Sales share (modify)", "Approver role in requests"],
      edges: [["SALES-All", "SALES-Field"], ["SALES-Field", "Sales share (modify)"], ["SALES-Approvers", "Approver role in requests"]] }
  };

  const EMPID = (id) => "E-" + (10000 + [...id].reduce((a, c) => (a * 31 + c.charCodeAt(0)) % 89999, 7));
  const traceFor = (id, n) => "FD-" + (24030 + ([...id].reduce((a, c) => a + c.charCodeAt(0), 0) + n * 7) % 60);

  function wrap(s, n) {
    const words = s.split(" "); const lines = []; let cur = "";
    words.forEach((w) => { if ((cur + " " + w).trim().length > n && cur) { lines.push(cur); cur = w; } else cur = (cur + " " + w).trim(); });
    if (cur) lines.push(cur); return lines.slice(0, 3);
  }

  function graphSvg(p, spec) {
    const cols = [[p.name], spec.direct, spec.nested, spec.res];
    const X = [6, 204, 402, 600], W = 178, RH = 56, NH = 44, top = 34;
    const maxN = Math.max(...cols.map((c) => c.length)); const H = top + maxN * RH + 6;
    const bad = new Set(spec.bad || []); const dash = new Set(spec.dash || []);
    const pos = {};
    cols.forEach((c, ci) => c.forEach((n, k) => { pos[n] = { x: X[ci], y: top + ((maxN - c.length) * RH) / 2 + k * RH + 2, ci }; }));
    const heads = ["Person", "Direct groups", "Nested groups", "Resources"];
    let edges = ""; let nodes = "";
    const edgeList = spec.direct.map((d) => [p.name, d]).concat(spec.edges);
    edgeList.forEach(([a, b]) => {
      const A = pos[a], B = pos[b]; if (!A || !B) return;
      const x1 = A.x + W, y1 = A.y + NH / 2, x2 = B.x, y2 = B.y + NH / 2, dx = (x2 - x1) / 2;
      const isBad = bad.has(b); const isDash = dash.has(b);
      const st = isBad ? "stroke:var(--crit);stroke-width:2.2" : isDash ? "stroke:var(--info);stroke-width:1.6;stroke-dasharray:5 4" : "stroke:var(--line2);stroke-width:1.4";
      edges += `<path d="M${x1} ${y1} C${x1 + dx} ${y1},${x2 - dx} ${y2},${x2} ${y2}" fill="none" style="${st}"/>`;
    });
    cols.forEach((c, ci) => {
      nodes += `<text x="${X[ci]}" y="16" style="fill:var(--dim);font-size:12px;letter-spacing:.6px;text-transform:uppercase">${heads[ci]}</text>`;
      c.forEach((n) => {
        const P_ = pos[n]; const isBad = bad.has(n); const isDash = dash.has(n); const isP = ci === 0;
        const stroke = isBad ? "var(--crit)" : isDash ? "var(--info)" : isP ? "var(--acc)" : "var(--line2)";
        const fill = isBad ? "var(--crit-soft)" : isDash ? "var(--info-soft)" : isP ? "var(--acc-soft)" : "var(--surface2)";
        const lines = wrap(n, 22); const lh = 15; const y0 = P_.y + NH / 2 - ((lines.length - 1) * lh) / 2 + 4;
        nodes += `<g><title>${esc(n)}</title><rect x="${P_.x}" y="${P_.y}" width="${W}" height="${NH}" rx="9" style="fill:${fill};stroke:${stroke};stroke-width:${isBad || isP ? 1.8 : 1};${isDash ? "stroke-dasharray:5 4" : ""}"/>` +
          lines.map((l, i) => `<text x="${P_.x + W / 2}" y="${y0 + i * lh}" text-anchor="middle" style="fill:var(--text);font-size:13.5px;font-weight:${isP ? 600 : 400}">${esc(l)}</text>`).join("") + `</g>`;
      });
    });
    return `<div class="tw" role="region" tabindex="0" aria-label="Effective access graph, scrolls sideways when narrow"><svg viewBox="0 0 786 ${H}" role="img" aria-label="Effective access graph for ${esc(p.name)}" style="width:100%;min-width:786px;height:auto;display:block;font-family:var(--font)">${edges}${nodes}</svg></div>`;
  }

  /* ---------- Helpers ---------- */
  const tierPill = (t) => (t === 0 ? ui().pill("Tier 0", "crit") : t === 1 ? ui().pill("Tier 1", "warn") : ui().pill("Tier 2", "plain"));
  const statusPill = (s) => (s === "Enabled" ? ui().pill("Enabled", "ok") : s === "Locked" ? ui().pill("Locked", "warn") : ui().pill(esc(s)));
  const isHD = () => FD.state.role === "helpdesk";
  const visiblePeople = () => FD.data.people.filter((p) => !isHD() || p.tier === 2);
  const visibleGroups = () => GROUPS.filter((g) => !isHD() || g.tier === 2);
  const visibleComputers = () => COMPUTERS.filter((c) => !isHD() || c.tier === 2);
  const roTitle = "Your role is read-only";

  function newFlight(o) {
    let n = 1901; while (FD.state.flights.some((f) => f.id === "FLT-" + n)) n++;
    const id = "FLT-" + n; const trace = FD.nextId();
    FD.state.flights.unshift({ id, fresh: true, kind: "directory", title: o.title, scope: o.scope, stage: "draft", intent: o.intent || null, trace, started: "Just now", by: FD.role().who,
      summary: o.summary, gates: o.gates || [{ l: "Read-back", v: "not run yet", lim: "match", p: 3, s: "ok" }] });
    FD.addTrace(trace, { kind: "request", text: `${FD.role().who} started a change`, sub: o.title + (o.intent ? ` · ${o.intent}` : "") });
    FD.addTrace(trace, { kind: "flight", text: `Flight ${id} created as a draft`, sub: o.undo || "Nothing is written until you move it to canary", state: "now" });
    return id;
  }

  /* ---------- Person detail ---------- */
  function personHead(p) {
    const mgr = FD.data.people.find((x) => x.id === p.manager) || ({ mchen: { id: "mchen", name: "Mara Chen" }, lgarcia: { id: "lgarcia", name: "Luis Garcia" }, rbrooks: { id: "rbrooks", name: "Rosa Brooks" } })[p.manager];
    const chip = (k, v) => `<span class="mute" style="font-size:12.5px"><span class="dim">${k}</span> ${v}</span>`;
    const accts = (p.accounts || []).map((a) => ui().pill(esc(a), "info")).join(" ");
    const all = ["AD", "Okta", "Entra"].filter((k) => !(p.accounts || []).some((a) => a.startsWith(k)));
    return `<div style="display:flex;gap:14px;align-items:flex-start;flex-wrap:wrap">${ui().av(p.name, 54)}
      <div style="flex:1;min-width:200px"><div style="display:flex;gap:8px;align-items:center;flex-wrap:wrap"><h2 style="font-size:20px;letter-spacing:-.3px;font-weight:600">${esc(p.name)}</h2>${tierPill(p.tier)}${statusPill(p.status)}</div>
        <div class="mute" style="margin-top:2px">${esc(p.title)}</div>
        <div style="display:flex;gap:6px 16px;flex-wrap:wrap;margin-top:8px">${chip("Dept", esc(p.dept))}${chip("Site", esc(p.site))}${chip("Manager", mgr ? (FD.data.people.some((x) => x.id === mgr.id) ? `<a href="#/people/${mgr.id}">${esc(mgr.name)}</a>` : esc(mgr.name)) : esc(p.manager))}${chip("MFA", esc(p.mfa))}</div></div></div>
      <div style="margin-top:14px;display:flex;gap:8px;align-items:center;flex-wrap:wrap"><span class="dim" style="font-size:12px;text-transform:uppercase;letter-spacing:.8px">Linked accounts</span>${accts}
        <span class="mute" style="font-size:12.5px">Correlated by employee ID <span class="mono">${EMPID(p.id)}</span>${all.length ? ` · no ${all.join(", ")} account found` : ""}</span></div>`;
  }

  function personActions(p) {
    const ro = !FD.can("change"); const hd = isHD();
    const t = ro ? roTitle : "";
    return `<div style="display:flex;gap:8px;flex-wrap:wrap;margin-top:14px">
      ${ui().btn("Reset password", "people.reset", { arg: p.id, icon: "key", sm: true, disabled: ro, title: t })}
      ${ui().btn("Revoke sessions", "people.revoke", { arg: p.id, icon: "undo", sm: true, disabled: ro, title: t })}
      ${ui().btn("Disable account", "people.disable", { arg: p.id, icon: "lock", sm: true, kind: "d", disabled: ro || hd, title: ro ? roTitle : hd ? "Help desk can unlock and reset only (INT-014)" : "" })}</div>
      ${ro ? `<p class="dim" style="font-size:12px;margin-top:8px">${esc(FD.role().label)} is a read-only role. Change buttons stay off.</p>` : ""}`;
  }

  function accessTab(p) {
    const spec = ACCESS[p.id] || { direct: (p.groups || []).slice(0, 4), nested: [], res: [], edges: [] };
    let note = "";
    if (p.id === "tbaker") {
      note = `<div class="mt">${ui().banner(`<b>One path is worth removing.</b> Tom is in Marketing, but he also belongs to <span class="mono">IT-Ops-Legacy</span>. That group has not been used for 311 days and nests into <span class="mono">Server-Local-Admins</span>, which gives local admin on 12 servers. Removing the one membership leaves his Marketing access as it is.`, "crit")}
        <div style="margin-top:12px;display:flex;gap:8px;flex-wrap:wrap;align-items:center">${ui().btn("Remove with approval", "people.removeLegacy", { arg: p.id, kind: "p", icon: "flight", disabled: !FD.can("change") || isHD(), title: !FD.can("change") ? roTitle : isHD() ? "Tier 1 groups are outside help desk scope (INT-014)" : "" })}
        <span class="mute" style="font-size:12.5px">Creates a draft flight. Nothing changes until it passes canary.</span></div></div>`;
    } else if (p.id === "oblake") {
      note = `<div class="mt">${ui().banner(`<b>Eligible, not a member.</b> Owen can borrow <span class="mono">Domain Admins</span> for up to 4 hours with two approvals from Security, as ${ui().intentLink("INT-002")} says. The dashed path shows access that exists only while he holds the elevation.`, "info")}</div>`;
    } else if (p.id === "svc-print-plantb") {
      note = `<div class="mt">${ui().banner(`<b>Interactive logon is still allowed.</b> ${ui().intentLink("INT-008")} says service accounts cannot sign in interactively. This one signed in 4 days ago. Stage the fix from the intent page.`, "warn")}</div>`;
    }
    const legend = `<div class="chips" style="margin-top:10px"><span class="pill plain" style="gap:6px"><svg width="22" height="6" aria-hidden="true"><path d="M0 3h22" style="stroke:var(--line2);stroke-width:2"/></svg>Membership</span>${p.id === "tbaker" || p.id === "svc-print-plantb" ? `<span class="pill crit plain"><svg width="22" height="6" aria-hidden="true"><path d="M0 3h22" style="stroke:var(--crit);stroke-width:2.5"/></svg>Path to review</span>` : ""}${p.id === "oblake" ? `<span class="pill info plain"><svg width="22" height="6" aria-hidden="true"><path d="M0 3h22" style="stroke:var(--info);stroke-width:2;stroke-dasharray:5 4"/></svg>Only while elevated</span>` : ""}</div>`;
    return `<p class="mute" style="font-size:13px;margin-bottom:10px">Everything ${esc(p.name.split(" ")[0])} can reach, followed from the person through groups to the resource. Nested groups are included.</p>${graphSvg(p, spec)}${legend}${note}`;
  }

  function attrTab(p) {
    const svc = p.dept === "Service";
    const pairs = [
      ["sAMAccountName", `<span class="mono">${esc(p.id)}</span>`],
      ["UserPrincipalName", `<span class="mono">${esc(p.id)}@harborview.example</span>`],
      ["Distinguished name", `<span class="mono">CN=${esc(p.name)},OU=${esc(p.dept)},DC=${p.site === "Plant-B" ? "plant" : "hq"},DC=harborview,DC=example</span>`],
      ["Employee ID", `<span class="mono">${EMPID(p.id)}</span> · source Workday`],
      ["Last sign-in", esc(p.lastSignIn)],
      ["Password age", `${p.pwdAge} days ${p.pwdAge > 365 ? ui().pill("Over a year", "warn") : p.pwdAge > 90 ? ui().pill("Due soon", "info") : ""}`],
      ["Kerberos encryption", svc ? `${ui().pill("RC4 still allowed", "warn")} <span class="mute">AES-only is not set</span>` : `AES only ${ui().pill("Set", "ok")}`],
      ["MFA", esc(p.mfa)],
      ["Account status", esc(p.status)],
      ["Tier", `Tier ${p.tier}`],
      ["Okta user", (p.accounts || []).includes("Okta") ? `<span class="mono">00u${EMPID(p.id).slice(2)}x</span> · linked` : `<span class="dim">No Okta account</span>`],
      ["Entra object", (p.accounts || []).includes("Entra") ? `<span class="mono">${EMPID(p.id).slice(2)}-4c1e-...</span> · linked` : `<span class="dim">No Entra account</span>`],
      ["Groups (direct)", (p.groups || []).map((g) => `<span class="mono">${esc(g)}</span>`).join(", ")]
    ];
    return ui().kv(pairs);
  }

  function historyTab(p) {
    const first = p.name.split(" ")[0];
    let rows = [
      ["v" + 9, "Nov 12", `Password changed by ${esc(first)}`, "self-service", traceFor(p.id, 1)],
      ["v" + 8, "Oct 02", "MFA method re-enrolled", "help desk case", traceFor(p.id, 2)],
      ["v" + 7, "Jul 01", `Title set to “${esc(p.title)}”`, "HR event", traceFor(p.id, 3)]
    ];
    if (p.id === "tbaker") rows.push(["v6", "Before the ledger", "Added to IT-Ops-Legacy", "unknown", null]);
    if (p.id === "oblake") rows.unshift(["v10", "Today 09:12", "Borrowed Domain Admins for 30 min", "INT-002", "FD-24097"]);
    if (p.id === "mlee") rows.unshift(["v10", "Today 09:05", "Account unlocked", "Jules Okonkwo", "FD-24099"]);
    return `<p class="mute" style="font-size:13px;margin-bottom:10px">Each change is a new version of the person's record. Older versions stay readable.</p>` +
      ui().table(["Version", "When", "Change", "By", "Trace"], rows.map((r) => `<tr><td><span class="mono">${r[0]}</span></td><td>${r[1]}</td><td>${r[2]}</td><td>${/^INT-/.test(r[3]) ? ui().intentLink(r[3]) : esc(r[3])}</td><td>${r[4] ? ui().trace(r[4]) : `<span class="dim">no trace, predates the ledger</span>`}</td></tr>`));
  }

  function riskTab(p) {
    if (!(p.risk || []).length) return ui().empty("No open risk entries. Last evaluated today at 09:15.");
    const rel = { tbaker: "INT-021", oblake: "INT-002", "svc-print-plantb": "INT-008", mlee: "INT-014" }[p.id];
    return `<div class="list">${p.risk.map((r) => `<div class="li"><div class="sev ${/locked/i.test(r) ? "info" : p.tier < 2 || /local admin|Interactive/i.test(r) ? "warn" : "info"}"></div><div class="t"><b>${esc(r)}</b><small>${rel ? "Related intent " + ui().intentLink(rel) : ""}</small></div>${ui().sevPill(/local admin|Interactive/i.test(r) ? "warn" : "info")}</div>`).join("")}</div>`;
  }

  function personDetail(p) {
    const tab = FD.uiState.get("people.tab", "access");
    const body = tab === "attrs" ? attrTab(p) : tab === "history" ? historyTab(p) : tab === "risk" ? riskTab(p) : accessTab(p);
    return ui().card({ cls: "" }, `${personHead(p)}${personActions(p)}<div style="margin-top:18px">${ui().tabs("people.tab", [["access", "Effective access"], ["attrs", "Attributes"], ["history", "History"], ["risk", `Risk${(p.risk || []).length ? " (" + p.risk.length + ")" : ""}`]], tab)}${body}</div>`);
  }

  /* ---------- Group and computer detail ---------- */
  function groupDetail(g) {
    const ro = !FD.can("change");
    return ui().card({ title: esc(g.id), sub: `${esc(g.scope)} · ${g.domain}.harborview.example`, icon: "users", right: tierPill(g.tier) }, `${g.warn ? ui().banner(esc(g.note), "warn") + '<div class="mt"></div>' : `<p class="mute" style="margin-bottom:12px">${esc(g.note)}</p>`}
      ${ui().kv([["Owner", esc(g.owner)], ["Members", g.members.toLocaleString("en-US") + (g.members === 0 ? " permanent" : "")], ["Allowing intent", g.intent ? ui().intentLink(g.intent) : `<span class="dim">None. This group is not covered by an intent.</span>`], ["Last change", esc(g.changed)]])}
      <div style="margin-top:14px;display:flex;gap:8px;flex-wrap:wrap">${ui().btn("Review members", "toast", { arg: `Member review for ${g.id} opens as an access review campaign. Owner ${g.owner} decides.`, sm: true, icon: "users" })}${ui().btn("Change owner", "toast", { arg: `Owner change for ${g.id} starts as a draft flight.`, sm: true, disabled: ro, title: ro ? roTitle : "" })}</div>`);
  }
  function computerDetail(c) {
    const ro = !FD.can("change");
    const canLaps = c.tier === 2 || !isHD();
    return ui().card({ title: esc(c.id), sub: `${esc(c.kind)} · ${esc(c.os)}`, icon: "server", right: tierPill(c.tier) }, `${c.note ? ui().banner(esc(c.note), c.crit ? "crit" : "warn") + '<div class="mt"></div>' : ""}
      ${ui().kv([["OU", `<span class="mono">${esc(c.ou)}</span>`], ["LAPS", esc(c.laps) + (c.warn ? " " + ui().pill("Not covered", "warn") : "")], ["BitLocker key", esc(c.bitlocker)], ["Primary user", esc(c.user)], ["Last seen", esc(c.seen)]])}
      <div style="margin-top:14px;display:flex;gap:8px;flex-wrap:wrap">${ui().btn("Retrieve LAPS password", "toast", { arg: `Needs a ticket number and step-up sign-in (INT-011). Shown for 10 minutes, then rotated by a flight.`, sm: true, icon: "key", disabled: ro || !canLaps || /No LAPS|n\/a/.test(c.laps), title: ro ? roTitle : "" })}${ui().btn("Retrieve BitLocker key", "toast", { arg: `Needs a ticket number and step-up sign-in (INT-011). Every retrieval alerts Security.`, sm: true, icon: "lock", disabled: ro || /not|n\/a/i.test(c.bitlocker), title: ro ? roTitle : "" })}</div>`);
  }

  /* ---------- View ---------- */
  FD.view("people", {
    render(state) {
      const kind = FD.uiState.get("people.kind", "people");
      const hd = isHD();
      const q = FD.uiState.get("people.q", "");
      let list = "", detail = "";
      if (kind === "people") {
        const ppl = visiblePeople();
        const sel = ppl.find((p) => p.id === state.arg) || ppl[0];
        list = ppl.map((p) => `<div class="li click ${sel && p.id === sel.id ? "sel" : ""}" data-go="people/${esc(p.id)}" data-search="${esc((p.name + " " + p.id + " " + p.title + " " + p.dept).toLowerCase())}" style="padding-left:6px;padding-right:6px">${ui().av(p.name, 34)}<div class="t"><b>${esc(p.name)}</b><small>${esc(p.title)}</small></div><div style="display:flex;flex-direction:column;gap:4px;align-items:flex-end">${tierPill(p.tier)}${statusPill(p.status)}</div></div>`).join("");
        detail = sel ? personDetail(sel) : ui().empty("Nobody to show.");
      } else if (kind === "groups") {
        const gs = visibleGroups(); const id = FD.uiState.get("people.group", gs[0] && gs[0].id); const sel = gs.find((g) => g.id === id) || gs[0];
        list = gs.map((g) => `<div class="li click ${sel && g.id === sel.id ? "sel" : ""}" data-act="people.pick" data-arg="group|${esc(g.id)}" data-search="${esc((g.id + " " + g.owner).toLowerCase())}" style="padding-left:6px;padding-right:6px"><div class="ic">${FD.icon("users")}</div><div class="t"><b class="mono">${esc(g.id)}</b><small>Owner ${esc(g.owner)} · ${g.members.toLocaleString("en-US")} members</small></div>${tierPill(g.tier)}</div>`).join("");
        detail = sel ? groupDetail(sel) : ui().empty("No groups in your scope.");
      } else {
        const cs = visibleComputers(); const id = FD.uiState.get("people.computer", cs[0] && cs[0].id); const sel = cs.find((c) => c.id === id) || cs[0];
        list = cs.map((c) => `<div class="li click ${sel && c.id === sel.id ? "sel" : ""}" data-act="people.pick" data-arg="computer|${esc(c.id)}" data-search="${esc((c.id + " " + c.user + " " + c.kind).toLowerCase())}" style="padding-left:6px;padding-right:6px"><div class="ic">${FD.icon("server")}</div><div class="t"><b class="mono">${esc(c.id)}</b><small>${esc(c.kind)} · ${esc(c.laps)}</small></div>${tierPill(c.tier)}</div>`).join("");
        detail = sel ? computerDetail(sel) : ui().empty("No computers in your scope.");
      }
      return `${ui().page({ crumb: "Directory", title: "People and objects", sub: "One record per person across Active Directory, Okta and Entra ID, with everything they can reach.", actions: ui().seg("people.kind", [["people", "People"], ["groups", "Groups"], ["computers", "Computers"]], kind, "Show") })}
        ${hd ? `<div style="margin-bottom:var(--gap)">${ui().banner(`<b>Tier 0 and Tier 1 are outside help desk scope.</b> ${ui().intentLink("INT-014")} lets help desk work on people who are not privileged. Privileged accounts are hidden here; a privileged reset goes to the person's manager and Security.`, "info", "lock")}</div>` : ""}
        <div class="grid g-side" style="align-items:start">
          <section class="card"><div class="input" style="margin-bottom:12px">${FD.icon("search")}<input id="people-q" type="search" placeholder="Search ${kind === "people" ? "people" : kind}" value="${esc(q)}" aria-label="Search"></div>
            <div class="list" role="region" tabindex="0" aria-label="Results, scrolls" style="max-height:620px;overflow:auto">${list}</div><div id="people-none" class="dim" style="display:none;padding:14px 4px;font-size:13px">Nothing matches. Try a name, a user ID or a department.</div>
            <p class="dim" style="font-size:12px;margin-top:12px">${kind === "people" ? visiblePeople().length : kind === "groups" ? visibleGroups().length : visibleComputers().length} shown. Sample data for harborview.example.</p></section>
          <div style="min-width:0">${detail}</div></div>`;
    },
    mount(el) {
      const q = el.querySelector("#people-q"); if (!q) return;
      const apply = () => {
        const v = q.value.trim().toLowerCase(); FD.state.ui["people.q"] = q.value; let n = 0;
        el.querySelectorAll("[data-search]").forEach((li) => { const m = !v || li.dataset.search.includes(v); li.style.display = m ? "" : "none"; if (m) n++; });
        const e = el.querySelector("#people-none"); if (e) e.style.display = n ? "none" : "";
      };
      q.addEventListener("input", apply); apply();
    }
  });

  /* ---------- Actions ---------- */
  FD.action("people.pick", (arg) => { const [k, v] = arg.split("|"); FD.state.ui["people." + k] = v; FD.render(); });
  FD.action("people.reset", (id) => {
    const p = FD.person(id);
    if (p.tier === 2) { FD.toast(`Reset sent to ${p.name}'s verified phone. INT-014 allows it for Tier 2; the change is recorded.`); return; }
    const f = newFlight({ title: `Reset password for ${p.name}`, scope: `1 account · Tier ${p.tier}`, intent: "INT-014", summary: `A privileged reset needs the manager and then Security within 24 hours (INT-014). The new password goes to a verified channel only.`, undo: "Waits for two approvals" });
    FD.toast(`Draft ${f} created. It waits for the manager and Security.`); FD.go("flights/" + f);
  });
  FD.action("people.revoke", (id) => { const p = FD.person(id); FD.toast(`All sessions for ${p.name} are being revoked in AD, Okta and Entra. They sign in again with MFA.`); });
  FD.action("people.disable", (id) => {
    const p = FD.person(id);
    const f = newFlight({ title: `Disable ${p.name}`, scope: `1 person · ${(p.accounts || []).join(", ")}`, intent: null, summary: `Disables the account in each linked directory and revokes sessions. Undo is available for 15 minutes after promotion.`, undo: "Undo for 15 minutes after it runs" });
    FD.toast(`Draft ${f} created. Once it runs you can undo for 15 minutes.`); FD.go("flights/" + f);
  });
  FD.action("people.removeLegacy", (id) => {
    const p = FD.person(id);
    const f = newFlight({ title: `Remove ${p.name} from IT-Ops-Legacy`, scope: "1 membership · hq.harborview.example", intent: null, summary: "IT-Ops-Legacy has not been used for 311 days and nests into Server-Local-Admins (local admin on 12 servers). Marketing access is not touched.", undo: "Membership can be restored from the flight" });
    FD.toast(`Draft ${f} created. It needs approval before it moves to canary.`); FD.go("flights/" + f);
  });
})();
