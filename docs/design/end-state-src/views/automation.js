/* Faithful Directory — Automation (lifecycle workflows). View id: automation */
(function () {
  const FD = window.FD;
  const esc = (s) => FD.esc(s);
  const ui = () => FD.ui;

  const WF = [
    { id: "joiner", name: "Joiner", trigger: "Workday hire record", runs: 214, ok: 99.5, ver: 12, hash: "a3f9c21", status: "ok", intent: "INT-030",
      steps: ["HR hire event arrives from Workday", "Check the birthright rule in INT-030", "Create the AD account in the person's domain", "Add birthright groups (mail, VPN, shift group)", "Sync to Okta and Entra ID", "Ask the manager to confirm the start date", "Order the day-1 kit"],
      runsList: [["Today 09:18", "Andre Okafor (Finance)", "ok", "FD-24040"], ["Nov 20", "Lena Hoffman (Manufacturing)", "ok", "FD-24062"], ["Nov 19", "Marco Silva (Sales)", "warn", "FD-24055"]] },
    { id: "mover", name: "Mover: re-evaluate access", trigger: "HR department or manager change", runs: 87, ok: 98.9, ver: 9, hash: "7be04d8", status: "ok", intent: "INT-021",
      steps: ["HR change event arrives", "Compare current access with the new department's eligibility", "List access that no longer fits", "Ask the old and new manager to confirm", "Remove access that was not confirmed within 14 days"],
      runsList: [["Nov 21", "Rhea Patel: Sales to Finance", "ok", "FD-24074"], ["Nov 18", "Chris Dole: Plant-A to Plant-B", "ok", "FD-24049"], ["Nov 15", "Sana Iqbal: manager change", "ok", "FD-24031"]] },
    { id: "leaver", name: "Leaver: same-hour revoke", trigger: "HR termination event", runs: 61, ok: 98.4, ver: 15, hash: "e1c77a0", status: "ok", intent: "INT-017",
      steps: ["HR closes the record", "Disable AD, Okta and Entra accounts", "Revoke sessions and tokens", "Remove group memberships", "Forward mail to the manager", "Read back each directory and seal the result"],
      runsList: [["Nov 21", "Gary Fenn", "ok", "FD-24077"], ["Nov 19", "Imani Cole", "warn", "FD-24056"], ["Nov 17", "Piotr Nowak", "ok", "FD-24038"]] },
    { id: "stale", name: "Stale account sweep", trigger: "Sundays 02:00", runs: 4, ok: 100, ver: 6, hash: "4d02bb9", status: "ok", intent: "INT-008",
      steps: ["List accounts with no sign-in for 90 days", "Skip break-glass and accounts on leave", "Disable after owner notice", "Report what was disabled"],
      runsList: [["Nov 16", "18 accounts disabled", "ok", "FD-24026"], ["Nov 09", "11 accounts disabled", "ok", "FD-23988"], ["Nov 02", "14 accounts disabled", "ok", "FD-23941"]] },
    { id: "jit", name: "JIT elevation", trigger: "Request from an eligible admin", runs: 38, ok: 97.4, ver: 7, hash: "c58e913", status: "ok", intent: "INT-002",
      steps: ["Eligible admin asks for Domain Admins", "Two Security approvers decide", "Add to the group for up to 4 hours", "Alert the SOC", "Remove at expiry and read back"],
      runsList: [["Today 09:12", "Owen Blake, 30 min", "ok", "FD-24097"], ["Nov 20", "Owen Blake, 2 h", "ok", "FD-24060"], ["Nov 18", "Dana Reyes, request expired", "warn", "FD-24048"]] },
    { id: "review", name: "Access review campaigns", trigger: "Quarterly and on demand", runs: 3, ok: 100, ver: 6, hash: "90ab6f3", status: "ok", intent: "INT-021",
      steps: ["Build the list of access by owner", "Send each owner their list", "Collect keep or remove decisions", "Remove what was not kept", "Seal the campaign as an evidence pack"],
      runsList: [["Nov 01", "Q4 Finance and Sales", "ok", "FD-23901"], ["Aug 01", "Q3 all packages", "ok", "FD-22810"], ["May 01", "Q2 all packages", "ok", "FD-21744"]] },
    { id: "krbtgt", name: "krbtgt two-phase rotation", trigger: "Every 180 days or on demand", runs: 0, ok: null, ver: 2, hash: "1fe3a57", status: "warn", intent: null, note: "Not scheduled yet. The krbtgt password is 412 days old (finding F-103).",
      steps: ["Check replication to every domain controller", "Rotate the password (phase 1)", "Wait for the ticket lifetime (10 hours)", "Rotate again (phase 2)", "Read back and record the result"],
      runsList: [] },
    { id: "gmsa", name: "gMSA conversion", trigger: "On demand, per service account", runs: 9, ok: 88.9, ver: 4, hash: "b27d0c4", status: "warn", intent: null, note: "One run failed: svc-etl is used by a job that needs a password.",
      steps: ["Map the account to hosts and services", "Create the gMSA with the same SPNs", "Switch the service on the canary host", "Disable the old account for 14 days"],
      runsList: [["Nov 20", "svc-report", "ok", "FD-24064"], ["Nov 19", "svc-etl", "crit", "FD-24053"], ["Nov 18", "svc-bi", "ok", "FD-24046"]] }
  ];

  const css = `<style>
  .auto-flow{display:flex;align-items:stretch;gap:0;overflow-x:auto;padding:4px 2px 10px}
  .auto-n{flex:1 1 0;min-width:122px;border:1px solid var(--line2);border-radius:12px;background:var(--surface2);padding:10px 11px;display:flex;flex-direction:column;gap:4px;font-size:12.5px;position:relative}
  .auto-n small{overflow-wrap:anywhere;color:var(--mute);font-size:12px;line-height:1.35}
  .auto-n b{font-size:13px;font-weight:600;line-height:1.3}
  .auto-n .auto-k{font-size:12px;letter-spacing:.9px;text-transform:uppercase;color:var(--dim)}
  .auto-n.wait .auto-k{color:var(--mute)}
  .auto-n.done{border-color:color-mix(in srgb,var(--ok) 40%,transparent)}
  .auto-n.wait{border-color:color-mix(in srgb,var(--warn) 55%,transparent);background:var(--warn-soft)}
  .auto-n.next{border-style:dashed;color:var(--mute)}
  .auto-c{flex:0 0 22px;align-self:center;height:2px;background:var(--line2);position:relative}
  .auto-c.done{background:var(--ok)}
  .auto-c::after{content:"";position:absolute;right:-1px;top:-4px;border:5px solid transparent;border-left:7px solid currentColor;color:var(--line2)}
  .auto-c.done::after{color:var(--ok)}
  @media (max-width:760px){
    .auto-flow{flex-direction:column;overflow:visible}
    .auto-n{flex:none;min-width:0}
    .auto-c{flex:0 0 18px;width:2px;height:18px;align-self:center}
    .auto-c::after{right:auto;left:-4px;top:auto;bottom:-3px;border:5px solid transparent;border-top:7px solid currentColor;border-left-color:transparent}
  }
  </style>`;

  const node = (k, title, sub, cls, link) => `<div class="auto-n ${cls || ""}"><span class="auto-k">${k}</span><b>${title}</b><small>${sub}</small>${cls === "wait" ? `<span>${ui().pill("Waiting", "warn")}</span>` : cls === "next" ? `<span>${ui().pill("Not started", "plain")}</span>` : `<span>${ui().pill("Done", "ok")}</span>`}</div>`;
  const conn = (done) => `<div class="auto-c ${done ? "done" : ""}"></div>`;

  function pipeline() {
    const n = [
      node("Trigger", "HR event", "Workday: new hire, Manufacturing", "done"),
      node("Intent", ui().intentLink("INT-030"), "Mail, plant VPN, shift calendar", "done"),
      node("Step 1", "Create AD account", "plant.harborview.example", "done"),
      node("Step 2", "Birthright groups", "Mail, VPN-Plant, MFG-PlantB", "done"),
      node("Step 3", "Okta and Entra sync", "Verified by read-back", "done"),
      node("Step 4", "Manager welcome", "Waits for the manager to confirm the start date", "wait"),
      node("Step 5", "Day-1 kit", "Laptop and badge tickets", "next")
    ];
    const done = [true, true, true, true, true, false];
    return `<div class="auto-flow" role="group" aria-label="Joiner: Manufacturing pipeline">${n.map((x, i) => x + (i < n.length - 1 ? conn(done[i]) : "")).join("")}</div>`;
  }

  const paused = () => (FD.state.ui["automation.paused"] = FD.state.ui["automation.paused"] || {});
  const statusOf = (w) => (paused()[w.id] ? ui().pill("Paused", "warn") : w.status === "warn" ? ui().pill("Attention", "warn") : ui().pill("Running", "ok"));
  const okText = (w) => (w.ok == null ? `<span class="dim">no runs yet</span>` : `<span class="${w.ok < 90 ? "warn" : ""}">${w.ok.toFixed(1)}%</span>`);

  function detail(w) {
    const ro = !FD.can("change"); const t = ro ? "Your role is read-only" : "";
    const steps = w.steps.map((s, i) => `<div class="tr pend"><b>${i + 1}. ${esc(s)}</b></div>`).join("");
    const runs = w.runsList.length
      ? ui().table(["When", "Subject", "Result", "Trace"], w.runsList.map((r) => `<tr><td>${esc(r[0])}</td><td>${esc(r[1])}</td><td>${r[2] === "ok" ? ui().pill("Done", "ok") : r[2] === "warn" ? ui().pill("Retried", "warn") : ui().pill("Failed", "crit")}</td><td>${ui().trace(r[3])}</td></tr>`))
      : ui().empty("No runs in the last 30 days.");
    return ui().card({ title: esc(w.name), sub: `Version ${w.ver} · <span class="mono">${w.hash}</span> · ${esc(w.trigger)}`, icon: "zap", right: statusOf(w) }, `
      ${w.note ? `<div style="margin-bottom:14px">${ui().banner(esc(w.note), "warn")}</div>` : ""}
      <div class="grid g2" style="align-items:start">
        <div><h3 class="dim" style="font-size:12px;text-transform:uppercase;letter-spacing:.9px;margin-bottom:10px">Steps</h3><div class="trace">${steps}</div></div>
        <div><h3 class="dim" style="font-size:12px;text-transform:uppercase;letter-spacing:.9px;margin-bottom:10px">Allowed by</h3>
          <p style="margin-bottom:16px">${w.intent ? ui().intentLink(w.intent) + ` <span class="mute" style="font-size:12.5px">${esc((FD.intent(w.intent) || { sentence: "" }).sentence)}</span>` : `<span class="dim">No intent covers this workflow yet. Each run asks for approval.</span>`}</p>
          <h3 class="dim" style="font-size:12px;text-transform:uppercase;letter-spacing:.9px;margin-bottom:6px">Last runs</h3>${runs}</div></div>
      <div style="margin-top:16px;display:flex;gap:8px;flex-wrap:wrap">${ui().btn("Edit", "toast", { arg: "Opens the designer. Saving creates a new version through review.", icon: "gear", disabled: ro, title: t })}
        ${ui().btn("Test run", "toast", { arg: `Test run of “${w.name}” started on sample data. Nothing is written to the directory.`, icon: "play", disabled: ro, title: t })}
        ${ui().btn(paused()[w.id] ? "Resume" : "Pause", "automation.pause", { arg: w.id, icon: "pause", disabled: ro, title: t })}</div>`);
  }

  FD.view("automation", {
    render() {
      const cur = WF.find((w) => w.id === FD.uiState.get("automation.sel", "joiner")) || WF[0];
      const rows = WF.map((w) => `<tr class="click ${w.id === cur.id ? "sel" : ""}" data-act="automation.pick" data-arg="${w.id}"><td><b>${esc(w.name)}</b>${w.intent ? `<div class="dim" style="font-size:12px">${esc(w.intent)}</div>` : ""}</td><td class="mute">${esc(w.trigger)}</td><td class="mono">${w.runs}</td><td class="mono">${okText(w)}</td><td><span class="mono" style="font-size:12px">v${w.ver} · ${w.hash}</span></td><td>${statusOf(w)}</td></tr>`);
      return `${css}${ui().page({ crumb: "Govern", title: "Automation", sub: "Lifecycle workflows that run when HR or an admin says something has changed.", actions: ui().btn("New workflow", "toast", { arg: "Opens the designer with a blank workflow. Saving goes through review.", kind: "p", icon: "plus", disabled: !FD.can("change"), title: FD.can("change") ? "" : "Your role is read-only" }) })}
        ${ui().banner("Workflows survive restarts and wait for approvals. Each run records the definition version it used.", "info", "zap")}
        <div class="mt">${ui().card({ title: "Joiner: Manufacturing", sub: "One hire, from HR record to day 1", icon: "zap", right: `${ui().pill("Example run", "plain")}` }, pipeline())}</div>
        <div class="mt">${ui().card({ title: "Workflows", sub: "Select one to see its steps and recent runs", icon: "branch" }, ui().table(["Workflow", "Trigger", "Runs (30 days)", "Success", "Version", "Status"], rows))}</div>
        <div class="mt">${detail(cur)}</div>`;
    }
  });

  FD.action("automation.pick", (id) => { FD.state.ui["automation.sel"] = id; FD.render(); });
  FD.action("automation.pause", (id) => {
    const w = WF.find((x) => x.id === id); const p = paused(); p[id] = !p[id];
    FD.toast(p[id] ? `${w.name} is paused. Running instances finish; no new ones start.` : `${w.name} resumed.`); FD.render();
  });
})();
