/* Faithful Directory — Posture. View id: posture */
(function () {
  const FD = window.FD;
  const esc = (s) => FD.esc(s);
  const ui = () => FD.ui;

  const AREAS = [
    ["Privileged access", 78, ""], ["Kerberos", 71, ""], ["Delegation", 54, "crit"], ["AD CS", 66, "warn"],
    ["Account hygiene", 89, "ok"], ["Group Policy", 93, "ok"], ["DC hardening", 96, "ok"]
  ];

  /* Per-finding detail: affected objects, proposed change (diff lines), rollout notes. */
  const DETAIL = {
    "F-101": { objects: ["APP-07$", "RPT-03$", "FS-PLANT-02$"],
      diff: [["ctx", "# 3 computer objects, one change each"], ["del", "- userAccountControl: 0x81000  (TRUSTED_FOR_DELEGATION)"], ["add", "+ userAccountControl: 0x1000"], ["add", "+ msDS-AllowedToDelegateTo: cifs/fs01.hq.harborview.example  (APP-07$ only)"]],
      rollout: ["Read the last 30 days of Kerberos events and list every service that relied on delegation. No writes.", "Canary: change RPT-03$ first and watch for 15 minutes.", "Rest: APP-07$ and FS-PLANT-02$, one at a time."],
      gate: "authentication failures up more than 2.0% or more than 50 service errors",
      prior: true },
    "F-102": { objects: ["OU=Admins,DC=hq", "HD-Operators"],
      diff: [["del", "- ACE: HD-Operators  ExtendedRight  Reset Password  on OU=Admins,DC=hq,DC=harborview,DC=example"], ["ctx", "  ACE: HD-Operators  ExtendedRight  Reset Password  on OU=Users (unchanged)"]],
      rollout: ["Dry run: list the 3 Domain Admin accounts the grant reaches and the resets help desk made there in 90 days.", "Canary: apply on one sub-OU and run a test reset on a Tier 2 account.", "Rest: apply to the OU root."],
      gate: "denied resets that should be allowed above 0" },
    "F-103": { objects: ["krbtgt (hq)"],
      diff: [["ctx", "# Two-phase rotation, 10 hours apart (maximum ticket lifetime)"], ["del", "- krbtgt  pwdLastSet: 412 days ago"], ["add", "+ krbtgt  pwdLastSet: now  (phase 1)"], ["add", "+ krbtgt  pwdLastSet: +10 h  (phase 2)"]],
      rollout: ["Dry run: check replication to all 6 domain controllers and list services that cache tickets.", "Canary: phase 1, then wait for replication under 60 seconds and watch sign-ins.", "Rest: phase 2 after the ticket lifetime has passed."],
      gate: "replication lag above 60 s or authentication failures up more than 2.0%" },
    "F-104": { objects: ["Template: HV-WebServer-v2"],
      diff: [["del", "- msPKI-Certificate-Name-Flag: ENROLLEE_SUPPLIES_SUBJECT"], ["add", "+ msPKI-Certificate-Name-Flag: SUBJECT_ALT_REQUIRE_DNS"], ["add", "+ msPKI-Enrollment-Flag: PEND_ALL_REQUESTS"]],
      rollout: ["Dry run: list certificates issued from this template in 12 months and who asked for them.", "Canary: set the new flags on a copy of the template and test one enrollment.", "Rest: switch the live template."],
      gate: "enrollment failures above 0 for known requesters" },
    "F-105": { objects: ["svc-print-plantb"],
      diff: [["del", "- SeInteractiveLogonRight: svc-print-plantb"], ["add", "+ SeDenyInteractiveLogonRight: svc-print-plantb"]],
      rollout: ["Dry run: confirm the spooler runs as a service and nobody uses the account by hand.", "Canary: apply to the object and watch the print queue for 15 minutes.", "Rest: nothing more, this is one object."],
      gate: "print jobs failing above 0" },
    "F-106": { objects: ["svc-etl", "svc-report", "svc-bi", "svc-crm", "svc-hr", "svc-mail-relay", "svc-backup"],
      diff: [["del", "- svc-etl  type: user  SPN: MSSQLSvc/etl01.hq.harborview.example"], ["add", "+ gmsa-etl$  type: gMSA  SPN: MSSQLSvc/etl01.hq.harborview.example"], ["ctx", "  (repeated for each account, one at a time)"]],
      rollout: ["Dry run: map each account to the hosts and services that use it.", "Canary: convert the least critical account first and watch for 30 minutes.", "Rest: one account at a time; the old account is disabled, not deleted, for 14 days."],
      gate: "service restarts failing or authentication failures up more than 2.0%" },
    "F-107": { objects: ["212 workstations, mostly Sales and Plant-A"],
      diff: [["add", "+ GPO: HV-LAPS-Workstations  PasswordAgeDays=30  AdminAccountName=hvladmin"], ["ctx", "  linked to OU=Workstations (212 objects without a LAPS password today)"]],
      rollout: ["Dry run: list machines missing the LAPS client or reachable only over VPN.", "Canary: link the GPO to one OU of about 20 machines.", "Rest: remaining OUs in three batches."],
      gate: "local admin sign-in failures above 0" }
  };
  const SCRIPTS = { "F-101": "Set-ADComputer -WhatIf", "F-102": "Remove-ADPermission -WhatIf" };

  function ring(score) {
    const r = 54, c = 2 * Math.PI * r, d = (c * score) / 100;
    return `<svg viewBox="0 0 140 140" role="img" aria-label="Posture score ${score} of 100" style="width:150px;height:150px;flex:none"><circle cx="70" cy="70" r="${r}" fill="none" style="stroke:var(--surface2);stroke-width:12"/>
      <circle cx="70" cy="70" r="${r}" fill="none" stroke-linecap="round" transform="rotate(-90 70 70)" stroke-dasharray="${d.toFixed(1)} ${c.toFixed(1)}" style="stroke:var(--acc);stroke-width:12"/>
      <text x="70" y="72" text-anchor="middle" style="fill:var(--text);font-size:38px;font-weight:700;font-family:var(--font)">${score}</text>
      <text x="70" y="94" text-anchor="middle" style="fill:var(--mute);font-size:11px;font-family:var(--font)">out of 100</text></svg>`;
  }

  const accepted = () => (FD.state.ui["posture.accepted"] = FD.state.ui["posture.accepted"] || {});

  function findingList(cur) {
    return FD.data.findings.map((f) => `<div class="li ${f.id === cur ? "sel" : ""}" style="padding-left:6px;padding-right:6px;align-items:flex-start"><div class="sev ${f.sev}"></div>
      <div class="t"><b><a href="#/posture/${f.id}">${esc(f.title)}</a></b>
        <small>${esc(f.area)} · ${f.count} ${f.count === 1 ? "object" : "objects"}${f.intent ? " · " + ui().intentLink(f.intent) : ""}</small>
        <div class="chips" style="margin-top:6px">${ui().pill(esc(f.attack), "info plain")}${f.refs.map((r) => `<span class="pill plain mono">${esc(r)}</span>`).join("")}${accepted()[f.id] ? ui().pill("Risk accepted", "ok") : ""}</div></div>
      <div style="display:flex;flex-direction:column;gap:4px;align-items:flex-end"><span class="mono dim" style="font-size:11.5px">${f.id}</span>${ui().sevPill(f.sev)}</div></div>`).join("");
  }

  function detail(f) {
    const d = DETAIL[f.id] || { objects: [], diff: [], rollout: [], gate: "authentication failures up more than 2.0%" };
    const ro = !FD.can("change"); const t = ro ? "Your role is read-only" : "";
    const it = f.intent ? FD.intent(f.intent) : null; const drift = it && it.drift;
    const acc = accepted()[f.id];
    const steps = d.rollout.map((s, i) => `<div class="tr ${i === 0 ? "now" : "pend"}"><b>${["Dry run", "Canary", "Rest"][i]}</b><small>${esc(((x) => x.charAt(0).toUpperCase() + x.slice(1))(s.replace(/^(Dry run|Canary|Rest): /, '')))}</small></div>`).join("");
    return ui().card({ title: esc(f.title), sub: `${f.id} · ${esc(f.area)}`, icon: "shield", right: ui().sevPill(f.sev) }, `
      ${d.prior ? `<div style="margin-bottom:14px">${ui().banner(`<b>An earlier attempt was rolled back.</b> ${ui().flightLink("FLT-1831")} removed delegation from APP-07 on Nov 19. Auth failures for the payroll service rose 4.8% against a 2.0% limit and the change was restored automatically. This plan starts with a dry run so the payroll dependency is known first.`, "warn")}</div>` : ""}
      ${acc ? `<div style="margin-bottom:14px">${ui().banner(`<b>Risk accepted until ${acc}.</b> The finding stays open and counts in the score. It returns to the list when the date passes.`, "info")}</div>` : ""}
      <h4 class="dim" style="font-size:11px;text-transform:uppercase;letter-spacing:.9px;margin-bottom:6px">Impact</h4>
      <p style="margin-bottom:14px">${esc(f.impact)}</p>
      <div class="chips" style="margin-bottom:16px"><span class="dim" style="font-size:12px">Mapped to</span>${ui().pill(esc(f.attack), "info plain")}${f.refs.map((r) => `<span class="pill plain mono">${esc(r)}</span>`).join("")}${f.intent ? ui().intentLink(f.intent) : ""}</div>
      <h4 class="dim" style="font-size:11px;text-transform:uppercase;letter-spacing:.9px;margin-bottom:6px">Affected objects (${f.count})</h4>
      <div class="chips" style="margin-bottom:16px">${d.objects.map((o) => `<span class="pill plain mono">${esc(o)}</span>`).join("")}</div>
      <h4 class="dim" style="font-size:11px;text-transform:uppercase;letter-spacing:.9px;margin-bottom:6px">Proposed change</h4>
      <div class="diff" style="margin-bottom:16px">${d.diff.map(([k, l]) => `<div class="${k}" style="overflow-wrap:anywhere">${esc(l)}</div>`).join("")}</div>
      <h4 class="dim" style="font-size:11px;text-transform:uppercase;letter-spacing:.9px;margin-bottom:10px">Safe rollout</h4>
      <div class="trace" style="margin-bottom:10px">${steps}</div>
      <p class="mute" style="font-size:12.5px;margin-bottom:16px">Automatic rollback if ${esc(d.gate)}. The previous value is saved and read back after a rollback.</p>
      ${drift ? `<div style="margin-bottom:14px">${ui().banner(`${ui().intentLink(f.intent)} has drift for this finding. Staging the fix uses the fix the intent proposes: <b>${esc(it.drift.fix)}</b>.`, "info")}</div>` : ""}
      <div style="display:flex;gap:8px;flex-wrap:wrap">${ui().btn("Stage fix as flight", "posture.stage", { arg: f.id, kind: "p", icon: "flight", disabled: ro, title: t })}
        ${ui().btn("Export script", "posture.export", { arg: f.id, icon: "arrow", disabled: ro, title: t })}
        ${ui().btn("Accept risk with expiry", "posture.accept", { arg: f.id, icon: "clock", disabled: ro, title: t })}</div>
      ${ro ? `<p class="dim" style="font-size:12px;margin-top:10px">${esc(FD.role().label)} is a read-only role. Change buttons stay off.</p>` : ""}`);
  }

  FD.view("posture", {
    render(state) {
      const fs = FD.data.findings;
      const f = fs.find((x) => x.id === state.arg) || fs.find((x) => x.id === "F-101") || fs[0];
      const crit = fs.filter((x) => x.sev === "crit").length, high = fs.filter((x) => x.sev === "warn").length;
      return `${ui().page({ crumb: "Govern", title: "Posture", sub: "Where the directory is exposed, what it would take to fix it, and how to change it without surprises.", actions: FD.can("change") ? "" : ui().pill("Read-only view", "info") })}
        <div class="grid g-side" style="align-items:stretch">
          <section class="card hero" style="display:flex;gap:18px;align-items:center;flex-wrap:wrap"><div style="display:flex;flex-direction:column;align-items:center;gap:6px">${ring(FD.data.metrics.health)}<span class="pill ok">Up ${FD.data.metrics.healthDelta} in 30 days</span></div>
            <div style="flex:1;min-width:180px"><h3 style="font-size:15px;margin-bottom:6px">Posture score</h3><p class="mute" style="font-size:13px">${fs.length} open findings: ${crit} critical, ${high} high. The score weighs how exposed each area is, not how many findings it has.</p></div></section>
          ${ui().card({ title: "Score by area", sub: "Lower is further from target", icon: "chart" }, `<div style="display:grid;gap:12px">${AREAS.map(([n, v, k]) => `<div><div style="display:flex;justify-content:space-between;gap:8px;font-size:13px;margin-bottom:5px"><span>${n}${k === "crit" ? " " + ui().pill("Critical", "crit") : k === "warn" ? " " + ui().pill("Attention", "warn") : ""}</span><b class="mono ${k === "crit" ? "crit" : k === "warn" ? "warn" : ""}">${v}</b></div>${ui().bar(v, k)}</div>`).join("")}</div>`)}
        </div>
        <div class="mt">${ui().banner(`<b>Fixing the top three raises the score from 87 to 94, about two hours of work.</b> The top three are F-101, F-102 and F-103. Each one goes through a flight with a dry run and a canary first.`, "ok", "sparkle")}</div>
        <div class="grid g-side mt" style="align-items:start">
          ${ui().card({ title: "Findings", sub: "Ordered by severity", icon: "alert" }, `<div class="list">${findingList(f.id)}</div>`)}
          <div style="min-width:0">${detail(f)}</div>
        </div>
        <p class="dim" style="font-size:12px;margin-top:var(--gap)">Control references are identifiers only. They point to where a check comes from and are not a compliance claim.</p>`;
    }
  });

  /* ---------- Actions ---------- */
  FD.action("posture.stage", (id) => {
    const f = FD.data.findings.find((x) => x.id === id); if (!f) return;
    const it = f.intent ? FD.intent(f.intent) : null;
    if (it && it.drift) {
      const existing = FD.state.driftFixed[f.intent];
      const fid = existing && FD.flight(existing) ? existing : FD.stageDriftFix(f.intent);
      FD.go("flights/" + fid); return;
    }
    const d = DETAIL[id] || { objects: [] };
    let n = 1901; while (FD.state.flights.some((x) => x.id === "FLT-" + n)) n++;
    const fid = "FLT-" + n; const trace = FD.nextId();
    FD.state.flights.unshift({ id: fid, fresh: true, kind: "posture", title: `Fix: ${f.title}`, scope: d.objects.slice(0, 3).join(" · "), stage: "canary", intent: f.intent || null, trace, started: "Just now", by: FD.role().who,
      summary: "Dry run found no blocking dependency. The change is on the canary object first, with automatic rollback armed.",
      gates: [{ l: "Auth failure change", v: "+0.0%", lim: "+2.0%", p: 3, s: "ok" }, { l: "Service errors", v: "0", lim: "50", p: 3, s: "ok" }, { l: "Replication", v: "9 s", lim: "60 s", p: 15, s: "ok" }] });
    FD.addTrace(trace, { kind: "request", text: `${FD.role().who} staged a fix for ${id}`, sub: f.title });
    FD.addTrace(trace, { kind: "flight", text: `Flight ${fid} in canary`, sub: "Watch window 15 min · automatic rollback armed", state: "now" });
    FD.toast(`Staged as ${fid}. It starts on a canary and rolls back on its own if a gate fails.`);
    FD.go("flights/" + fid);
  });
  FD.action("posture.export", (id) => FD.toast(`Script for ${id} exported as a dry run (${SCRIPTS[id] || "-WhatIf"}). Running it by hand skips the canary and the rollback.`));
  FD.action("posture.accept", (id) => {
    accepted()[id] = "Feb 20, 2027"; FD.toast(`Risk accepted for ${id} until Feb 20, 2027. Your name, the reason and the date go to the ledger.`); FD.render();
  });
})();
