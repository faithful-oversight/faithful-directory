/* Faithful Directory — Briefing (leadership): plain-language summary, measures, risks, decisions. */
(function () {
  const FD = window.FD; const ui = FD.ui; const esc = FD.esc;
  const num = (n) => Number(n).toLocaleString("en-US");

  const trend = [["Jun", 62], ["Jul", 58], ["Aug", 51], ["Sep", 47], ["Oct", 41], ["Nov", 36]];
  function chart() {
    const W = 480, H = 220, L = 36, R = 14, T = 16, B = 30; const max = 80, min = 0;
    const x = (i) => L + i * (W - L - R) / (trend.length - 1);
    const y = (v) => T + (max - v) * (H - T - B) / (max - min);
    const pts = trend.map((p, i) => `${x(i).toFixed(1)},${y(p[1]).toFixed(1)}`);
    const area = `M${x(0)},${y(0)} L${pts.join(" L")} L${x(trend.length - 1)},${y(0)} Z`;
    const grid = [0, 20, 40, 60, 80].map((v) => `<line x1="${L}" x2="${W - R}" y1="${y(v)}" y2="${y(v)}" style="stroke:var(--line)"/><text x="${L - 8}" y="${y(v) + 4}" text-anchor="end" style="fill:var(--dim);font-size:12px">${v}</text>`).join("");
    const labels = trend.map((p, i) => `<text x="${x(i)}" y="${H - 8}" text-anchor="middle" style="fill:var(--dim);font-size:12px">${p[0]}</text>`).join("");
    const dots = trend.map((p, i) => `<circle cx="${x(i)}" cy="${y(p[1])}" r="3.5" style="fill:var(--surface);stroke:var(--acc);stroke-width:2"/>`).join("");
    const first = trend[0], last = trend[trend.length - 1];
    return `<div class="tw" role="region" tabindex="0" aria-label="Risk score chart, scrolls sideways when narrow"><svg viewBox="0 0 ${W} ${H}" role="img" aria-labelledby="br-t br-d" style="width:100%;min-width:${W}px;height:auto;display:block"><title id="br-t">Identity risk score, June to November</title><desc id="br-d">The score fell from ${first[1]} in June to ${last[1]} in November. Lower is better.</desc>
      <defs><linearGradient id="br-g" x1="0" y1="0" x2="0" y2="1"><stop offset="0" style="stop-color:var(--acc);stop-opacity:.35"/><stop offset="1" style="stop-color:var(--acc);stop-opacity:0"/></linearGradient></defs>
      ${grid}<path d="${area}" fill="url(#br-g)"/><polyline points="${pts.join(" ")}" fill="none" style="stroke:var(--acc);stroke-width:2.5;stroke-linejoin:round;stroke-linecap:round"/>${dots}${labels}
      <text x="${x(5) - 6}" y="${y(36) - 12}" text-anchor="end" style="fill:var(--text);font-size:12px;font-weight:600">${last[1]} now</text></svg></div>`;
  }

  const risks = [
    { t: "An intruder who reaches 3 servers could act as any user, including administrators.", why: "Servers are set to keep a reusable sign-in ticket for everyone who uses them (F-101).", owner: "Sam Whitaker", due: "Dec 12", sev: "crit" },
    { t: "Help desk accounts can still reset 3 top-level administrator passwords.", why: "The directory is more permissive than written policy INT-014. A fix is ready to run as a monitored change.", owner: "Sam Whitaker", due: "Dec 3", sev: "warn" },
    { t: "A flawed certificate template could let a requester obtain a certificate as an administrator.", why: "Part of the AD CS cleanup that needs budget approval below (F-104).", owner: "Mara Chen", due: "Jan 15", sev: "warn" }
  ];
  const canDecide = () => FD.state.role === "leader" || FD.state.role === "admin";

  function paragraph() {
    const m = FD.data.metrics;
    return `Identity health is <b>${m.health} out of 100</b>, up ${m.healthDelta} points this quarter. Harborview manages ${num(m.identities)} identities across three domains, Okta and Entra ID. Nobody holds administrator rights all the time: ${m.tier0} privileged accounts borrow them for up to four hours, with two approvals. ${m.driftOpen} places remain where the live directory is more permissive than written policy, and each has a fix ready to run as a monitored change. New access now takes about 4 minutes, down from 2.3 days. ${m.pendingDecisions} items below need a leadership decision.`;
  }

  FD.view("briefing", {
    render(state) {
      const ui_ = FD.state.ui; const done = ui_["br.done"] || {};
      const accepted = [
        { id: "ar1", t: "Plant-B machine controllers keep an old sign-in protocol (NTLM) until the line upgrade.", who: "Plant-B · accepted by Evan Park", exp: "Jan 14" },
        { id: "ar2", t: "7 service accounts stay exposed to offline password guessing until each moves to a managed account.", who: "Accepted by Evan Park", exp: "Jan 31" }
      ];
      const dis = canDecide() ? {} : { disabled: true, title: "Only leadership and the directory admin record these decisions" };
      const decisions = accepted.map((a) => `<div class="li"><div class="t"><b>Accepted risk expires ${a.exp}: ${a.t}</b><small>${a.who}. Renew it with a new date, or fix it.</small></div>${done[a.id] ? ui.pill(done[a.id], "ok") : `<div style="display:flex;gap:6px;flex-wrap:wrap">${ui.btn("Renew 90 days", "briefing.decide", Object.assign({ arg: a.id + "|Renewed to Apr 14", sm: true }, dis))}${ui.btn("Fix instead", "briefing.decide", Object.assign({ arg: a.id + "|Fix scheduled", sm: true, kind: "p" }, dis))}</div>`}</div>`).join("") +
        `<div class="li"><div class="t"><b>Approve budget for AD CS cleanup</b><small>About 3 weeks of engineer time and a one-time outside review. No new licences. Closes finding F-104 and 2 related ones.</small></div>${done.cs ? ui.pill(done.cs, "ok") : `<div style="display:flex;gap:6px;flex-wrap:wrap">${ui.btn("Ask for detail", "briefing.decide", Object.assign({ arg: "cs|More detail requested", sm: true }, dis))}${ui.btn("Approve", "briefing.decide", Object.assign({ arg: "cs|Approved", sm: true, kind: "p" }, dis))}</div>`}</div>`;
      return ui.page({ crumb: "Assure", title: "Where identity risk stands.", sub: "In business terms. Individual approvals are not shown to this role.", actions: ui.btn("Export", "briefing.export", { icon: "arrow" }) }) +
        ui.card({ cls: "hero", title: "This quarter", icon: "chart", right: `<span class="mute" style="font-size:12px">Written from live measures; no AI</span>` }, `<p style="font-size:15.5px;line-height:1.65;max-width:820px">${paragraph()}</p>`) +
        `<div class="grid g4 mt">${ui.stat({ icon: "clock", label: "Time to provision", value: "4 min", sub: "was 2.3 days" })}${ui.stat({ icon: "headset", label: "Requests solved without the help desk", value: "61%", sub: "of requests, last 90 days" })}${ui.stat({ icon: "users", label: "Leaver access removed within an hour", value: "58 of 58", sub: "last 90 days" })}${ui.stat({ icon: "zap", label: "Engineer hours saved per month", value: "312", sub: "estimated from workflow runs" })}</div>` +
        `<div class="grid g-main mt">${ui.card({ title: "Identity risk score", sub: "Open risk, weighted by severity. Lower is better.", icon: "pulse" }, chart() + `<p class="mute" style="font-size:12.5px;margin-top:8px">The score fell from 62 in June to 36 in November, a drop of 26 points. The steepest fall was in August (7 points), when the standing administrator groups were emptied.</p>`)}
        ${ui.card({ title: "Top 3 risks", sub: "Largest open exposures, in plain terms", icon: "alert" }, `<div class="list">${risks.map((r) => `<div class="li" style="align-items:flex-start"><span class="sev ${r.sev}"></span><div class="t"><b style="white-space:normal">${r.t}</b><small>${r.why}</small><small style="margin-top:4px">Owner ${r.owner} · due ${r.due}</small></div></div>`).join("")}</div>`)}</div>` +
        ui.card({ cls: "mt", title: "Decisions needed from leadership", sub: `${3 - Object.keys(done).length} open`, icon: "checksq" }, `<div class="list">${decisions}</div>`);
    }
  });

  FD.action("briefing.decide", (arg) => {
    const [id, label] = arg.split("|"); const d = FD.state.ui["br.done"] || {}; d[id] = label; FD.state.ui["br.done"] = d;
    FD.toast(`${label}. The decision is recorded with your name and the date, and the owner is told.`); FD.render();
  });
  FD.action("briefing.export", () => FD.toast("Briefing exported as a 2-page PDF with the same figures you see here."));
})();
