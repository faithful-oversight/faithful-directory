/* Overview — directory admin, security and operator home */
(function () {
  const FD = window.FD, D = FD.data, ui = FD.ui, esc = FD.esc;

  function ring(val, size) {
    const r = 33, c = 2 * Math.PI * r, off = c * (1 - val / 100);
    return `<svg width="${size}" height="${size}" viewBox="0 0 80 80" role="img" aria-label="Directory health ${val} of 100">
      <circle cx="40" cy="40" r="${r}" fill="none" stroke="var(--surface2)" stroke-width="7"/>
      <circle cx="40" cy="40" r="${r}" fill="none" stroke="var(--acc)" stroke-width="7" stroke-linecap="round" stroke-dasharray="${c.toFixed(1)}" stroke-dashoffset="${off.toFixed(1)}" transform="rotate(-90 40 40)"/>
      <text x="40" y="46" text-anchor="middle" fill="var(--text)" font-size="21" font-weight="700" font-family="'FO Body',system-ui,sans-serif">${val}</text></svg>`;
  }
  FD.ringSvg = ring;
  let stopMotionWatch = null;

  function topology() {
    const lab = D.connectors.find((c) => c.name.startsWith("lab"));
    const node = (x, y, label, sub, state, go) => `<g class="ov-node" data-go="${go}" role="link" tabindex="0" style="cursor:pointer">
      <circle cx="${x}" cy="${y}" r="26" fill="var(--acc-soft)" opacity=".6"/>
      <circle cx="${x}" cy="${y}" r="17" fill="var(--surface)" stroke="${state === "warn" ? "var(--warn)" : "var(--ok)"}" stroke-width="2"/>
      <text x="${x}" y="${y + 4}" text-anchor="middle" font-size="12" font-weight="600" fill="var(--text)" font-family="'FO Body',system-ui,sans-serif">${label}</text>
      <text x="${x}" y="${y + 44}" text-anchor="middle" font-size="12" fill="${state === "warn" ? "var(--warn)" : "var(--mute)"}" font-family="'FO Body',system-ui,sans-serif">${sub}</text></g>`;
    return `<div class="tw" role="region" tabindex="0" aria-label="Forest topology, scrolls sideways when narrow"><svg viewBox="0 0 560 200" width="100%" style="display:block;min-width:560px" role="group" aria-label="Forest topology: three domains">
      <g stroke="var(--line2)" stroke-width="1.5" fill="none"><path d="M280 50 L120 140"/><path d="M280 50 L440 140"/></g>
      <path d="M120 140 L440 140" stroke="var(--acc)" stroke-opacity=".35" stroke-dasharray="4 5" fill="none"/>
      <circle class="ov-dot" r="3" fill="var(--acc)"><animateMotion dur="3s" repeatCount="indefinite" path="M280 50 L120 140"/></circle>
      <circle class="ov-dot" r="3" fill="var(--acc)"><animateMotion dur="3.6s" repeatCount="indefinite" path="M280 50 L440 140"/></circle>
      ${node(280, 50, "hq", "", "ok", "connectors")}
      <text x="280" y="16" text-anchor="middle" font-size="12" fill="var(--mute)" font-family="'FO Body',system-ui,sans-serif">hq · forest root · 6 DCs</text>
      ${node(120, 140, "plant", "plant · 5 DCs", "ok", "connectors")}
      ${node(440, 140, "lab", lab && lab.status === "warn" ? "lab · LAB-DC2 lagging 14 min" : "lab · 3 DCs", lab ? lab.status : "ok", "connectors")}
    </svg></div>`;
  }

  FD.view("overview", {
    render(s) {
      const me = FD.role().who.split(" ")[0];
      const live = s.flights.filter((f) => ["canary", "observe", "draft"].includes(f.stage));
      const drift = D.intents.filter((i) => i.drift);
      const pending = s.requests.filter((r) => r.status === "pending").length;
      const asks = [drift.length && `${drift.length} intent${drift.length > 1 ? "s" : ""} with drift`, live.length && `${live.length} flight${live.length > 1 ? "s" : ""} in motion`, pending && `${pending} decision${pending > 1 ? "s" : ""} waiting`].filter(Boolean);
      return ui.page({ crumb: "Work › <b>Overview</b>", title: `Good morning, ${esc(me)}.`, sub: "Here is what changed overnight and what needs a person. Everything else is running inside its intents.",
        actions: ui.btn("Open command bar", "palette", { icon: "search" }) }) +
      `<section class="card hero" style="margin-bottom:var(--gap)"><div style="display:flex;gap:22px;align-items:center;flex-wrap:wrap">
        ${ring(D.metrics.health, 104)}
        <div style="flex:1;min-width:240px"><div class="crumb">Directory health</div>
          <div style="font-size:22px;font-weight:600;letter-spacing:-.4px">${asks.length ? esc(asks.join(" · ")) : "Nothing needs you right now."}</div>
          <p class="mute" style="margin-top:4px">Health is up ${D.metrics.healthDelta} points this week. Fixing the two drifts below adds about 5 more.</p>
          <div style="display:flex;gap:8px;margin-top:12px;flex-wrap:wrap">${ui.btn("Review drift", "go", { arg: "intent", kind: "p" })}${ui.btn("Watch flights", "go", { arg: "flights" })}${FD.can("decisions") ? ui.btn("Decisions", "go", { arg: "decisions", kind: "ghost" }) : ""}</div></div></div></section>` +
      `<div class="grid g4">
        ${ui.stat({ icon: "users", label: "Identities", value: D.metrics.identities.toLocaleString(), sub: `${D.metrics.users.toLocaleString()} people · ${D.metrics.devices.toLocaleString()} devices · ${D.metrics.service.toLocaleString()} service` })}
        ${ui.stat({ icon: "key", label: "Standing privileged access", value: `<span class="ok">${D.metrics.standingPriv}</span>`, sub: `All admin rights are borrowed · ${ui.intentLink("INT-002")}` })}
        ${ui.stat({ icon: "shield", label: "Tier 0 members", value: `<span class="warn">${D.metrics.tier0}</span>`, sub: "Target 12 or fewer · <a href='#/posture'>reduce</a>" })}
        ${ui.stat({ icon: "flight", label: "Flights in motion", value: live.length, sub: `${s.flights.filter((f) => f.stage === "rolledback").length} rolled back on their own this week` })}
      </div>` +
      `<div class="grid g-main mt">
        <div class="grid" style="gap:var(--gap)">
          ${ui.card({ title: "Flights in motion", sub: "Changes on a canary or under observation. Each has a way back.", icon: "flight", right: ui.btn("All flights", "go", { arg: "flights", kind: "ghost", sm: true }) },
            `<div class="list">${live.length ? live.map((f) => `<div class="li click" data-go="flights/${f.id}"><div class="t"><b>${esc(f.title)}</b><small><span class="mono">${f.id}</span> · ${esc(f.scope)}</small></div>${f.gates.every((g) => g.s === "ok") ? ui.pill("Gates holding", "ok") : ui.pill("Gate near limit", "warn")}${ui.stagePill(f.held ? "held" : f.stage)}</div>`).join("") : ui.empty("No flights in motion.")}</div>`)}
          ${ui.card({ title: "Drift", sub: "Where the live directory disagrees with an intent.", icon: "intent", right: ui.btn("All intents", "go", { arg: "intent", kind: "ghost", sm: true }) },
            `<div class="list">${drift.length ? drift.map((i) => `<div class="li"><span class="sev warn"></span><div class="t"><b>${esc(i.drift.text)}</b><small>${ui.intentLink(i.id)} ${esc(i.sentence.slice(0, 90))}…</small></div>${FD.state.driftFixed[i.id] ? ui.flightLink(FD.state.driftFixed[i.id]) : ui.btn("Stage fix", "drift.stage", { arg: i.id, sm: true, disabled: !FD.can("change") })}</div>`).join("") : ui.banner("The directory matches every intent.", "ok", "check")}</div>`)}
        </div>
        <div class="grid" style="gap:var(--gap)">
          ${ui.card({ title: "Forest", sub: "harborview.example · select a domain for its connector", icon: "branch" }, topology())}
          ${ui.card({ title: "Live activity", sub: "Signed, chained and sent to the SIEM", icon: "pulse" },
            `<div class="list">${D.activity.map((a) => `<div class="li"><span class="mono dim" style="font-size:12px">${a.t}</span><span class="sev ${a.s}"></span><div class="t"><b>${esc(a.text)}</b><small>${esc(a.sub)}</small></div>${ui.trace(a.trace)}</div>`).join("")}</div>`)}
        </div>
      </div>`;
    },
    mount(el) {
      // SMIL ignores prefers-reduced-motion, so pause it ourselves, and follow the preference if it changes while open.
      // Stopped, the moving dots are hidden; the links, the dashed lab line and the text labels still carry the meaning.
      const mq = window.matchMedia ? window.matchMedia("(prefers-reduced-motion: reduce)") : null;
      const sync = () => !el.isConnected ? (stopMotionWatch && stopMotionWatch()) : el.querySelectorAll("svg").forEach((svg) => {
        if (!svg.querySelector("animateMotion") || !svg.pauseAnimations) return;
        const still = !!(mq && mq.matches);
        svg.classList.toggle("rm-still", still);
        if (still) { svg.pauseAnimations(); svg.setCurrentTime(0); } else svg.unpauseAnimations();
      });
      if (stopMotionWatch) stopMotionWatch();
      sync();
      if (mq) { mq.addEventListener("change", sync); stopMotionWatch = () => { mq.removeEventListener("change", sync); stopMotionWatch = null; }; }
      el.querySelectorAll(".ov-node").forEach((n) => n.addEventListener("keydown", (e) => { if (e.key === "Enter") FD.go(n.dataset.go); }));
    }
  });
})();
