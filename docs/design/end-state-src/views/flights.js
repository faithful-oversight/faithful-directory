/* Flights — every change: draft → canary → observe → promoted, or rolled back */
(function () {
  const FD = window.FD, ui = FD.ui, esc = FD.esc;
  const kindLabel = { directory: "Directory", certificate: "Certificate", release: "Release", posture: "Posture fix" };
  const kindIcon = { directory: "users", certificate: "lock", release: "server", posture: "shield" };

  function actions(f, ro) {
    const o = { arg: f.id, disabled: ro, title: ro ? "Read-only role" : "" };
    if (f.stage === "draft") return ui.btn("Start canary", "flights.canary", Object.assign({ kind: "p", icon: "play" }, o, { arg: f.id }));
    if (f.stage === "canary") return ui.btn("Canary passed: observe", "flight.observe", Object.assign({ kind: "p", icon: "check" }, o)) + ui.btn(f.held ? "Resume" : "Hold", "flight.hold", Object.assign({ icon: f.held ? "play" : "pause" }, o)) + ui.btn("Roll back", "flight.rollback", Object.assign({ kind: "d", icon: "undo" }, o));
    if (f.stage === "observe") return ui.btn("Promote to all", "flight.promote", Object.assign({ kind: "p", icon: "check" }, o)) + ui.btn("Roll back", "flight.rollback", Object.assign({ kind: "d", icon: "undo" }, o));
    if (f.stage === "promoted") return ui.btn("Undo", "flight.rollback", Object.assign({ icon: "undo", title: "Creates the inverse change as its own flight" }, o));
    return `<span class="mute" style="font-size:13px">Previous state restored and read back. The owner was told why.</span>`;
  }

  FD.action("flights.canary", (fid) => { FD.setStage(fid, "canary"); FD.toast(`${fid} started on its canary.`); FD.render(); });

  FD.view("flights", {
    render(s) {
      const filter = FD.uiState.get("flights.filter", "all");
      const shown = s.flights.filter((f) => filter === "all" || (filter === "motion" ? ["draft", "canary", "observe"].includes(f.stage) : f.stage === filter));
      const sel = FD.flight(s.arg) || shown[0] || s.flights[0];
      const ro = !FD.can("change");
      const list = shown.map((f) => `<div class="li click ${f.id === sel.id ? "sel" : ""}" data-go="flights/${f.id}" style="padding-left:8px;padding-right:8px">
        <span class="ic">${FD.icon(kindIcon[f.kind])}</span><div class="t"><b>${esc(f.title)}</b><small><span class="mono">${f.id}</span> · ${kindLabel[f.kind]} · ${esc(f.scope)}</small></div>${ui.stagePill(f.held ? "held" : f.stage)}</div>`).join("") || ui.empty("No flights match.");
      const bad = sel.stage === "rolledback";
      return ui.page({ crumb: "Govern › <b>Flights</b>", title: "Nothing changes all at once.", sub: "A flight is a change with a canary, health gates and a way back. Directory edits, certificate renewals, posture fixes and Faithful Directory's own updates all fly the same way." }) +
      `<div style="margin-bottom:var(--gap)">${ui.seg("flights.filter", [["all", "All"], ["motion", "In motion"], ["promoted", "Promoted"], ["rolledback", "Rolled back"]], filter, "Filter flights by stage")}</div>
      <div class="grid g-side">
        ${ui.card({ title: `${shown.length} flight${shown.length === 1 ? "" : "s"}` }, `<div class="list">${list}</div>`)}
        <div class="grid" style="gap:var(--gap);align-content:start">
          <section class="card ${bad ? "" : "hero"}">
            <div class="crumb"><span class="mono">${sel.id}</span> · ${kindLabel[sel.kind]}</div>
            <h2 style="font-size:21px;letter-spacing:-.3px;margin-bottom:2px">${esc(sel.title)}</h2>
            <div class="mute" style="margin-bottom:14px">${esc(sel.scope)}</div>
            ${ui.stages(sel.stage)}
            <p style="margin-top:14px">${esc(sel.summary)}</p>
            ${sel.held ? `<div style="margin-top:12px">${ui.banner("Held. Nothing moves until someone resumes it; gates keep being watched.", "warn", "pause")}</div>` : ""}
            <div style="display:flex;gap:8px;flex-wrap:wrap;margin-top:16px">${actions(sel, ro)}</div>
          </section>
          <div class="grid g2">
            ${ui.card({ title: "Gates", sub: bad ? "The gate that tripped is shown in red." : "Live value / limit. Crossing a limit rolls the flight back.", icon: "pulse" }, ui.gates(sel.gates))}
            ${ui.card({ title: "Why and who", icon: "link" }, ui.kv([["Intent", sel.intent ? ui.intentLink(sel.intent) : "<span class='dim'>Platform change</span>"], ["Trace", ui.trace(sel.trace)], ["Started", esc(sel.started)], ["By", esc(sel.by)], ["Watch window", "15 minutes after each stage"], ["Way back", sel.kind === "release" ? "Previous release on the alternate slot" : "Stored inverse, read back after restore"]]))}
          </div>
          ${ui.banner("If any gate crosses its limit during the watch window, Faithful Directory rolls the flight back on its own, reads the directory back to confirm, and tells the owner.", "", "info")}
        </div>
      </div>`;
    }
  });
})();
