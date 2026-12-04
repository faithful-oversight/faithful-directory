/* Intent — plain-English policy with owners, versions, compiled policy and drift */
(function () {
  const FD = window.FD, D = FD.data, ui = FD.ui, esc = FD.esc;

  const history = {
    "INT-014": [["v12", "2026-10-30", "Sam Whitaker", "Privileged resets now need Security as well as the manager."], ["v11", "2026-08-02", "Sam Whitaker", "Added caller-verification proof to every reset."], ["v10", "2026-05-17", "Mara Chen", "Help desk scope limited to Tier 2."]],
    default: [["current", "", "", "Created through review."]]
  };
  const usedBy = { "INT-014": [["FD-24099", "Help desk unlocked Marcus Lee"], ["FD-24071", "Help desk reset Alicia Nguyen"]], "INT-021": [["FD-24096", "Finance Reports (read) for Priya Shah"]], "INT-002": [["FD-24097", "Owen Blake borrowed Domain Admin for 30 min"]], "INT-030": [["FD-24040", "Joiner: Andre Okafor"]] };

  FD.view("intent", {
    render(s) {
      const sel = FD.intent(s.arg) || D.intents.find((i) => i.drift) || D.intents[0];
      const ro = !FD.can("change");
      const tab = FD.uiState.get("intent.tab", "effects");
      const list = D.intents.map((i) => `<div class="li click ${i.id === sel.id ? "sel" : ""}" data-go="intent/${i.id}" style="padding-left:8px;padding-right:8px">
        <div class="t"><b><span class="intent-id">${i.id}</span> · v${i.version}</b><small>${esc(i.sentence)}</small></div>${i.drift ? ui.pill("Drift", "warn") : ui.pill("Matches", "ok")}</div>`).join("");
      const fixed = FD.state.driftFixed[sel.id];
      const driftBlock = sel.drift
        ? ui.banner(`<b>Drift.</b> ${esc(sel.drift.text)}<div class="chips" style="margin-top:8px">${sel.drift.objects.map((o) => ui.pill(esc(o), "plain")).join("")}</div>
            <div style="margin-top:10px;display:flex;gap:8px;flex-wrap:wrap">${fixed ? `Fix staged as ${ui.flightLink(fixed)}` : ui.btn(`Stage fix as flight`, "drift.stage", { arg: sel.id, kind: "p", sm: true, icon: "flight", disabled: ro, title: ro ? "Read-only role" : "" }) + `<span class="mute" style="font-size:12.5px;align-self:center">Proposed: ${esc(sel.drift.fix)}</span>`}</div>`, "warn")
        : ui.banner(`<b>The directory matches this intent.</b> Last checked 2 minutes ago against all three domains.`, "ok", "check");
      const hist = history[sel.id] || history.default;
      const body = tab === "effects" ? `<div class="list">${sel.effects.map((e) => `<div class="li"><span class="ic">${FD.icon("check")}</span><div class="t"><b style="font-weight:400">${esc(e)}</b></div></div>`).join("")}</div>`
        : tab === "policy" ? `<p class="mute" style="font-size:12.5px;margin-bottom:10px">What this sentence compiles to. The server enforces this; the sentence is what people read and approve.</p><div class="code" role="region" tabindex="0" aria-label="Compiled policy">${esc(sel.cedar)}</div>`
        : tab === "history" ? `<div class="trace">${hist.map(([v, d, who, what], i) => `<div class="tr ${i ? "" : "now"}"><b>${v}${d ? ` · ${d}` : ""}</b><small>${esc(what)}${who ? ` · ${who}` : ""}</small></div>`).join("")}</div>`
        : `<div class="list">${(usedBy[sel.id] || []).map(([t, txt]) => `<div class="li"><div class="t"><b style="font-weight:400">${esc(txt)}</b></div>${ui.trace(t)}</div>`).join("") || ui.empty("No actions under this intent in the last 30 days.")}</div>`;
      return ui.page({ crumb: "Govern › <b>Intent</b>", title: "Say what should be true.", sub: "Each intent is a sentence people can read. Faithful Directory turns it into enforced policy, checks the live directory against it, and shows every place the two disagree.",
        actions: ui.btn("New intent", "toast", { arg: "New intents start as a draft and go through review before they apply.", icon: "plus", disabled: ro }) }) +
      `<div class="grid g-side">
        ${ui.card({ title: `${D.intents.length} intents`, sub: `${D.intents.filter((i) => i.drift).length} with drift` }, `<div class="list">${list}</div>`)}
        <div class="grid" style="gap:var(--gap);align-content:start">
          <section class="card hero">
            <div style="display:flex;gap:10px;align-items:center;flex-wrap:wrap;margin-bottom:10px"><span class="intent-id">${sel.id}</span>${ui.pill("v" + sel.version, "plain")}<span class="mute" style="font-size:12.5px">Owner ${esc(sel.owner)} · updated ${sel.updated}</span>
              <span style="margin-left:auto">${ui.btn("Edit", "toast", { arg: `Edits create v${sel.version + 1} and go through review before they apply.`, sm: true, disabled: ro })}</span></div>
            <p class="intent-s">${esc(sel.sentence)}</p>
            <div style="margin-top:14px">${driftBlock}</div>
          </section>
          ${ui.card({}, ui.tabs("intent.tab", [["effects", "What it allows"], ["policy", "Compiled policy"], ["history", "Versions"], ["used", "Used by"]], tab, body))}
          ${ui.banner("Every action records the intent and version that allowed it, so an auditor can see why something happened, not only that it did.", "", "info")}
        </div>
      </div>`;
    }
  });
})();
