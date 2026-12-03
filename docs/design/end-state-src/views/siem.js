/* Faithful Directory — SIEM delivery: destinations, backlog, pipeline controls, sample OCSF event. */
(function () {
  const FD = window.FD; const ui = FD.ui; const esc = FD.esc;
  const num = (n) => Number(n).toLocaleString("en-US");

  FD.view("siem", {
    render(state) {
      const ro = !FD.can("change"); const cleared = !!FD.state.ui["siem.cleared"];
      const dests = FD.data.siem.map((d) => (cleared && d.name === "Elastic") ? Object.assign({}, d, { backlog: 0, status: "ok", rate: "1.2k/s" }) : d);
      const el = dests.find((d) => d.name === "Elastic");
      const rows = dests.map((d) => `<tr><td><b>${esc(d.name)}</b></td><td>${esc(d.fmt)}</td><td class="mono">${esc(d.rate)}</td><td class="mono">${num(d.backlog)}</td><td>${ui.statusPill(d.status)}</td></tr>`);
      const ids = (FD.evx || {}).traceIds ? FD.evx.traceIds() : []; const tid = ids.find((i) => FD.evx.ledgerOf(i)) || ids[0];
      const sample = tid ? `<div class="code" role="region" tabindex="0" aria-label="Sample OCSF event for ${esc(tid)}">${FD.evx.hl(FD.evx.ocsf(tid))}</div>` : ui.empty("No trace yet.");
      const ctl = [["PII redaction", "On", "ok", "Personal fields are masked before events leave Faithful Directory."], ["Tier 0 routing", "To SOC in real time", "ok", "Events about top-level admin accounts skip batching."], ["Sigma detection pack", "Included", "info", "Detections for AdminSDHolder changes, DCSync rights and Domain Admin borrowing."]];
      return ui.page({ crumb: "Platform", title: "Events reach your SIEM, in order.", sub: "Delivery is at-least-once and ordered per object. If a destination is down, events wait on disk and retry." }) +
        (el && el.backlog ? ui.banner(`<b>Elastic is behind by ${num(el.backlog)} events.</b> Its endpoint has returned 503 since 08:41. Events are kept on disk and retried with backoff, so none are lost while the disk lasts. Delivery is at-least-once and ordered per object; when Elastic recovers it may see a few events twice. Splunk, Sentinel, CrowdStrike and QRadar are not affected.`, "warn") + `<div style="height:14px"></div>` : ui.banner("<b>All destinations are caught up.</b> Elastic accepted the retry and received its queued events in order.", "ok") + `<div style="height:14px"></div>`) +
        ui.card({ title: "Destinations", icon: "pulse", right: el && el.backlog ? ui.btn("Retry Elastic", "siem.retry", { kind: "p", sm: true, disabled: ro, icon: "undo" }) : "" }, ui.table(["Destination", "Format", "Rate", "Backlog", "Status"], rows)) +
        `<div class="grid g-side mt">${ui.card({ title: "Pipeline controls", icon: "gear" }, `<div class="list">${ctl.map((c) => `<div class="li" style="align-items:flex-start"><div class="t"><b>${c[0]}</b><small style="white-space:normal">${c[3]}</small></div>${ui.pill(c[1], c[2])}</div>`).join("")}</div>`)}
        ${ui.card({ title: "Sample OCSF event", sub: tid ? `For the newest trace, ${ui.trace(tid)}` : "", icon: "evidence" }, sample)}</div>`;
    }
  });
  FD.action("siem.retry", () => { FD.state.ui["siem.cleared"] = true; FD.toast("Retry sent. Elastic accepted the connection and the 38,214 queued events were delivered in order."); FD.render(); });
})();
