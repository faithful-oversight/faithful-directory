/* View "requests": the current person's requests with a lifecycle timeline. */
(function () {
  const FD = window.FD, D = FD.data, esc = FD.esc, ui = FD.ui;
  const KINDS = [["request", "Submitted"], ["decision", "Decision"], ["flight", "Flight"], ["readback", "Read-back"], ["ledger", "Ledger"], ["siem", "SIEM"]];
  const FUTURE = { decision: "Waiting for the approver.", flight: "A one-step flight adds the membership.", readback: "The directory is read back to confirm it.", ledger: "The change is sealed in the ledger.", siem: "An OCSF event goes to your SIEM tools." };

  /* Shared with the decisions view: trace-driven timeline for one request. */
  FD.reqTimeline = (r) => {
    const tr = FD.getTrace(r.id); const p = FD.pkg(r.pkg); const who = FD.person(r.who);
    const byKind = {}; tr.forEach((e) => { if (!byKind[e.kind]) byKind[e.kind] = e; });
    if (!byKind.request) byKind.request = { t: r.at, text: `${who.name} requested ${p ? p.name : r.pkg}`, sub: "Reason: " + (r.reason || "none given") };
    const out = []; let nowSet = false;
    for (const [k, label] of KINDS) {
      const e = byKind[k];
      if (e) { out.push(`<div class="tr ${e.state === "bad" ? "bad" : ""}"><b>${esc(e.text)}</b><small>${esc(e.t)}${e.sub ? " · " + esc(e.sub) : ""}</small></div>`); if (e.state === "bad") break; continue; }
      if (r.status === "cancelled" || r.status === "rejected") break;
      const now = !nowSet && r.status === "pending"; nowSet = nowSet || now;
      out.push(`<div class="tr ${now ? "now" : "pend dim"}"><b>${label}${now ? ": waiting for " + esc(r.approver) : ""}</b><small>${esc(FUTURE[k])}</small></div>`);
    }
    if (r.status === "cancelled") { const c = tr.find((e) => e.kind === "cancel"); out.push(`<div class="tr bad"><b>Cancelled by the requester</b><small>${c ? esc(c.t) + " · " : ""}No directory change was made.</small></div>`); }
    if (r.status === "rejected") out.push(`<div class="tr pend dim"><b>No flight</b><small>Nothing changed in the directory.</small></div>`);
    return `<div class="trace">${out.join("")}</div>`;
  };

  /* Scoped trace for one request the viewer may already see. Roles without the Evidence workspace get this
     instead of a link to it: the correlation ID and that request's steps, nothing else. */
  function scopedTrace(r) {
    const st = FD.getTrace(r.id);
    const steps = st.length ? `<div class="trace">${st.map((e) => `<div class="tr ${e.state || ""}"><b>${esc(e.text)}</b> <span class="mono mute" style="font-size:12px;white-space:nowrap">${esc(e.t)}</span><small>${esc(e.sub || "")}</small></div>`).join("")}</div>` : `<p class="mute">No steps recorded yet.</p>`;
    return ui.card({ title: "Trace", sub: "Every step of this request, under one correlation ID", icon: "evidence", cls: "mt", right: `<span class="mono" data-testid="trace-id">${esc(r.id)}</span>` }, steps);
  }

  const statusPill = (s) => ({ pending: ui.pill("Pending", "warn"), active: ui.pill("Active", "ok"), rejected: ui.pill("Rejected", "crit"), cancelled: ui.pill("Cancelled") }[s] || ui.pill(esc(s)));
  const ext = () => (FD.state.ui["requests.ext"] = FD.state.ui["requests.ext"] || []);

  function detail(r) {
    const p = FD.pkg(r.pkg) || { name: r.pkg, resource: "", rights: "", group: "", intent: null, expiry: "" };
    const who = FD.person(r.who); const mine = r.who === FD.me().id;
    const can = FD.can("change") && (mine || FD.state.role === "admin");
    const expiry = r.expires ? esc(r.expires) : r.status === "pending" ? "Starts when approved; ends after " + esc(p.expiry) : r.status === "active" ? "After " + esc(p.expiry) : "None";
    let acts = "";
    if (r.status === "pending") acts = ui.btn("Cancel request", "requests.cancel", { arg: r.id, kind: "d", disabled: !can });
    if (r.status === "active") acts = ext().includes(r.id) ? ui.pill("Extension requested", "info") : ui.btn("Request extension", "requests.extend", { arg: r.id, icon: "clock", disabled: !can });
    const banner = r.status === "active" ? ui.banner(`Done. ${r.flight ? ui.flightLink(r.flight) + " added the membership and the directory confirmed it." : "The membership is in place."} Sign out and in again if the new access does not show up.`, "ok", "check")
      : r.status === "rejected" ? ui.banner(`${esc(r.approver)} did not approve this. ${r.note ? "Note: “" + esc(r.note) + "”. " : ""}Nothing changed in the directory. You can ask again with more detail.`, "crit")
      : r.status === "cancelled" ? ui.banner("You cancelled this request. Nothing changed.") : ui.banner(`${esc(r.approver)} decides on this. You will see each step below when it happens.`);
    return ui.card({ title: esc(p.name), sub: `${r.id} · ${esc(who.name)} · ${esc(r.at)}`, icon: "inbox", right: statusPill(r.status) }, `${banner}
      <div class="grid g-main mt"><div><div class="pg" style="padding-left:0">What happened</div>${FD.reqTimeline(r)}</div>
      <div>${ui.kv([
        ["Request", FD.can("evidence") ? ui.trace(r.id) : `<span class="mono">${esc(r.id)}</span>`],
        ["Requester", esc(who.name) + (who.dept ? ` <span class="mute">· ${esc(who.dept)}</span>` : "")],
        ["Resource", `<span class="mono">${esc(p.resource)}</span>`],
        ["Rights", esc(p.rights)],
        ["Approver", esc(r.approver)],
        ["Expiry", expiry],
        ["Allowed by", p.intent ? ui.intentLink(p.intent) : "None"],
        ["Flight", r.flight ? ui.flightLink(r.flight) : '<span class="mute">Not started</span>'],
        ["Reason", esc(r.reason || "None given")]
      ])}</div></div>${acts ? `<div style="display:flex;gap:8px;flex-wrap:wrap;margin-top:16px">${acts}</div>` : ""}`) + (FD.can("evidence") ? "" : scopedTrace(r));
  }

  FD.view("requests", {
    render(state) {
      const me = FD.me(); const admin = state.role === "admin";
      const scope = FD.uiState.get("requests.scope", admin ? "all" : "mine");
      const all = FD.state.requests;
      const list = admin && scope === "all" ? all : all.filter((r) => r.who === me.id);
      let sel = state.arg ? all.find((r) => r.id === state.arg && (admin || r.who === me.id || r.approver === FD.role().who)) : null;
      if (!sel) sel = list[0];
      const rows = list.map((r) => {
        const p = FD.pkg(r.pkg); const who = FD.person(r.who);
        return `<div class="li click ${sel && sel.id === r.id ? "sel" : ""}" data-go="requests/${esc(r.id)}" style="padding:10px"><div class="t"><b>${esc(p ? p.name : r.pkg)}</b><small>${esc(r.id)}${admin && scope === "all" ? " · " + esc(who.name) : ""} · ${esc(r.at)}</small></div>${statusPill(r.status)}</div>`;
      }).join("");
      const open = list.filter((r) => r.status === "pending").length;
      const left = ui.card({ title: admin ? "Requests" : "Your requests", sub: list.length + " total · " + open + " waiting", icon: "inbox", right: admin ? ui.seg("requests.scope", [["mine", "Mine"], ["all", "Everyone"]], scope, "Show requests") : "" },
        list.length ? `<div class="list">${rows}</div>` : ui.empty("No requests yet.<div style=\"margin-top:12px\">" + ui.btn("Ask for access", null, { go: "my", kind: "p" }) + "</div>"));
      const right = sel ? detail(sel) : ui.card({ title: "Nothing selected", icon: "inbox" }, ui.empty("Pick a request to see its timeline."));
      return ui.page({ crumb: "<b>Requests</b>", title: "Every step, in order.", sub: "Each request carries one ID from the first click to the SIEM event, so you can always see where it stands." }) +
        `<div class="grid g-side">${left}${right}</div>`;
    }
  });

  FD.action("requests.cancel", (id) => {
    const r = FD.state.requests.find((x) => x.id === id); if (!r || r.status !== "pending") return;
    r.status = "cancelled"; FD.addTrace(id, { kind: "cancel", text: "Request cancelled", sub: "No directory change", state: "bad" });
    FD.toast(`${id} cancelled. ${r.approver} no longer sees it.`); FD.render();
  });
  FD.action("requests.extend", (id) => { ext().push(id); FD.toast(`Extension requested. ${(FD.state.requests.find((x) => x.id === id) || {}).approver || "The owner"} decides, and the current end date stays until then.`); FD.render(); });
})();
