/* View "decisions": approver queue, request detail with diff and intent, and review campaign. */
(function () {
  const FD = window.FD, D = FD.data, esc = FD.esc, ui = FD.ui;
  const dels = () => (FD.state.ui["decisions.del"] = FD.state.ui["decisions.del"] || {});
  const rev = () => (FD.state.ui["decisions.rev"] = FD.state.ui["decisions.rev"] || {});

  const pendingFor = () => FD.state.requests.filter((r) => r.status === "pending" && (FD.state.role === "admin" || r.approver === FD.role().who));
  const decidedFor = () => FD.state.requests.filter((r) => r.status !== "pending" && r.status !== "cancelled" && (FD.state.role === "admin" || r.approver === FD.role().who)).slice(0, 5);
  const statusPill = (s) => ({ pending: ui.pill("Pending", "warn"), active: ui.pill("Approved", "ok"), rejected: ui.pill("Rejected", "crit"), cancelled: ui.pill("Cancelled") }[s] || ui.pill(esc(s)));

  function riskNotes(r, p, who) {
    const out = []; const meId = FD.me().id;
    const approverP = D.people.find((x) => x.name === r.approver);
    if (r.who === meId || (approverP && approverP.id === r.who)) out.push(["crit", "Self-approval: the requester is the approver. INT-021 blocks this."]);
    else out.push(["ok", "Not self-approval: requester and approver are different people."]);
    if (p.eligible === "Everyone" || who.dept === p.eligible) out.push(["ok", `Eligible: ${esc(who.name)} is in ${esc(who.dept)}, and the package is open to ${esc(p.eligible)}.`]);
    else out.push(["warn", `Outside eligibility: ${esc(who.name)} is in ${esc(who.dept)}, the package is for ${esc(p.eligible)}. Your call as owner.`]);
    const legacy = (who.risk || []).find((x) => /unused/i.test(x));
    if (legacy) out.push(["warn", esc(legacy) + ". Consider asking for a review."]);
    else if (p.group && (who.groups || []).includes(p.group)) out.push(["warn", "Already a member of " + esc(p.group) + "."]);
    else out.push(["ok", "No conflicting access found. Held groups: " + ((who.groups || []).length ? esc(who.groups.join(", ")) : "none") + "."]);
    out.push(["ok", `Access ends on its own after ${esc(p.expiry)}, with a reminder 7 days before.`]);
    if (FD.state.role === "admin" && approverP && FD.me().name !== r.approver) out.push(["info", `You are deciding as directory admin. ${esc(r.approver)} is the named owner.`]);
    return out;
  }

  function personCard(who) {
    const mgr = who.manager ? FD.person(who.manager) : null;
    return `<div style="display:flex;gap:12px;align-items:center;margin-bottom:14px">${ui.av(who.name, 44)}<div><b style="font-size:15px">${esc(who.name)}</b><div class="mute" style="font-size:12.5px">${esc(who.title)}</div></div><div style="margin-left:auto">${ui.pill("Tier " + who.tier, who.tier === 2 ? "plain" : "warn")}</div></div>` +
      ui.kv([["Department", esc(who.dept) + (who.site ? " · " + esc(who.site) : "")], ["Manager", mgr && mgr.name !== who.manager ? esc(mgr.name) : "Not on record"], ["Sign-in", esc(who.mfa || "Passkey")], ["Holds", ((who.groups || []).length) + " groups"]]);
  }

  function detail(r) {
    const p = FD.pkg(r.pkg); const who = FD.person(r.who);
    if (!p) return ui.card({ title: "Request " + esc(r.id), icon: "checksq" }, ui.empty("This request points to a package that no longer exists."));
    const done = r.status !== "pending";
    const dn = `CN=${who.name},OU=Users,OU=${who.dept || "Staff"},DC=hq,DC=harborview,DC=example`;
    const gdn = `CN=${p.group},OU=Groups,DC=hq,DC=harborview,DC=example`;
    const diff = `<div class="diff"><div class="ctx">dn: ${esc(gdn)}</div><div class="ctx">changetype: modify</div><div class="add">+ member: ${esc(dn)}</div><div class="ctx"># ends: ${esc(p.expiry)} after approval, removed by flight</div></div>`;
    const it = FD.intent(p.intent);
    const notes = riskNotes(r, p, who);
    const self = notes.some((n) => n[0] === "crit");
    const delegated = dels()[r.id];
    const mgrOf = (D.people.find((x) => x.name === r.approver) || {}).manager;

    const what = ui.card({ title: "What", icon: "key" }, ui.kv([["Package", `<b>${esc(p.name)}</b>`], ["Resource", `<span class="mono">${esc(p.resource)}</span>`], ["Rights", esc(p.rights)], ["Ends", "After " + esc(p.expiry)], ["Request", ui.trace(r.id)]]) + `<div class="pg" style="padding:14px 0 8px">Why</div><p style="font-size:14px">“${esc(r.reason || "No reason given")}”</p>`);
    const preview = ui.card({ title: "What changes in the directory", sub: "Nothing is written until you approve. One membership, one step, read back afterward.", icon: "branch" }, diff +
      `<div class="mt"><div class="intent-id">${esc(it.id)} · v${it.version}</div><p class="intent-s" style="font-size:16px;margin-top:4px">${esc(it.sentence)}</p></div>`);
    const risk = ui.card({ title: "Risk notes", icon: "shield" }, `<div class="list">${notes.map(([k, t]) => `<div class="li"><span class="sev ${k}"></span><div class="t"><small style="color:var(--text)">${t}</small></div>${ui.pill(k === "ok" ? "Clear" : k === "crit" ? "Blocked" : k === "warn" ? "Check" : "Note", k)}</div>`).join("")}</div>`);

    let decide;
    if (done) {
      const ok = r.status === "active";
      decide = ui.card({ title: ok ? "Decision recorded" : "Decision recorded", icon: "check" }, ui.banner(ok ? `Approved. ${r.flight ? ui.flightLink(r.flight) : "The flight"} added the membership and the directory confirmed it. ${esc(who.name)} was told.` : `Rejected. ${esc(who.name)} was told why. Nothing changed in the directory.`, ok ? "ok" : "crit", ok ? "check" : "x") +
        `<div class="mt">${FD.reqTimeline(r)}</div>` +
        ui.kv([["Trace", ui.trace(r.id)], ["Flight", r.flight ? ui.flightLink(r.flight) : "None"], ["Your note", esc(r.note || "None")]]).replace("<dl", '<dl style="margin-top:14px"') +
        `<div style="display:flex;gap:8px;flex-wrap:wrap;margin-top:14px">${ui.btn("Back to the queue", null, { go: "decisions" })}${ui.btn("Open in Requests", null, { go: "requests/" + r.id, kind: "ghost" })}</div>`);
    } else {
      const can = FD.can("change");
      decide = ui.card({ title: "Your decision", sub: delegated ? "Delegated to " + esc(delegated) : "Add a note. It is kept with the request and shown to the requester.", icon: "checksq" },
        (delegated ? ui.banner(`You delegated this to ${esc(delegated)}. It stays here until they decide, and you can still decide first.`, "info") + '<div class="mt"></div>' : "") +
        `<div class="field"><label for="dec-note">Note ${self ? "" : "(required if you reject)"}</label><div class="input"><textarea id="dec-note" rows="3" placeholder="For example: Needed for close. Review again at expiry."></textarea></div></div>
        <div style="display:flex;gap:8px;flex-wrap:wrap;margin-top:12px">${ui.btn("Approve", "decisions.approve", { arg: r.id, kind: "p", icon: "check", disabled: !can || self, title: self ? "You cannot approve your own request" : "" })}${ui.btn("Reject", "decisions.reject", { arg: r.id, kind: "d", icon: "x", disabled: !can })}${ui.btn("Delegate", "decisions.delegate", { arg: r.id, icon: "user", disabled: !can })}</div>
        <p class="dim" style="font-size:12px;margin-top:10px">Delegating hands the decision to ${esc(mgrOf ? FD.person(mgrOf).name : "Evan Park")}. Undo: the directory is only changed when someone approves.</p>`);
    }
    return `<div class="grid g2">${ui.card({ title: "Who", icon: "user", right: statusPill(r.status) }, personCard(who))}${what}</div><div class="mt">${preview}</div><div class="grid g2 mt">${risk}${decide}</div>`;
  }

  /* ---- Reviews tab ---- */
  const REVIEWS = [
    { id: "rv1", who: "Tom Baker", what: "IT-Ops-Legacy", why: "Unused for 311 days. Grants local admin on 12 servers.", rec: "remove" },
    { id: "rv2", who: "Tom Baker", what: "MKT-All", why: "Used today. Part of his role in Marketing.", rec: "keep" },
    { id: "rv3", who: "Priya Shah", what: "FIN-Reports-RO", why: "Opened 6 reports this week. Ends May 13, 2027 anyway.", rec: "keep" }
  ];
  function reviews() {
    const st = rev(); const n = Object.keys(st).length; const can = FD.can("change");
    const rows = REVIEWS.map((x) => `<div class="li" style="flex-wrap:wrap"><span class="sev ${x.rec === "remove" ? "warn" : "ok"}"></span><div class="t" style="min-width:220px"><b>${esc(x.who)} · <span class="mono" style="font-size:13px">${esc(x.what)}</span></b><small>${esc(x.why)} Suggested: ${x.rec}.</small></div>
      ${st[x.id] ? ui.pill(st[x.id] === "keep" ? "Keep" : "Remove", st[x.id] === "keep" ? "ok" : "warn") : ""}
      <div style="display:flex;gap:6px">${ui.btn("Keep", "decisions.rev", { arg: x.id + "|keep", sm: true, disabled: !can })}${ui.btn("Remove", "decisions.rev", { arg: x.id + "|remove", sm: true, kind: "d", disabled: !can })}</div></div>`).join("");
    return ui.card({ title: "Q4 access review: Marketing and Finance", sub: "Due Dec 6. Removals run as one flight with a read-back, and each can be undone for 30 days.", icon: "checksq", right: ui.pill(n + " of " + REVIEWS.length + " done", n === REVIEWS.length ? "ok" : "info") },
      ui.bar((n / REVIEWS.length) * 100, n === REVIEWS.length ? "ok" : "") + `<div class="list mt">${rows}</div>
      <div style="margin-top:16px">${ui.btn("Submit review", "decisions.submitrev", { kind: "p", disabled: !can || n < REVIEWS.length, title: n < REVIEWS.length ? "Decide every item first" : "" })}</div>`);
  }

  FD.view("decisions", {
    render(state) {
      const tab = FD.uiState.get("decisions.tab", "queue");
      const pend = pendingFor(); const recent = decidedFor();
      const tabs = (body) => ui.tabs("decisions.tab", [["queue", "Requests (" + pend.length + ")"], ["reviews", "Reviews (" + REVIEWS.filter((x) => !rev()[x.id]).length + ")"]], tab, body);
      const head = ui.page({ crumb: "<b>Decisions</b>", title: "Read the change, then decide.", sub: "You see who is asking, what changes, the intent that allows it and the risks. Approving runs it as a flight." });
      if (tab === "reviews") return head + tabs(reviews());
      let sel = state.arg ? FD.state.requests.find((r) => r.id === state.arg) : null;
      if (sel && !(state.role === "admin" || sel.approver === FD.role().who)) sel = null;
      if (!sel) sel = pend[0];
      const item = (r, dim) => { const p = FD.pkg(r.pkg); const w = FD.person(r.who); return `<div class="li click ${sel && sel.id === r.id ? "sel" : ""}" data-go="decisions/${esc(r.id)}" style="padding:10px">${ui.av(w.name)}<div class="t"><b>${esc(w.name)}</b><small>${esc(p ? p.name : r.pkg)} · ${esc(r.at)}</small></div>${dim ? statusPill(r.status) : ""}</div>`; };
      const left = ui.card({ title: "Waiting for you", sub: pend.length ? pend.length + " to decide" : "Nothing waiting", icon: "inbox" },
        (pend.length ? `<div class="list">${pend.map((r) => item(r)).join("")}</div>` : ui.empty("Queue is empty. New requests appear here.")) +
        (recent.length ? `<div class="pg" style="padding:18px 0 6px">Decided</div><div class="list">${recent.map((r) => item(r, true)).join("")}</div>` : ""));
      const right = sel ? detail(sel) : ui.card({ title: "Decision", icon: "checksq" }, ui.empty("When a request arrives, its details show here."));
      return head + tabs(`<div class="grid g-side"><div>${left}</div><div style="min-width:0">${right}</div></div>`);
    }
  });

  const note = () => { const e = document.getElementById("dec-note"); return e ? e.value.trim() : ""; };
  FD.action("decisions.approve", (id) => { FD.decide(id, true, note() || "Approved"); FD.go("decisions/" + id); });
  FD.action("decisions.reject", (id) => {
    const n = note(); if (!n) { FD.toast("Add a note first, so the requester knows why."); const e = document.getElementById("dec-note"); if (e) e.focus(); return; }
    FD.decide(id, false, n); FD.go("decisions/" + id);
  });
  FD.action("decisions.delegate", (id) => {
    const r = FD.state.requests.find((x) => x.id === id); const a = D.people.find((x) => x.name === r.approver);
    const to = a && a.manager ? FD.person(a.manager).name : "Evan Park"; dels()[id] = to;
    FD.toast(`Delegated to ${to}. You are copied on the outcome.`); FD.render();
  });
  FD.action("decisions.rev", (arg) => { const [id, v] = arg.split("|"); rev()[id] = v; FD.render(); });
  FD.action("decisions.submitrev", () => {
    const rm = REVIEWS.filter((x) => rev()[x.id] === "remove").length;
    FD.toast(rm ? `Review submitted. ${rm} removal${rm > 1 ? "s" : ""} queued as one flight, verified by read-back.` : "Review submitted. Nothing to remove.");
  });
})();
