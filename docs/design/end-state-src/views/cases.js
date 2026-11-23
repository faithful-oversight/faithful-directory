/* View "cases": help desk console. */
(function () {
  const FD = window.FD, D = FD.data, esc = FD.esc, ui = FD.ui;
  const ST = () => (FD.state.ui["cases.st"] = FD.state.ui["cases.st"] || {});
  const st = (id) => (ST()[id] = ST()[id] || {});

  const verifyList = (rows) => `<div class="list">${rows.map(([ok, t, s]) => `<div class="li"><span style="color:var(--${ok ? "ok" : "warn"});display:flex;width:18px">${FD.icon(ok ? "check" : "clock")}</span><div class="t"><b>${t}</b><small>${s}</small></div>${ui.pill(ok ? "Done" : "Pending", ok ? "ok" : "warn")}</div>`).join("")}</div>`;
  const intentBox = (id) => { const it = FD.intent(id); return `<div><div class="intent-id">${ui.intentLink(id)} · v${it.version} · owner ${esc(it.owner)}</div><p class="intent-s" style="font-size:16px;margin-top:6px">${esc(it.sentence)}</p></div>`; };
  const callerCard = (w, extra) => `<div style="display:flex;gap:12px;align-items:center;margin-bottom:12px">${ui.av(w.name, 44)}<div><b style="font-size:15px">${esc(w.name)}</b><div class="mute" style="font-size:12.5px">${esc(w.title)} · ${esc(w.dept)} · ${esc(w.site)}</div></div><div style="margin-left:auto">${extra || ""}</div></div>`;
  const can = () => FD.can("change");
  const toastBtn = (label, msg, o) => ui.btn(label, "toast", Object.assign({ arg: msg }, o || {}));

  function resolvedBanner(id) {
    const s = st(id); if (!s.trace) return "";
    return ui.banner(`Resolved. ${esc(s.text || "")} Trace ${ui.trace(s.trace)}: every step is recorded under that ID with ${ui.intentLink("INT-014")}.`, "ok", "check");
  }

  /* ---- C-5521: lockout ---- */
  function lockout(c, w) {
    const s = st(c.id); const done = !!s.trace;
    const acts = `<div style="display:flex;gap:8px;flex-wrap:wrap">
      ${ui.btn("Unlock everywhere", "cases.unlock", { arg: c.id, kind: "p", icon: "lock", disabled: !can() || done })}
      ${ui.btn(s.reset ? "Reset sent" : "Reset, send to verified phone", "cases.reset", { arg: c.id, icon: "key", disabled: !can() || s.reset })}
      ${ui.btn(s.guide ? "Guide sent" : "Send phone fix guide", "cases.guide", { arg: c.id, icon: "arrow", disabled: !can() || s.guide })}</div>
      <p class="dim" style="font-size:12px;margin-top:10px">Unlock clears the lockout on all 6 hq domain controllers and Okta, then reads it back. A reset never shows the new password to you: it goes to the verified phone.</p>`;
    return (done ? resolvedBanner(c.id) + '<div class="mt"></div>' : "") +
      `<div class="grid g2">${ui.card({ title: "Caller", icon: "user" }, callerCard(w, ui.pill(done ? "Unlocked" : esc(w.status), done ? "ok" : "crit")) + ui.kv([["Account", "mlee@hq.harborview.example"], ["Lockouts today", "3"], ["Password changed", w.pwdAge + " days ago"], ["Channel", esc(c.channel) + " · waiting " + esc(c.wait)]]))}
      ${ui.card({ title: "Verify the caller", sub: "All three must pass before any action.", icon: "shield", right: ui.pill("Verified", "ok") }, verifyList([[true, "Push with number match", "Approved on Marcus's registered iPhone at 09:03"], [true, "Device is compliant", "HV-LT-0391 · Intune compliant · disk encrypted"], [true, "No risk flags", "No impossible travel, no leaked-credential match"]]))}</div>
      <div class="grid g2 mt">${ui.card({ title: "Likely cause", sub: "Evidence from the domain controllers, last 20 minutes.", icon: "search", right: ui.pill("Looks benign", "ok") },
        `<p style="font-size:14px"><b>An old saved password on his phone.</b> It keeps retrying and trips the lockout limit.</p>` + ui.kv([["Failed attempts", "14, all in 20 minutes"], ["Source", "iPhone · Exchange ActiveSync · <span class=\"mono\">10.20.4.17</span>"], ["Domain controller", '<span class="mono">hq-dc02</span>'], ["Password used", "The one he had before his last change"], ["Pattern", "One device, one account. Not a spray across accounts."]]).replace("<dl", '<dl style="margin-top:12px"') +
        `<p class="mute" style="font-size:12.5px;margin-top:10px">This is a likely cause, not a certainty. If it locks again after he updates the phone, escalate to Security.</p>`)}
      ${ui.card({ title: "What the intent allows", sub: "The agent is bounded by this, not by the console.", icon: "intent" }, intentBox("INT-014") + `<div class="mt">${acts}</div>`)}</div>`;
  }

  /* ---- C-5518: Tier 0 blocked ---- */
  function tier0(c, w) {
    const s = st(c.id);
    return ui.banner(`<b>Blocked by ${ui.intentLink("INT-014")}.</b> Owen Blake is a Tier 0 account. Help desk cannot reset it. A privileged reset needs his manager and someone in Security to approve, within 24 hours.`, "crit", "lock") +
      `<div class="grid g2 mt">${ui.card({ title: "Caller", icon: "user" }, callerCard({ name: w.name, title: "Privileged account", dept: "Details hidden", site: "Tier 0" }, ui.pill("Tier 0", "crit")) + ui.kv([["Request", "Password reset"], ["Channel", esc(c.channel) + " · waiting " + esc(c.wait)], ["Groups and sign-in", '<span class="mute">Hidden from help desk by design</span>']]))}
      ${ui.card({ title: "What you can do", icon: "intent" }, intentBox("INT-014") + `<div class="mt" style="display:flex;gap:8px;flex-wrap:wrap">
        ${ui.btn("Reset password", null, { disabled: true, title: "Not allowed for Tier 0" })}${ui.btn("Unlock", null, { disabled: true, title: "Not allowed for Tier 0" })}
        ${s.req ? ui.pill("Approval requested " + esc(s.req.t), "info") : ui.btn("Request privileged reset", "cases.priv", { arg: c.id, kind: "p", icon: "shield", disabled: !can() })}</div>
        ${s.req ? `<p class="mute" style="font-size:12.5px;margin-top:10px">Sent to Mara Chen (manager) and Sam Whitaker (Security). Trace ${ui.trace(s.req.id)}. The 24-hour window ends tomorrow at ${esc(s.req.t)}.</p>` : ""}`)}</div>`;
  }

  /* ---- C-5516: BitLocker key ---- */
  function bitlocker(c, w) {
    const s = st(c.id);
    const body = s.key ? ui.banner(`Key retrieved at ${esc(s.key.t)}. Security was alerted. Trace ${ui.trace(s.key.id)}.`, "ok", "check") +
      `<div class="code" style="margin-top:12px;font-size:15px;letter-spacing:.5px">482915-••••••-••••••-••••••-••••••-••••••-••••••-307528</div>
       <p class="mute" style="font-size:12.5px;margin-top:10px">Shown for 10 minutes, until ${esc(s.key.until)}. The key rotates after use: a flight issues a new one once the laptop unlocks.</p>
       <div style="margin-top:12px">${toastBtn("Read key to caller", "The full key is shown to you for 10 minutes. The retrieval is logged with the ticket number.", { kind: "p", icon: "key" })}</div>`
      : `<div class="field"><label for="case-ticket">Ticket number (required)</label><div class="input"><input id="case-ticket" placeholder="INC0041872" value="${esc(s.ticket || "")}" autocomplete="off"></div></div>
         <div style="display:flex;gap:8px;flex-wrap:wrap;margin-top:12px">${ui.btn("Step up with passkey", "cases.stepup", { arg: c.id, kind: "p", icon: "key", disabled: !can() })}</div>
         <p class="dim" style="font-size:12px;margin-top:10px">Step-up means you sign in again with your passkey, right now. It protects the key if your session was taken over.</p>`;
    return `<div class="grid g2">${ui.card({ title: "Caller and device", icon: "user" }, callerCard(w, ui.pill("Verified", "ok")) + ui.kv([["Device", '<span class="mono">HV-LT-0412</span> · Tier 2 laptop'], ["Reason", "BitLocker recovery screen after a BIOS update"], ["Channel", esc(c.channel) + " · waiting " + esc(c.wait)]]) + '<div class="mt"></div>' + verifyList([[true, "Ticket opened by the caller", "Linked from ServiceNow"], [true, "Device owner matches caller", "Owner on record: Tom Baker"]]))}
      ${ui.card({ title: "Retrieve the BitLocker key", sub: "Allowed by " + "INT-011", icon: "lock" }, intentBox("INT-011") + `<div class="mt">${body}</div>`)}</div>`;
  }

  /* ---- C-5520: MFA re-enroll with TAP ---- */
  function reenroll(c, w) {
    const s = st(c.id);
    const verified = !!s.verified;
    const rows = [[true, "Employee ID and manager name", "Both match HR record (manager: Rob Brooks)"], [true, "Old phone cannot approve a push", "Caller says it was lost on the plant floor"], [!!verified, "Call-back to the number HR has on file", verified ? "Answered by Alicia at " + esc(s.vt) : "Not done yet"]];
    const tap = s.tap ? ui.banner(`Pass issued at ${esc(s.tap.t)}. Trace ${ui.trace(s.tap.id)}.`, "ok", "check") + `<div class="code" style="margin-top:12px;font-size:17px;letter-spacing:1px">7Hq4-92Lm-X05z</div><p class="mute" style="font-size:12.5px;margin-top:10px">Works once and expires in 1 hour. Read it to her, then have her register a new passkey. Okta accounts get a one-time enrollment code instead.</p>`
      : `<p class="mute" style="font-size:13px;margin-bottom:12px">A Temporary Access Pass lets her sign in once, only to register the new phone. It works once and lasts 1 hour.</p>
         <div style="display:flex;gap:8px;flex-wrap:wrap">${verified ? "" : ui.btn("Mark call-back done", "cases.verify", { arg: c.id, icon: "check", disabled: !can() })}${ui.btn("Issue Temporary Access Pass", "cases.tap", { arg: c.id, kind: "p", icon: "key", disabled: !can() || !verified, title: verified ? "" : "Finish verification first" })}</div>`;
    return (s.tap ? ui.banner("Resolved when she registers the new passkey. The pass cannot be used twice.", "info") + '<div class="mt"></div>' : "") +
      `<div class="grid g2">${ui.card({ title: "Caller", icon: "user" }, callerCard(w, ui.pill(verified ? "Verified" : "Verifying", verified ? "ok" : "warn")) + ui.kv([["Request", "New phone, MFA re-enroll"], ["Sign-in", esc(w.mfa) + " (old device lost)"], ["Channel", esc(c.channel) + " · waiting " + esc(c.wait)]]) + '<div class="mt"></div>' + verifyList(rows))}
      ${ui.card({ title: "Re-enroll sign-in", sub: "Behind verification. Allowed by INT-014.", icon: "key" }, intentBox("INT-014") + `<div class="mt">${tap}</div>`)}</div>`;
  }

  function guardrails() {
    return ui.card({ title: "Guardrails", sub: "Built into the console. They are not settings you can change.", icon: "shield" }, `<div class="list">
      ${[["Tier 0 and Tier 1 accounts are hidden", "You see a block notice and a way to request approval, not their details."], ["Every action needs a ticket and proof", "The case ID and the verification result are stored with the action."], ["Bulk changes over 5 need a second approver", "Another help desk lead approves before the flight starts."], ["Secrets expire and rotate", "LAPS and BitLocker values show for 10 minutes, then rotate."]].map(([a, b]) => `<div class="li" style="align-items:flex-start"><span style="color:var(--ok);display:flex;width:18px;margin-top:2px">${FD.icon("check")}</span><div class="t"><b>${a}</b><small>${b}</small></div></div>`).join("")}</div>`);
  }

  FD.view("cases", {
    render(state) {
      const cs = D.cases; let sel = cs.find((c) => c.id === state.arg) || cs.find((c) => c.id === "C-5521") || cs[0];
      const items = cs.map((c) => { const w = FD.person(c.who); const s = st(c.id); const res = (c.id === "C-5521" && s.trace) || (c.id === "C-5516" && s.key) || (c.id === "C-5520" && s.tap);
        return `<div class="li click ${sel.id === c.id ? "sel" : ""}" data-go="cases/${esc(c.id)}" style="padding:10px"><span class="sev ${c.blocked ? "crit" : c.live ? "warn" : "info"}"></span><div class="t"><b>${esc(w.name)}</b><small>${esc(c.id)} · ${esc(c.kind)}</small></div><div style="text-align:right">${res ? ui.pill("Resolved", "ok") : c.blocked ? ui.pill("Blocked", "crit") : `<span class="mono mute" style="font-size:12px">${esc(c.wait)}</span>`}</div></div>`; }).join("");
      const queue = ui.card({ title: "Queue", sub: cs.length + " open · oldest first by wait", icon: "headset" }, `<div class="list">${items}</div>`);
      const w = FD.person(sel.who);
      let body;
      if (sel.id === "C-5521") body = lockout(sel, w);
      else if (sel.id === "C-5518" || sel.blocked) body = tier0(sel, w);
      else if (sel.id === "C-5516") body = bitlocker(sel, w);
      else if (sel.id === "C-5520") body = reenroll(sel, w);
      else body = ui.card({ title: "Case " + esc(sel.id), icon: "headset" }, callerCard(w) + ui.kv([["Request", esc(sel.kind)], ["Channel", esc(sel.channel)]]));
      return ui.page({ crumb: "<b>Cases</b> · " + esc(sel.id), title: "Fix it fast, inside the lines.", sub: "Verify the caller, read the evidence, then use only the actions the intent allows." }) +
        `<div class="grid g-side"><div style="display:grid;gap:var(--gap);align-content:start">${queue}${guardrails()}</div><div style="min-width:0">${body}</div></div>`;
    }
  });

  FD.action("cases.unlock", (id) => {
    const s = st(id); if (s.trace) return; const tid = FD.nextId(); const me = FD.role().who; const led = FD.nextLedger();
    FD.addTrace(tid, { kind: "request", text: `${me} opened ${id}: Marcus Lee locked out`, sub: "Phone call · INT-014" });
    FD.addTrace(tid, { kind: "decision", text: "Caller verified by push with number match", sub: "Device compliant · no risk flags · INT-014 v12 allows unlock for Tier 2" });
    FD.addTrace(tid, { kind: "flight", text: "Unlock applied on 6 domain controllers and Okta", sub: "One-step action" });
    FD.addTrace(tid, { kind: "readback", text: "Directory read back: lockoutTime is 0 everywhere", sub: "Verified" });
    FD.addTrace(tid, { kind: "ledger", text: `Ledger #${led} sealed`, sub: "Hash-chained" });
    FD.addTrace(tid, { kind: "siem", text: "OCSF Account Change delivered", sub: "Splunk, Sentinel, CrowdStrike: delivered" });
    Object.assign(s, { trace: tid, text: "Marcus can sign in now. The phone still has the old password, so send the fix guide." });
    FD.toast("Unlocked everywhere and read back. " + tid + " has the record."); FD.render();
  });
  FD.action("cases.reset", (id) => { st(id).reset = true; FD.toast("Reset sent. The temporary password went to the verified phone ending 4417, not to you."); FD.render(); });
  FD.action("cases.guide", (id) => { st(id).guide = true; FD.toast("Guide sent: how to update the saved password in iPhone Mail settings."); FD.render(); });
  FD.action("cases.priv", (id) => {
    const tid = FD.nextId(); FD.addTrace(tid, { kind: "request", text: `${FD.role().who} requested a privileged reset for Owen Blake`, sub: `${id} · INT-014 · needs manager and Security` });
    st(id).req = { id: tid, t: FD.now() }; FD.toast("Approval request sent to Mara Chen and Sam Whitaker. It stays open for 24 hours."); FD.render();
  });
  FD.action("cases.stepup", (id) => {
    const el = document.getElementById("case-ticket"); const v = el ? el.value.trim() : "";
    if (!v) { FD.toast("Enter the ticket number first. INT-011 requires one."); if (el) el.focus(); return; }
    const tid = FD.nextId(); const d = new Date(Date.now() + 10 * 60000);
    FD.addTrace(tid, { kind: "request", text: `${FD.role().who} retrieved the BitLocker key for HV-LT-0412`, sub: `Ticket ${v} · step-up passed · INT-011` });
    st(id).ticket = v; st(id).key = { id: tid, t: FD.now(), until: d.toTimeString().slice(0, 5) };
    FD.toast("Step-up passed. Key visible for 10 minutes; Security was alerted."); FD.render();
  });
  FD.action("cases.verify", (id) => { const s = st(id); s.verified = true; s.vt = FD.now(); FD.toast("Call-back recorded as verification proof for this case."); FD.render(); });
  FD.action("cases.tap", (id) => {
    const s = st(id); if (!s.verified) return; const tid = FD.nextId();
    FD.addTrace(tid, { kind: "request", text: `${FD.role().who} issued a Temporary Access Pass for Alicia Nguyen`, sub: `${id} · one use · 1 hour · INT-014` });
    s.tap = { id: tid, t: FD.now() }; FD.toast("Pass issued. One use, expires in 1 hour."); FD.render();
  });
})();
