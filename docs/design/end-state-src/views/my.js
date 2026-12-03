/* View "my": My access. Self-service home for every role; shows the current person. */
(function () {
  const FD = window.FD, D = FD.data, esc = FD.esc, ui = FD.ui;
  const U = () => FD.state.ui;
  const get = (k, d) => (k in U() ? U()[k] : d);
  const put = (k, v) => { U()[k] = v; };

  const LAST_USED = { "FIN-All": 0, "FIN-Reports-RO": 2, "FIN-Budget-Owners": 1, "FIN-Approvers": 3, "VPN-Users": 1, "SALES-All": 0, "CRM-Users": 0, "MFG-PlantB": 0, "Shift-Calendar": 2, "VPN-Plant": 4, "IT-Admins": 0, "PAW-Users": 1, "MKT-All": 0, "IT-Ops-Legacy": 311, "Print-Operators": 6, "SALES-Approvers": 2, "Staff-All": 0, "Intune-Managed": 0 };
  const hash = (s) => s.split("").reduce((a, c) => (a * 31 + c.charCodeAt(0)) >>> 0, 7);
  const lastUsedDays = (g) => (g in LAST_USED ? LAST_USED[g] : [1, 3, 9, 21, 45][hash(g) % 5]);
  const lastUsedLabel = (d) => (d === 0 ? "Today" : d === 1 ? "Yesterday" : d < 14 ? d + " days ago" : d < 90 ? Math.round(d / 7) + " weeks ago" : d + " days ago");
  const myGroups = (me) => (me.groups && me.groups.length ? me.groups : ["Staff-All", "VPN-Users", "Intune-Managed"]);

  const STOP = ["read", "the", "and", "for", "need", "access", "folder", "want", "get", "please", "field"];
  function matchPackages(q) {
    q = q.toLowerCase();
    return D.packages.filter((p) => {
      if (p.keywords.some((k) => q.includes(k))) return true;
      const words = (p.name + " " + p.resource).toLowerCase().split(/[^a-z0-9]+/).filter((w) => w.length >= 4 && !STOP.includes(w));
      return words.some((w) => q.includes(w));
    });
  }
  const isRecoveryText = (q) => /phone|lost|mfa|authenticator|passkey|new device|stolen/i.test(q);

  /* Sync route arg into local state: my/<pkgId> pre-selects, my/recovery opens recovery. */
  function syncArg(arg) {
    if (!arg) { put("my.lastArg", null); return; }
    if (arg === get("my.lastArg", null)) return;
    put("my.lastArg", arg); put("my.q", ""); put("my.reqOpen", null);
    put("my.sel", FD.pkg(arg) ? arg : null);
  }

  function eligibility(p, me) {
    if (p.eligible === "Everyone" || p.eligible === me.dept) return ui.pill("Eligible: " + esc(p.eligible), "ok");
    return ui.pill("Outside " + esc(p.eligible) + ": the owner decides", "warn");
  }

  function pkgCard(p, me, o) {
    const holds = myGroups(me).includes(p.group);
    const pend = FD.state.requests.find((r) => r.who === me.id && r.pkg === p.id && r.status === "pending");
    const open = get("my.reqOpen", null) === p.id;
    const can = FD.can("change");
    let action;
    if (holds) action = ui.pill("You already have this", "ok");
    else if (pend) action = `<span class="mute" style="font-size:12.5px">Request ${ui.trace(pend.id)} is waiting for ${esc(pend.approver)}</span>`;
    else action = ui.btn("Request", "my.req", { arg: p.id, kind: "p", icon: "plus", disabled: !can, title: can ? "" : "This role cannot make changes" });
    return `<div class="card ${o && o.best ? "hero" : ""}" style="padding:16px">
      <div style="display:flex;gap:12px;align-items:flex-start;flex-wrap:wrap">
        <div class="ic">${FD.icon("key")}</div>
        <div style="flex:1;min-width:200px"><b style="font-size:15px">${esc(p.name)}</b><div class="mute mono" style="margin-top:2px;overflow-wrap:anywhere">${esc(p.resource)}</div></div>
        <div>${action}</div>
      </div>
      <div style="margin-top:12px">${ui.kv([
        ["Rights", esc(p.rights)],
        ["Owner", esc(p.owner) + " decides"],
        ["Ends", "After " + esc(p.expiry) + ", automatically"],
        ["Allowed by", ui.intentLink(p.intent) + ' <span class="mute">' + esc(FD.intent(p.intent).sentence.split(".")[0]) + ".</span>"],
        ["Eligibility", eligibility(p, me)]
      ])}</div>
      ${open ? `<div class="field" style="margin-top:14px"><label for="my-reason">Why do you need it? ${esc(p.owner)} reads this.</label>
        <div class="input"><textarea id="my-reason" rows="2" placeholder="For example: month-end close, Plant-B budget review"></textarea></div>
        <div style="display:flex;gap:8px;flex-wrap:wrap">${ui.btn("Submit request", "my.submit", { arg: p.id, kind: "p", icon: "arrow" })}${ui.btn("Cancel", "my.req", { arg: p.id, kind: "ghost" })}</div></div>` : ""}
    </div>`;
  }

  function recoveryPanel(me) {
    const revoked = get("my.revoked", false);
    const first = esc(me.name.split(" ")[0]);
    return ui.card({ title: "New or lost phone", sub: "You can fix this yourself in a few minutes. Nothing here needs a ticket.", icon: "key", cls: "hero" }, `
      <div class="grid g2">
        <div class="card flat" style="padding:14px"><b>1. Stop the lost phone from signing in</b>
          <p class="mute" style="margin:6px 0 12px;font-size:13px">This signs the old device out of AD, Okta and Entra and removes it as a sign-in method.</p>
          ${revoked ? ui.pill("Sessions revoked at " + esc(get("my.revokedAt", FD.now())), "ok") : ui.btn("Revoke the lost device's sessions", "my.revoke", { kind: "d", icon: "lock", disabled: !FD.can("change") })}</div>
        <div class="card flat" style="padding:14px"><b>2. Set up your new phone</b>
          <p class="mute" style="margin:6px 0 12px;font-size:13px">Pick whichever is easier for you, ${first}. Either way you re-enroll a passkey on the new phone.</p>
          <div style="display:flex;gap:8px;flex-wrap:wrap">
            ${ui.btn("Verify by email", "toast", { arg: "We sent a one-time link to your verified email on file (p***@harborview.example). It works once and expires in 15 minutes.", icon: "bell", kind: "p", disabled: !FD.can("change") })}
            ${ui.btn("Ask my manager for a Temporary Access Pass", "toast", { arg: "Request sent to your manager. A Temporary Access Pass works once and lasts 1 hour.", icon: "user", disabled: !FD.can("change") })}</div></div>
      </div>
      <div class="banner" style="margin-top:14px">${FD.icon("info")}<div>The help desk cannot see your passkey or your old codes. If neither option works, open a case and they will verify you by a call to your manager. Recovery follows ${ui.intentLink("INT-014")}.</div></div>`);
  }

  function results(q, me, arg) {
    const sel = get("my.sel", null);
    const recovery = isRecoveryText(q) || (arg === "recovery" && !q);
    if (recovery) return recoveryPanel(me);
    if (sel && FD.pkg(sel)) {
      return `<div class="mt"><div class="pg" style="padding-left:0">Best match</div>${pkgCard(FD.pkg(sel), me, { best: true })}<p class="mute" style="margin-top:10px;font-size:12.5px">Not what you meant? ${ui.btn("See other packages", "my.clear", { kind: "ghost", sm: true })}</p></div>`;
    }
    if (!q) return "";
    const m = matchPackages(q);
    if (m.length === 1) return `<div class="mt"><div class="pg" style="padding-left:0">This looks like what you need</div>${pkgCard(m[0], me, { best: true })}</div>`;
    if (m.length > 1) return `<div class="mt"><div class="pg" style="padding-left:0">${m.length} packages could fit. Which one do you mean?</div><div class="grid g2">${m.map((p) => pkgCard(p, me)).join("")}</div></div>`;
    return `<div class="mt">${ui.banner("Nothing matched “" + esc(q) + "”. Here is everything you can ask for. If it is not listed, name the system or folder and your manager can open a request for you.", "warn")}<div class="grid g2 mt">${D.packages.map((p) => pkgCard(p, me)).join("")}</div></div>`;
  }

  FD.view("my", {
    render(state) {
      const me = FD.me(); syncArg(state.arg);
      const q = get("my.q", "");
      const hr = new Date().getHours(); const greet = hr < 12 ? "Good morning" : hr < 18 ? "Good afternoon" : "Good evening";
      const first = esc(me.name.split(" ")[0]);
      const mfa = me.mfa || "Passkey"; const pwd = me.pwdAge == null ? 24 : me.pwdAge; const lastIn = me.lastSignIn || "Today 08:02";
      const phishRes = /passkey|fido/i.test(mfa);
      const pwdLeft = Math.max(0, 90 - pwd);
      const removed = get("my.removed", []); const notme = get("my.notme", []);
      const groups = myGroups(me).filter((g) => !removed.includes(g));
      const sug = D.packages.find((p) => p.suggested);
      const sugHeld = sug && myGroups(me).includes(sug.group);

      const hero = ui.card({ cls: "hero" }, `
        <div style="display:flex;justify-content:space-between;align-items:flex-start;gap:12px;flex-wrap:wrap">
          <div><div class="crumb">${esc(me.title)} · ${esc(me.dept)}</div><p style="font-size:28px;line-height:1.2;letter-spacing:-.6px;font-weight:680">${greet}, ${first}.</p>
          <p class="mute" style="margin-top:6px;max-width:620px">${me.risk && me.risk.length ? "One thing to look at: " + esc(me.risk[0]) + "." : "Your account looks healthy. Nothing needs your attention."}</p></div>
          ${ui.pill(esc(me.status || "Enabled"), me.status === "Locked" ? "crit" : "ok")}
        </div>
        <div style="margin-top:18px"><label for="my-q" style="font-size:13px;font-weight:600">What do you need?</label>
        <div class="input" style="margin-top:8px;padding:13px 15px">${FD.icon("search")}<input id="my-q" type="text" autocomplete="off" placeholder="Try “I need access to the budget folder”" value="${esc(q)}">${ui.btn("Find it", "my.ask", { kind: "p", sm: true })}</div>
        <div class="chips" style="margin-top:10px">${["I need access to the budget folder", "I need a VPN for travel", "I lost my phone"].map((s) => `<button class="pill plain" data-act="my.try" data-arg="${esc(s)}" style="cursor:pointer">${esc(s)}</button>`).join("")}</div></div>
        <p class="dim" style="font-size:12px;margin-top:12px">Matching uses package names and keywords. It never grants anything: every request goes to the owner, then runs as a flight you can see.</p>`);

      const stats = `<div class="grid g3 mt">
        ${ui.stat({ label: "Sign-in method", icon: "key", value: esc(mfa), cls: phishRes ? "ok" : "warn", sub: phishRes ? "Resists phishing" : "Push can be tricked. A passkey is stronger; you can add one in Settings." })}
        ${ui.stat({ label: "Password age", icon: "clock", value: pwd + " days", cls: pwdLeft < 15 ? "warn" : "", sub: pwdLeft ? "Next change due in about " + pwdLeft + " days" : "Change it today" })}
        ${ui.stat({ label: "Last sign-in", icon: "user", value: esc(lastIn), sub: "From your usual device" })}</div>`;

      const accessRows = groups.map((g) => {
        const d = lastUsedDays(g); const unused = d >= 90;
        return `<div class="li"><div class="t"><b class="mono" style="font-size:13px">${esc(g)}</b><small>Last used: ${lastUsedLabel(d)}${unused ? " · grants more than you have used" : ""}</small></div>${unused ? ui.pill("Unused", "warn") + ui.btn("Remove", "my.remove", { arg: g, sm: true, disabled: !FD.can("change") }) : ""}</div>`;
      }).join("");
      const yourAccess = ui.card({ title: "Your access", sub: groups.length + " groups across " + ((me.accounts && me.accounts.length) ? me.accounts.join(", ") : "AD, Okta") + ". Unused access can be removed here. You can ask for it again later.", icon: "lock" }, `<div class="list">${accessRows || ui.empty("No groups left.")}</div>`);

      const suggest = sug ? ui.card({ title: "Suggested for your team", sub: "People in " + esc(me.dept === "Finance" ? "Finance" : "your team") + " usually have this.", icon: "sparkle" }, `
        <div class="li" style="display:flex;gap:12px;align-items:center;flex-wrap:wrap"><div class="t"><b>${esc(sug.name)}</b><small>${esc(sug.resource)} · ${esc(sug.rights)} · ${esc(sug.owner)} decides</small></div>
        ${sugHeld ? ui.pill("You have it", "ok") : ui.btn("Take a look", null, { go: "my/" + sug.id, sm: true, kind: "p" })}</div>`) : "";

      const devices = ui.card({ title: "Your devices", icon: "panel", right: ui.btn("Lost one?", null, { go: "my/recovery", sm: true, kind: "ghost" }) }, `<div class="list">
        <div class="li"><div class="t"><b>MacBook Pro · HV-LT-0388</b><small>Compliant · disk encrypted · passkey on this device</small></div>${ui.pill("Compliant", "ok")}</div>
        <div class="li"><div class="t"><b>iPhone 15 · Authenticator</b><small>Registered 8 months ago</small></div>${get("my.revoked", false) ? ui.pill("Revoked", "crit") : ui.pill("Active", "ok")}</div>
        <div class="li"><div class="t"><b>Security key · USB-C</b><small>Backup sign-in method</small></div>${ui.pill("Active", "ok")}</div></div>`);

      const signIns = [["s1", "Today 07:42", "MacBook Pro · Chicago, IL", "Passkey", true], ["s2", "Yesterday 17:08", "iPhone 15 · Chicago, IL", "Push, number match", true], ["s3", "Nov 19, 22:51", "Chrome on Windows · Columbus, OH", "Password + push", false]];
      const sign = ui.card({ title: "Recent sign-ins", sub: "If you do not recognize one, say so. Sessions end and Security is told.", icon: "pulse" }, `<div class="list">${signIns.map(([id, t, w, how, usual]) => `<div class="li"><div class="t"><b>${esc(w)}</b><small>${esc(t)} · ${esc(how)}${usual ? "" : " · new location"}</small></div>${notme.includes(id) ? ui.pill("Reported", "crit") : ui.btn("Not me", "my.notme", { arg: id, sm: true, kind: usual ? "" : "d", disabled: !FD.can("change") })}</div>`).join("")}</div>`);

      return ui.page({ crumb: "<b>My access</b> · " + esc(me.name), title: "Your access, in one place.", sub: "Ask for what you need in plain words. Each request shows who decides, what you get and when it ends." }) +
        hero + results(q, me, state.arg) + stats +
        `<div class="grid g-main mt"><div>${yourAccess}</div><div style="display:grid;gap:var(--gap);align-content:start">${suggest}${devices}${sign}</div></div>`;
    },
    mount(el) {
      const inp = el.querySelector("#my-q");
      if (inp) inp.addEventListener("keydown", (e) => { if (e.key === "Enter") { e.preventDefault(); FD.actions["my.ask"](); } });
      const r = el.querySelector("#my-reason"); if (r) r.focus();
    }
  });

  const ask = (text) => {
    put("my.q", text); put("my.sel", null); put("my.reqOpen", null);
    if (FD.state.arg) FD.go("my"); else FD.render();
  };
  FD.action("my.ask", () => { const i = document.getElementById("my-q"); ask(i ? i.value.trim() : ""); });
  FD.action("my.try", (t) => ask(t));
  FD.action("my.clear", () => { put("my.sel", null); put("my.q", ""); if (FD.state.arg) FD.go("my"); else FD.render(); });
  FD.action("my.req", (id) => { put("my.reqOpen", get("my.reqOpen", null) === id ? null : id); FD.render(); });
  FD.action("my.submit", (id) => {
    const el = document.getElementById("my-reason"); const reason = el ? el.value.trim() : "";
    if (!reason) { FD.toast("Add a short reason so the approver can decide."); if (el) el.focus(); return; }
    const rid = FD.submitRequest(id, reason);
    put("my.reqOpen", null); FD.go("requests/" + rid);
  });
  FD.action("my.remove", (g) => { put("my.removed", get("my.removed", []).concat(g)); FD.toast("Removed " + g + ". Undo is available for 30 days. You can request it again any time."); FD.render(); });
  FD.action("my.notme", (id) => { put("my.notme", get("my.notme", []).concat(id)); FD.toast("Thanks. That session is signed out, your password is marked for reset and Security has been told."); FD.render(); });
  FD.action("my.revoke", () => { put("my.revoked", true); put("my.revokedAt", FD.now()); FD.toast("The lost device is signed out everywhere and removed as a sign-in method."); FD.render(); });
})();
