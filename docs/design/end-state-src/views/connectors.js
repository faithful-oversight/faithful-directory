/* Faithful Directory — Connectors: AD domains, Okta, Entra, HR, ITSM, agent. */
(function () {
  const FD = window.FD; const ui = FD.ui; const esc = FD.esc;
  const icons = { "Active Directory": "server", "Okta": "key", "Microsoft Entra ID": "shield", "HR source": "users", "ITSM": "headset", "Agent": "zap" };
  const perms = {
    "hq.harborview.example": ["Delegated on 14 OUs: create and disable users, reset passwords for Tier 2, change group membership", "No rights over Tier 0 in this deployment", "Reads the whole domain; writes only where INT-014 and INT-021 allow"],
    "plant.harborview.example": ["Delegated on 6 OUs: users, groups and password policy for plant staff", "No rights over Tier 0 in this deployment"],
    "lab.harborview.example": ["Delegated on 3 OUs: users and groups in the lab", "No rights over Tier 0 in this deployment"],
    "harborview.okta.com": ["OAuth service app with 6 scopes: users, groups, apps and sessions", "Cannot change Okta administrator roles"],
    "Harborview tenant": ["Microsoft Graph application permissions: users, groups, sign-in methods (delta read)", "Cannot manage Global Administrator or privileged roles"],
    "Workday": ["Read-only: joiner, mover and leaver events", "Writes nothing back to Workday"],
    "ServiceNow": ["Reads tickets; adds work notes and closes tickets it opened", "Cannot create or change users in ServiceNow"],
    "Windows agent (HV-MGT-01)": ["Runs as a gMSA with JEA endpoints: GPO, AD CS and LAPS tasks only", "No interactive logon; no domain admin membership"]
  };
  const tests = {
    "hq.harborview.example": "LDAPS bind and Kerberos ticket succeeded on 6 of 6 domain controllers.",
    "plant.harborview.example": "LDAPS bind and Kerberos ticket succeeded on 5 of 5 domain controllers.",
    "lab.harborview.example": "LAB-DC1 and LAB-DC3 answered. LAB-DC2 answered but its data is 14 min behind, so it stays marked stale."
  };

  FD.view("connectors", {
    render(state) {
      const ro = !FD.can("change"); const open = FD.state.ui["con.open"] || {}; const cs = FD.data.connectors;
      const lab = cs.find((c) => c.status === "warn");
      const card = (c) => `<section class="card" style="display:flex;flex-direction:column;gap:10px"><div style="display:flex;align-items:center;gap:10px"><div class="ic" style="width:34px;height:34px;border-radius:9px;background:var(--acc-soft);color:var(--acc-2);display:grid;place-items:center;flex:none">${FD.icon(icons[c.type] || "plug").replace("<svg", '<svg style="width:18px;height:18px"')}</div><div style="min-width:0;flex:1"><b style="display:block;overflow:hidden;text-overflow:ellipsis">${esc(c.name)}</b><span class="mute" style="font-size:12.5px">${esc(c.type)}</span></div>${ui.statusPill(c.status)}</div>
        ${ui.kv([["Last sync", esc(c.sync)], ["Detail", esc(c.detail)]])}
        <div><div class="mute" style="font-size:12px;text-transform:uppercase;letter-spacing:.8px;margin-bottom:4px">Permissions it holds</div><div style="font-size:13px">${esc((perms[c.name] || ["Not reported"])[0])}${(perms[c.name] || []).length > 1 ? "." : ""}</div>${open[c.name] ? `<ul style="padding-left:18px;margin-top:6px;font-size:13px;display:grid;gap:4px">${(perms[c.name] || []).slice(1).map((p) => `<li>${esc(p)}</li>`).join("")}</ul>` : ""}</div>
        <div style="display:flex;gap:6px;flex-wrap:wrap;margin-top:auto">${ui.btn("Test", "connectors.test", { arg: c.name, sm: true, disabled: ro })}${ui.btn("Re-sync", "connectors.sync", { arg: c.name, sm: true, disabled: ro })}${ui.btn(open[c.name] ? "Hide permissions" : "View permissions", "connectors.perms", { arg: c.name, sm: true, kind: "ghost" })}</div></section>`;
      return ui.page({ crumb: "Platform", title: "Everything Faithful Directory is connected to.", sub: "Each connector holds the least it needs. If one stops answering, its data is marked stale rather than shown as current." }) +
        (lab ? ui.banner(`<b>lab.harborview.example needs attention.</b> LAB-DC2 replication is lagging by 14 min. Faithful Directory reads from LAB-DC1 meanwhile, and anything that came from LAB-DC2 is marked stale. Changes to the lab domain wait for replication to catch up before they are read back.`, "warn") + `<div style="height:14px"></div>` : "") +
        `<div class="grid g3">${cs.map(card).join("")}</div>`;
    }
  });
  FD.action("connectors.test", (n) => FD.toast(`${n}: ${tests[n] || "Connection answered, credentials accepted, permissions match what is listed."}`));
  FD.action("connectors.sync", (n) => FD.toast(n === "lab.harborview.example" ? "lab.harborview.example: re-sync started from LAB-DC1. LAB-DC2 data stays stale until it catches up." : `${n}: re-sync started. Only changes since the last sync are read.`));
  FD.action("connectors.perms", (n) => { const o = FD.state.ui["con.open"] || {}; o[n] = !o[n]; FD.state.ui["con.open"] = o; FD.render(); });
})();
