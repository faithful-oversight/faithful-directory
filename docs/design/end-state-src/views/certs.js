/* Faithful Directory — Certificates: inventory, renewal modes, renewals as flights. */
(function () {
  const FD = window.FD; const ui = FD.ui; const esc = FD.esc;
  const fixes = { "Node mTLS (3)": "Rotates daily" };

  FD.view("certs", {
    render(state) {
      const ro = !FD.can("change"); const renewed = FD.state.ui["certs.renewed"] || {};
      const certs = FD.data.certs; const soon = certs.filter((c) => c.days <= 14 && !(c.name in fixes));
      const rows = certs.map((c) => {
        const auto = c.name in fixes; const warn = c.days <= 14 && !auto;
        const fm = /FLT-\d+/.exec(c.mode); const fid = renewed[c.name] || (fm ? fm[0] : null);
        const mode = fid ? `${esc(c.mode.replace(/FLT-\d+/, "").trim() || "Renewing")} ${ui.flightLink(fid)}` : esc(c.mode);
        const pct = Math.min(100, Math.round(c.days / 90 * 100));
        return `<tr><td><b>${esc(c.name)}</b><div class="mute" style="font-size:12px">${esc(c.use)}</div></td><td style="min-width:150px"><div style="display:flex;align-items:center;gap:8px"><div style="flex:1;min-width:60px">${ui.bar(pct, warn ? "warn" : "ok")}</div>${ui.pill(c.days + (c.days === 1 ? " day" : " days"), warn ? "warn" : "ok")}</div></td><td>${esc(c.issuer)}</td><td>${mode}</td><td>${ui.btn("Renew now", "certs.renew", { arg: c.name, sm: true, disabled: ro || !!fid || auto, title: auto ? "Rotates by itself every day" : "" })}</td></tr>`;
      });
      return ui.page({ crumb: "Platform", title: "Certificates renew before they expire.", sub: "Every renewal is a flight: issue, install, check that clients still connect, then retire the old one." }) +
        (soon.length ? ui.banner(`<b>${soon.map((c) => esc(c.name)).join(", ")}</b> ${soon.length === 1 ? "has" : "have"} 14 days or fewer left. ${renewed[soon[0].name] ? "A renewal flight is running." : "Renewal has started but has not finished; renew now to run it as a flight."}`, "warn") + `<div style="height:14px"></div>` : "") +
        ui.card({ title: "Inventory", sub: `${certs.length} items · bars show days left out of 90`, icon: "lock" }, ui.table(["Certificate", "Days left", "Issuer", "Mode", ""], rows)) +
        `<div class="grid g2 mt">${ui.card({ title: "ACME", icon: "key" }, `<p class="mute" style="font-size:13px">Certificates for web endpoints are issued through ACME, from the internal step-ca or a public CA such as Let's Encrypt. Challenges run from the node that needs the certificate.</p>`)}
        ${ui.card({ title: "AD CS through the Windows agent", icon: "server" }, `<p class="mute" style="font-size:13px">Certificates from Harborview Issuing CA are requested by the Windows agent on HV-MGT-01, using its gMSA and a constrained template. Faithful Directory never holds the CA's private key.</p>`)}</div>`;
    }
  });

  FD.action("certs.renew", (name) => {
    const r = FD.state.ui["certs.renewed"] || {}; if (r[name]) return;
    const fid = "FLT-" + (1860 + Object.keys(r).length); const id = FD.nextId();
    r[name] = fid; FD.state.ui["certs.renewed"] = r;
    FD.state.flights.unshift({ id: fid, fresh: true, kind: "certificate", title: `Renew ${name}`, scope: name, stage: "canary", intent: null, trace: id, started: "Just now", by: FD.role().who,
      summary: "New certificate is installed next to the old one. The old one stays valid until clients are seen using the new one.",
      gates: [{ l: "Handshake with new certificate", v: "ok", lim: "ok", p: 100, s: "ok" }, { l: "Chain and SAN check", v: "ok", lim: "ok", p: 100, s: "ok" }, { l: "Overlap left", v: "72 h", lim: "72 h", p: 100, s: "ok" }] });
    FD.addTrace(id, { kind: "request", text: `${FD.role().who} started a renewal for ${name}`, sub: "Renew now" });
    FD.addTrace(id, { kind: "flight", text: `Flight ${fid} in canary`, sub: "Automatic rollback armed", state: "now" });
    FD.toast(`Renewal started as ${fid}. It is a flight, so it has gates and a way back.`); FD.render();
  });
})();
