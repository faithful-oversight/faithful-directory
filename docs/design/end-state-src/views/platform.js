/* Faithful Directory — Platform (operator home): version, update flight, nodes, deployment, supply chain, backups. */
(function () {
  const FD = window.FD; const ui = FD.ui; const esc = FD.esc;

  const history = [
    { v: "1.4.1", when: "Nov 4", res: ["Succeeded", "ok"], note: "All gates held. Promoted after a 40 min observe window." },
    { v: "1.4.1-rc2", when: "Oct 28", res: ["Rolled back automatically", "crit"], note: "LDAPS handshake gate failed after 41 s. Previous version restored on its own. Nobody was paged." },
    { v: "1.4.0", when: "Oct 9", res: ["Succeeded", "ok"], note: "All gates held." }
  ];
  const profiles = [
    { name: "Binary", icon: "server", d: "Linux, Windows Server, macOS (development only)" },
    { name: "Container", icon: "grid", d: "Distroless image, signed" },
    { name: "Kubernetes", icon: "branch", d: "Helm chart" },
    { name: "Appliance", icon: "shield", d: "VMware OVA, AWS AMI, Azure, GCP, Proxmox/KVM, Hyper-V", cur: "In use: VMware, 3 nodes" },
    { name: "Air gap", icon: "lock", d: "Signed offline update bundle. Nothing has to phone home." }
  ];

  FD.view("platform", {
    render(state) {
      const f = FD.flight("FLT-1840");
      const promoted = f && f.stage === "promoted"; const rolled = f && f.stage === "rolledback";
      const running = promoted ? "1.4.2" : "1.4.1";
      const n3 = rolled ? "1.4.1" : "1.4.2";
      const closed = !f || promoted || rolled;
      const ro = !FD.can("change");
      const flightCard = f ? ui.card({ title: `Update in flight: ${esc(f.title)}`, sub: `${ui.flightLink(f.id)} · ${esc(f.scope)} · started ${esc(f.started)} by ${esc(f.by)}`, icon: "flight", right: ui.stagePill(f.held ? "held" : f.stage) },
        `${ui.stages(f.stage)}<p class="mute" style="margin:12px 0 4px">${esc(f.summary)}</p><div style="margin-top:6px">${ui.gates(f.gates)}</div>
        <div style="display:flex;gap:8px;flex-wrap:wrap;margin-top:14px">${ui.btn("Promote", "flight.promote", { arg: f.id, kind: "p", disabled: ro || closed })}${ui.btn(f.held ? "Resume" : "Hold", "flight.hold", { arg: f.id, disabled: ro || closed })}${ui.btn("Roll back", "flight.rollback", { arg: f.id, kind: "d", disabled: ro || closed })}</div>${ro ? `<p class="mute" style="font-size:12px;margin-top:8px">This role can look but not change.</p>` : ""}`) : ui.card({ title: "Update in flight" }, ui.empty("No update is in flight."));

      const nodes = [["node-1", "PostgreSQL primary", running], ["node-2", "PostgreSQL replica", running], ["node-3", "PostgreSQL replica", n3 + (closed ? "" : " (canary, 10% of traffic)")]].map(([n, role, ver]) =>
        `<div class="li"><span class="sev ok"></span><div class="t"><b class="mono">${n}</b><small>${role} · ${ver}</small></div>${ui.pill("Healthy", "ok")}</div>`).join("");

      return ui.page({ crumb: "Platform", title: "Faithful Directory is current and healthy.", sub: "Updates are flights too: a canary node first, gates, and a way back." }) +
        `<div class="grid g-main">${ui.card({ title: "Version", icon: "server", right: ui.pill("HA · 3 nodes", "info") },
          `<div style="display:flex;gap:28px;flex-wrap:wrap;align-items:flex-end"><div><div class="mute" style="font-size:12.5px">Running</div><div style="font-size:30px;font-weight:600;letter-spacing:-.6px">${running}</div></div>
          <div><div class="mute" style="font-size:12.5px">${promoted ? "Previous" : rolled ? "Rolled back" : "In flight"}</div><div style="font-size:30px;font-weight:600;letter-spacing:-.6px;color:var(--mute)">${promoted ? "1.4.1" : "1.4.2"}</div></div>
          <div class="mute" style="font-size:13px;max-width:300px">${promoted ? "1.4.2 is promoted on every node." : rolled ? "1.4.2 was rolled back. node-3 is back on 1.4.1." : `1.4.2 runs on node-3 only (${ui.flightLink("FLT-1840")}).`}</div></div><div style="margin-top:16px">${ui.kv([["Channel", "Stable, signed"], ["Checked for updates", "Today 06:00"], ["Database", "PostgreSQL 16 · replication in sync"]])}</div>`)}
          ${ui.card({ title: "Nodes", sub: "High availability with automatic failover", icon: "server" }, `<div class="list">${nodes}</div>`)}</div>` +
        `<div class="mt">${flightCard}</div>` +
        `<div class="grid g2 mt">${ui.card({ title: "Update history", icon: "clock" }, `<div class="list">${history.map((h) => `<div class="li" style="align-items:flex-start"><span class="sev ${h.res[1]}"></span><div class="t"><b class="mono">${h.v}</b><small style="white-space:normal">${h.when} · ${h.note}</small></div>${ui.pill(h.res[0], h.res[1])}</div>`).join("")}</div>`)}
        ${ui.card({ title: "Backups", icon: "lock", right: ui.btn("Run restore test", "platform.restore", { sm: true, disabled: ro }) }, ui.kv([["Schedule", "Nightly, encrypted"], ["Last backup", "Today 02:00 · verified"], ["Last restore test", `${ui.pill("Passed", "ok")} Nov 21`], ["Keys", "Held by you; not stored with the backup"]]) + `<p class="mute" style="font-size:12.5px;margin-top:10px">A backup you have not restored is a guess. The test restores to a scratch node and compares the ledger chain.</p>`)}</div>` +
        ui.card({ cls: "mt", title: "Deployment profile", sub: "Same product, same screens. Pick the shape that fits where you run it.", icon: "grid" },
          `<div class="grid g3">${profiles.map((p) => `<div class="${p.cur ? "sel" : ""}" style="border:1px solid ${p.cur ? "var(--acc)" : "var(--line)"};background:${p.cur ? "var(--acc-soft)" : "transparent"};border-radius:12px;padding:14px"><div style="display:flex;align-items:center;gap:8px;font-weight:600">${FD.icon(p.icon).replace("<svg", '<svg style="width:17px;height:17px;color:var(--acc-2)"')}${p.name}${p.cur ? `<span style="margin-left:auto">${ui.pill("Current", "acc")}</span>` : ""}</div><p class="mute" style="font-size:12.5px;margin-top:6px">${p.d}</p>${p.cur ? `<p style="font-size:12.5px;margin-top:6px">${p.cur}</p>` : ""}</div>`).join("")}</div>`) +
        ui.card({ cls: "mt", title: "Supply chain", sub: "Checked before any update is installed", icon: "shield" },
          `<div class="grid g4">${[["Sigstore signature", "Verified for 1.4.1 and 1.4.2"], ["SLSA provenance", "Attestation attached to each build"], ["SBOM", "SPDX and CycloneDX, per release"], ["TUF update metadata", "Rollback and freeze protection"]].map(([a, b]) => `<div><div style="font-weight:600">${ui.pill("Verified", "ok")} </div><div style="margin-top:6px;font-weight:600">${a}</div><div class="mute" style="font-size:12.5px">${b}</div></div>`).join("")}</div>`);
    }
  });
  FD.action("platform.restore", () => FD.toast("Restore test started on a scratch node. It checks the database and the ledger chain, then reports here. Takes about 12 minutes."));
})();
