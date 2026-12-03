/* Settings — appearance (navigation docking, theme, accent, density) and profile */
(function () {
  const FD = window.FD, ui = FD.ui, esc = FD.esc;

  function dockPic(pos, on) {
    const n = { left: '<rect x="2" y="2" width="12" height="36" rx="2"/>', right: '<rect x="46" y="2" width="12" height="36" rx="2"/>', top: '<rect x="2" y="2" width="56" height="8" rx="2"/>', bottom: '<rect x="2" y="30" width="56" height="8" rx="2"/>' }[pos];
    return `<svg width="60" height="40" viewBox="0 0 60 40" aria-hidden="true"><rect x="1" y="1" width="58" height="38" rx="4" fill="var(--surface2)" stroke="${on ? "var(--acc)" : "var(--line2)"}"/><g fill="${on ? "var(--acc)" : "var(--dim)"}" opacity="${on ? 0.9 : 0.6}">${n}</g></svg>`;
  }
  const opt = (key, val, label, cur, pic) => `<button class="roleopt ${cur === val ? "on" : ""}" data-act="pref" data-arg="${key}|${val}" aria-pressed="${cur === val}" style="flex-direction:column;align-items:flex-start;gap:8px;min-width:110px">${pic || ""}<b>${label}</b></button>`;
  const sg = (key, val, label, cur, extra = "") => `<button class="${cur === val ? "on" : ""}" data-act="pref" data-arg="${key}|${val}" aria-pressed="${cur === val}" ${extra}>${label}</button>`;
  const sw = (c) => `<span style="width:16px;height:16px;border-radius:50%;background:${c};display:inline-block"></span>`;

  FD.view("settings", {
    render(s) {
      const p = s.prefs, side = p.dock === "left" || p.dock === "right";
      const sysLinks = ["intent", "connectors", "siem", "platform", "automation"].filter((v) => FD.can(v));
      return ui.page({ crumb: "<b>Settings</b>", title: "Make it yours.", sub: "These choices are saved to your profile on the server, so they follow you to any device. Changes apply as you click." }) +
      `<div class="grid g-main">
        <div class="grid" style="gap:var(--gap);align-content:start">
          ${ui.card({ title: "Navigation position", sub: "Where the menu lives on larger screens. On phones it is always a bottom tab bar.", icon: "panel" },
            `<div role="group" aria-label="Navigation position" style="display:flex;gap:10px;flex-wrap:wrap">${["left", "top", "right", "bottom"].map((d) => opt("dock", d, d[0].toUpperCase() + d.slice(1) + (d === "left" ? " (default)" : ""), p.dock, dockPic(d, p.dock === d))).join("")}</div>
            <div style="display:flex;align-items:center;gap:12px;margin-top:16px;flex-wrap:wrap"><span id="set-collapse">Collapse to icons</span>
              <div class="seg" role="group" aria-labelledby="set-collapse">${sg("collapsed", "false", "Expanded", !p.collapsed, side ? "" : "disabled")}${sg("collapsed", "true", "Icons only", !!p.collapsed, side ? "" : "disabled")}</div>
              <span class="mute" style="font-size:12.5px">${side ? "Shortcut: press <kbd>[</kbd>" : "Available when docked left or right"}</span></div>`)}
          ${ui.card({ title: "Theme and accent", icon: "sun" },
            `<fieldset class="field"><legend>Theme</legend><div class="seg">${sg("theme", "dark", "Dark", p.theme)}${sg("theme", "light", "Light", p.theme)}</div></fieldset>
             <fieldset class="field" style="margin-top:14px"><legend>Accent</legend><div style="display:flex;gap:10px;flex-wrap:wrap">
              ${opt("accent", "indigo", "Indigo", p.accent, sw("#8b7bff"))}${opt("accent", "teal", "Teal", p.accent, sw("#2fd6b8"))}${opt("accent", "brass", "Faithful Oversight brass", p.accent, sw("#d4ac5c"))}</div></fieldset>
             <fieldset class="field" style="margin-top:14px"><legend>Density</legend><div class="seg">${sg("density", "comfortable", "Comfortable", p.density)}${sg("density", "compact", "Compact", p.density)}</div></fieldset>
             <p class="mute" style="font-size:12.5px;margin-top:14px">Status colors never carry meaning alone; every state also has a word or icon. Motion follows your system's reduced-motion setting.</p>`)}
        </div>
        <div class="grid" style="gap:var(--gap);align-content:start">
          ${ui.card({ title: "You", icon: "user" }, `<div style="display:flex;gap:12px;align-items:center;margin-bottom:12px">${ui.av(FD.role().who, 44)}<div><b>${esc(FD.role().who)}</b><div class="mute" style="font-size:13px">${esc(FD.role().label)} · ${esc(FD.role().hint)}</div></div></div>` +
            ui.kv([["Signed in with", "Harborview SSO · passkey"], ["Session", "Ends after 8 hours or 30 minutes idle"], ["Step-up", "Asked again for sensitive actions"]]))}
          ${ui.card({ title: "Notifications", icon: "bell" }, `<div class="list">${[["Decisions waiting for me", true], ["Flights I started change stage", true], ["Drift on intents I own", true], ["Weekly briefing email", false]].map(([t, on], i) => `<div class="li"><div class="t"><b id="notif-${i}" style="font-weight:500">${t}</b></div><div class="seg" role="group" aria-labelledby="notif-${i}"><button class="${on ? "on" : ""}" aria-pressed="${on}" data-act="toast" data-arg="Saved.">On</button><button class="${on ? "" : "on"}" aria-pressed="${!on}" data-act="toast" data-arg="Saved.">Off</button></div></div>`).join("")}</div>`)}
          ${sysLinks.length ? ui.card({ title: "System settings", sub: "Shown because your role manages these.", icon: "gear" }, `<div class="list">${sysLinks.map((v) => `<div class="li click" data-go="${v}"><span class="ic">${FD.icon(FD.sections[v].icon)}</span><div class="t"><b>${FD.sections[v].label}</b></div>${FD.icon("arrow")}</div>`).join("")}</div>`) : ""}
        </div>
      </div>`;
    }
  });
})();
