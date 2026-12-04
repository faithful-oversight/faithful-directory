#!/usr/bin/env python3
"""Render the preview in headless Chromium and fail on:
  - any page error, failed-to-draw banner, empty or missing view, or broken trace link;
  - any axe-core serious or critical violation (WCAG 2.0/2.1/2.2 A and AA rules plus best practice);
  - any design-token contrast pair below WCAG AA (contrast.py);
  - text below 12px, an icon button below 44px at 390px, a heading level that jumps, tabs that do not follow the APG
    keyboard pattern, or a skip link that is not first, visible on focus and effective.
  - a font that did not really load (document.fonts.ready, then check() and status "loaded" for every family and weight in use),
    or any request that is not file:, data: or about: (the preview must make no network request);
  - topology animation still running under prefers-reduced-motion, a legacy saved accent that changes the brass accent or
    overflows at 390px, or the Preview label missing on a phone.
It runs every role x view (plus detail routes, every tab, and the open command bar / role switcher / More sheet) at
390px and 1366px, in dark and light.

axe-core is a check-time dev tool only (MPL-2.0). It is installed from the pinned a11y/package-lock.json with
`npm ci --ignore-scripts` in a11y/, injected from node_modules, and never bundled into the shipped HTML.
If Playwright, Chrome or axe-core is missing the check exits 2 and says what is missing. It never passes without running.

Usage: python3 check.py [--shots DIR]"""
import sys, pathlib, json, hashlib, os, re
here = pathlib.Path(__file__).resolve().parent
sys.path.insert(0, str(here))
import contrast

AXE_VERSION = "4.14.1"
AXE_MIN_SHA256 = "29348999450cdf2849a8e70b7912fc2da85a849da39c0d0d5394f51d4a9ed95c"  # node_modules/axe-core/axe.min.js
AXE_JS = here / "a11y" / "node_modules" / "axe-core" / "axe.min.js"
BLOCKING = {"serious", "critical"}
VIEWPORTS = [(390, 844), (1366, 768)]
THEMES = contrast.THEMES


def missing(msg):
    print(json.dumps({"errors": [], "missing": msg}, indent=1))
    sys.exit(2)


try:
    from playwright.sync_api import sync_playwright
except ImportError:
    missing("Python package 'playwright' is not installed (pip install playwright)")
if not AXE_JS.exists():
    missing(f"axe-core {AXE_VERSION} is not installed: run `npm ci --ignore-scripts` in {AXE_JS.parents[2]}")
digest = hashlib.sha256(AXE_JS.read_bytes()).hexdigest()
if digest != AXE_MIN_SHA256:
    missing(f"axe.min.js sha256 {digest} does not match the pinned {AXE_MIN_SHA256} (axe-core {AXE_VERSION}); reinstall with npm ci")
lock = json.loads((here / "a11y" / "package-lock.json").read_text())
if lock["packages"]["node_modules/axe-core"]["version"] != AXE_VERSION:
    missing("a11y/package-lock.json pins a different axe-core version than check.py")

url = (here.parent / "faithful-directory-end-state.html").as_uri()
shots = pathlib.Path(sys.argv[sys.argv.index("--shots") + 1]) if "--shots" in sys.argv else None
errors, notes = [], {}
axe_runs = 0
PAGE_CHECKS = r"""() => {
  const out = [];
  const vis = (el) => { const r = el.getClientRects(); const cs = getComputedStyle(el); return r.length && cs.visibility !== "hidden" && cs.display !== "none" && !el.closest("[hidden]") && !(el.closest(".skip") && !el.matches(":focus")); };
  const sel = (el) => el.tagName.toLowerCase() + (el.id ? "#" + el.id : "") + (el.className && typeof el.className === "string" ? "." + el.className.trim().split(/\s+/).join(".") : "");
  // Text under 12px.
  const w = document.createTreeWalker(document.body, NodeFilter.SHOW_TEXT); const small = new Set(); let n;
  while ((n = w.nextNode())) { if (!n.nodeValue.trim()) continue; const el = n.parentElement; if (!el || ["SCRIPT", "STYLE"].includes(el.tagName) || !vis(el)) continue;
    const fs = parseFloat(getComputedStyle(el).fontSize) * (el instanceof SVGElement ? (el.getScreenCTM() || { a: 1 }).a : 1); if (fs < 11.99) small.add(sel(el) + " " + fs.toFixed(1) + "px"); }
  small.forEach((x) => out.push("text under 12px: " + x));
  // Heading levels in the view must not skip a level.
  let prev = 0; document.querySelectorAll("#view h1,#view h2,#view h3,#view h4,#view h5,#view h6").forEach((h) => { if (!vis(h)) return; const l = +h.tagName[1];
    if (prev === 0 && l !== 1) out.push("first heading in the view is h" + l); if (prev && l > prev + 1) out.push("heading jumps h" + prev + " to h" + l + ": " + h.textContent.trim().slice(0, 40)); prev = l; });
  if (document.querySelectorAll("#view h1").length !== 1) out.push("the view needs exactly one h1");
  // Tabs: APG attributes.
  document.querySelectorAll('[role="tablist"]').forEach((tl) => { const tabs = [...tl.querySelectorAll('[role="tab"]')]; const sel1 = tabs.filter((t) => t.getAttribute("aria-selected") === "true");
    if (sel1.length !== 1) out.push("tablist needs exactly one aria-selected tab"); if (tabs.filter((t) => t.tabIndex === 0).length !== 1) out.push("tablist needs exactly one tab in the tab order");
    tabs.forEach((t) => { const c = t.getAttribute("aria-controls"); const panel = c && document.getElementById(c);
      if (!panel || panel.getAttribute("role") !== "tabpanel" || panel.getAttribute("aria-labelledby") !== t.id) out.push("tab " + t.textContent.trim() + " has no matching tabpanel"); }); });
  // Segmented controls: a labelled group of aria-pressed buttons.
  document.querySelectorAll(".seg").forEach((g) => { if (!vis(g)) return;
    if (!(g.closest("fieldset")?.querySelector("legend") || (g.getAttribute("role") === "group" && (g.getAttribute("aria-label") || g.getAttribute("aria-labelledby"))))) out.push("segmented control without a group label: " + g.textContent.trim().slice(0, 30));
    g.querySelectorAll("button").forEach((b) => { if (!b.hasAttribute("aria-pressed")) out.push("segmented button without aria-pressed: " + b.textContent.trim()); }); });
  document.querySelectorAll("fieldset").forEach((f) => { if (!f.querySelector("legend")) out.push("fieldset without legend"); });
  // Icon buttons at phone width.
  if (innerWidth <= 760) document.querySelectorAll(".iconbtn").forEach((b) => { if (!vis(b)) return; const r = b.getBoundingClientRect(); if (r.width < 43.9 || r.height < 43.9) out.push("icon button " + Math.round(r.width) + "x" + Math.round(r.height) + " at phone width: " + (b.getAttribute("aria-label") || b.title)); });
  return out;
}"""

AXE_RUN = """async () => {
  const r = await axe.run(document, { runOnly: { type: "tag", values: ["wcag2a", "wcag2aa", "wcag21a", "wcag21aa", "wcag22aa", "best-practice"] }, resultTypes: ["violations"] });
  return r.violations.map((v) => ({ id: v.id, impact: v.impact, help: v.help, nodes: v.nodes.map((n) => n.target.join(" ")).slice(0, 4), count: v.nodes.length }));
}"""

FONT_SPECS = [f'{wt} 16px "{fam}"' for fam, wts in (("Fraunces", (400, 500, 600)), ("FO Body", (400, 600)), ("IBM Plex Mono", (400,))) for wt in wts]
EXPECTED_FACES = {("Fraunces", "100 900"), ("FO Body", "400"), ("FO Body", "600"), ("IBM Plex Mono", "400")}
FONT_CHECK = """async (specs) => {
  await document.fonts.ready;
  const out = [];
  for (const s of specs) {
    try { await document.fonts.load(s); } catch (e) { out.push("load failed: " + s); continue; }
    if (!document.fonts.check(s)) out.push("document.fonts.check false: " + s);
  }
  await document.fonts.ready;
  const faces = [...document.fonts].map((f) => ({ family: f.family.replace(/"/g, ""), weight: f.weight, status: f.status }));
  faces.forEach((f) => { if (f.status !== "loaded") out.push("FontFace " + f.family + " " + f.weight + " is " + f.status); });
  return { out, faces: faces.map((f) => [f.family, f.weight]) };
}"""
CHIP_JS = """() => { const d = document.querySelector(".demo"); if (!d) return { shown: false };
  const vis = (el) => { const r = el.getBoundingClientRect(), cs = getComputedStyle(el); return r.width > 1 && r.height > 1 && cs.display !== "none" && cs.visibility !== "hidden"; };
  const full = d.querySelector(".demo-full"), short = d.querySelector(".demo-short");
  const name = [...d.childNodes].filter((n) => !(n.nodeType === 1 && n.getAttribute("aria-hidden") === "true")).map((n) => n.textContent).join("").trim();
  const r = d.getBoundingClientRect();
  return { shown: vis(d), shortShown: vis(short), fullShown: vis(full), name, inside: r.left >= 0 && r.right <= innerWidth }; }"""

with sync_playwright() as p:
    try:
        launch = {"executable_path": "/usr/bin/google-chrome"} if os.path.exists("/usr/bin/google-chrome") else {}
        b = p.chromium.launch(args=["--no-sandbox"], **launch)
    except Exception as e:
        missing(f"Chromium could not start: {str(e).splitlines()[0]}")

    def audit(pg, ctx):
        """axe plus the page-level checks for what is on screen now."""
        global axe_runs
        axe_runs += 1
        for v in pg.evaluate(AXE_RUN):
            line = f"{ctx}: axe {v['impact']} {v['id']} ({v['count']}x) {v['help']} -> {'; '.join(v['nodes'])}"
            if v["impact"] in BLOCKING:
                errors.append(line)
            else:
                notes[v["id"]] = notes.get(v["id"], 0) + 1
        for msg in pg.evaluate(PAGE_CHECKS):
            errors.append(f"{ctx}: {msg}")

    def settle(pg):
        """Wait for fonts and two animation frames instead of a fixed sleep."""
        pg.evaluate("document.fonts.ready.then(() => new Promise((r) => requestAnimationFrame(() => requestAnimationFrame(r))))")

    def visit(pg, route):
        pg.evaluate(f"FD.go({json.dumps(route)})"); settle(pg)

    def audit_view(pg, ctx, route, tabs=True):
        visit(pg, route)
        audit(pg, f"{ctx} {route}")
        if tabs:
            ids = pg.evaluate("[...document.querySelectorAll('#view [role=tab]')].map((t) => t.id)")
            for tid in ids:
                pg.evaluate(f"document.getElementById({json.dumps(tid)}).click()"); settle(pg)
                audit(pg, f"{ctx} {route} [{tid}]")

    def detail_routes(pg, role):
        """One detail route per view that has one, built from the synthetic data."""
        want = pg.evaluate(f"""(() => {{ const D = FD.data, c = FD.roleCfg['{role}'].views, r = FD.state.requests, o = {{}};
          if (c.includes('intent')) o.intent = D.intents[0].id; if (c.includes('flights')) o.flights = FD.state.flights[0].id; if (c.includes('people')) o.people = D.people[0].id;
          if (c.includes('cases')) o.cases = D.cases[0].id; if (c.includes('requests')) o.requests = r[0].id; if (c.includes('decisions')) o.decisions = (r.find((x) => x.status === 'pending') || r[0]).id;
          if (c.includes('evidence')) o.evidence = r[0].id; return o; }})()""")
        return [f"{k}/{v}" for k, v in want.items()]

    def new_context(w, h, **kw):
        """A context that fails the run on any request that is not file:, data: or about: and never lets one out."""
        ctx = b.new_context(viewport={"width": w, "height": h}, **kw)
        def block(route):
            errors.append(f"network request: {route.request.url[:100]}"); route.abort()
        ctx.route(lambda u: not u.startswith(("file:", "data:", "about:")), block)
        return ctx

    first = True
    for (w, h) in VIEWPORTS:
        pg = new_context(w, h).new_page()
        pg.on("pageerror", lambda e: errors.append(f"pageerror: {e}"))
        pg.on("console", lambda m: m.type == "error" and errors.append(f"console: {m.text}"))
        pg.goto(url)
        pg.add_script_tag(path=str(AXE_JS))
        # Fonts: all four embedded faces decode and load, for every family and weight in use.
        fc = pg.evaluate(FONT_CHECK, FONT_SPECS)
        errors += [f"{w}px: {m}" for m in fc["out"]]
        if {(f, wt) for f, wt in fc["faces"]} != EXPECTED_FACES: errors.append(f"{w}px: declared font faces are {sorted(map(tuple, fc['faces']))}")
        # The Preview label stays visible: the full label on desktop, a compact "Preview" with the same accessible name on a phone.
        chip = pg.evaluate(CHIP_JS)
        if not chip["shown"] or chip["name"] != "Preview \u00b7 synthetic data" or not chip["inside"]: errors.append(f"{w}px: Preview label missing or wrong: {chip}")
        elif w <= 760 and not (chip["shortShown"] and not chip["fullShown"]): errors.append(f"{w}px: phone should show the compact 'Preview' label: {chip}")
        elif w > 760 and not chip["fullShown"]: errors.append(f"{w}px: desktop should show the full Preview label: {chip}")
        # Skip link: first focusable element, visible on focus, moves focus to #view without changing the route.
        hash0 = pg.evaluate("location.hash")
        pg.keyboard.press("Tab")
        sk = pg.evaluate("(() => { const a = document.activeElement; const r = a.getBoundingClientRect(); return { skip: a.classList.contains('skip'), text: a.textContent.trim(), onscreen: r.top >= 0 && r.left >= 0 && r.bottom <= innerHeight && r.right <= innerWidth && r.width > 0 }; })()")
        if not sk["skip"] or sk["text"] != "Skip to content": errors.append(f"{w}px: first Tab does not reach the 'Skip to content' link")
        elif not sk["onscreen"]: errors.append(f"{w}px: skip link is not visible when focused")
        pg.keyboard.press("Enter")
        if pg.evaluate("document.activeElement.id") != "view": errors.append(f"{w}px: skip link does not move focus to #view")
        if pg.evaluate("location.hash") != hash0: errors.append(f"{w}px: skip link changed the route")
        roles = pg.evaluate("Object.keys(FD.roleCfg)")
        for theme in THEMES:
            pg.evaluate(f"FD.state.prefs.theme='{theme}'")
            for role in roles:
                pg.evaluate(f"FD.state.role='{role}'")
                views = pg.evaluate(f"FD.roleCfg['{role}'].views.concat(['settings'])")
                for v in views:
                    ctx = f"{w}px/{theme}/{role}"
                    audit_view(pg, ctx, v)
                    bad = pg.evaluate("!!document.querySelector('#view .banner.crit') && document.querySelector('#view').innerText.includes('failed to draw')")
                    empty = pg.evaluate("document.querySelector('#view').innerText.trim().length < 40")
                    notyet = pg.evaluate("document.querySelector('#view').innerText.includes('not in the preview yet')")
                    if bad or empty or notyet: errors.append(f"{role}/{v}: {'draw error' if bad else 'empty' if empty else 'missing view'}")
                    if shots and role == "admin" and theme == "dark": shots.mkdir(parents=True, exist_ok=True); pg.screenshot(path=str(shots / f"{role}-{v}-{w}.png"))
                for r in detail_routes(pg, role):
                    audit_view(pg, f"{w}px/{theme}/{role}", r)
            # Overlays: command bar, role switcher, and the phone More sheet and section list.
            pg.evaluate("FD.state.role='admin'"); visit(pg, "overview")
            for name, js in (("command bar", "FD.actions.palette()"), ("role switcher", "FD.actions['role.open']()"),
                             ("more sheet", "FD.actions['more.open']()"), ("more sections", "FD.actions['nav.more']('platform,certs,connectors')")):
                if name == "more sheet" and w > 760: continue
                pg.evaluate(js); settle(pg)
                audit(pg, f"{w}px/{theme}/admin {name}")
                pg.keyboard.press("Escape")
        pg.evaluate("FD.state.prefs.theme='dark'")
        if first:
            first = False
            # Roles without the Evidence workspace must get a scoped trace, never a dead link to it.
            pg.evaluate("FD.state.role='employee'")
            rid = pg.evaluate("FD.state.requests.find(r => r.who === FD.me().id).id")
            pg.evaluate(f"FD.go('requests/{rid}')"); settle(pg)
            if pg.evaluate("!!document.querySelector('#view a[href^=\"#/evidence\"]')"): errors.append("employee/requests: link to Evidence")
            if pg.evaluate("document.querySelector('[data-testid=trace-id]')?.textContent") != rid or not pg.evaluate("document.querySelectorAll('#view .trace .tr').length > 1"):
                errors.append("employee/requests: scoped trace panel missing")
            # A correlation that is not a request must not link to Requests or Evidence for these roles.
            for role in ("employee", "approver"):
                pg.evaluate(f"FD.state.role='{role}'")
                other = pg.evaluate("FD.data.flights[0].trace")
                if pg.evaluate(f"FD.state.requests.some(r => r.id === '{other}')"): errors.append(f"{role}: sample flight correlation is a request")
                html = pg.evaluate(f"FD.ui.trace('{other}')")
                if "<a " in html or "href" in html: errors.append(f"{role}: non-request correlation {other} renders as a link")
            pg.evaluate("FD.state.role='employee'")
            pg.evaluate(f"FD.go('requests/{other}')"); settle(pg)
            if pg.evaluate("document.querySelector('#view').innerText.includes('failed to draw')"): errors.append("employee: unmatched correlation broke Requests")
            # Tabs keyboard pattern (APG): arrows move and select, Home and End jump, focus follows, only the selected tab is in the tab order.
            pg.evaluate("FD.state.role='admin'"); visit(pg, f"intent/{pg.evaluate('FD.data.intents[0].id')}")
            tabs = pg.evaluate("[...document.querySelectorAll('#view [role=tab]')].map((t) => t.id)")
            if len(tabs) < 3: errors.append("intent: expected a tablist")
            else:
                def cur(): return pg.evaluate("({ sel: document.querySelector('[role=tab][aria-selected=true]').id, focus: document.activeElement.id })")
                pg.focus(f"#{tabs[0]}")
                for key, want in (("ArrowRight", tabs[1]), ("ArrowRight", tabs[2]), ("End", tabs[-1]), ("ArrowRight", tabs[0]), ("ArrowLeft", tabs[-1]), ("Home", tabs[0])):
                    pg.keyboard.press(key); c = cur()
                    if c["sel"] != want or c["focus"] != want: errors.append(f"tabs: {key} expected {want}, got selected {c['sel']} focused {c['focus']}")
        pg.close()

    # Reduced motion: SMIL ignores the CSS media query, so the page must pause it itself, also when the preference changes while open.
    ANIM = """() => { const svg = document.querySelector("#view svg animateMotion")?.ownerSVGElement; return svg ? { paused: svg.animationsPaused(), t: svg.getCurrentTime(), dots: [...svg.querySelectorAll(".ov-dot")].map((d) => getComputedStyle(d).display) } : null; }"""
    for pref in ("reduce", "no-preference"):
        ctx = new_context(1366, 768, reduced_motion=pref); pg = ctx.new_page()
        pg.on("pageerror", lambda e: errors.append(f"pageerror: {e}"))
        pg.goto(url); pg.evaluate("FD.state.role='admin'"); visit(pg, "overview")
        a = pg.evaluate(ANIM)
        if a is None: errors.append("reduced motion: the overview topology has no animation to test")
        elif pref == "reduce" and not (a["paused"] and a["t"] == 0 and set(a["dots"]) == {"none"}): errors.append(f"reduced motion: topology animation is running or its dots are still drawn at load: {a}")
        elif pref == "no-preference" and (a["paused"] or "none" in a["dots"]): errors.append(f"motion allowed: topology animation should run: {a}")
        if a is not None:
            other = "no-preference" if pref == "reduce" else "reduce"
            pg.emulate_media(reduced_motion=other); settle(pg); a2 = pg.evaluate(ANIM)
            if other == "reduce" and not (a2["paused"] and set(a2["dots"]) == {"none"}): errors.append(f"reduced motion turned on while open: animation not paused: {a2}")
            if other == "no-preference" and (a2["paused"] or "none" in a2["dots"]): errors.append(f"reduced motion turned off while open: animation not resumed: {a2}")
            pg.emulate_media(reduced_motion="reduce"); settle(pg)
            visit(pg, "settings"); visit(pg, "overview")  # a re-render keeps it paused
            a3 = pg.evaluate(ANIM)
            if not a3["paused"]: errors.append(f"reduced motion: animation runs again after navigating back: {a3}")
        ctx.close()

    # Legacy saved preferences: an old build stored an accent. The accent must stay brass, the key must go, and nothing may overflow at 390px.
    ctx = new_context(390, 844)
    ctx.add_init_script("""try { if (!sessionStorage.getItem("legacy-seeded")) { sessionStorage.setItem("legacy-seeded", "1"); localStorage.setItem("fd-preview-prefs", JSON.stringify({ accent: "indigo", theme: "dark", density: "comfortable" })); } } catch (e) {}""")
    pg = ctx.new_page(); pg.on("pageerror", lambda e: errors.append(f"pageerror: {e}"))
    pg.goto(url); settle(pg)
    leg = pg.evaluate("""() => ({ acc: getComputedStyle(document.body).getPropertyValue("--acc").trim().toLowerCase(), saved: JSON.parse(localStorage.getItem("fd-preview-prefs") || "{}"),
      state: Object.keys(FD.state.prefs), overflow: document.documentElement.scrollWidth - innerWidth, btn: getComputedStyle(document.querySelector(".btn.p")).backgroundColor })""")
    if leg["acc"] != "#d4ac5c": errors.append(f"legacy prefs: accent is {leg['acc']}, expected brass #d4ac5c")
    if "accent" in leg["saved"] or "accent" in leg["state"]: errors.append(f"legacy prefs: obsolete accent key survived: {leg}")
    if leg["overflow"] > 0: errors.append(f"legacy prefs: horizontal overflow of {leg['overflow']}px at 390px")
    if leg["btn"] != "rgb(212, 172, 92)": errors.append(f"legacy prefs: primary button is {leg['btn']}, expected brass rgb(212, 172, 92)")
    ctx.close()
    b.close()

# Design-token contrast: every theme.
rows, fails = contrast.run(here / "base.css")
errors += [f"token contrast {f}" for f in fails]
# One line per distinct problem, with how many contexts (viewport/theme/role/view) hit it.
uniq = {}
for e in errors:
    ctx, _, msg = e.partition(": ") if e[:1].isdigit() else ("", "", e)
    uniq.setdefault(msg or e, []).append(ctx)
errors = [f"{m}  [{len(c)} contexts, first {c[0]}]" if c[0] else m for m, c in uniq.items()]
print(json.dumps({"errors": errors, "fonts_checked": FONT_SPECS, "axe_core": AXE_VERSION, "axe_runs": axe_runs, "token_pairs_checked": len(rows),
                  "axe_non_blocking_rules": notes}, indent=1))
sys.exit(1 if errors else 0)
