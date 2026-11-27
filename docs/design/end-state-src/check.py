#!/usr/bin/env python3
"""Render every role x view in headless Chromium, fail on any page error or failed-to-draw banner.
Usage: python3 check.py [--shots DIR]"""
import sys, pathlib, json
from playwright.sync_api import sync_playwright
here = pathlib.Path(__file__).resolve().parent
url = (here.parent / "faithful-directory-end-state.html").as_uri()
shots = pathlib.Path(sys.argv[sys.argv.index("--shots") + 1]) if "--shots" in sys.argv else None
errors = []
with sync_playwright() as p:
    b = p.chromium.launch(executable_path="/usr/bin/google-chrome", args=["--no-sandbox"])
    pg = b.new_page(viewport={"width": 1440, "height": 900})
    pg.on("pageerror", lambda e: errors.append(f"pageerror: {e}"))
    pg.on("console", lambda m: m.type == "error" and errors.append(f"console: {m.text}"))
    pg.goto(url)
    roles = pg.evaluate("Object.keys(FD.roleCfg)")
    for role in roles:
        views = pg.evaluate(f"FD.roleCfg['{role}'].views.concat(['settings'])")
        pg.evaluate(f"FD.state.role='{role}'")
        for v in views:
            pg.evaluate(f"FD.go('{v}')"); pg.wait_for_timeout(60)
            bad = pg.evaluate("!!document.querySelector('#view .banner.crit') && document.querySelector('#view').innerText.includes('failed to draw')")
            empty = pg.evaluate("document.querySelector('#view').innerText.trim().length < 40")
            notyet = pg.evaluate("document.querySelector('#view').innerText.includes('not in the preview yet')")
            if bad or empty or notyet: errors.append(f"{role}/{v}: {'draw error' if bad else 'empty' if empty else 'missing view'}")
            if shots and role in ("admin",): shots.mkdir(parents=True, exist_ok=True); pg.screenshot(path=str(shots / f"{role}-{v}.png"))
    # Roles without the Evidence workspace must get a scoped trace, never a dead link to it.
    pg.evaluate("FD.state.role='employee'")
    rid = pg.evaluate("FD.state.requests.find(r => r.who === FD.me().id).id")
    pg.evaluate(f"FD.go('requests/{rid}')"); pg.wait_for_timeout(60)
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
    pg.evaluate(f"FD.go('requests/{other}')"); pg.wait_for_timeout(60)
    if pg.evaluate("document.querySelector('#view').innerText.includes('failed to draw')"): errors.append("employee: unmatched correlation broke Requests")
    b.close()
print(json.dumps({"errors": errors}, indent=1))
sys.exit(1 if errors else 0)
