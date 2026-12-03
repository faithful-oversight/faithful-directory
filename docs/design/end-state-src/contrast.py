#!/usr/bin/env python3
"""Token contrast checker for the end-state preview (WCAG 2.2 AA).

Reads the CSS custom properties in base.css, resolves them for every theme x accent
combination, and computes WCAG contrast ratios for the pairs the design actually
draws. Text pairs need 4.5:1 (1.4.3); control borders and focus indicators need 3:1
(1.4.11). Translucent tokens are composited over the surface they sit on.

Usage: python3 contrast.py [--table]     exit 1 if any pair is below its minimum
Standard library only. Also imported by check.py."""
import pathlib
import re
import sys

HERE = pathlib.Path(__file__).resolve().parent
THEMES = ("dark", "light")
ACCENTS = ("indigo", "teal", "brass")
TEXT_MIN, UI_MIN = 4.5, 3.0


def parse_tokens(css):
    """Return a list of (required body classes, {token: value}) in source order, for token-only rules."""
    rules = []
    for sel, body in re.findall(r"([^{}]+)\{([^{}]*)\}", re.sub(r"/\*.*?\*/", "", css, flags=re.S)):
        sel = sel.strip()
        if sel == ":root":
            req = frozenset()
        else:
            m = re.fullmatch(r"body((?:\.[a-z-]+)+)", sel)
            if not m:
                continue
            req = frozenset(c for c in m.group(1).split(".") if c)
        toks = dict(re.findall(r"(--[a-z0-9-]+)\s*:\s*((?:#[0-9a-fA-F]{3,8}|rgba?\([^)]*\)))\s*(?=;|$)", body))
        if toks:
            rules.append((req, toks))
    return rules


def resolve(rules, theme, accent):
    active = {f"theme-{theme}", f"accent-{accent}"}
    out = {}
    for req, toks in rules:
        if req <= active:
            out.update({k[2:]: v for k, v in toks.items()})
    return out


def rgba(v):
    v = v.strip()
    if v.startswith("#"):
        h = v[1:]
        if len(h) in (3, 4):
            h = "".join(c * 2 for c in h)
        r, g, b = (int(h[i:i + 2], 16) for i in (0, 2, 4))
        a = int(h[6:8], 16) / 255 if len(h) == 8 else 1.0
        return (r, g, b, a)
    m = re.fullmatch(r"rgba?\(([^)]*)\)", v)
    p = [x.strip() for x in m.group(1).split(",")]
    return (float(p[0]), float(p[1]), float(p[2]), float(p[3]) if len(p) > 3 else 1.0)


def over(fg, bg):
    """Composite fg (r,g,b,a) over an opaque bg."""
    a = fg[3]
    return tuple(fg[i] * a + bg[i] * (1 - a) for i in range(3)) + (1.0,)


def lum(c):
    def ch(x):
        x /= 255
        return x / 12.92 if x <= 0.03928 else ((x + 0.055) / 1.055) ** 2.4
    return 0.2126 * ch(c[0]) + 0.7152 * ch(c[1]) + 0.0722 * ch(c[2])


def ratio(a, b):
    la, lb = lum(a), lum(b)
    hi, lo = max(la, lb), min(la, lb)
    return (hi + 0.05) / (lo + 0.05)


def brighten(c, f):
    return tuple(min(255, c[i] * f) for i in range(3)) + (1.0,)


def pairs(t):
    """Yield (kind, minimum, label, fg, bg). t maps token -> opaque or translucent rgba."""
    g = lambda k: t[k]
    solid = ["bg", "bg2", "surface", "surface2", "raise"]
    out = []
    # Plain text on every surface it may sit on.
    # --dim is never drawn on --raise (toast) or on the accent tint: base.css maps .dim to --mute on selected rows.
    for fg in ("text", "mute", "dim"):
        for bg in solid:
            if fg == "dim" and bg == "raise":
                continue
            out.append(("text", TEXT_MIN, f"{fg} on {bg}", g(fg), g(bg)))
    for fg in ("ok", "warn", "crit", "info", "acc-2"):
        for bg in solid:
            out.append(("text", TEXT_MIN, f"{fg} on {bg}", g(fg), g(bg)))
    # Text on tinted backgrounds (pills, banners, diffs, chips): tint over the surface it sits on.
    for tint, fgs in (("ok", ("ok", "text", "mute")), ("warn", ("warn", "text", "mute")), ("crit", ("crit", "text", "mute")),
                      ("info", ("info", "text", "mute")), ("acc", ("acc-2", "text", "mute"))):
        for base in ("bg", "surface", "surface2"):
            bgc = over(g(f"{tint}-soft"), g(base))
            for fg in fgs:
                out.append(("text", TEXT_MIN, f"{fg} on {tint}-soft over {base}", g(fg), bgc))
    # Buttons: ink on the accent fill, normal and hover (hover brightens by 8%).
    out.append(("text", TEXT_MIN, "acc-ink on acc (primary button)", g("acc-ink"), g("acc")))
    out.append(("text", TEXT_MIN, "acc-ink on acc, hover", g("acc-ink"), brighten(g("acc"), 1.08)))
    # Non-text: control borders against the surface on each side, and the focus ring.
    for bg in ("bg", "surface", "surface2", "bg2"):
        out.append(("ui", UI_MIN, f"ctl border on {bg}", over(g("ctl"), g(bg)), g(bg)))
    for bg in solid:
        out.append(("ui", UI_MIN, f"focus ring (acc) on {bg}", g("acc"), g(bg)))
    out.append(("ui", UI_MIN, "ctl border vs control fill (surface2)", over(g("ctl"), g("surface2")), g("surface2")))
    return out


def run(css_path=HERE / "base.css"):
    rules = parse_tokens(pathlib.Path(css_path).read_text(encoding="utf-8"))
    rows, fails = [], []
    for theme in THEMES:
        for accent in ACCENTS:
            raw = resolve(rules, theme, accent)
            t = {k: rgba(v) for k, v in raw.items()}
            # Resolve translucent surfaces/borders onto the page background so each pair compares opaque colors.
            page = over(t["bg"], (0, 0, 0)) if t["bg"][3] < 1 else t["bg"]
            for kind, mn, label, fg, bg in pairs(t):
                if len(bg) == 4 and bg[3] < 1:
                    bg = over(bg, page)
                if len(fg) == 4 and fg[3] < 1:
                    fg = over(fg, bg)
                r = ratio(fg, bg)
                rows.append((theme, accent, kind, label, r, mn))
                if r < mn:
                    fails.append(f"{theme}/{accent}: {label} = {r:.2f}:1, needs {mn}:1")
    return rows, fails


if __name__ == "__main__":
    rows, fails = run()
    if "--table" in sys.argv:
        for theme, accent, kind, label, r, mn in rows:
            print(f"{theme:5} {accent:6} {kind:4} {r:6.2f} {'ok ' if r >= mn else 'LOW'} {label}")
    print(f"{len(rows)} token pairs checked ({len(THEMES)} themes x {len(ACCENTS)} accents), {len(fails)} below AA")
    for f in fails:
        print("  FAIL", f)
    sys.exit(1 if fails else 0)
