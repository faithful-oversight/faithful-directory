#!/usr/bin/env python3
"""Bundle end-state-src/ into one offline HTML file: ../faithful-directory-end-state.html"""
import base64
import pathlib
here = pathlib.Path(__file__).resolve().parent
order = ["data.js", "core.js"] + sorted(str(p.relative_to(here)) for p in (here / "views").glob("*.js"))
js = "\n".join(f"/* ---- {name} ---- */\n" + (here / name).read_text(encoding="utf-8") for name in order)
# Fonts are embedded as base64 so the preview needs no network. Only the weights the CSS uses.
FONTS = [
    ("Fraunces", "100 900", "fraunces-latin-opsz-normal.woff2", "woff2-variations"),
    ("Source Sans 3", "400", "source-sans-3-latin-400-normal.woff2", "woff2"),
    ("Source Sans 3", "600", "source-sans-3-latin-600-normal.woff2", "woff2"),
    ("IBM Plex Mono", "400", "ibm-plex-mono-latin-400-normal.woff2", "woff2"),
]
fonts = "\n".join(
    f'@font-face{{font-family:"{fam}";font-style:normal;font-weight:{wt};font-display:swap;'
    f'src:url(data:font/woff2;base64,{base64.b64encode((here / "fonts" / fn).read_bytes()).decode("ascii")}) format("{fmt}")}}'
    for fam, wt, fn, fmt in FONTS
)
css = (here / "base.css").read_text(encoding="utf-8")
html = (here / "template.html").read_text(encoding="utf-8").replace("/*FONTS*/", fonts).replace("/*CSS*/", css).replace("/*JS*/", js)
assert "</script" not in js.replace("<\\/script", ""), "script terminator inside JS"
out = here.parent / "faithful-directory-end-state.html"
out.write_text(html, encoding="utf-8")
print(f"wrote {out.name}: {len(html):,} bytes from {len(order)} scripts")
