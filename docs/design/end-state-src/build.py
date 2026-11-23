#!/usr/bin/env python3
"""Bundle end-state-src/ into one offline HTML file: ../faithful-directory-end-state.html"""
import pathlib
here = pathlib.Path(__file__).resolve().parent
order = ["data.js", "core.js"] + sorted(str(p.relative_to(here)) for p in (here / "views").glob("*.js"))
js = "\n".join(f"/* ---- {name} ---- */\n" + (here / name).read_text(encoding="utf-8") for name in order)
css = (here / "base.css").read_text(encoding="utf-8")
html = (here / "template.html").read_text(encoding="utf-8").replace("/*CSS*/", css).replace("/*JS*/", js)
assert "</script" not in js.replace("<\\/script", ""), "script terminator inside JS"
out = here.parent / "faithful-directory-end-state.html"
out.write_text(html, encoding="utf-8")
print(f"wrote {out.name}: {len(html):,} bytes from {len(order)} scripts")
