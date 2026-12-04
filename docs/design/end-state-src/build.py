#!/usr/bin/env python3
"""Bundle end-state-src/ into one offline HTML file: ../faithful-directory-end-state.html

Usage: python3 build.py [--out PATH]   build (default output: ../faithful-directory-end-state.html)
       python3 build.py --check        build to a temporary file; fail if the committed HTML differs byte for byte
       python3 build.py --check-fonts  fail if a font file's SHA-256 differs from fonts/README.md

Standard library only. `scripts/check.sh preview` runs --check and --check-fonts."""
import base64
import hashlib
import pathlib
import re
import sys
import tempfile

here = pathlib.Path(__file__).resolve().parent
DEFAULT_OUT = here.parent / "faithful-directory-end-state.html"
REPO = here.parents[2]

# Fonts are embedded as base64 so the preview needs no network. Only the weights the CSS uses.
FONTS = [
    ("Fraunces", "100 900", "fraunces-latin-opsz-normal.woff2", "woff2-variations"),
    ("FO Body", "400", "source-sans-3-latin-400-normal.woff2", "woff2"),
    ("FO Body", "600", "source-sans-3-latin-600-normal.woff2", "woff2"),
    ("IBM Plex Mono", "400", "ibm-plex-mono-latin-400-normal.woff2", "woff2"),
]
# REUSE-IgnoreStart
# Copyright lines exactly as the font files' own name tables give them (see fonts/README.md).
FONT_NOTICES = [
    "Fraunces: Copyright 2020 The Fraunces Project Authors (github.com/undercasetype/Fraunces)",
    "FO Body (font files whose name table reads Source Sans 3): © 2023 Adobe (http://www.adobe.com/), with Reserved Font Name ‘Source’",
    "IBM Plex Mono: Copyright 2017 IBM Corp. All rights reserved.",
]


def font_hashes_from_readme():
    """Parse the table in fonts/README.md: rows whose first cell is `file` and whose last cell is `sha256`."""
    table = {}
    for line in (here / "fonts" / "README.md").read_text(encoding="utf-8").splitlines():
        cells = [c.strip() for c in line.strip().strip("|").split("|")]
        m_file = re.fullmatch(r"`([^`/]+\.woff2)`", cells[0]) if cells else None
        m_sha = re.fullmatch(r"`([0-9a-f]{64})`", cells[-1]) if cells else None
        if m_file and m_sha:
            table[m_file.group(1)] = m_sha.group(1)
    return table


def font_problems():
    """A list of strings; empty when every font file matches fonts/README.md."""
    table, problems = font_hashes_from_readme(), []
    for fn in sorted({f[2] for f in FONTS}):
        path = here / "fonts" / fn
        if fn not in table:
            problems.append(f"fonts/README.md has no SHA-256 row for {fn}")
        elif not path.exists():
            problems.append(f"{fn} is missing")
        else:
            got = hashlib.sha256(path.read_bytes()).hexdigest()
            if got != table[fn]:
                problems.append(f"{fn}: SHA-256 {got} does not match fonts/README.md ({table[fn]})")
    for fn in sorted(set(table) - {f[2] for f in FONTS}):
        problems.append(f"fonts/README.md lists {fn}, which build.py does not embed")
    return problems


def notices():
    """The third-party font notice, set apart from the Apache-2.0 notice for the preview code."""
    ofl = (REPO / "LICENSES" / "OFL-1.1.txt").read_text(encoding="utf-8").strip("\n")
    assert "-->" not in ofl, "license text would end the HTML comment"
    bar = "=" * 72
    return (
        "<!--\n"
        f"{bar}\nPREVIEW CODE (HTML, CSS, JavaScript, synthetic data)\n{bar}\n"
        "Copyright 2026 Faithful Oversight, LLC\n"
        "SPDX-License-Identifier: Apache-2.0\n\n"
        f"{bar}\nEMBEDDED FONTS (base64 in the style block). Separate licence from the code above.\n{bar}\n"
        + "\n".join(FONT_NOTICES)
        + "\n\nLicensed under the SIL Open Font License, Version 1.1\n"
        "The font files are unmodified Latin subsets as distributed by Fontsource.\n"
        "Full licence text (also in LICENSES/OFL-1.1.txt):\n\n"
        f"{ofl}\n{bar}\n-->"
    )


# REUSE-IgnoreEnd


def build():
    order = ["data.js", "core.js"] + sorted(str(p.relative_to(here)) for p in (here / "views").glob("*.js"))
    js = "\n".join(f"/* ---- {name} ---- */\n" + (here / name).read_text(encoding="utf-8") for name in order)
    fonts = "\n".join(
        f'@font-face{{font-family:"{fam}";font-style:normal;font-weight:{wt};font-display:swap;'
        f'src:url(data:font/woff2;base64,{base64.b64encode((here / "fonts" / fn).read_bytes()).decode("ascii")}) format("{fmt}")}}'
        for fam, wt, fn, fmt in FONTS
    )
    css = (here / "base.css").read_text(encoding="utf-8")
    html = ((here / "template.html").read_text(encoding="utf-8").replace("/*NOTICES*/", notices())
            .replace("/*FONTS*/", fonts).replace("/*CSS*/", css).replace("/*JS*/", js))
    assert "</script" not in js.replace("<\\/script", ""), "script terminator inside JS"
    return html, len(order)


def main(argv):
    probs = font_problems()
    for p in probs:
        print(f"FAIL {p}", file=sys.stderr)
    if probs:
        return 1
    if "--check-fonts" in argv:
        print(f"{len(set(f[2] for f in FONTS))} font files match fonts/README.md")
        return 0
    html, n = build()
    if "--check" in argv:
        with tempfile.TemporaryDirectory() as tmp:
            fresh = pathlib.Path(tmp) / "fresh.html"
            fresh.write_text(html, encoding="utf-8")
            if fresh.read_bytes() != DEFAULT_OUT.read_bytes():
                print(f"FAIL {DEFAULT_OUT.name} is stale: run `python3 docs/design/end-state-src/build.py` and commit the result", file=sys.stderr)
                return 1
        print(f"{DEFAULT_OUT.name} is up to date ({len(html):,} bytes)")
        return 0
    out = pathlib.Path(argv[argv.index("--out") + 1]) if "--out" in argv else DEFAULT_OUT
    out.write_text(html, encoding="utf-8")
    print(f"wrote {out.name}: {len(html):,} bytes from {n} scripts")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
