# Preview fonts

Provenance and checksums for the four font files that `build.py` embeds in the end-state preview. All four are under the SIL Open Font License, Version 1.1 (`LICENSES/OFL-1.1.txt`).

Source for every file: byte copies of `public/assets/fonts/<file>` in the Faithful Oversight website repository (`website-faithfuloversight.com`), added in commit `d04779f`. They are Fontsource-style Latin subsets, as distributed. We did not modify them.

The family, version and copyright columns are read from each file's own name table (name IDs 0, 1 and 5) with fontTools.

| File | Family | Weight | Version | Copyright line | Reserved Font Name | SHA-256 |
| --- | --- | --- | --- | --- | --- | --- |
| `fraunces-latin-opsz-normal.woff2` | Fraunces | 100 to 900 (variable, with an optical size axis) | 1.000;[b76b70a41] | Copyright 2020 The Fraunces Project Authors (github.com/undercasetype/Fraunces) | none stated in the font | `7234ed860a9cc83045413c4faee63c960a8f2d1917adcf728119307d56e0d783` |
| `source-sans-3-latin-400-normal.woff2` | FO Body (name table: Source Sans 3) | 400 | 3.052 | © 2023 Adobe (http://www.adobe.com/), with Reserved Font Name ‘Source’ | Source | `0f73f35e08cde0a2f10c109c6e01d71459d97e4099ecd9a50f1b6c0209e4de2b` |
| `source-sans-3-latin-600-normal.woff2` | FO Body (name table: Source Sans 3) | 600 | 3.052 | © 2023 Adobe (http://www.adobe.com/), with Reserved Font Name ‘Source’ | Source | `14527d193b0e30bc32ef931549a246cdfd286573bb12869b7e052b8101a39d38` |
| `ibm-plex-mono-latin-400-normal.woff2` | IBM Plex Mono | 400 | 2.3 | Copyright 2017 IBM Corp. All rights reserved. | none stated in the font | `08949f728dc52d528e69b1667d15c89a5686a4ee9a296ff90983985f99c380f7` |

Source Sans 3 files: their internal name table still reads "Source Sans 3". They are Fontsource Latin subsets, distributed unmodified by us. Adobe reserves the font name "Source", so the preview refers to them only as "FO Body" (`@font-face` family name, tokens, checks). Decision: Filip, 2026-12-04. The exact Adobe copyright line stays in the notices.

`build.py` reads the file and SHA-256 columns of this table and stops if a font file does not match. If you replace a font, update this table in the same change.
