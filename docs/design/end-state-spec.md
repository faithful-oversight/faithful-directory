# Faithful Directory — end-state UX specification (v1 draft)

- Status: **[DRAFTED]** 2026-11-22 by Claude. The [end-state preview](faithful-directory-end-state.html) is the visual form of this document; if they disagree, the preview wins. The brand is decided: the preview follows the Faithful Oversight brand (see section 6).
- Inputs: Filip's decisions F1–F4 (planning README in the workspace repository), the [multi-model review](multi-model-review.md), and the earlier concepts.
- Goal (Filip): settle the end state visually, so phase 0 knows what to build toward. Everything here is the 1.0 target unless marked **later**.

## 1. Who uses it

"Customers" means every user of the product (F3). One product, eight roles. A person can hold several roles; the UI merges what they allow.

| Role | Main job | Home screen |
|---|---|---|
| Employee | Get access, fix sign-in problems, keep their account healthy | My access |
| Approver (manager or resource owner) | Decide on requests and reviews for their people and resources | Decisions |
| Help desk | Resolve account problems quickly and safely | Cases |
| Directory admin | Run the directory: people, groups, changes, automation | Overview |
| Security analyst | Find and fix risk; own intents | Posture |
| Auditor | Verify what happened and why, without changing anything | Evidence |
| Leadership | Understand risk and efficiency in business terms | Briefing |
| Platform operator | Keep Faithful Directory itself healthy, current and connected | Platform |

The preview has a "View as" switch to show each role. In the product this is not a switch: the server decides what each person sees.

## 2. Core ideas the whole UI is built on

1. **Intent** (from Grok's Lintel concept, F1). Policy is a list of numbered, versioned, plain-English statements (for example *INT-014: Help desk may unlock and reset anyone who is not privileged.*). Each has an owner, the concrete effects it allows, the Cedar policy it compiles to, and **drift**: places where the live directory disagrees. Every action shows the intent that allowed it.
2. **Flight** (F1). Every change goes through the same stages: **Draft → Canary → Observe → Promoted**, or **Rolled back**. This covers directory edits, certificate renewals, posture fixes and Faithful Directory's own updates. Each flight shows its gates (for example lockout rate, replication lag, authentication failures, LDAPS probe) and has a way back. Small, low-risk changes (one group membership) go straight from approval to a one-step flight with a read-back.
3. **Trace.** Every request, decision, flight, read-back, evidence record and SIEM event share one correlation ID (`FD-` plus a number), clickable everywhere.
4. **Preview before change.** Nothing is written without a visible diff and the intent that permits it.
5. **Unknown is never a pass.** Missing or stale data is shown as such.

## 3. Navigation (F2)

- One navigation component with four dock positions: **left** (default), top, right, bottom. Left and right can **collapse** to an icon rail (keyboard: `[`). Top and bottom show the sections in a horizontal bar, with extras under "More".
- On phones (under 760 px wide) navigation is always a bottom tab bar with the role's four main sections plus "More".
- Settings → Appearance holds the dock position, collapse, theme (dark or light) and density. The accent is always Faithful Oversight brass; there is no accent choice. These are saved per user on the server, so they follow the person.
- Header: product mark, environment and health indicator, global search and command bar (`Ctrl K` / `⌘K`), notifications, role and profile menu.

### Sections and who sees them

| Group | Section | Roles |
|---|---|---|
| Me | My access (self-service home) | Everyone |
| Me | Requests | Everyone |
| Work | Decisions (approvals and reviews) | Approver, admin |
| Work | Cases (help desk) | Help desk, admin |
| Work | Overview | Admin, security, operator |
| Directory | People and objects (identity explorer) | Help desk (scoped), admin, security, auditor (read-only) |
| Govern | Intent | Admin, security; auditor and leadership read-only |
| Govern | Flights | Admin, security, operator; auditor read-only |
| Govern | Posture | Security, admin; leadership summary |
| Govern | Automation (lifecycle workflows) | Admin |
| Assure | Evidence (trace, ledger, packs, access reviews) | Auditor, security, admin |
| Assure | Briefing (leadership view) | Leadership, admin |
| Platform | Platform (health, updates, deployment) | Operator, admin |
| Platform | Certificates | Operator, admin |
| Platform | Connectors | Operator, admin |
| Platform | SIEM delivery | Operator, security |
| — | Settings | Everyone (own preferences); admin (system) |

## 4. Screens

| Screen | Must show | Key actions |
|---|---|---|
| **My access** | Greeting, account health (passkey, MFA, password age), a "What do you need?" box, current access with last-used dates, suggestions ("your team usually has…"), recent sign-ins | Ask for something; remove unused access; report "not me"; lost-device flow |
| **Requests** | Request status with a timeline: submitted → decision → flight → verified, the approver, expiry | Cancel; extend; open trace |
| **Decisions** | Queue of requests and review items; for each: who, what, why, the diff, the intent, risk notes, expiry | Approve, reject with a note, delegate |
| **Cases** | Queue; a case view with caller verification, likely cause with evidence, the intent that bounds the agent, allowed actions; LAPS, BitLocker and Temporary Access Pass retrieval behind step-up | Unlock, reset to verified channel, issue TAP, retrieve secret (audited), escalate |
| **Overview** | Health score, items needing attention, flights in motion, drift, forest topology, live activity | Jump to any item |
| **People and objects** | Search; person with all accounts (AD, Okta, Entra); effective access graph with nested paths; tier label; change history | Start a change (creates a draft flight) |
| **Intent** | List with drift counts; detail: sentence, effects, owner, version history, compiled policy, drift with proposed fix | Edit (creates a new version through review); stage drift fix as a flight |
| **Flights** | List by status and kind; detail: stage tracker, gates with live values and limits, affected objects, linked intent and trace | Promote, hold, roll back |
| **Posture** | Score by area; findings with impact, ATT&CK and control references by ID, linked intent | Stage fix as flight; accept risk with expiry |
| **Automation** | Lifecycle workflows (joiner, mover, leaver, sweeps), run history, versions | Edit, test run, pause |
| **Evidence** | Trace search by correlation ID; ledger chain with verification; evidence packs; access review campaigns | Verify chain; export pack |
| **Briefing** | Plain-language summary, a few measures with trends, top risks, decisions needed from leadership | Export |
| **Platform** | Version and update flight, health gates, nodes, deployment profile (binary, container, Kubernetes, appliance, air gap), backups | Start update, roll back, run restore test |
| **Certificates** | Inventory with issuer, expiry, renewal mode; renewals appear as flights | Renew now |
| **Connectors** | AD domains, Okta, Entra, HR, ITSM, verification providers; status, last sync, permissions they hold | Test, re-sync, view permissions |
| **SIEM delivery** | Destinations with health and backlog; sample OCSF event for the current trace | Retry, pause, add destination |
| **Settings** | Appearance (navigation dock, collapse, theme, density); for admins: system settings entry points | Save |

## 5. The walkthrough the preview must prove

1. **Employee** types "I need access to the budget folder". The product suggests the *Finance Budget (read)* package, shows owner, rights, expiry and the intent, and submits request **FD-24117**.
2. **Approver** opens it in Decisions, sees the membership diff and INT-021, approves.
3. A one-step **flight** runs and the directory is read back.
4. **Auditor** searches FD-24117 in Evidence and sees request, decision, flight, read-back, ledger entry and the OCSF event, with the same ID.
5. **Security** opens INT-014, sees its drift (help desk can still reset Domain Admins), stages the fix as a flight, watches it pass canary, promotes it.

All data is synthetic and labeled as such.

## 6. Visual language

- The preview follows the Faithful Oversight brand, using the same tokens as the live site. Dark theme (the default) sits on ink surfaces (`#0E1A22`, `#16242E`, `#1B2B36`) with paper text (`#F6F4EE`), mist for secondary text (`#C4CCD0`, `#9AA7AE`) and brass-bright (`#D4AC5C`) as the accent. Light theme sits on paper surfaces (`#F6F4EE`, `#ECE8DD`) with ink text, slate for secondary text (`#44545D`) and brass-ink (`#7A5A1C`) for accent text and thin lines, so they meet AA. Surfaces are quiet; color is reserved for state.
- Accent: brass only. The earlier Indigo and Teal options are gone, because the brand has one accent and a second hue would need its own contrast checks. State colors: green ok, orange attention, red critical, blue information, each tuned for ink and for paper. Color never carries meaning alone; every state also has a word or icon.
- Type: Fraunces for page titles, headings and the product name; FO Body for text (the Source Sans 3 font files, loaded under a neutral family name because Adobe reserves the name "Source"); IBM Plex Mono for IDs and code. All three are SIL OFL 1.1 and are embedded in the preview file, so it makes no network request. Large, plain page titles in the Grok style ("Nothing changes all at once.") with a short explanatory line.
- Status graphics from Shomer (rings, topology, chains, gate bars) used sparingly.
- Accessibility target WCAG 2.2 AA: contrast, focus rings, keyboard access for everything, reduced-motion support.
- The preview enforces it: `end-state-src/contrast.py` checks every token pair in both themes (text 4.5:1, control borders and focus ring 3:1), and `check.py` runs axe-core (serious or critical fails) at 390px and 1366px, light and dark, for every role and view. Text is at least 12px, icon buttons are 44px at phone width, tabs follow the APG pattern, segmented controls are labelled `aria-pressed` groups, and a skip link comes first. axe-core (MPL-2.0) is a pinned check-time tool in `end-state-src/a11y/` and is never bundled into the shipped HTML.
- Two layers of checks. `scripts/check.sh preview` runs in CI (the `docs` group) and needs only the Python standard library: it rebuilds the preview and fails if the committed HTML differs byte for byte, verifies the font files against the SHA-256 table in `end-state-src/fonts/README.md`, and runs `contrast.py`. `check.py` (headless Chromium, axe-core, font loading, no-network, reduced motion, legacy preferences, phone label) is a local, manual check, because it needs Playwright, a browser and the pinned axe-core, which CI does not install. Run it before changing the preview, with `python3 check.py` in `end-state-src/`.
- Brand mark: the Faithful Oversight rings, inline SVG recolored with the accent token, with the accessible name "Faithful Directory". The topology animation pauses under `prefers-reduced-motion`, also when the setting changes while the page is open. On phones the "Preview · synthetic data" label shortens to "Preview" and keeps the full accessible name.
- Font notices: the generated file begins with an HTML comment holding the font copyright lines and the full SIL OFL 1.1 text, set apart from the Apache-2.0 notice for the preview code, and Settings shows a "Font licenses" line.

## 7. Voice

Short sentences, plain words, no hype. Say what happened, what will happen and how to undo it. Name the intent instead of saying "policy". Never claim an absolute ("zero risk", "instant").
