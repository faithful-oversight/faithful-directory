# Multi-model concept review (2026-11-22)

- Status: **[DRAFTED]** by Claude. Each row says **adopt**, **adapt** or **reject**, and why. Nothing here changes an ADR until Filip confirms; see "Decisions for Filip".
- Inputs: Filip gave the same prompt to four assistants and shared the results ([Drive folder](https://drive.google.com/drive/folders/1s2d0Cg25wRAHNm5ptyK7tz2zS9ayS3i7), private to Filip).

| Source | Product name it used | Copy in this repo |
|---|---|---|
| Claude | Shomer | shomer-concept.html (workspace repository) |
| ChatGPT (paid) | Faithful Directory | Faithful-Directory.html (workspace repository) |
| Gemini (free) | AEGIS.AD | Gemini-AEGIS-AD-Preview.html (workspace repository) (loads Tailwind and fonts from public CDNs; unstyled offline) |
| Grok (free) | Lintel | references/grok-lintel/ (workspace repository) (the two source files that hold the concept, plus three of Grok's own screenshots; the rest of the zip was Grok's app-builder scaffolding) |

## Filip's layout direction (2026-11-22)

Left sidebar as in Faithful Directory, **collapsible**, with a user toggle to dock it **top, right or bottom** as well.

Design response:

- One navigation component with an orientation setting, not four layouts. Left is the default. Collapsed it becomes an icon rail with tooltips. Top and bottom docks become a horizontal bar, with overflow items in a "More" menu. Right mirrors left.
- On phones, the bar always docks at the bottom as a tab bar, whatever the desktop setting.
- The choice is a per-user preference, kept server-side so it follows the user across devices. A keyboard shortcut toggles collapse.
- Cost: every dock position must pass the accessibility and layout tests (Playwright plus axe, ADR 0012). Designing it in now is cheap; adding it later is not.

## What each concept does best

| Source | Strongest idea |
|---|---|
| Claude | Technical depth: effective access and blast radius, help desk root cause, posture with ATT&CK mapping, platform ops, task-first self-service |
| ChatGPT | Navigation, a dedicated **Approver** role, and one traceable path from request to diff, approval, read-back, evidence and SIEM. Also named the real competitors: ManageEngine ADManager Plus, Cayosoft Administrator, One Identity Active Roles |
| Grok | Two product concepts (below): **Intent** and **Flights**. Also a **Customer** persona and the calmest, plainest writing |
| Gemini | Help desk credential features: Temporary Access Pass, Windows LAPS retrieval with step-up, BitLocker recovery keys. Also CrowdStrike Falcon as a named SIEM destination |

## Ideas worth taking

| # | Idea | Source | Verdict | How it fits |
|---|---|---|---|---|
| I1 | **Intent:** policy written as numbered, versioned plain-English statements, each with an owner, the concrete effects it allows, and **drift** where the live directory disagrees (for example, "INT-014: help desk may reset anyone not privileged", while AD still lets help desk reset Domain Admins) | Grok | **Adopt** | A readable layer over Cedar (ADR 0005). Each intent compiles to Cedar policies and to directory checks. Drift becomes a posture finding with a proposed fix. Every event carries the intent ID, so auditors see *why* something was allowed. This is the clearest answer to "secure but simple". |
| I2 | **Flights:** one change primitive for directory edits, certificate renewals and Shomer's own updates. Draft → canary → observe → promoted, with visible gates (lockout rate, replication lag, auth-failure delta, LDAPS probe) and an automatic way back | Grok | **Adopt** | Merges the change engine (architecture section 5), staged posture fixes (7.3) and safe updates (11.2) into one model and one screen. Users learn one pattern. Keep Shomer's term "change set" for the data record, and use "flight" for its staged rollout. |
| I3 | **Approver** as its own role, with a decision queue showing the diff and policy revision | ChatGPT | **Adopt** | Add to the six audiences. Approvers are often managers or resource owners who need nothing else. |
| I4 | **One correlation ID** from request through approval, directory read-back, evidence and SIEM event | ChatGPT | **Adopt** | Already implied by the ledger. Make it a visible, clickable ID in every view. |
| I5 | **Customer persona:** external customers recover their own portal sign-in and never receive an AD account | Grok | **Adapt** | Filip's prompt said "customers". It is unclear whether that means internal users or external customers (decision F3). If external: a separate customer directory or an IdP integration, never AD accounts. |
| I6 | **Temporary Access Pass** issuance for passwordless onboarding and recovery | Gemini | **Adopt** | Entra ID feature, via the Graph connector. Help desk action behind policy. |
| I7 | **Windows LAPS and BitLocker key retrieval** with step-up MFA, ticket reason, time limit, automatic rotation after use, and an alert | Gemini | **Adopt** | High-value help desk feature. Fits the change engine (retrieval is an audited action; rotation is a flight). |
| I8 | Competitor set beyond Adaxes | ChatGPT | **Adopt** | Add a competitive landscape section to the architecture README. Positioning: open source, runs anywhere, preview-and-rollback for every change. |
| I9 | Plain, calm writing ("Nothing changes all at once.", "Privileged accounts stop here, on purpose.") | Grok | **Adopt** | Becomes the product voice in the UI style guide. |
| I10 | Leadership sees posture, not individual approvals | ChatGPT, Grok | **Adopt** | Already true in Claude's view; make it an explicit permission rule. |
| I11 | CrowdStrike Falcon Next-Gen SIEM destination; Parquet for the archive | Gemini | **Adopt** | Destination plugin; Parquet as an archive encoding option (ADR 0009). |
| I12 | Air gap as a first-class deployment profile ("updates are signed files; nothing has to phone home") | Grok, ChatGPT | **Adopt** | Already added to architecture 11.2 as the offline update bundle; give it its own deployment card. |

## Ideas to decline

| # | Idea | Source | Verdict | Reason |
|---|---|---|---|---|
| R1 | Rust graph engine linked into Go through CGO/FFI | Gemini | **Reject** | Two toolchains, harder cross-compiling and reproducible builds, and an unsafe FFI boundary inside the most security-sensitive process. Revisit only if the PostgreSQL graph misses its latency target (ADR 0006); even then, use a separate process. |
| R2 | Embedded SQLite with Raft (rqlite) for appliances, PostgreSQL for Kubernetes | Gemini | **Reject for now** | Two databases double the test matrix (ADR 0004). The appliance can bundle PostgreSQL. |
| R3 | Talking MS-RPC (SAMR, DRSUAPI) directly to domain controllers | Gemini | **Reject** | DRSUAPI is the replication protocol behind DCSync and needs replication rights, which makes Shomer a Tier 0 credential store by default. LDAP plus the Windows agent covers the need with less privilege. |
| R4 | "Rollback in under two seconds", "100% atomic", "0 dropped events" | Gemini | **Reject the claims** | Not achievable as stated. The product says what it measures (watch window, at-least-once delivery) and never promises absolutes, in line with the no-overclaiming rule. |
| R5 | Loading the UI from public CDNs | Gemini | **Reject** | Breaks air-gapped sites and weakens the content security policy. All assets are embedded (ADR 0003). |
| R6 | Persona "Auditors & CISOs" as one role | Gemini | **Reject** | Auditors need read-only, time-boxed evidence access; security leaders need posture and risk. Keep them separate. |

## Decisions for Filip

| # | Question | Claude's recommendation |
|---|---|---|
| F1 | Adopt **Intent** (I1) and **Flights** (I2) as core concepts, with matching updates to the architecture and ADRs 0005 and 0011? | Yes. They are the most original ideas across all four concepts. |
| F2 | Navigation: left by default, collapsible, dockable top, right or bottom, always a bottom tab bar on phones? | Yes, as described above. |
| F3 | Does "customers" mean internal end users, or external customers with their own portal (I5)? | **[CONFIRM WITH FILIP]**. If external, plan it after 1.0 and keep it out of AD. |
| F4 | Next step: build the combined v2 preview (GPT's walkthrough plus F1 and F2) before phase 0? | Yes. It is cheap, and it settles the UI before code. |

## Outcome (Filip, 2026-11-22)

F1 adopted (recorded in [ADR 0014](../adr/0014-intent-and-flights.md)); F2 adopted; F3: "customers" means every user of the product, so there is no separate external-customer persona and I5 is dropped; F4: the combined end-state preview was built ([faithful-directory-end-state.html](faithful-directory-end-state.html)). Product name: **Faithful Directory**.

## Name note

The four assistants used four names. Gemini's "AEGIS" is close to the earlier Aegis IAM idea, and Aegis is a crowded name in security products. "Lintel" (Grok) and "Faithful Directory" (ChatGPT) are also candidates for D1 in the planning README in the workspace repository. Faithful Directory ties the product to the company brand, which also makes a trademark easier to hold. Neither name has been checked.
