# Faithful Directory: threat model (STRIDE, v0.1 draft)

- Status: **[DRAFTED]** 2026-11-21. Design-level; it will be redone per component once code exists. A Phase 0 section (2026-12-03) records what the current code mitigates.
- Scope: the system in [architecture.md](overview.md): faithful-directory server, web UI, PostgreSQL, secrets store, fdir-agent, connector plugins, update channel, AI assist.

## Assets, highest value first

1. Directory write capability (Faithful Directory's AD, Okta and Entra credentials and delegations)
2. Ledger signing keys and the audit ledger itself
3. Release signing and the update channel
4. The identity graph (a map of who can reach what—valuable reconnaissance for an attacker)
5. Personal data of employees (names, phones, sign-in history)
6. Availability of password reset and leaver revocation

## Trust boundaries

| # | Boundary |
|---|---|
| B1 | Browser ↔ faithful-directory server |
| B2 | faithful-directory server ↔ directories and cloud APIs |
| B3 | faithful-directory server ↔ fdir-agent (Windows) |
| B4 | faithful-directory server ↔ connector plugin processes |
| B5 | faithful-directory server ↔ PostgreSQL and secrets store |
| B6 | Release pipeline and update repository ↔ installed systems |
| B7 | faithful-directory server ↔ AI model endpoint (optional) |
| B8 | faithful-directory server ↔ SIEM, ITSM, webhooks |

## Threats and mitigations

| ID | STRIDE | Threat | Mitigation | Residual |
|---|---|---|---|---|
| S1 | Spoofing | Caller impersonates an employee to the help desk to get a reset | Verification provider (push with number match) required by policy; reset delivered only to a verified channel; risk signals (recent factor change, travel) block | Social engineering of the verifier's own device |
| S2 | Spoofing | Stolen administrator session | Phishing-resistant MFA claim required; short sessions; step-up for sensitive actions; session bound to device | Malware on an administrator workstation (Tier 0 work belongs on a PAW) |
| S3 | Spoofing | Rogue agent or plugin registers with the server | mTLS with server-issued certs after one-time enrollment code; plugins must be Sigstore-signed | Administrator who trusts a malicious local key |
| T1 | Tampering | Change made in AD outside Faithful Directory (drift) | Watchers flag drift; optional auto-revert for protected objects (AdminSDHolder, Tier 0 groups) | Delay between the change and detection |
| T2 | Tampering | Audit ledger edited in the database | Hash chain, signed checkpoints, optional external anchoring, offline verification | An attacker holding the signing key rewrites history after the last anchor (stated limit) |
| T3 | Tampering | Malicious update served from a mirror | TUF metadata (freshness, rollback protection), Sigstore signature, SLSA provenance check | Compromise of the release workflow itself (mitigated by protected branches, pinned actions, two-step release) |
| T4 | Tampering | LDAP, SQL, or PowerShell injection through attribute values | Escaping filter builder, parameterized SQL, agent runs signed task modules with typed parameters only (no free-form script) | — |
| R1 | Repudiation | Administrator denies making a change | Every change set records requester, approvers, verification proof and ticket; ledger entry | Shared break-glass accounts (alert on each use) |
| I1 | Information disclosure | Identity graph exfiltrated through the API | Cedar scopes queries; bulk export needs approval; rate limits; export events go to SIEM | Authorized insider with broad read rights |
| I2 | Information disclosure | Secrets leak into logs, errors, or SIEM | Central redaction, secrets never in config files, tests that scan output for secret patterns (as in the existing products) | — |
| I3 | Information disclosure | Directory data sent to a cloud AI model | AI off by default; local model option; minimal context; per-destination redaction | Customer chooses a hosted model knowingly |
| I4 | Information disclosure | SSRF through connector or webhook URLs | Per-connector egress allow list enforced by the host; no redirects across hosts | — |
| D1 | Denial of service | Help desk or self-service flooded to lock accounts | Rate limits per user and source; verification attempts capped; lockout source analysis | Distributed attacks against the IdP itself |
| D2 | Denial of service | Bad update or posture fix breaks authentication | Canary, health gates, watch window, automatic rollback; staged posture rollout with thresholds | Failure modes the health gates do not measure |
| D3 | Denial of service | SIEM outage fills disk | Disk-backed queue with quotas, oldest-first spill to archive, backlog alerts | — |
| E1 | Elevation of privilege | Compromise of a default (Tier 1/2) deployment used to take the domain | Tier-scoped deployments: default instance has no rights over Tier 0 (architecture section 10.1) | Misconfiguration that grants Tier 0 rights anyway (posture check flags it) |
| E2 | Elevation of privilege | Help desk agent escalates via a group that grants administrator rights | Cedar policy blocks changes to objects whose effective access reaches Tier 0/1; graph computes reachability, not just direct membership | Graph staleness between reconciliations |
| E3 | Elevation of privilege | Prompt injection through a directory field makes the AI propose a harmful change | Field content passed as quoted data; proposal validated against schema and the user's own permissions; preview and approval unchanged | A user who approves without reading |
| E4 | Elevation of privilege | Self-approval or collusion | Separation-of-duties rules; two-person rule for selected action classes; approvals logged | Two colluding approvers |

## Phase 0: what the code mitigates today, and what remains

Added 2026-12-03 after the final reviews of pull request #1. The table above is the design. This section records what the Phase 0 code actually does. Phase 0 has no directory connection, no executor, no sign-in and no durable store (see [limitations](../limitations.md)), so most threats above have no code yet.

| Threat | Phase 0 mitigation in code | Residual risk | Closed by |
|---|---|---|---|
| T2 (ledger edited) | Hash chain, Ed25519 signed checkpoints, retired keys valid only for their own range, offline `fdirctl audit verify`, `MaxUnanchored` fails appends closed when too many events follow the last checkpoint | `RequireTrustedHead` is off by default, so an attacker who rewrites the ledger file can also rewrite its head. One ledger must have one writer. | Phase 1 gates: trusted head required, single-writer design |
| T4 (injection) | `internal/ldapx` escapes every filter value and DN component, refuses empty assertions, and fails closed (`ErrAmbiguousComparison`) when names differ only in non-ASCII characters | No LDAP client yet, so the escaping is untested against a real domain controller | Phase 1 domain-controller test (R4-1, R5-6) |
| R1 (repudiation) | Every flight operation writes an attempt event before the change and a completion or abort after, keyed by a stable attempt ID; events not delivered are retried by the next operation | The server does not yet write its own events to the ledger; with `audit.allow_non_durable` set, they go to the log only | Phase 1 gate: durable audit sink |
| I2 (secrets in logs) | Central redaction in `internal/logging` and the audit normalizer, fuzz-tested; content is transformed, never used to refuse an event | Patterns outside the redaction set | Ongoing: add patterns as found |
| D2 (bad change breaks sign-in) | Flight runner: fenced writes (owner token and epoch), lease budget, rollback requests never dropped and blocking forward moves, rollback of a dead holder's flight after its lease expires | No executor honors `FencingToken` yet, and the in-memory store is the only store that evaluates `Precondition` atomically | Phase 1 gates: executor fencing, preconditions in the transaction |
| D3 (resource exhaustion) | Bounded request sizes, timeouts on readiness checks and audit writes, bounded reads when the ledger repairs a truncated tail | Load at production scale is untested | Phase 1 load tests |
| T3 (malicious update) | Release pipeline: pinned actions, checksum-verified tools, reproducible builds, a draft that is published by hand, keyless signing once public | Private releases carry `SHA256SUMS` only; no SLSA provenance or TUF yet | Going public; ADR 0011 |

## Security requirements carried into the roadmap

- Every phase that adds a boundary updates this file and adds tests for its mitigations.
- Fuzz tests for every parser at a boundary (LDAP responses, SCIM, HR files, plugin messages, update metadata).
- An independent review (separate agent, then ChatGPT per the review process) before each release.
