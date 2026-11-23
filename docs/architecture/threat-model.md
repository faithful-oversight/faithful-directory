# Faithful Directory: threat model (STRIDE, v0.1 draft)

- Status: **[DRAFTED]** 2026-11-21. Design-level; it will be redone per component once code exists.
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

## Security requirements carried into the roadmap

- Every phase that adds a boundary updates this file and adds tests for its mitigations.
- Fuzz tests for every parser at a boundary (LDAP responses, SCIM, HR files, plugin messages, update metadata).
- An independent review (separate agent, then ChatGPT per the review process) before each release.
