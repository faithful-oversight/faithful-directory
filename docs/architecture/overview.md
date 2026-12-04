# Faithful Directory: architecture (v0.1 draft)

Source of truth moved here from the workspace planning folder on 2026-11-22. Audit event schema: [audit-events.md](audit-events.md).

- Status: **[DRAFTED]** 2026-11-21 by Claude for Filip's review. Nothing is built.
- Name: **Faithful Directory** (Filip, 2026-11-22; earlier working name Shomer). Trademark search not yet done; see planning README in the workspace repository.
- Repository (planned): `faithful-oversight/faithful-directory`, Apache-2.0, copyright Faithful Oversight, LLC.
- Look and feel: end-state preview (workspace repository) (static HTML; every number and name in it is invented).
- Decisions: [ADR index](../adr/README.md). Threats: [threat-model.md](threat-model.md). Delivery plan: [roadmap.md](../roadmap.md).

## 1. What Faithful Directory is

An open source, self-hosted identity administration platform for Active Directory and the cloud directories joined to it (Okta, Microsoft Entra ID, and more through connectors). It replaces the "AD web console plus scripts plus spreadsheets" pattern that commercial AD-overlay products serve today with one modern product.

It serves eight roles from one system ("customers" means every user of the product), each seeing only what their permissions allow. The end-state screens are in the [end-state spec](../design/end-state-spec.md).

| Audience | What they get |
|---|---|
| IAM administrators | Identity explorer with effective access and blast radius, delegated administration, just-in-time privilege, workflows, posture fixes (with preview and rollback) |
| Approvers (managers, resource owners) | A decision queue with the diff, the intent that allows the request, and risk notes |
| Security analysts | Intents, drift, posture findings, and the flights that fix them |
| Help desk | Caller verification, root-cause hints (for example, the lockout source), one-click fixes inside hard guardrails; never sees or types a password |
| Employees | Self-service password, passkey and MFA enrollment, access requests from a catalog, "tidy up your access" prompts, sign-in history |
| Auditors | Read-only, time-boxed sessions; a tamper-evident audit ledger they can verify themselves; evidence packs; access review campaigns |
| Leadership | Risk and efficiency measures in business terms, trend lines, a generated quarterly summary |
| Platform operators | Install anywhere, signed releases, safe updates with automatic rollback, certificate automation, backups, SIEM forwarding |

### Design principles

1. **Preview before change.** Every write is a *change set*: planned, shown as a diff, checked by policy, approved where required, executed, verified, and recorded with its undo.
2. **No standing privilege.** Faithful Directory's own directory credentials are scoped per tier and function, held in a secrets store, and rotated. Human administrator rights are time-bound.
3. **Unknown is never a pass.** The portfolio rule from the existing products applies: a check Faithful Directory cannot observe is reported as not verified.
4. **Evidence by default.** Every action produces an OCSF event and a ledger entry that an outside party can verify.
5. **One release, many forms.** The same signed build runs as a binary, a container, a Helm release, or an appliance image.
6. **Boring to operate.** Updates roll back on their own, certificates renew on their own, backups test their own restores.
7. **AI optional.** The product is complete with no model. An optional assistant only turns text into a proposed plan that goes through the same gates (section 12).

### Non-goals for 1.0

- Not a full identity provider (no SSO for business apps; Faithful Directory uses the customer's IdP).
- Not an identity governance suite with role mining across every SaaS app (access reviews and entitlement catalog cover the directories Faithful Directory connects to).
- Not a privileged session recorder (Faithful Directory records its own actions; it integrates with PAM products rather than replacing them).
- No multi-tenant hosted service (see open decision D4 on managed-service support).

## 2. System overview

```text
                      Browsers (all audiences)          fdirctl / API clients
                                 │  HTTPS (OIDC/SAML SSO, passkeys)    │
                                 ▼                                     ▼
 ┌──────────────────────────── faithful-directory server (one Go binary, N stateless nodes) ─────────────────────────┐
 │  Web UI (embedded)   REST API (OpenAPI 3.1)   Auth & sessions   Policy (Cedar)   Change engine         │
 │  Identity graph      Posture engine           Workflow engine   Audit ledger     Event pipeline        │
 │  Connector host ── out-of-process connector plugins (gRPC, signed, capability-declared)               │
 └──────┬───────────────────────┬──────────────────────────┬─────────────────────────┬──────────────────┘
        │ SQL                   │ secrets                  │ outbound mTLS           │ events
        ▼                       ▼                          ▼                         ▼
   PostgreSQL            Built-in store or          fdir-agent on Windows     SIEM / archive /
   (bundled or           OpenBao / Vault /          (gMSA, JEA, AD CS,          ITSM / webhooks
    external)            cloud KMS / HSM             Exchange, GPO tasks)
        │
        └── Directory and cloud connectors: AD (LDAP/Kerberos), Okta, Entra ID, HR sources, ITSM, verification providers
```

### Components

| Component | Responsibility |
|---|---|
| **faithful-directory server** | All product logic. Stateless; scale out behind any load balancer. Leader-only jobs use PostgreSQL advisory locks. |
| **Web UI** | TypeScript single-page app built at release time and embedded in the binary (`go:embed`). No separate web server. |
| **PostgreSQL** | System of record: identity graph snapshot, change sets, workflow state, findings, ledger, configuration. |
| **Secrets store** | Directory and API credentials, signing keys. Built-in (envelope-encrypted, key sealed by TPM, cloud KMS, or HSM) or external OpenBao / Vault. |
| **fdir-agent** | Optional small Go service on a Windows member server for the few tasks that need Windows itself (section 6.2). Connects *outbound* to the server; no inbound ports. |
| **Connector plugins** | Separate processes speaking a versioned gRPC contract. First-party connectors ship in the same release; third-party ones must be signed. |
| **fdirctl** | CLI for install, backup, restore, update, offline ledger verification, and configuration as code. |

## 3. Data model and identity graph

- **Objects:** person (the human), accounts (one per directory: an AD user, an Okta user, an Entra user), groups, computers, service accounts and gMSAs, applications and entitlements, organizational units, policies, GPO links, certificate templates.
- **Correlation:** a person links to accounts by configurable rules (employee ID, UPN, immutable ID). Uncorrelated accounts are a finding, never silently merged.
- **Effective access:** nested group expansion, ACL-derived rights (from `nTSecurityDescriptor`), delegation, AD CS enrollment rights, and cloud role assignments are stored as edges. Blast-radius and "who can reach X" queries run as recursive SQL over these edges; no separate graph database (ADR 0006).
- **Freshness:** connectors stream changes (AD `DirSync`/USN tracking; Okta System Log and event hooks; Microsoft Graph delta queries) and run periodic full reconciliations. Each object records its source, last-seen time and confidence.
- **History:** every attribute change is kept as a version, so the UI can show "what changed" and auditors can see state at a point in time.
- **Tiering:** every object carries a tier label (0, 1, 2) computed from rules (for example, membership that reaches Domain Admins or DCs is Tier 0). Tier drives policy and the UI.

## 4. Authentication and authorization (of Faithful Directory itself)

- **Sign-in:** OIDC or SAML 2.0 to the customer's IdP (Okta, Entra ID, Keycloak, and others). Local accounts only for break-glass, passkey-only (WebAuthn).
- **Assurance:** administrator, help desk and auditor roles require phishing-resistant MFA as reported by the IdP (`amr`/`acr` claims). Sensitive actions require step-up re-authentication within a short window.
- **Sessions:** short-lived, bound to the browser (same-site, secure, HTTP-only cookies; CSRF tokens), revocable server-side.
- **Authorization:** Cedar policies (ADR 0005). Every request is `principal, action, resource, context`. Context includes ticket ID, verification proof, object tier, change size, and time. Defaults ship as a policy pack: help desk cannot touch Tier 0 or Tier 1; bulk changes need a second approver; nobody approves their own request.
- **UI composition:** the server returns the actions a user may take; the UI never decides permissions itself (the mockup's "View as" switch shows the effect).
- **API clients:** client credentials with private-key JWT (OAuth 2.0), or mTLS; scoped tokens; no static API keys.

## 5. The change engine

Policy is written as **intents** and every change executes as a **flight** ([ADR 0014](../adr/0014-intent-and-flights.md)). Every write, from a help desk unlock to a krbtgt rotation, goes through one pipeline:

1. **Plan:** the request (UI click, API call, workflow step, posture fix, or AI proposal) becomes a change set: target objects, operations, and computed inverse operations.
2. **Preview:** the diff, affected objects, and blast radius are shown. Dry run checks preconditions against live directory state.
3. **Policy:** Cedar evaluates the change set. Result: allowed, denied, or allowed with approvals (count, roles, separation of duties).
4. **Approve:** approvers see the same preview. Approvals expire.
5. **Execute:** operations run through the connector with idempotency keys. Large or risky sets run in stages (canary first) with health signals (section 7.3).
6. **Verify:** Faithful Directory re-reads the directory and confirms the intended state.
7. **Record:** ledger entry, OCSF event, and an undo record kept for a configurable window.

Undo is a new change set built from the stored inverse, so it is previewed, approved, and audited like any other change. Operations without a safe inverse (for example, a password reset) are marked irreversible in the preview.

## 6. Connectors

### 6.1 Contract

Connectors run out of process and implement a versioned gRPC contract: `Describe` (capabilities and required permissions), `Read`/`Watch`, `Plan`, `Apply`, `Verify`. Each connector declares the network destinations and permissions it needs; the host enforces them. Plugins are signed (Sigstore) and refused if unsigned, unless an administrator explicitly trusts a local key (ADR 0008).

### 6.2 First-party connectors for 1.0

| Connector | Method | Notes |
|---|---|---|
| **Active Directory** | LDAP over TLS (LDAPS or StartTLS) with Kerberos (SASL GSSAPI), signing and channel binding; `go-ldap` and `gokrb5` | Multi-domain, multi-forest. Password set over the encrypted channel. Certificates always verified. No NTLM by default. |
| **fdir-agent (Windows)** | Outbound mTLS from a member server; runs as a gMSA; executes only signed task modules through a JEA endpoint | For what LDAP cannot do well: GPO backup/report, AD CS template and CA operations, Exchange/hybrid mailbox tasks, DFS, local administrator (LAPS) reads where needed |
| **Okta** | Management API with OAuth 2.0 service app and private-key JWT, least scopes | Users, groups, factors, sessions, System Log |
| **Microsoft Entra ID** | Microsoft Graph with certificate credentials or workload identity federation | Users, groups, role assignments, PIM, authentication methods, sign-in logs, delta queries |
| **HR sources** | Workday, BambooHR, SCIM inbound, CSV/SFTP drop | Source of truth for joiner, mover, leaver |
| **ITSM** | ServiceNow, Jira Service Management, generic webhook | Ticket checks for policy context, ticket updates |
| **Verification** | Okta Verify push, Duo, Entra (where the API allows), one-time code to a verified channel | For help desk caller verification and self-service step-up. Which Entra methods can be triggered for help desk use is **[UNVERIFIED]**; check the current Graph API. |

Later candidates (after 1.0) include Google Workspace, Ping, OpenLDAP and FreeIPA, Samba AD, JumpCloud, AWS IAM Identity Center, Slack/Teams approvals.

### 6.3 Faithful Directory's own directory credentials

- Separate service identities per tier and function (for example, a help desk identity delegated on user OUs only; a Tier 0 identity used only by a Tier 0 deployment; see section 10.1).
- Credentials checked out from the secrets store per operation where the store supports dynamic or library-style checkout (OpenBao/Vault LDAP secrets engine); otherwise rotated on a schedule by Faithful Directory.
- Delegations are generated by Faithful Directory as a reviewable script and checked continuously; drift is a finding.

## 7. Posture engine

### 7.1 Checks

Checks are declarative rules in versioned, signed **check packs** evaluated over the identity graph and live reads. Initial coverage (from the mockup): unconstrained and resource-based delegation, Kerberoastable and AS-REP-roastable accounts, krbtgt age, AdminSDHolder and protected-group drift, Tier 0 membership size, AD CS template misconfigurations (ESC classes), LAPS coverage, stale and never-used accounts, passwords that never expire, RC4 and DES use, DC hardening (signing, channel binding, print spooler), dangerous ACEs on high-value objects, GPO risks.

Each finding carries: plain-English impact, affected objects, MITRE ATT&CK technique IDs, control references **by identifier only** (Microsoft baseline, DISA STIG, NIST 800-53, CIS numbers), and a remediation template. Licensed benchmark content follows the third-party framework rule in `knowledge/14-open-source-standard.md` (workspace repository): reference numbers and Faithful Directory's own wording, off by default, never "compliant."

### 7.2 Using the existing products

The five existing products (pakad, toledot, mishpat and shaar are public; merilo is still private pending CIS Legal) already do parts of this as offline CLI tools with versioned JSON Schema output. Faithful Directory runs them as **analyzers** behind a stable contract instead of re-implementing them (ADR 0010):

| Product | Role inside Faithful Directory |
|---|---|
| merilo (AD audit readiness) | Audit policy and event log posture checks |
| mishpat (GPO change review) | GPO change review in the change engine and posture view |
| toledot (AD change narrative) | "What changed and why" timelines from DC event logs |
| pakad (evidence population reconciler) | HR vs directory population reconciliation in evidence packs |
| shaar (access review kit) | Access review campaigns and packet integrity |

Analyzers run in a sandboxed worker (container or restricted process) with only the input they need, and their output is validated against the published schema before use. They ship as a separate, pinned analyzer bundle (its own container image, included in the appliance and Helm chart; an optional package for binary installs), so the Go binary carries no Python runtime. A product that is not yet public is not pinned until it is.

### 7.3 Safe remediation

A posture fix produces a change set (section 5) with a rollout plan: dry run, canary object, watch window with health signals (authentication failures from DC events, service errors, connector checks), then the rest. A breach of a threshold stops the rollout and offers or performs automatic rollback, as configured. Fixes can also be exported as a script for change boards that require manual execution.

## 8. Workflows and automation

- **Engine:** durable execution on PostgreSQL, embedded in the server (ADR 0007). Workflows survive restarts, wait for approvals or dates for weeks, and resume exactly where they left off. Workflow code talks to an engine-neutral interface with conformance tests, so an external Temporal backend for very large deployments can be added later; it is not committed for 1.0 (ADR 0007).
- **Definitions:** versioned YAML (or the visual designer, which writes the same YAML), stored in the database, and exportable to Git. Every run records the definition version it used.
- **Built-in templates:** joiner, mover (re-evaluate access when attributes change), leaver (same-hour revoke across all connected directories), stale-account sweep, JIT elevation, access review campaigns, krbtgt two-phase rotation, gMSA conversion for service accounts.
- **Rules:** attribute-based role rules decide birthright access (for example, `department = Finance and location = STL`), expressed as Cedar or a simple rule table that compiles to it.

## 9. Audit ledger and event pipeline

### 9.1 Ledger

- Append-only table; each entry contains the event, the previous entry's hash, and its own SHA-256 hash.
- Signed checkpoints every N entries or minutes with an Ed25519 key held in the secrets store, KMS, or HSM.
- Optional external anchoring of checkpoint hashes (RFC 3161 timestamp authority, or a write-once object store). Only hashes leave the system.
- `fdirctl audit verify` checks the chain and signatures offline from an export, so an auditor does not have to trust the running system.
- Limit stated plainly: the chain proves entries were not altered or removed after the last checkpoint an auditor holds; an attacker who controls the signing key could write a new consistent history, which is why anchoring and key separation exist.

### 9.2 Events and SIEM forwarding

- Every action and finding is an **OCSF** event (ADR 0009); CEF, LEEF and raw JSON are alternative encodings.
- Destinations include Splunk HEC, Microsoft Sentinel (Logs Ingestion API), Elastic/OpenSearch, syslog over TLS (RFC 5425), OpenTelemetry logs (OTLP), S3/GCS/Azure Blob archives (object lock where available), ServiceNow/Jira/Slack/Teams webhooks.
- Delivery: disk-backed queue per destination, at-least-once, ordered per object, retry with backoff, backlog alerts.
- Redaction and routing rules per destination (for example, mask personal phone numbers; send Tier 0 events to the SOC in real time).
- Ships a Sigma rule pack for the events Faithful Directory emits, so the SOC can detect misuse of Faithful Directory itself.

## 10. Security architecture

### 10.1 Faithful Directory is a Tier 0 system when it manages Tier 0

Anything that can change Domain Admins is Tier 0. Faithful Directory supports **tier-scoped deployments**:

- **Default deployment** manages Tier 1 and Tier 2 objects. Its directory identities have no rights over Tier 0, so compromising it cannot take the domain.
- **Tier 0 management** is done by a separate Tier 0 instance (or agent) on Tier 0 infrastructure, with its own keys, admins and network rules, managed from privileged access workstations. It can still forward events to the same ledger format and SIEM.

The installer explains this choice; the default never grants Tier 0 rights.

### 10.2 Controls summary

- TLS 1.3 everywhere internally (node-to-node mTLS with an internal CA that rotates leaf certificates daily); TLS 1.2+ externally.
- Secrets never in configuration files or logs; logs and errors pass a redaction filter.
- Strict input handling: LDAP filters built only through an escaping builder; no string concatenation into LDAP, SQL, or PowerShell.
- Content Security Policy without inline scripts, Trusted Types, framing denied.
- Outbound network allow list per connector (prevents SSRF through connector settings).
- Rate limits and lockout protection on self-service and help desk verification.
- Breached-password screening through the Pwned Passwords k-anonymity API, or an offline copy of the dataset for air-gapped sites; password rules follow NIST SP `800-63B`.
- Two-person rule available for any action class; break-glass use alerts immediately.

Full analysis: [threat-model.md](threat-model.md).

## 11. Platform, deployment, and operations

### 11.1 Distribution (ADR 0011)

| Form | Contents |
|---|---|
| Binary | Linux (amd64, arm64), Windows Server, macOS (development only); systemd and Windows service wrappers; deb, rpm, MSI |
| Container | Distroless OCI image, non-root, read-only root filesystem |
| Kubernetes | Helm chart; PostgreSQL via CloudNativePG or external; later an operator |
| Appliance | Immutable, image-based Linux with A/B updates, published as VMware OVA, AWS AMI, Azure image, GCP image, Proxmox/KVM qcow2, Hyper-V VHDX; first-boot setup in the browser |

The appliance base OS stays open, consistent with the existing appliance decision (minimal, securely maintained base; distro not chosen). Candidates: bootc-based images (Fedora/CentOS Stream or AlmaLinux), Flatcar, or Debian with systemd-sysupdate. Images are built with open source tooling (mkosi or osbuild); Packer is avoided because its license is no longer open source.

### 11.2 Safe updates and automatic rollback

1. Update metadata is fetched through a TUF repository (`go-tuf`), so a compromised mirror cannot serve an old or forged release; artifacts are also checked against their Sigstore signature and SLSA provenance.
2. Pre-update snapshot: configuration, database (logical backup), and keys, encrypted.
3. Database migrations use **expand and contract**: a release only adds compatible schema; destructive steps run one release later. Version N-1 therefore always runs on version N's schema, and rollback never needs a schema rollback.
4. Canary node first, then one node at a time. Health gates: LDAPS bind, Kerberos, each connector's check, API latency, workflow engine, event delivery, UI load.
5. Watch window (default 15 minutes). Any failed gate triggers automatic rollback to the previous binary (or A/B partition on the appliance) and raises an alert.
6. Channels: stable, candidate, and pinned. Maintenance periods and pause/resume.
7. Air-gapped sites: a signed offline update bundle (a TUF repository snapshot plus artifacts) on removable media or an internal mirror, verified the same way.

### 11.3 Certificates

- Built-in ACME client (`lego`) for the web endpoint against a public CA or an internal ACME server (for example, step-ca).
- AD CS enrollment through fdir-agent for organizations that require their own PKI.
- Every certificate Faithful Directory uses or depends on (including connector endpoints and SIEM receivers) is inventoried with renewal or expiry alerts.

### 11.4 Availability, backup, and scale

- Stateless nodes; PostgreSQL primary with streaming replica and automated failover (CloudNativePG on Kubernetes; bundled failover on the appliance; or the customer's managed PostgreSQL).
- Encrypted backups (age) on a schedule; an automated restore test into a scratch database reports pass/fail.
- Target for 1.0 sizing (proposal, to be validated by load tests): 250,000 identities and 50 events per second sustained on a three-node cluster, with API p95 under 300 ms and blast-radius queries p95 under 2 s.

## 12. Optional AI assist

- **Off by default.** The command bar works without it, using a fixed grammar for common commands (offboard, unlock, reset, grant, revoke, "who can …").
- **Providers:** a local model through an OpenAI-compatible endpoint (Ollama, llama.cpp server, vLLM) or the customer's own hosted model (Azure OpenAI, Amazon Bedrock, others). No model is bundled in the base image; an optional add-on container can ship one.
- **Boundary:** the model receives the user's text, the command schema, and minimal object context. It returns a structured proposal. It never receives credentials, never calls connectors, and its proposal enters the change engine like any other request (preview, policy, approval, audit).
- **Untrusted data:** directory fields (for example, `description`) are passed as quoted data, never as instructions; the proposal is validated against the command schema and the user's permissions.
- **Summaries:** the leadership paragraph is generated from a template over real metrics by default; an AI-written variant, if enabled, is labeled and shows the numbers it used.
- Aligns with the gvul baseline; Faithful Directory's own AI settings should pass gvul's checks.

## 13. Configuration as code

All configuration (connectors, policies, workflows, check pack selection, destinations) can be exported and applied as versioned YAML with `fdirctl apply`, with a plan/diff step like the change engine. This lets customers keep Faithful Directory's setup in Git and review it by pull request.

## 14. Technology choices

| Area | Choice | ADR |
|---|---|---|
| Server language | Go | 0002 |
| Web UI | TypeScript, React, Vite; embedded in the binary | 0003 |
| Database | PostgreSQL only | 0004 |
| Authorization | Cedar (`cedar-go`) | 0005 |
| Graph queries | Recursive SQL over edge tables | 0006 |
| Workflows | Embedded durable execution on PostgreSQL; optional Temporal | 0007 |
| Connectors | Out-of-process gRPC plugins, signed | 0008 |
| Event schema | OCSF | 0009 |
| Existing products | Called as analyzers through their JSON Schema contracts | 0010 |
| Distribution and updates | One build, four forms; TUF + Sigstore + A/B | 0011 |
| Engineering baseline | Go flavor of the portfolio standard | 0012 |
| AI | Optional, proposal-only | 0013 |
| Intent and Flights | Readable versioned policy with drift; one staged-change model for every change | 0014 |

## 15. What is not decided yet

See the open decisions in the planning README in the workspace repository and the "Open" sections of individual ADRs. Items marked **[UNVERIFIED]** in this document are from Claude's knowledge and must be checked against current vendor documentation before implementation.
