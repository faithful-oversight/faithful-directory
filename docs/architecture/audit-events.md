# Audit events (schema `fd.audit.v1`)

- Status: **[DRAFTED]** 2026-11-22, revision 6 (revision 6 defines the `privacy.escapes` kinds and two-way checking; revision 5 adds principle 7 and `privacy.escapes`; revision 2 applied all 14 gaps from the requirements matrix; revision 3 added the server-process actions and the shared correlation-ID rule; revision 4 adds flight detail actions and `privacy.redactions`). Authoritative for `internal/audit`. Requirement sources: [compliance requirements matrix](../compliance/audit-logging-requirements.md).
- Filip's direction (2026-11-22): verbose audit logs where it counts most, and logging that meets at least the baseline requirements of the ten most common compliance frameworks (PCI DSS, SOX, SOC 2, California privacy law and others).

Faithful Directory supports these requirements. It does not make an organization compliant. Control references appear by identifier only.

## 1. Principles

1. **Verbose about actions, sparing with personal data.** Record everything about *what happened*: who, what, where, when, how, the outcome, and why it was allowed. Record only the personal data needed to identify the people and objects involved. Privacy laws (GDPR, CCPA/CPRA) require data minimization, so detail goes into action context, not personal content.
2. **Never record secrets.** Passwords, LAPS passwords, BitLocker keys, tokens, private keys and one-time codes are never written to any log. For those, the event records *that* a secret was set, read or rotated, plus a non-reversible fingerprint where that helps investigation. A secret that appears in free text or a name is redacted in place and recorded in `privacy.redactions`; it never blocks the action.
3. **Every event is complete on its own.** An analyst reading one event in a SIEM, without Faithful Directory, can tell what happened and why.
4. **One event per state change, plus one per denied attempt.** Reads of sensitive data (secrets, audit logs, bulk exports) are logged too.
5. **Tamper-evident.** Every event is chained into the ledger (`seq`, `prev_hash`, `hash`) before delivery. Delivery is at-least-once, so receivers deduplicate on `event_id`.
6. **Failure is visible.** If the ledger cannot be written, the action fails closed. Delivery backlog is itself monitored and logged.
7. **Never refuse an event for its content; refuse only for its structure.** Directory data is whatever people typed into it, so an audit event must be recordable whatever names, descriptions or error text it carries. `Build` transforms unsafe content instead of rejecting it, and records every transformation: secrets are redacted (`privacy.redactions`); control, bidi and invisible characters in text are replaced by visible escapes such as `\u{200B}` (`privacy.escapes`, same shape); truncation happens last, after redaction and escaping, so a transformed value always fits. `Validate` rejects only structural problems: unknown actions, missing or mistyped required fields, impossible combinations (for example self-approval), malformed identifiers and integrity errors. A transformation never removes text outside the matched span, so attacker-supplied text cannot erase other evidence in the same field.

## 2. Envelope

The canonical form is JSON with OCSF-aligned names ([ADR 0009](../adr/0009-ocsf-events.md)). Faithful Directory-specific fields live under `fd`; OCSF consumers ignore what they do not map. CEF and LEEF encodings are derived from this form.

| Field | Type | Req. | Meaning |
|---|---|---|---|
| `schema` | string | yes | `fd.audit.v1` |
| `event_id` | string | yes | UUIDv7, unique; receivers deduplicate on it |
| `time` | RFC 3339, UTC, nanoseconds | yes | When the action happened |
| `observed_time` | RFC 3339 | yes | When Faithful Directory recorded it |
| `time_sync` | object | yes | `{ "source": "ntp|ptp|host", "synced": bool, "offset_ms": int }`; an unsynced clock is recorded as such |
| `class_uid`, `class_name` | int, string | yes | OCSF class, for example 3001 Account Change, 3002 Authentication, 3005 User Access Management, 6003 API Activity |
| `activity_id`, `activity_name` | int, string | yes | OCSF activity within the class |
| `action` | string | yes | Faithful Directory verb, dotted: `group.member.add`, `secret.laps.read`, `audit.log.read` (catalog in section 4) |
| `severity_id`, `severity` | int, string | yes | OCSF severity (1 informational … 5 critical) |
| `status` | `success` \| `failure` \| `denied` \| `pending` | yes | Outcome |
| `status_code`, `status_detail` | string | on failure/denied | Machine code and plain reason; never contains secrets |
| `message` | string | yes | One plain sentence, for example "Daniel Ortiz approved Priya Shah's request for Finance Budget (read)" |
| `actor` | object | yes | Section 3.1 |
| `src_endpoint` | object | yes for human or API actions | `ip`, `port`, `hostname`, `user_agent`, `device_id`, `device_compliant` |
| `dst_endpoint` | object | yes when the action reaches a remote system | `hostname`, `ip`, `service` (for example `ldaps`, `graph`, `okta`), `tenant` |
| `duration_ms` | int | yes for actions that call a directory or connector | Wall time of the operation |
| `bytes_in`, `bytes_out` | int | for bulk reads and exports | Volume moved |
| `failure` | object | yes for logging and connector failures | `{ started_at, restored_at, cause }` |
| `targets` | array | yes for actions on objects | Section 3.2; may be empty only for system events |
| `changes` | array | yes for modifications | Section 3.3 |
| `authorization` | object | yes | Section 3.4 |
| `correlation` | object | yes | `correlation_uid` (`FD-` plus 1–12 digits; one rule shared with the HTTP edge in `internal/correlation`), `traceparent` (W3C), `parent_event_id`, `request_id`, `change_set_id`, `flight_id`, `flight_stage`, `incident_id` (optional link to the customer's incident record) |
| `observer` | object | yes | `product`, `version`, `node_id`, `deployment_id`, `location` (site or region label), `tenant_id` (reserved) |
| `integrity` | object | yes | `seq`, `prev_hash`, `hash` (SHA-256, hex), `checkpoint_id`, `key_id` |
| `privacy` | object | yes | Section 3.5 |
| `compliance` | array of strings | yes | Control IDs this event supports, from the mapping table, for example `PCI-DSS-4.0.1:10.2.1.2` |

## 3. Nested objects

### 3.1 Actor

`type` (`user` \| `service` \| `workflow` \| `system`), `uid` (stable internal ID), `name`, `upn`, `domain`, `sid`, `tier`, `roles[]`, `session_uid` (opaque; never the session token), `auth`: `{ method, amr[], assurance (aal1–aal3), mfa: bool, step_up_at }`, `on_behalf_of` (when acting for someone, for example a help desk agent for a caller), `delegated_by`, `workflow_uid` and `workflow_version` for automation.

### 3.2 Target

`type` (`user`, `group`, `computer`, `service_account`, `gmsa`, `ou`, `gpo`, `cert_template`, `intent`, `flight`, `setting`, `audit_log`, `secret`), `uid` (objectGUID or internal ID), `sid`, `dn`, `name`, `domain`, `directory` (`ad`, `okta`, `entra`, `internal`), `tier`, `classification[]` (`privileged`, `personal_data`, `secret`, `audit`, `regulated`).

### 3.3 Change

One entry per attribute: `attribute`, `operation` (`add`, `remove`, `replace`), `before`, `after`. Rules: secrets are never present; attributes classed `secret` carry `"redacted": true` and an optional `fingerprint` (HMAC-SHA-256 with a deployment key, so equal values can be correlated without being reversible). Values longer than 4 KiB are truncated with `"truncated": true` and a SHA-256 of the full value.

### 3.4 Authorization

`decision` (`allow` \| `deny`), `intent_id`, `intent_version`, `policy_ids[]`, `reasons[]`, `justification` (free text from the person, length-limited, scanned for secrets), `approvals[]` (`{ actor_uid, name, at, decision }`), `sod_checked` (bool), `self_approval` (bool, must be false for allowed approvals), `ticket`, `verification` (`{ method, result, at }` for help desk caller verification), `break_glass` (bool).

### 3.5 Privacy

`personal_data[]` (dotted paths of fields in this event that hold personal data), `data_subjects[]` (target person UIDs, used to answer access and deletion requests), `purpose` (`security`, `access_management`, `legal_obligation`), `retention_class` (section 5), `pseudonymized` (bool, set on copies sent to destinations configured for pseudonymization), `legal_hold` (bool) and `hold_id` (events under hold are never purged). `redactions`: a list of `{ path, kind }` recording every value that was replaced by `[REDACTED:<kind>]` because it matched a secret pattern (for example `{ "path": "message", "kind": "password-phrase" }`). Paths use dots and `[n]` list positions and stop at a change's `before` or `after`. The list is sorted, unique, capped at 1,024 entries (the last then reads `{ "path": "$", "kind": "overflow" }`), omitted when empty and included in the hash. `escapes`: the same shape and rules, recording every place `Build` changed text without redacting it. Kinds are `control`, `bidi`, `invisible` and `line-separator` (the character was replaced by a `\u{XXXX}` escape; the joiners U+200C and U+200D stay literal), `marker` (a literal `[REDACTED:` in the input was written as `[REDACTED\:`) and `truncated` (the value grew past its limit through redaction or escaping and was cut). It never holds the original text. `Validate` checks both lists in both directions: every entry must match a marker or escape at its path, and every exact marker must have an entry.

### 3.6 Privacy request (on `privacy.request.*` only)

`privacy_request`: `{ type (access|delete|correct|opt_out|limit), received_at, channel, responded_at, response_type (complied|partially|denied), denial_basis }`. Retained at least 24 months.

## 4. What must be logged

Every action in this catalog emits an event on success, failure, and denial. The `compliance` field lists the control IDs; the full mapping is in the [requirements matrix](../compliance/audit-logging-requirements.md).

| Group | Actions |
|---|---|
| Sign-in to Faithful Directory | `auth.login`, `auth.logout`, `auth.step_up`, `auth.failure`, `session.revoke`, `break_glass.use` |
| Identity lifecycle | `user.create`, `user.update`, `user.disable`, `user.enable`, `user.delete`, `user.unlock`, `user.password.reset`, `user.password.set`, `user.mfa.reset`, `user.tap.issue`, `user.sessions.revoke` |
| Access | `group.create`, `group.delete`, `group.member.add`, `group.member.remove`, `access.request`, `access.decision`, `access.expire`, `elevation.grant`, `elevation.expire`, `review.decision` |
| Secrets (read is logged) | `secret.laps.read`, `secret.bitlocker.read`, `secret.rotate` |
| Policy and change | `intent.create`, `intent.version`, `intent.drift.detected`, `flight.create`, `flight.stage`, `flight.promote`, `flight.rollback`, `flight.hold`, `workflow.change`, `workflow.run` |
| Directory drift | `directory.change.external` (a change made outside Faithful Directory), `directory.change.reverted` |
| Audit system | `audit.log.read`, `audit.export`, `audit.verify`, `audit.checkpoint`, `audit.start`, `audit.stop`, `audit.delivery.backlog`, `audit.retention.purge` |
| Platform | `config.change`, `connector.change`, `role.assign`, `role.revoke`, `cert.renew`, `update.start`, `update.rollback`, `backup.run`, `restore.run`, `node.start`, `node.stop`, `time.sync.lost` |
| Privacy requests | `privacy.request.access`, `privacy.request.delete`, `privacy.request.result` |
| Other directory objects | `object.create`, `object.update`, `object.delete`, `object.move` (computers, OUs, GPOs, service accounts, gMSAs, certificate templates, settings), `group.update` |
| Credentials and factors | `user.password.change` (self-service), `user.mfa.enroll`, `user.mfa.remove`, `apikey.create`, `apikey.revoke`, `apikey.rotate`, `service_account.secret.rotate` |
| Reads of sensitive data | `object.read` (privileged or regulated objects only), `directory.export` |
| Audit system (more) | `audit.pause`, `audit.destination.change`, `audit.profile.change`, `audit.review.record`, `audit.alert.raise`, `audit.ledger.write_failure`, `audit.capacity.warning`, `audit.tamper.detected`, `audit.verify.result`, `audit.key.rotate`, `audit.legal_hold.set`, `audit.legal_hold.release` |
| Time and connectors | `time.config.change`, `time.sync.restored`, `connector.health.failed` |
| Reviews and incidents | `review.campaign.start`, `review.campaign.complete`, `incident.link` |
| Flight detail | `flight.approve`, `flight.release`, `flight.resume`, `flight.deny`, `flight.step`, `flight.rollback.start`, `flight.rollback.verify`, `flight.gate` |
| Server process | `server.config.load`, `server.start`, `server.stop`, `server.panic`, `server.tls.reload`, `request.rejected` |

## 5. Retention and protection

- Retention is set per `retention_class`; defaults satisfy the longest common requirement in the matrix and are configurable by the customer's own legal or compliance owner. Default profile `max`: 93 days searchable online (PCI's "three months immediately available"), 13 months online or nearline, 7 years in a write-once archive held on a separate system. Named profiles `pci`, `hipaa`, `nydfs`, `cjis`, `gdpr-minimal` and `max` let a customer subject to only some frameworks choose shorter periods. Privacy request events are kept at least 24 months under every profile. Purges are themselves logged (`audit.retention.purge`); events under legal hold are never purged.
- Personal data in archived events can be pseudonymized after a configurable period while keeping the chain verifiable: the ledger hashes a canonical form in which personal fields are replaced by keyed hashes, so pseudonymization never breaks verification.
- Access to audit data is read-only, role-limited and logged (`audit.log.read`). Nobody, including administrators, can edit or delete events inside the retention period.
- Time: every node reports clock sync status; loss of sync raises `time.sync.lost`, recovery raises `time.sync.restored`.
- Failures of the logging system itself (`audit.ledger.write_failure`, delivery backlog, capacity) alert within 1 hour by default.
- Roles: `audit-reader` (read and export, logged) and `audit-admin` (retention, destinations, legal holds) are separate from system administration. Checkpoint signing keys are held apart from the ledger writer (HSM, KMS or a separate key service), and key rotation is logged (`audit.key.rotate`).

## 6. Destination profiles

Each SIEM or archive destination has a profile: encoding (OCSF JSON, CEF, LEEF), field set (`full` or `minimal`), and pseudonymization (on or off). The default for SIEM destinations is `full`, pseudonymization off; for third-party analytics destinations, `minimal` with pseudonymization on. The `minimal` field set drops every value at a declared personal-data path unless it is already a pseudonym token, so it never carries raw personal data such as source IP addresses or user names. Retention profiles are implemented as data in `internal/audit/retention.go`; their periods are working defaults pending the customer's own legal confirmation.

## 7. Verification in code

- `internal/audit` rejects any event missing a required field for its action (section 2 and the catalog), so an incomplete event cannot be written.
- A test enumerates the action catalog and fails if any action has no required-field rule or no compliance mapping.
- A test scans every emitted test event for secret patterns and fails if one appears.
