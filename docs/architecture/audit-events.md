# Audit events (schema `fd.audit.v1`)

- Status: **[DRAFTED]** 2026-11-26, revision 7 (revision 7 corrects the OCSF mapping to 1.3.0 and adds the projection contract (section 6.1); revision 6 defines the `privacy.escapes` kinds and two-way checking; revision 5 adds principle 7 and `privacy.escapes`; revision 2 applied all 14 gaps from the requirements matrix; revision 3 added the server-process actions and the shared correlation-ID rule; revision 4 adds flight detail actions and `privacy.redactions`). Authoritative for `internal/audit`. Requirement sources: [compliance requirements matrix](../compliance/audit-logging-requirements.md).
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

The canonical form is JSON with OCSF-aligned names ([ADR 0009](../adr/0009-ocsf-events.md)). In the OCSF export, every Faithful Directory field with no OCSF attribute goes under `unmapped.fd` (section 6.1). CEF and LEEF encodings are derived from this form.

| Field | Type | Req. | Meaning |
|---|---|---|---|
| `schema` | string | yes | `fd.audit.v1` |
| `event_id` | string | yes | UUIDv7, unique; receivers deduplicate on it |
| `time` | RFC 3339, UTC, nanoseconds | yes | When the action happened |
| `observed_time` | RFC 3339 | yes | When Faithful Directory recorded it |
| `time_sync` | object | yes | `{ "source": "ntp|ptp|host", "synced": bool, "offset_ms": int }`; an unsynced clock is recorded as such |
| `class_uid`, `class_name` | int, string | yes | OCSF class from the pinned version (OCSF 1.3.0), for example 3001 Account Change, 3002 Authentication, 3005 User Access Management, 3006 Group Management, 6003 API Activity |
| `activity_id`, `activity_name` | int, string | yes | OCSF activity within the class, or 99 (Other) with a descriptive name when the pinned schema has no matching activity. Sealed into the record, so never rewritten; the OCSF export re-derives it from `action` (section 6.1) |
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

### 4.1 Flight attempts, completions and aborts

A flight event that claims a write is first recorded as an attempt, before the write commits. These are stage transitions (`flight.stage`, `flight.promote`, `flight.rollback`), approvals (`flight.approve`), holds (`flight.hold`) and releases (`flight.release`). Each event carries an attempt ID in the `request_id` field of the correlation object, and that ID stays the same across retries and across runners.

- **Attempt:** status `pending`, written before the write. A forward write (a transition, approval or release) needs this attempt to be acknowledged first. A safety write (a hold, or a rollback) commits even if the acknowledgement fails.
- **Completion:** status `success`, written after the write commits. If it cannot be delivered, the flight record keeps it, and the next operation on that flight delivers it.
- **Abort:** status `failure`, written when an attempt was sealed, or may have been, but the write did not commit. If the abort itself cannot be delivered, it is kept in the flight record, or queued until that runner's next write. The next operation then delivers it.

Events that do not claim a write have no attempt ID. Some are published only after their write has committed. Others report results from the executor or metrics source. The rest change nothing. The list is in `internal/flight/doc.go`.

A reader resolves an attempt ID in this order:

1. Any `success` means the write committed.
2. Otherwise, any `failure` means it did not commit.
3. A `pending` alone is unresolved, and the flight's history decides. This happens only when a process ended before it could deliver a queued abort.

## 5. Retention and protection

> **Target design, not enforced in Phase 0.** This section describes what the product is meant to do. Phase 0 calculates retention and holds in `internal/audit/retention.go` but has no purge or archive job, no legal-hold workflow, no audit roles, no key service integration and no alerting. See [limitations](../limitations.md).

- Retention is set per `retention_class`; defaults satisfy the longest common requirement in the matrix and are configurable by the customer's own legal or compliance owner. Default profile `max`: 93 days searchable online (PCI's "three months immediately available"), 13 months online or nearline, 7 years in a write-once archive held on a separate system. Named profiles `pci`, `hipaa`, `nydfs`, `cjis`, `gdpr-minimal` and `max` let a customer subject to only some frameworks choose shorter periods. Privacy request events are kept at least 24 months under every profile. Purges are themselves logged (`audit.retention.purge`); events under legal hold are never purged.
- Personal data in archived events can be pseudonymized after a configurable period while keeping the chain verifiable: the ledger hashes a canonical form in which personal fields are replaced by keyed hashes, so pseudonymization never breaks verification.
- Access to audit data is read-only, role-limited and logged (`audit.log.read`). Nobody, including administrators, can edit or delete events inside the retention period.
- Time: every node reports clock sync status; loss of sync raises `time.sync.lost`, recovery raises `time.sync.restored`.
- Failures of the logging system itself (`audit.ledger.write_failure`, delivery backlog, capacity) alert within 1 hour by default.
- Roles: `audit-reader` (read and export, logged) and `audit-admin` (retention, destinations, legal holds) are separate from system administration. Checkpoint signing keys are held apart from the ledger writer (HSM, KMS or a separate key service), and key rotation is logged (`audit.key.rotate`).

## 6. Destination profiles

> Destinations and their profiles are part of the same target design. Phase 0 has no SIEM or archive delivery. See [limitations](../limitations.md).

Each SIEM or archive destination has a profile: encoding (OCSF JSON, CEF, LEEF), field set (`full` or `minimal`), and pseudonymization (on or off). The default for SIEM destinations is `full`, pseudonymization off; for third-party analytics destinations, `minimal` with pseudonymization on. The `minimal` field set drops every value at a declared personal-data path unless it is already a pseudonym token, so it never carries raw personal data such as source IP addresses or user names. Retention profiles are implemented as data in `internal/audit/retention.go`; their periods are working defaults pending the customer's own legal confirmation.

### 6.1 OCSF projection contract

The OCSF JSON export (`EncodeOCSF`) projects an `fd.audit.v1` event into OCSF 1.3.0. The pin is the single constant `OCSFVersion`; upstream tag `1.3.0` is the source of truth, and the fixture under `internal/audit/testdata/ocsf-1.3.0/` records its commit.

**Classification.** Class, activity and type come from the catalog entry for the event's `action`. `type_uid` is `class_uid * 100 + activity_id`. An action the pinned schema has no activity for uses activity 99 (Other) and a descriptive `activity_name`; its `type_name` still reads `<class>: Other`.

**Attributes.** A class gets only the top-level attributes the pinned schema defines for it, and every attribute the schema requires:

| Class | Required by the schema | How Faithful Directory fills it |
|---|---|---|
| 3001 Account Change | `user` | the first `user` target (the account that changed); the actor is in `actor` |
| 3002 Authentication | `user`; `service` or `dst_endpoint` | `user` is the subject by the rule below; `service` names Faithful Directory |
| 3003 Authorize Session | `user`; exactly one of `privileges` and `group` | `user` is the subject by the rule below; `privileges` lists the targets as `type:id` |
| 3005 User Access Management | `user`, `privileges` | `user` is the subject by the rule below; `privileges` lists the targets as `type:id`, because Faithful Directory has no separate privilege vocabulary |
| 3006 Group Management | `group`; at least one of `privileges` and `user` | `group` is the first `group` target; `user` is the member that was added or removed (the first `user` target) and nothing else. The actor is never put in `user`; it is kept under `unmapped.fd` (see below). Records with no user member are partial |
| 6002 Application Lifecycle | `app` | Faithful Directory itself |
| 6003 API Activity | `actor`, `api`, `src_endpoint` | `api.operation` is the action; `src_endpoint` is the caller, or this node for system and workflow actors, or `unknown` |

New `group.member.add` and `group.member.remove` events must carry a group target (the write path, `Validate`, refuses them otherwise), so the required `group` object exists for every new event. Where a schema constraint needs an identifier that the minimal profile removed (a user, group or resource identifier, or a source endpoint), the export writes the marker `[REDACTED:minimal-profile]`. It is a marker, never data.

**The subject of the event (OCSF `user`).** For Account Change, Authentication, Authorize Session and User Access Management, OCSF `user` is the subject: the account to authenticate, the user who received new privileges, or the account whose credentials changed. It is never just whoever acted. The export sets it by this rule:

1. The first `user` target, when the event has one.
2. Otherwise, only for the actions marked "actor" in the table below: the person the actor acts on behalf of, or the actor itself unless it is the anonymous caller.
3. Otherwise no `user`, and the export is marked partial with reason `subject_not_a_user` (the event has only non-user targets) or `no_subject_user` (no target, or an anonymous actor). Authorize Session and User Access Management also need `privileges`; an event with no target gets the reason `no_privileges`.

| Class | Actions | `user` when there is no user target | Why |
|---|---|---|---|
| 3001 | every `user.*` action in the Account Change group | none (partial) | the changed account is always a target; the actor is the administrator |
| 3002 | `auth.login`, `auth.logout`, `auth.step_up`, `auth.failure` | actor | the actor is the account signing in or out; an anonymous failure has no subject |
| 3002 | `session.revoke`, `user.sessions.revoke` | none (partial) | the actor is the revoker; the subject is the session owner |
| 3003 | `break_glass.use` | actor | the actor receives the privileges |
| 3005 | `access.request` | actor | the requester is the intended recipient; a user target means the request is for someone else |
| 3005 | `access.decision`, `review.decision` | none (partial) | the actor is the decider; the subject is the requester or reviewed user |
| 3005 | `access.expire`, `elevation.expire` | none (partial) | automation acts; the subject is the user who lost access |
| 3005 | `elevation.grant`, `role.assign`, `role.revoke` | none (partial) | the actor may be an approver or administrator; a group or service account is not a user |
| 3005 | `review.campaign.start`, `review.campaign.complete` | none (partial) | a campaign has no single subject |

The catalog flag `Rules.ActorIsSubject` marks the "actor" rows, and `TestCatalogOCSFSubjectUserShapes` checks it against this list for every action in both profiles.

**Group Management records that cannot conform.** OCSF 1.3.0 Group Management requires `group` and at least one of `user` and `privileges`. Its `user` is the user that was added to or removed from the group. Its `resource` is what the privileges give access to. No attribute can honestly hold a computer, gMSA or nested-group member, and a create or delete names no member at all. Faithful Directory never fills `user` with the operator or an invented person, and never invents a `group`. Such a record keeps its class 3006 and its correct activity and type numbers, leaves the missing object out, and says so in `unmapped.fd_projection`:

```json
{ "ocsf_conformance": "partial", "reasons": ["no_user_member"] }
```

For Group Management the reasons are `no_group_target` (no group target, possible only in a sealed legacy record), `member_not_a_user` (the member is a computer, group, gMSA or other non-user target) and `no_user_member` (create, delete, update, or a membership event with no member). The marker sits next to `fd`, not inside it, so `fd` stays exactly the envelope. A consumer that validates strictly against OCSF should treat a marked record as non-conformant and read the member and the actor from `unmapped.fd`. Every event with the marker really fails the class check, and every conformant event lacks it (`TestCatalogOCSFGoldenProjection` checks both).

**The actor.** Classes with an OCSF `actor` attribute (3001, 3002, 6003) carry it there. Classes without one (3003, 3005, 3006, 6002) carry the actor under `unmapped.fd.actor`: the full actor in the full profile (the envelope), and in the minimal profile only `type`, plus `uid` when it is already a pseudonym token.

**Data with no OCSF field.** Everything Faithful Directory-specific goes under the OCSF `unmapped` object, key `fd`. In the full profile `unmapped.fd` is the complete `fd.audit.v1` envelope. In the minimal profile it is the identifier-only subset (schema, event ID, action, decision, targets with classifications, compliance IDs, integrity sequence and hash, the pseudonymized flag, and the actor tier). Nothing goes in a private top-level attribute, and no OCSF extension is used. The one other key is `unmapped.fd_projection`, present only on records that cannot conform.

**Records sealed under an older mapping.** A sealed event stores `class_uid`, `class_name`, `activity_id` and `activity_name`, and the hash covers them, so a record is never rewritten. Versions before revision 7 wrote nine wrong activity numbers: `user.disable` 3 (now 5), `user.delete` 8 (now 6), `user.password.reset` 5 (now 4), `user.password.set` and `user.password.change` 4 (now 3), `user.mfa.enroll` 6 (now 10), `user.mfa.remove` 7 (now 11), `group.create` 5 (now 6) and `group.delete` 6 (now 5).

- Verification does not compare OCSF fields with the catalog, so these records verify unchanged.
- `ValidateSealed` accepts the listed old number for the listed action. `Validate`, the write path, accepts only the current mapping.
- The group-target rule for membership events is also a write-path rule. A record sealed before it, such as a membership event whose only target is the user, stays valid under `ValidateSealed`, and its export is marked partial as above.
- The export re-projects from `action` at export time, so an old record is exported with the current class, activity and type. Its stored values stay visible under `unmapped.fd` in the full profile.
- An action this build does not know cannot be re-projected, and the export keeps its stored values.

**Checks.** `TestCatalogOCSFMatchesSchemaFixture` compares every catalog entry with the schema fixture and the reviewed expectation file. `TestCatalogOCSFGoldenProjection` encodes an event for every action in both profiles and checks class, activity, type, required attributes, attribute names and constraints against the fixture. `TestCatalogOCSFGroupMembershipShapes` covers user, non-user, missing and group-less members in both profiles. `TestCatalogOCSFLegacySealedRecords` verifies a signed sample sealed under the old mapping, including user-only membership records.

**Changing the pinned version.** Clone the new upstream tag, run `testdata/ocsf-<old>/extract.py` against it into a new `testdata/ocsf-<new>/` directory, copy and review `expected_actions.json`, change `OCSFVersion`, and record in the release notes how records sealed under the old version are treated.

## 7. Verification in code

- `internal/audit` rejects any event missing a required field for its action (section 2 and the catalog), so an incomplete event cannot be written.
- A test enumerates the action catalog and fails if any action has no required-field rule or no compliance mapping.
- A test scans every emitted test event for secret patterns and fails if one appears.
