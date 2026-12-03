# 9. OCSF as the canonical event schema

- Status: proposed. Implemented in Phase 0 (pull request #1); acceptance is pending Filip's decision.
- Date: 2026-11-21

## Context

Every Faithful Directory action and finding must produce an event, and security teams must be able to ingest those events into their SIEM without custom parsing ([architecture.md](../architecture/overview.md) section 9.2). Destinations include Splunk HEC, Microsoft Sentinel, Elastic/OpenSearch, syslog over TLS, OpenTelemetry logs and object-store archives.

## Decision

Use the Open Cybersecurity Schema Framework (OCSF) as the canonical internal event schema. Other formats are encodings or translations of the OCSF event:

- OCSF JSON (native).
- CEF and LEEF, for destinations that need them.
- Raw JSON.

Version rules:

- Each Faithful Directory release pins one OCSF schema version. This release pins OCSF 1.3.0 (upstream tag `1.3.0`, the commit that tag points to is recorded in the test fixture). The pin is the single constant `OCSFVersion` in `internal/audit/encode_ocsf.go`.
- Mapping tests check the catalog and the encoder against the schema files of the pinned version, not against the catalog itself. A fixture under `internal/audit/testdata/ocsf-<version>/` holds the class numbers, activity numbers, required attributes and constraints extracted from the upstream repository, and `TestCatalogOCSFMatchesSchemaFixture` and `TestCatalogOCSFGoldenProjection` compare every action in both export profiles against it. CEF and LEEF tests check that those encodings contain the mapped fields.
- Changing the pinned OCSF version is a release-note item. It needs a new fixture directory, an updated expectation file and a decision on records sealed under the old version (see the projection contract).

Projection contract (the full rules are in [audit events](../architecture/audit-events.md) section 6.1):

- Class and activity come from the catalog entry for the action. An action with no matching activity in the pinned schema uses activity 99 (Other) with a descriptive `activity_name`.
- A Group Management event reports in `user` only the member that was added or removed, never the operator. When the schema cannot be satisfied honestly (a non-user member, no member, no group target) the export keeps class 3006 with its correct activity, leaves the missing object out and marks the record `unmapped.fd_projection.ocsf_conformance: "partial"` with reasons. The actor then lives under `unmapped.fd.actor`.
- Where a class has a `user` attribute, it is the subject of the event: a user target, or the actor only for actions where the actor is the subject (sign-in, break-glass, requesting access for oneself). Otherwise `user` is left out and the export is marked partial with the same marker. The per-action table is in audit events section 6.1.
- A class gets only the top-level attributes the pinned schema defines for it, and every attribute the schema requires for it.
- Faithful Directory data with no OCSF field goes in OCSF's `unmapped` object, under the key `fd`. It never goes in a private top-level attribute, and this decision does not use OCSF extensions. Reconsider extensions only if a customer needs typed, validated fields that `unmapped` cannot carry.
- A sealed `fd.audit.v1` record stores `class_uid` and `activity_id` and hashes them, so it is never rewritten. The OCSF export re-projects from the action at export time, so an old record is exported with the current, schema-correct numbers. The stored values stay visible in the full profile under `unmapped.fd`. Validation rules added after a record was sealed apply to new events only, so old records stay valid.

Events also feed the audit ledger ([architecture.md](../architecture/overview.md) section 9.1). The ledger stores the canonical event bytes. The full export carries those exact fields under `unmapped.fd`, so what is hashed is what is exported. The OCSF classification attributes at the top level are derived from the action at export time.

## Alternatives considered

- Faithful Directory-specific JSON as canonical: simplest, but every customer must write parsers, and every SIEM mapping becomes ours to maintain.
- ECS (Elastic Common Schema) or CEF as canonical: tied to one ecosystem, or too flat for rich change-set events. [UNVERIFIED] comparison; reconsider if OCSF tooling proves weak.

## Consequences

- Customers using OCSF-aware tools get Faithful Directory events with little mapping work.
- Faithful Directory must track OCSF releases and test mappings. OCSF has no class built for "change set with preview and approvals" [UNVERIFIED]; those events use API Activity with activity 99 (Other) and carry the change-set detail under `unmapped.fd`.
- Redaction and routing rules apply to the OCSF event before encoding.
- A Sigma rule pack for Faithful Directory's own events depends on the stable field mapping.

## Open

- Whether to define an OCSF extension for Faithful Directory-specific fields, if customers need typed fields beyond `unmapped.fd`.
- Which OCSF version the first release pins. OCSF 1.3.0 is the working pin; the release decision may move it, using the version-change rules above.
