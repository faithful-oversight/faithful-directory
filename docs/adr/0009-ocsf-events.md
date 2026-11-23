# 9. OCSF as the canonical event schema

- Status: proposed
- Date: 2026-11-21

## Context

Every Faithful Directory action and finding must produce an event, and security teams must be able to ingest those events into their SIEM without custom parsing ([architecture.md](../architecture/overview.md) section 9.2). Destinations include Splunk HEC, Microsoft Sentinel, Elastic/OpenSearch, syslog over TLS, OpenTelemetry logs and object-store archives.

## Decision

Use the Open Cybersecurity Schema Framework (OCSF) as the canonical internal event schema. Other formats are encodings or translations of the OCSF event:

- OCSF JSON (native).
- CEF and LEEF, for destinations that need them.
- Raw JSON.

Version rules:

- Each Faithful Directory release pins one OCSF schema version.
- Mapping tests assert that every Faithful Directory event type maps to valid OCSF for the pinned version, and that CEF and LEEF output contains the mapped fields.
- Changing the pinned OCSF version is a release-note item and needs updated mapping tests.
- Fields OCSF lacks go in OCSF's extension mechanism or the unmapped object, never in a private incompatible format. [UNVERIFIED] check how the pinned version handles extensions before relying on this.

Events also feed the audit ledger ([architecture.md](../architecture/overview.md) section 9.1). The ledger stores the canonical event bytes, so what is hashed is what is exported.

## Alternatives considered

- Faithful Directory-specific JSON as canonical: simplest, but every customer must write parsers, and every SIEM mapping becomes ours to maintain.
- ECS (Elastic Common Schema) or CEF as canonical: tied to one ecosystem, or too flat for rich change-set events. [UNVERIFIED] comparison; reconsider if OCSF tooling proves weak.

## Consequences

- Customers using OCSF-aware tools get Faithful Directory events with little mapping work.
- Faithful Directory must track OCSF releases and test mappings. OCSF has no class built for "change set with preview and approvals" [UNVERIFIED]; some events will use generic classes plus extensions.
- Redaction and routing rules apply to the OCSF event before encoding.
- A Sigma rule pack for Faithful Directory's own events depends on the stable field mapping.

## Open

- Which OCSF version to pin for the first release.
- The event-type catalog and its OCSF class mapping.
