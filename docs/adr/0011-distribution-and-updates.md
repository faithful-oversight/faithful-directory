# 11. Distribution and updates

- Status: proposed (appliance OS open)
- Date: 2026-11-21

## Context

Faithful Directory must install anywhere an IAM team runs software, and update safely without a long outage. It manages directories, so an update that breaks LDAP or Kerberos sign-in is high impact, and a compromised update channel is a supply-chain attack on Tier 0-adjacent systems ([architecture.md](../architecture/overview.md) sections 10.1 and 11).

## Decision

**One build, four forms**, all from the same signed release:

| Form | Contents |
|---|---|
| Binary | Linux (amd64, arm64), Windows Server; macOS for development only; deb, rpm, MSI; systemd and Windows service wrappers |
| Container | Distroless OCI image, non-root, read-only root filesystem |
| Kubernetes | Helm chart; PostgreSQL via CloudNativePG or external |
| Appliance | Immutable image-based Linux with A/B updates; OVA, AMI, Azure, GCP, qcow2, VHDX |

**Update trust:** update metadata is fetched through a TUF repository (`go-tuf`). Artifacts are also verified against their Sigstore signature and SLSA provenance.

**Update procedure:**

1. Encrypted pre-update snapshot (configuration, database logical backup, keys).
2. Database migrations use expand and contract; rollback never needs a schema rollback ([ADR 0004](0004-postgresql.md)).
3. Canary node first, then one node at a time, behind health gates (LDAPS bind, Kerberos, each connector check, API latency, workflow engine, event delivery, UI load).
4. Watch window (default 15 minutes). A failed gate triggers automatic rollback to the previous binary, or the previous A/B partition on the appliance, and raises an alert.
5. Channels: stable, candidate, pinned. Maintenance windows and pause/resume.

**Image tooling:** mkosi or osbuild. Packer is avoided because its license (BSL) is no longer open source.

## Alternatives considered

- Appliance base OS, candidates: bootc-based images (Fedora, CentOS Stream or AlmaLinux), Flatcar, Debian with systemd-sysupdate. Not chosen yet.
- Updates by plain download plus checksum: no protection against a compromised mirror serving an old or forged release. Rejected.
- Packer for images: rejected on license.

## Consequences

- Four forms multiply the test matrix. The same release suite must run against each form, and rollback must be tested in each.
- Signing, TUF root key custody and SLSA provenance are real operating duties for Faithful Oversight, LLC (key ceremony, rotation, recovery). The TUF root key plan is not yet written.
- Expand/contract limits schema changes and needs a deprecation discipline in every release.
- Automatic rollback on a watch window can mask slow failures. Health gates need tuning from real use.
- Air-gapped sites need an offline update path (a TUF repository mirror or a signed bundle). Not yet designed.

## Open

- Appliance base OS (candidates above), chosen on maintenance, signing and update support, cloud image availability and license.
- Offline update design; TUF root key custody; the per-form support matrix for 1.0.
