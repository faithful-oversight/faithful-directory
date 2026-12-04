# faithful-directory

[![License: Apache-2.0](https://img.shields.io/badge/license-Apache--2.0-blue.svg)](LICENSE)

**Faithful Directory.** An open source, self-hosted identity administration platform for Active Directory and the cloud directories joined to it, including Okta and Microsoft Entra ID through connectors. It is designed to replace the "AD web console plus scripts plus spreadsheets" pattern with one modern product. In 1.0, each of its eight roles will see only what its permissions allow. None of that is built yet; see the status below.

> **Status: early development (Phase 0), not ready for use.** The repository holds the foundation: planning documents, the audit event schema, the audit ledger with `fdirctl audit verify`, the flight safety model, LDAP filter safety, and a server skeleton. It does not connect to a directory yet. Nothing here is released or supported. See [limitations](docs/limitations.md).

## About the name

*Faithful Directory*: the directory, kept faithfully—part of the Faithful Oversight portfolio.

## Scope (1.0 target)

- Identity explorer showing effective access and blast radius across Active Directory, Okta, and Entra ID.
- Every write is a change set: planned, shown as a diff, checked by policy, approved where required, executed, verified, and recorded with its undo.
- Delegated administration and time-bound (just-in-time) privilege.
- Posture checks with fixes that offer preview and rollback.
- A tamper-evident audit ledger, and OCSF events forwarded to a SIEM.
- One signed release in four forms: binary, container, Helm release, and appliance image.

## What it will not do (1.0)

- It is not a full identity provider. Business applications keep the customer's IdP.
- It is not an identity governance suite with role mining across every SaaS app.
- It is not a privileged session recorder. It records its own actions and integrates with PAM products.
- It is not a multi-tenant hosted service.

## Build and test

Requires Go 1.24 or newer.

```shell
go build ./...
```

Run every check with `make all` or `scripts/check.sh all`. Run one stage with `scripts/check.sh <stage>`. Continuous integration runs on every pull request and push; the repository variables that switch jobs on and off are described in the [pipeline guide](docs/engineering/pipeline.md).

### What you can run today

Build both binaries into `bin/`, then verify an exported audit ledger offline:

```shell
go build -o bin/ ./cmd/...
bin/fdirctl audit verify --events events.jsonl --checkpoints checkpoints.jsonl --pubkey checkpoint-key.pem
```

`fdirctl audit verify` exits 0 when the ledger verifies and 1 when it does not. The server binary is a skeleton and does not write to the ledger yet.

`faithful-directory --check-config` exits 3 exactly when running the server would refuse to start. Until the audit ledger is wired in (Phase 1) the binary has only a non-durable log sink, so `configs/example.json` (`audit.allow_non_durable` false) fails `--check-config` and start-up with "audit sink is not durable." For development, set `audit.allow_non_durable`, `FD_AUDIT_ALLOW_NON_DURABLE=true` or `--dev-allow-log-audit` (see `configs/dev.json`). The configuration file rejects unknown keys, so the example cannot carry a comment about this.

The project uses only the Go standard library until an architecture decision record adds a dependency.

## Documentation

- [Architecture overview](docs/architecture/overview.md)
- [Threat model](docs/architecture/threat-model.md)
- [Audit event schema](docs/architecture/audit-events.md)
- [Delivery roadmap](docs/roadmap.md)
- [Architecture decision records](docs/adr/README.md)
- [End-state design](docs/design/end-state-spec.md)
- [Phase 0 plan and team contracts](docs/engineering/phase-0-plan.md)
- [Limitations](docs/limitations.md)
- [Releasing](docs/releasing.md)

## Security

Please do not report security problems in public issues. See [SECURITY.md](SECURITY.md).

## Contributing

Contributions are welcome. Read [CONTRIBUTING.md](CONTRIBUTING.md), [AGENTS.md](AGENTS.md) (for AI coding agents), and the [code of conduct](CODE_OF_CONDUCT.md) first. Changes are recorded in [CHANGELOG.md](CHANGELOG.md).

## License

Copyright 2026 Faithful Oversight, LLC. Licensed under the [Apache License, Version 2.0](LICENSE).

Active Directory, Microsoft Entra ID, Okta and other product names are trademarks of their owners. Faithful Oversight is not affiliated with or endorsed by them.
