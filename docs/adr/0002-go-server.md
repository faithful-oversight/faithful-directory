# 2. Go for the server, agent and CLI

- Status: proposed. Implemented in Phase 0 (pull request #1); acceptance is pending Filip's decision.
- Date: 2026-11-21

## Context

Faithful Directory ships as one build in four forms (binary, container, Helm release, appliance image; see [ADR 0011](0011-distribution-and-updates.md)). It includes a server, a Windows agent (`fdir-agent`) and a CLI (`fdirctl`). It must talk LDAP and Kerberos to Active Directory, run many concurrent connector streams, and install on small appliance images and Windows Servers without a language runtime.

The rest of the Faithful Oversight portfolio (merilo, mishpat, toledot, pakad, shaar, gvul) is Python.

## Decision

Write `faithful-directory server`, `fdir-agent` and `fdirctl` in Go, as one module that produces static, cross-compiled binaries for Linux (amd64, arm64) and Windows.

Go has mature libraries for the directory protocols Faithful Directory needs: `go-ldap` (MIT) for LDAP and `gokrb5` (Apache-2.0) for Kerberos. Both licenses fit the Apache-2.0 project.

## Alternatives considered

| Option | Why not chosen |
|---|---|
| Python (rest of the portfolio) | Reuse of skills and code is attractive. Rejected for the single static cross-platform binary, memory footprint, concurrency model, and appliance image size. A Python runtime and dependency tree would have to ship in every form. |
| Rust | Stronger memory-safety guarantees. Slower development, and a smaller enterprise LDAP and Kerberos ecosystem. |
| C# / .NET | Strong Active Directory integration. Heavier runtime, and it would read as a Windows-centric product to the Linux and Kubernetes audience. |

## Consequences

- The portfolio now has two ecosystems (Python and Go), two toolchains and two sets of engineering standards ([ADR 0012](0012-go-engineering-baseline.md)).
- `faithful-core` (Python) is not reused by Faithful Directory. The existing products integrate through the analyzer contract, not shared code ([ADR 0010](0010-existing-products-as-analyzers.md)).
- Memory safety rests on Go's runtime plus the lint, fuzzing and vulnerability tooling in ADR 0012. Faithful Directory still handles untrusted directory data, so parser fuzzing is required.
- Contributors need Go skills. The Go pool is large in infrastructure software.
- `go-ldap` and `gokrb5` become security-critical dependencies and are tracked as such (pinned, scanned, reviewed on update).
