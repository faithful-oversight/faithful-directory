# 10. Existing products as analyzers

- Status: proposed
- Date: 2026-11-21

## Context

merilo (AD audit readiness), mishpat (GPO change review), toledot (AD change narrative), pakad (evidence population reconciler) and shaar (access review kit) are Python CLI tools with versioned JSON Schema output and structured exit codes (0 ok, 1 findings, 2 usage, 3 input error, 4 internal error). Faithful Directory needs the same capabilities ([architecture.md](../architecture/overview.md) section 7.2). Faithful Directory is Go ([ADR 0002](0002-go-server.md)), so code cannot be shared with them directly.

## Decision

Faithful Directory runs the existing products as analyzers behind a stable contract. It does not reimplement them and does not copy their code.

- Invocation: a sandboxed worker (container or restricted process) with only the input the analyzer needs, no credentials, and no network unless the analyzer requires it.
- Contract: the analyzer's published, versioned JSON Schema output and its exit codes. Exit 1 means findings, not failure. Exits 2, 3 and 4 are errors. `faithful-directory` and `fdirctl` use the same table.
- Validation: Faithful Directory validates every output against the published schema before use. Invalid or unknown-version output is rejected and reported as "not verified", never as a pass.
- Pinning: the release pins an exact version of each analyzer, with its checksum. Analyzers are updated through the normal signed release ([ADR 0011](0011-distribution-and-updates.md)).
- Boundary: the licenses are compatible (all Apache-2.0), but the integration is by process boundary and schema, so each product keeps its own repository, release cycle and standards.

## Alternatives considered

| Option | Why not chosen |
|---|---|
| Reimplement the checks in Go | Duplicates tested logic and splits maintenance. Both copies would drift. |
| Embed Python in the Go server | Brings the Python runtime into every form, which ADR 0002 avoids. |
| Share code through `faithful-core` | It is Python; Faithful Directory cannot import it. |

## Consequences

- The Python runtime and the analyzer packages ship in the analyzer worker image, not the server binary. Binary-only installs must provide it or skip analyzer features; how is open.
- The analyzers' JSON Schemas become a compatibility surface. A schema change in an analyzer needs a version bump and a Faithful Directory update.
- Analyzer input must be produced in the form each tool expects (for example, event log exports). Faithful Directory may need to export data in those formats.
- Some analyzers are offline CLI tools. Faithful Directory schedules them; it does not make them continuous.

## Open

- Packaging of the analyzer worker for the binary form.
- Which analyzers are stable enough to pin for 1.0. merilo was still private as of the last update of knowledge/14.
