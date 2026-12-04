# 3. Web UI: TypeScript, React and Vite

- Status: proposed
- Date: 2026-11-21

## Context

Faithful Directory serves six audiences from one UI (administrators, help desk, employees, auditors, leadership, operators). Some views are rich: the identity explorer, effective access, and blast-radius graphs need canvas or SVG interaction. The UI must ship inside the server binary with no separate web server ([architecture.md](../architecture/overview.md) section 2).

## Decision

- Build the UI as a single-page app in TypeScript with React and Vite. Build it at release time and embed the output in the Go binary with `go:embed`.
- Strict TypeScript (`strict` on, no implicit `any`).
- Target WCAG 2.2 level AA. Accessibility checks run in end-to-end tests (see [ADR 0012](0012-go-engineering-baseline.md)).
- Content Security Policy without inline script, Trusted Types, framing denied. No build output may require `unsafe-inline` for scripts.
- The UI never decides permissions. It renders the actions the server returns for the signed-in user ([ADR 0005](0005-cedar-authorization.md)).

## Alternatives considered

| Option | Why not chosen |
|---|---|
| SvelteKit | Lighter output and simpler components. Smaller contributor pool and a smaller ecosystem of accessible component and graph libraries. |
| Server-rendered HTMX | Simpler, less JavaScript to secure. Weaker fit for the rich graph and canvas views that the explorer needs. |

## Consequences

- The release build needs Node.js and an npm dependency tree. That adds supply-chain surface: lock file committed, `npm audit` or OSV-Scanner in CI, license allow list for frontend packages.
- The Go binary contains a prebuilt UI. A UI change needs a full release build; there is no hot-patching of the UI in production.
- A strict CSP constrains library choices (no libraries that inject inline script or use `eval`).
- Reproducible builds need a pinned Node version and a locked dependency set.
- The REST API (OpenAPI 3.1) is the only interface the UI uses, so other clients get the same capabilities.

## Open

- Component library and graph rendering library are not chosen. Candidates must meet WCAG 2.2 AA, the CSP rule, and the license allow list.
