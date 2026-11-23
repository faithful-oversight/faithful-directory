# 8. Out-of-process connector plugins over gRPC

- Status: proposed
- Date: 2026-11-21

## Context

Faithful Directory connects to Active Directory, Okta, Entra ID, HR sources, ITSM and verification providers, and customers will want others. Connectors hold directory credentials and talk to external networks, so a defective or malicious connector is a direct threat ([architecture.md](../architecture/overview.md) section 6).

## Decision

Connectors are separate processes that implement a versioned gRPC contract:

- `Describe`: capabilities and required permissions.
- `Read` and `Watch`: current state and change stream.
- `Plan`: compute operations and inverses for a change.
- `Apply`: execute with idempotency keys.
- `Verify`: re-read and confirm the intended state.

Rules enforced by the host:

- Each connector declares the network destinations and permissions it needs (capabilities and egress). The host enforces the declaration, including an outbound allow list.
- Plugins are signed with Sigstore and refused if unsigned, unless an admin explicitly trusts a local key.
- First-party connectors ship in the same release and the same signing chain. Third-party connectors must be signed.
- The contract is versioned; the host states which contract versions it supports.
- Credentials are handed to a connector per operation where the secrets store allows ([architecture.md](../architecture/overview.md) section 6.3).

## Alternatives considered

| Option | Why not chosen |
|---|---|
| In-process Go plugins (`plugin` package) | Fragile (exact toolchain and dependency match required), unsupported on Windows, and the plugin shares the server's address space and secrets. |
| WebAssembly plugins | Strong sandbox. Networking and LDAP libraries are immature in WebAssembly today [UNVERIFIED]. Revisit when they mature. |

## Consequences

- Isolation: a connector crash or compromise does not reach server memory. The host's egress enforcement is the control against SSRF through connector settings.
- Cost: process management, IPC, and contract versioning. Connector latency includes gRPC overhead.
- A stable contract is a public API commitment. Breaking changes need a new contract version and a deprecation period.
- Enforcing egress needs OS-level help (network namespaces, container policy, or Windows firewall rules). How the host enforces this per platform is not yet designed.
- Contract conformance tests are needed for every connector, first-party included.

## Open

- Per-platform egress and permission enforcement design.
- Contract schema location and the test kit for third-party authors.
- How `Plan` expresses irreversible operations (for example, password reset).
