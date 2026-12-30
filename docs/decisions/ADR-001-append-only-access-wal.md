# ADR-001: Append-Only Tamper-Evident ACCESS WAL and Fail-Closed Policy Engine

- **Status:** Accepted
- **Date:** 2026-12-30
- **Scope:** `ncp-gateway` (`:7435`, `v0.2.0`)

## Context

Edge gateways record security-critical authorization and routing decisions. Allowing destructive compaction on the access log weakens forensic non-repudiation during incident response.

## Decision

Keep the `ACCESS` WAL strictly **append-only and tamper-evident** (intentionally no destructive `/compact` endpoint). Enforce fail-closed policy evaluation (`src/policy.nc`), `post` contracts on upstream port/bearer/client-ID boundaries, and `defer tcp_close` cleanup in `src/server.nc`.

## Alternatives Considered

| Option | Pros | Cons | Reason Rejected |
| :--- | :--- | :--- | :--- |
| Mutable rotating log with `/compact` | Caps disk footprint automatically | Can erase or reorder forensic evidence of prior requests | Violates tamper-evident audit requirements. |
| Fail-open on policy evaluation errors | Maximizes short-term availability | Allows unauthorized traffic to reach upstream daemons | Unacceptable security posture for an edge gateway. |

## Consequences

- **Positive:** Verified restart/replay, tamper detection, fail-closed guarantees, and deterministic `provide { FakeClock }` tests.
- **Negative / Trade-offs:** Operators must archive/ship old WAL segments externally rather than relying on in-daemon compaction.
- **Follow-up / Verification:** Verified on `nc v0.0.41` via `nc check`, `nc test`, and `nc build --release`.
