# GLOSSARY.md — Domain Vocabulary for `ncp-gateway`

Pure domain definitions for `ncp-gateway` (`:7435`, `v0.2.0`).

| Term | Domain Definition | Invariants & Edge Cases | Not to Be Confused With |
| :--- | :--- | :--- | :--- |
| **ACCESS WAL** | Strictly append-only, Merkle-chained log recording proxy routing and policy decisions. | Never destructively compacted inside the daemon. | Mutable application debug logs. |
| **Policy Rule** | Declarative routing, authentication, or rate-limit constraint evaluated before forwarding traffic. | Evaluates fail-closed on missing or invalid identity claims. | Imperative per-route middleware scripts. |
| **ConnLease** | Linear connection handle ensuring upstream/downstream sockets close deterministically. | Released via `defer` even on early error return. | Shared unmanaged file descriptors. |
| **AQL** | Gateway query interface for inspecting audit records and active policies. | Read-only over the append-only audit trail. | Secret-store VeilQL queries. |
