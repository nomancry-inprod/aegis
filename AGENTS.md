# Agents guide for nomancry-inprod/ncp-gateway

Aegis `0.2.0` is a gateway policy engine, admission controller, and audit WAL written in pure NC (`.nc`). Manifest: `nc.toml`. Entry point: `src/main.nc`. License: Apache-2.0 (`LICENSE`).

## Repository layout

- `nc.toml`: package metadata (`name = "ncp-gateway"`, `version = "0.2.0"`, `entry = "src/main.nc"`) and capability policy (`allow = ["IO", "FS.Read", "FS.Write", "Clock", "CLI", "Net.Listen"]`, `deny = ["Proc", "Net.Http", "Net.Https", "FFI"]`, `allow_hosts = ["127.0.0.1", "localhost"]`).
- `src/types.nc`: `linear struct ConnLease`, `GatewayStats`, `VerifyResult`, `AdmissionOutcome`, `AegisGateway`.
- `src/policy.nc`: pure policy functions (`uses []`).
- `src/merkle.nc`: BLAKE2b-256 WAL frame hashing (`AEGIS1|` prefix) and encoding.
- `src/engine.nc`: WAL replay/append (`<dir>/wal.aegis`), route matching, admission control, rate limiter, circuit breaker, lease lifecycle, and Prometheus metrics text.
- `src/aql.nc`: AegisQL command runner (`ROUTE ADD`, `ROUTE MATCH`, `STATS`, `VERIFY`).
- `src/server.nc`: HTTP/1.1 request parsing, response security headers, endpoint dispatch, and TCP listener loop.
- `src/main.nc`: CLI entry point and unit tests.

## Commands

```sh
nc check --manifest nc.toml
nc test src/main.nc
nc build --release src/main.nc
./ncp-gateway serve --dir ./aegis_data --port 7435 --auth-token "$AEGIS_TOKEN"
```

## Rules

- Keep `src/policy.nc` pure (`uses []`).
- Consume every `linear struct ConnLease` via `aegis_release_lease`.
- Keep `veil` (`:7434`) blocked in `aegis_add_route`.
- Do not add `Proc`, `Net.Http`, `Net.Https`, or `FFI` to `nc.toml` without approval.
