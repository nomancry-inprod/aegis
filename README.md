<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="assets/brand/y2k-dark.png">
    <source media="(prefers-color-scheme: light)" srcset="assets/brand/y2k-light.png">
    <img src="assets/brand/y2k-light.png" width="280" alt="ncp-gateway logo">
  </picture>
</p>

# nomancry-inprod/ncp-gateway

Zero-Trust Edge Gateway & Reverse Proxy in pure **NC (`.nc`)**. Default port `:7435`.

![Architecture](assets/architecture.svg)

## Key Capabilities

| Feature | Implementation |
|---|---|
| Compile-time Connection Safety | `linear struct ConnLease`: every admitted request must call `aegis_release_lease` |
| Pure Policy Core (`uses []`) | WAF path traversal / CRLF sanitizer, constant-time Bearer auth (`ct_eq`), security headers |
| Resilience | Per-route rate limiter (per client with `--trust-client-ip`) + per-upstream Circuit Breaker (trips on 3 consecutive 5xx) |
| Control-Plane Guard | Hard policy deny preventing public routing to `ncp-vault` (`:7434`) |
| Tamper-Evident Audit | Append-only BLAKE2b-256 Merkle access log (`wal.aegis`) |

## Quickstart

```sh
nc check --manifest nc.toml
nc test src/main.nc
nc build --release src/main.nc
./ncp-gateway serve --dir ./aegis_data --port 7435 --auth-token "$AEGIS_TOKEN"
```

By default all callers share one rate-limit bucket per route, because `X-Client-IP` can be forged. Add `--trust-client-ip` only when a trusted proxy in front of the gateway overwrites that header; each client IP then gets its own bucket.

Upstreams must be `host:port`. Route prefixes start with `/` and match whole path segments: `/db` covers `/db` and `/db/x`, not `/dbadmin`.
