<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="assets/brand/orbit-dark.png">
    <source media="(prefers-color-scheme: light)" srcset="assets/brand/orbit-light.png">
    <img src="assets/brand/orbit-light.png" width="280" alt="ncp-gateway logo">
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
| Resilience | Per-IP rate limiter + per-upstream Circuit Breaker (trips on 3 consecutive 5xx) |
| Control-Plane Guard | Hard policy deny preventing public routing to `veil` (`:7434`) |
| Tamper-Evident Audit | Append-only BLAKE2b-256 Merkle access log (`wal.aegis`) |

## Quickstart

```sh
nc check --manifest nc.toml
nc test src/main.nc
nc build --release src/main.nc
./aegis serve --dir ./aegis_data --port 7435 --auth-token "$AEGIS_TOKEN"
```
