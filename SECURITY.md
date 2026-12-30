# Security policy

## Supported versions

| Version | Status |
| --- | --- |
| `0.2.0` | Current (`nc.toml`) |

## Reporting a vulnerability

Open a private GitHub Security Advisory on `nomancry-inprod/ncp-gateway`. Do not post exploit payloads, tokens, or `wal.aegis` files in public issues.

## Security model and limits

- Capability sandbox (`nc.toml`): allows `IO`, `FS.Read`, `FS.Write`, `Clock`, `CLI`, `Net.Listen` on `127.0.0.1` and `localhost`; denies `Proc`, `Net.Http`, `Net.Https`, and `FFI`.
- Constant-time checks: `policy_verify_bearer`, `policy_verify_edge_proof`, and WAL hash checks compare values with `ct_eq`.
- Always pass a non-empty `--auth-token` when running `serve`; with an empty token every authenticated endpoint returns `401`.
- `X-Client-IP` is ignored unless `serve` runs with `--trust-client-ip`. Enable it only behind a proxy that overwrites the header, or clients can evade rate limits.
- `aegis_http_dispatch` does not forward requests to upstreams and hardcodes status `200` when releasing `ConnLease`.
