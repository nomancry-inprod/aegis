# Contributing

Contributions to `nomancry-inprod/ncp-gateway` are welcome under the Apache License, Version 2.0 (`LICENSE`).

## Local verification

```sh
nc check --manifest nc.toml
nc test src/main.nc
nc build --release src/main.nc
```

## Guidelines

- Keep `src/policy.nc` pure (`uses []`).
- Consume every `ConnLease` with `aegis_release_lease`.
- Add or update a `test_aegis_*` function in `src/main.nc` for behavior changes in `src/`.
- Do not commit generated artifacts, keys, or WAL files.
