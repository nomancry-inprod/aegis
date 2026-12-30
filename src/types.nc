mod types

// Compile-time linear connection/request lease: every admitted edge request
// MUST be released via `aegis_release_lease` so circuit breakers, rate limits,
// and audit logs stay consistent without connection leaks.
// Compile-time Validated Type (Nomancry v4.1+) for TCP listen ports (0 = ephemeral, 1..=65535 = explicit).
pub type ListenPort = i64 where self >= 0 && self <= 65535

pub fn parse_listen_port(raw: str) -> res[ListenPort, str] {
    return ListenPort.parse(untrusted(raw))
}

pub linear struct ConnLease {
    token: str,
}

pub struct GatewayStats {
    seq: i64,
    route_count: i64,
    admitted_total: i64,
    blocked_waf_total: i64,
    rate_limited_total: i64,
    circuit_open_total: i64,
    active_conns: i64,
    merkle_root: str,
}

pub struct VerifyResult {
    ok: bool,
    checked_frames: i64,
    merkle_root: str,
    err: str,
}

pub struct AdmissionOutcome {
    gw: AegisGateway,
    allowed: bool,
    status: i64,
    upstream: str,
    lease_id: str,
    reason: str,
}

pub struct AegisGateway {
    dir: str,
    wal_path: str,
    seq: i64,
    last_hash: str,
    routes: map[str, str],
    route_rps: map[str, i64],
    route_prefixes_nl: str,
    route_count: i64,
    ip_counts: map[str, i64],
    ip_window_ms: map[str, i64],
    cb_failures: map[str, i64],
    cb_open_until: map[str, i64],
    active_conns: i64,
    admitted_total: i64,
    blocked_waf_total: i64,
    rate_limited_total: i64,
    circuit_open_total: i64,
}
