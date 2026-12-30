mod engine

import types
import merkle
import policy

pub fn aegis_empty(dir: str) -> AegisGateway {
    let r: map[str, str] = map[str, str]()
    let rps: map[str, i64] = map[str, i64]()
    let ipc: map[str, i64] = map[str, i64]()
    let ipw: map[str, i64] = map[str, i64]()
    let cbf: map[str, i64] = map[str, i64]()
    let cbo: map[str, i64] = map[str, i64]()
    return AegisGateway {
        dir: dir,
        wal_path: str_concat(dir, "/wal.aegis"),
        seq: 0,
        last_hash: aegis_zero_hash(),
        routes: r,
        route_rps: rps,
        route_prefixes_nl: "",
        route_count: 0,
        ip_counts: ipc,
        ip_window_ms: ipw,
        cb_failures: cbf,
        cb_open_until: cbo,
        active_conns: 0,
        admitted_total: 0,
        blocked_waf_total: 0,
        rate_limited_total: 0,
        circuit_open_total: 0,
    }
}

pub fn aegis_apply_wal(g_in: AegisGateway, line: str) -> res[AegisGateway, str] {
    let t: str = str_trim(line)
    if str_len(t) == 0 { return Ok(g_in) }
    let p1: i64 = find_char(t, "|", 0)
    let p2: i64 = find_char(t, "|", p1 + 1)
    let p3: i64 = find_char(t, "|", p2 + 1)
    let p4: i64 = find_char(t, "|", p3 + 1)
    let p5: i64 = find_char(t, "|", p4 + 1)
    let p6: i64 = find_char(t, "|", p5 + 1)
    if p1 < 0 || p2 < 0 || p3 < 0 || p4 < 0 || p5 < 0 || p6 < 0 { return Err("corrupt aegis WAL") }
    let seq: i64 = parse_i64(str_slice(t, 0, p1))
    let ts_ms: i64 = parse_i64(str_slice(t, p1 + 1, p2))
    let op: str = str_slice(t, p2 + 1, p3)
    let key: str = str_slice(t, p3 + 1, p4)
    let prev: str = str_slice(t, p4 + 1, p5)
    let h: str = str_slice(t, p5 + 1, p6)
    let val: str = str_slice(t, p6 + 1, str_len(t))

    if seq != g_in.seq + 1 { return Err("aegis WAL seq mismatch") }
    if !ct_eq(prev, g_in.last_hash) { return Err("aegis WAL prev_hash mismatch") }
    if !ct_eq(h, aegis_frame_hash(seq, ts_ms, op, key, val, prev)) { return Err("aegis WAL tamper detected") }

    let mut g: AegisGateway = g_in
    g.seq = seq
    g.last_hash = h
    if str_eq(op, "ROUTE") {
        let sep: i64 = find_char(val, "@", 0)
        if sep > 0 {
            let up: str = str_slice(val, 0, sep)
            let rps: i64 = parse_i64(str_slice(val, sep + 1, str_len(val)))
            if g.routes.get(key).is_none() {
                g.route_count = g.route_count + 1
                if str_len(g.route_prefixes_nl) == 0 { g.route_prefixes_nl = key }
                else { g.route_prefixes_nl = str_concat(g.route_prefixes_nl, str_concat("\n", key)) }
            }
            g.routes.set(key, up)
            g.route_rps.set(key, rps)
        }
    }
    return Ok(g)
}

pub fn aegis_open(dir: str) -> res[AegisGateway, str]
    uses [FS.Read, FS.Write]
{
    if !fs_exists(dir) {
        let mk: res[i64, str] = fs_mkdir(dir)
        match mk { Ok(_) => {} Err(e) => return Err(e), }
    }
    let mut g: AegisGateway = aegis_empty(dir)
    if fs_exists(g.wal_path) {
        let raw_r: res[str, str] = fs_read(g.wal_path)
        match raw_r {
            Err(e) => return Err(e),
            Ok(buf) => {
                let mut pos: i64 = 0
                let total: i64 = str_len(buf)
                while pos < total {
                    let nl: i64 = find_char(buf, "\n", pos)
                    let mut end: i64 = total
                    if nl >= 0 { end = nl }
                    let ar: res[AegisGateway, str] = aegis_apply_wal(g, str_slice(buf, pos, end))
                    match ar { Ok(ng) => { g = ng } Err(e) => return Err(e), }
                    if nl < 0 { pos = total } else { pos = nl + 1 }
                }
            }
        }
    }
    return Ok(g)
}

fn aegis_wal_field_ok(s: str) -> bool {
    return !str_contains(s, "|") && !str_contains(s, "\n") && !str_contains(s, "\r")
}

pub fn aegis_append(g_in: AegisGateway, op: str, key: str, val: str) -> res[AegisGateway, str]
    uses [FS.Write, Clock]
{
    // A frame that cannot be parsed back would make the gateway unable to reopen its WAL.
    if !aegis_wal_field_ok(op) || !aegis_wal_field_ok(key) || str_contains(val, "\n") || str_contains(val, "\r") {
        return Err("invalid WAL field: contains a frame delimiter")
    }
    let line: str = aegis_encode_wal_line(g_in.seq + 1, clock_now_ms(), op, key, val, g_in.last_hash)
    let ap: res[i64, str] = fs_append(g_in.wal_path, line)
    match ap {
        Err(e) => return Err(e),
        Ok(_) => return aegis_apply_wal(g_in, line),
    }
}

pub fn aegis_add_route(g_in: AegisGateway, prefix: str, upstream: str, rps: i64) -> res[AegisGateway, str]
    uses [FS.Write, Clock]
{
    if !policy_valid_route_prefix(prefix) { return Err("invalid route prefix") }
    let port: i64 = policy_upstream_port(upstream)
    if port < 0 { return Err("invalid upstream: expected host:port") }
    if port == 7434 {
        return Err("policy deny: veil (:7434) control plane cannot be exposed via public ingress")
    }
    return aegis_append(g_in, "ROUTE", prefix, str_concat(upstream, str_concat("@", i64_to_str(rps))))
}

pub fn aegis_match_route(g: AegisGateway, path: str) -> str {
    return g.routes.get(aegis_match_prefix(g, path)).unwrap_or("")
}

pub fn aegis_match_prefix(g: AegisGateway, path: str) -> str {
    let mut best_prefix: str = ""
    let total: i64 = str_len(g.route_prefixes_nl)
    let mut pos: i64 = 0
    while pos < total {
        let nl: i64 = find_char(g.route_prefixes_nl, "\n", pos)
        let mut end: i64 = total
        if nl >= 0 { end = nl }
        let pref: str = str_slice(g.route_prefixes_nl, pos, end)
        if policy_prefix_matches(path, pref) && str_len(pref) > str_len(best_prefix) {
            best_prefix = pref
        }
        if nl < 0 { pos = total } else { pos = nl + 1 }
    }
    return best_prefix
}

pub fn aegis_admit(g_in: AegisGateway, client_ip: str, raw_path: str, auth_header: str, expected_token: str) -> AdmissionOutcome
    uses [FS.Write, Clock]
{
    let mut g: AegisGateway = g_in
    if !waf_is_safe_path(raw_path) || !waf_is_safe_header_val(auth_header) {
        g.blocked_waf_total = g.blocked_waf_total + 1
        return AdmissionOutcome { gw: g, allowed: false, status: 400, upstream: "", lease_id: "", reason: "waf_blocked" }
    }
    if !policy_verify_bearer(auth_header, expected_token) {
        return AdmissionOutcome { gw: g, allowed: false, status: 401, upstream: "", lease_id: "", reason: "unauthorized" }
    }
    let up: str = aegis_match_route(g, raw_path)
    if str_len(up) == 0 {
        return AdmissionOutcome { gw: g, allowed: false, status: 404, upstream: "", lease_id: "", reason: "no_route" }
    }
    let now: i64 = clock_now_ms()
    let open_until: i64 = g.cb_open_until.get(up).unwrap_or(0)
    if open_until > now {
        g.circuit_open_total = g.circuit_open_total + 1
        return AdmissionOutcome { gw: g, allowed: false, status: 503, upstream: up, lease_id: "", reason: "circuit_open" }
    }
    // Limits are per route, so each client needs a separate counter for each route.
    let pref: str = aegis_match_prefix(g, raw_path)
    let bucket: str = str_concat(pref, str_concat("|", client_ip))
    let win_start: i64 = g.ip_window_ms.get(bucket).unwrap_or(0)
    let mut cnt: i64 = g.ip_counts.get(bucket).unwrap_or(0)
    if now - win_start > 1000 {
        cnt = 0
        g.ip_window_ms.set(bucket, now)
    }
    let limit: i64 = g.route_rps.get(pref).unwrap_or(100)
    if cnt >= limit {
        g.rate_limited_total = g.rate_limited_total + 1
        return AdmissionOutcome { gw: g, allowed: false, status: 429, upstream: up, lease_id: "", reason: "rate_limited" }
    }
    g.ip_counts.set(bucket, cnt + 1)
    g.active_conns = g.active_conns + 1
    g.admitted_total = g.admitted_total + 1
    let lid: str = str_concat("conn_", str_slice(aegis_blake2b_hex(str_concat(client_ip, i64_to_str(now + g.admitted_total))), 0, 16))
    return AdmissionOutcome { gw: g, allowed: true, status: 200, upstream: up, lease_id: lid, reason: "ok" }
}

pub fn aegis_begin_lease(upstream: str, lease_id: str) -> ConnLease {
    return ConnLease { token: str_concat(upstream, str_concat("|", lease_id)) }
}

// Consumes linear ConnLease — updates circuit breaker & writes Merkle access audit.
pub fn aegis_release_lease(g_in: AegisGateway, lease: ConnLease, upstream_status: i64) -> res[AegisGateway, str]
    uses [FS.Write, Clock]
{
    let tok: str = lease.token
    let sep: i64 = find_char(tok, "|", 0)
    let mut up: str = tok
    if sep > 0 { up = str_slice(tok, 0, sep) }
    let mut g: AegisGateway = g_in
    if g.active_conns > 0 { g.active_conns = g.active_conns - 1 }
    if upstream_status >= 500 {
        let fails: i64 = g.cb_failures.get(up).unwrap_or(0) + 1
        g.cb_failures.set(up, fails)
        if fails >= 3 {
            g.cb_open_until.set(up, clock_now_ms() + 30000)
        }
    } else {
        g.cb_failures.set(up, 0)
    }
    return aegis_append(g, "ACCESS", up, i64_to_str(upstream_status))
}

pub fn aegis_stats(g: AegisGateway) -> GatewayStats {
    return GatewayStats {
        seq: g.seq,
        route_count: g.route_count,
        admitted_total: g.admitted_total,
        blocked_waf_total: g.blocked_waf_total,
        rate_limited_total: g.rate_limited_total,
        circuit_open_total: g.circuit_open_total,
        active_conns: g.active_conns,
        merkle_root: g.last_hash,
    }
}

pub fn aegis_verify_on_disk(g: AegisGateway) -> VerifyResult
    uses [FS.Read, FS.Write]
{
    let re: res[AegisGateway, str] = aegis_open(g.dir)
    match re {
        Err(e) => return VerifyResult { ok: false, checked_frames: 0, merkle_root: "", err: e },
        Ok(rg) => return VerifyResult { ok: true, checked_frames: rg.seq, merkle_root: rg.last_hash, err: "" },
    }
}

pub fn aegis_metrics_prom(g: AegisGateway) -> str {
    let mut out: str = "# TYPE aegis_admitted_total counter\naegis_admitted_total "
    out = str_concat(out, i64_to_str(g.admitted_total))
    out = str_concat(out, "\n# TYPE aegis_waf_blocked_total counter\naegis_waf_blocked_total ")
    out = str_concat(out, i64_to_str(g.blocked_waf_total))
    out = str_concat(out, "\n# TYPE aegis_rate_limited_total counter\naegis_rate_limited_total ")
    out = str_concat(out, i64_to_str(g.rate_limited_total))
    out = str_concat(out, "\n# TYPE aegis_circuit_open_total counter\naegis_circuit_open_total ")
    out = str_concat(out, i64_to_str(g.circuit_open_total))
    out = str_concat(out, "\n# TYPE aegis_active_conns gauge\naegis_active_conns ")
    out = str_concat(out, i64_to_str(g.active_conns))
    return str_concat(out, "\n")
}
