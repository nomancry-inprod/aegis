mod main

import types
import merkle
import policy
import engine
import aql
import server

pub fn print_usage() uses [IO] {
    print("Aegis v0.2.0 — Zero-Trust Edge Gateway & Reverse Proxy (Pure NC)")
    print("Commands: init | exec --q <AegisQL> | stats | verify | metrics | serve --dir <path> [--port 7435] [--auth-token <tok>] [--trust-client-ip]")
}

pub fn main() -> i64
    uses [IO, FS.Read, FS.Write, Clock, CLI, Net.Listen]
{
    if args_len() < 2 { print_usage() return 0 }
    let cmd: str = args_get(1).unwrap_or("")
    let dir: str = cli_flag("--dir").unwrap_or("./aegis_data")
    let auth: str = cli_flag("--auth-token").unwrap_or("")
    let port_res: res[ListenPort, str] = parse_listen_port(cli_flag("--port").unwrap_or("7435"))
    let mut port: i64 = 7435
    match port_res {
        Ok(p) => { port = p.raw() }
        Err(e) => { print(str_concat("error: invalid --port: ", e)) return 1 }
    }

    let opened: res[AegisGateway, str] = aegis_open(dir)
    match opened {
        Err(e) => { print(str_concat("error: ", e)) return 1 }
        Ok(g) => {
            if str_eq(cmd, "exec") {
                let ar: AqlResult = aegis_exec_aql(g, cli_flag("--q").unwrap_or("STATS"))
                print(ar.body_json)
                if ar.ok { return 0 }
                return 1
            }
            if str_eq(cmd, "init") || str_eq(cmd, "stats") {
                let st: GatewayStats = aegis_stats(g)
                print(str_concat("{\"ok\":true,\"routes\":", str_concat(i64_to_str(st.route_count), str_concat(",\"admitted\":", str_concat(i64_to_str(st.admitted_total), "}")))))
                return 0
            }
            if str_eq(cmd, "verify") {
                let vr: VerifyResult = aegis_verify_on_disk(g)
                print(str_concat("{\"ok\":", str_concat(json_encode_bool(vr.ok), str_concat(",\"frames\":", str_concat(i64_to_str(vr.checked_frames), "}")))))
                if vr.ok { return 0 }
                return 1
            }
            if str_eq(cmd, "metrics") { print(aegis_metrics_prom(g)) return 0 }
            if str_eq(cmd, "serve") {
                let sr: res[i64, str] = aegis_serve(g, "127.0.0.1", port, 0, 5000, auth, cli_has_flag("--trust-client-ip"))
                match sr { Ok(_) => return 0, Err(e) => { print(e) return 1 }, }
            }
        }
    }
    print_usage()
    return 0
}

pub fn test_aegis_linear_conn_lease_and_circuit_breaker() uses [FS.Read, FS.Write, Clock] {
    let dir: str = str_concat("/tmp/aegis2_t1_", i64_to_str(clock_now_ns()))
    let mut g: AegisGateway = aegis_open(dir).unwrap_or(aegis_empty(dir))
    g = aegis_add_route(g, "/db", "127.0.0.1:7432", 50).unwrap_or(g)
    assert(aegis_add_route(g, "/secrets", "127.0.0.1:7434", 10).is_err())
    let mut i: i64 = 0
    while i < 3 {
        let adm: AdmissionOutcome = aegis_admit(g, "10.0.0.1", "/db/query", "Bearer s3cr3t", "s3cr3t")
        let lease: ConnLease = aegis_begin_lease(adm.upstream, adm.lease_id)
        g = aegis_release_lease(adm.gw, lease, 502).unwrap_or(adm.gw)
        i = i + 1
    }
    assert(aegis_admit(g, "10.0.0.1", "/db/query", "Bearer s3cr3t", "s3cr3t").status == 503)
    assert(aegis_verify_on_disk(g).ok)
}

pub fn test_aegis_waf_rate_limit_and_aql_admin() uses [FS.Read, FS.Write, Clock] {
    let dir: str = str_concat("/tmp/aegis2_t2_", i64_to_str(clock_now_ns()))
    let mut g: AegisGateway = aegis_open(dir).unwrap_or(aegis_empty(dir))
    let r1: HttpDispatchResult = aegis_http_dispatch(g, "POST /admin/cmd HTTP/1.1\r\nAuthorization: Bearer tok\r\n\r\nROUTE ADD /api 127.0.0.1:7433 2", "tok", false)
    g = r1.gw
    assert(str_contains(r1.response, "200 OK"))
    let deny_veil: HttpDispatchResult = aegis_http_dispatch(g, "POST /admin/cmd HTTP/1.1\r\nAuthorization: Bearer tok\r\n\r\nROUTE ADD /kms 127.0.0.1:7434 10", "tok", false)
    assert(str_contains(deny_veil.response, "403 Forbidden"))
    let bad: HttpDispatchResult = aegis_http_dispatch(g, "GET /api/../../etc/passwd HTTP/1.1\r\nAuthorization: Bearer tok\r\n\r\n", "tok", false)
    assert(str_contains(bad.response, "400 Bad Request"))
}

pub fn test_aegis_hmac_edge_proof() uses [Clock] {
    let salt: bytes[16] = bytes_zero()
    let k: secret[bytes[32]] = crypto_kdf(secret("edge-signing-key"), salt, 32)
    let ts: i64 = clock_now_ms()
    let sig: str = policy_sign_edge_proof(k, "acme", "/db/query", ts)
    assert(policy_verify_edge_proof(k, "acme", "/db/query", ts, sig))
    assert(!policy_verify_edge_proof(k, "other", "/db/query", ts, sig))
}

pub fn test_aegis_nc_reflex_entropy_inspect() uses [FS.Read, FS.Write, Clock] {
    let dir: str = str_concat("/tmp/aegis_reflex_", i64_to_str(clock_now_ns()))
    let g: AegisGateway = aegis_open(dir).unwrap_or(aegis_empty(dir))
    let r_low: HttpDispatchResult = aegis_http_dispatch(g, "POST /reflex/inspect HTTP/1.1\r\nAuthorization: Bearer tok\r\n\r\naaaaaaaaaaaaaaaa", "tok", false)
    assert(str_contains(r_low.response, "200 OK"))
    assert(str_contains(r_low.response, "\"high_entropy\":false"))
    let r_high: HttpDispatchResult = aegis_http_dispatch(g, "POST /reflex/inspect HTTP/1.1\r\nAuthorization: Bearer tok\r\n\r\naB3$xK9!qW2@mZ7#pL5^", "tok", false)
    assert(str_contains(r_high.response, "200 OK"))
    assert(str_contains(r_high.response, "\"high_entropy\":true"))
    assert(str_contains(r_high.response, "\"simhash\":"))
}

fn admin_req(cmd: str) -> str {
    return str_concat("POST /admin/cmd HTTP/1.1\r\nAuthorization: Bearer tok\r\n\r\n", cmd)
}

fn count_allowed_with_rotating_ip(g_in: AegisGateway, path: str, trust_client_ip: bool) -> i64
    uses [FS.Read, FS.Write, Clock]
{
    let mut g: AegisGateway = g_in
    let mut allowed: i64 = 0
    let mut i: i64 = 0
    while i < 5 {
        let req: str = str_join(["GET ", path, " HTTP/1.1\r\nAuthorization: Bearer tok\r\nX-Client-IP: 10.0.0.", i64_to_str(i), "\r\n\r\n"], "")
        let r: HttpDispatchResult = aegis_http_dispatch(g, req, "tok", trust_client_ip)
        g = r.gw
        if str_contains(r.response, "200 OK") { allowed = allowed + 1 }
        i = i + 1
    }
    return allowed
}

pub fn test_aegis_rejected_route_does_not_corrupt_wal() uses [FS.Read, FS.Write, Clock] {
    let dir: str = str_concat("/tmp/aegis2_t5_", i64_to_str(clock_now_ns()))
    let mut g: AegisGateway = aegis_open(dir).unwrap_or(aegis_empty(dir))
    g = aegis_add_route(g, "/db", "127.0.0.1:7432", 50).unwrap_or(g)
    let r: HttpDispatchResult = aegis_http_dispatch(g, admin_req("ROUTE ADD /a|b 127.0.0.1:9 5"), "tok", false)
    assert(str_contains(r.response, "400 Bad Request"))
    assert(aegis_add_route(g, "/a\nb", "127.0.0.1:9", 5).is_err())
    assert(aegis_append(g, "ACCESS", "a|b", "200").is_err())
    assert(aegis_append(g, "ACCESS", "up", "200\n1").is_err())
    let reopened: AegisGateway = aegis_open(dir).unwrap_or(aegis_empty(dir))
    assert(reopened.seq == 1)
    assert(reopened.route_count == 1)
}

pub fn test_aegis_upstream_validation_and_vault_guard() uses [FS.Read, FS.Write, Clock] {
    assert(policy_upstream_port("127.0.0.1:17434") == 17434)
    assert(policy_upstream_port("127.0.0.1:07434") == 7434)
    assert(policy_upstream_port("127.0.0.1") == -1)
    assert(policy_upstream_port(":80") == -1)
    assert(policy_upstream_port("127.0.0.1:0") == -1)
    assert(policy_upstream_port("127.0.0.1:65536") == -1)
    assert(policy_upstream_port("127.0.0.1:80x") == -1)
    assert(policy_upstream_port("http://127.0.0.1:80") == -1)
    let dir: str = str_concat("/tmp/aegis2_t6_", i64_to_str(clock_now_ns()))
    let g: AegisGateway = aegis_open(dir).unwrap_or(aegis_empty(dir))
    assert(aegis_add_route(g, "/v", "127.0.0.1:07434", 5).is_err())
    assert(aegis_add_route(g, "/ok", "127.0.0.1:17434", 5).is_ok())
}

pub fn test_aegis_waf_percent_encoding() {
    assert(!waf_is_safe_path("/db/%2E%2e/x"))
    assert(!waf_is_safe_path("/db/%252e%252e/x"))
    assert(!waf_is_safe_path("/db/%2525252fx"))
    assert(!waf_is_safe_path("/db/%0D%0Ax"))
    assert(!waf_is_safe_path("/db/%0d%0A"))
    assert(!waf_is_safe_path("/db/%5c"))
    assert(!waf_is_safe_path("/db/%5C"))
    assert(!waf_is_safe_path("/db/%00"))
    assert(!waf_is_safe_path("/db/%zz"))
    assert(!waf_is_safe_path("/db/%2"))
    assert(waf_is_safe_path("/db/a%20b"))
    assert(waf_is_safe_path("/db/100%25"))
    assert(waf_is_safe_path("/db/%E0%B8%81"))
}

pub fn test_aegis_prefix_matches_whole_segments() uses [FS.Read, FS.Write, Clock] {
    let dir: str = str_concat("/tmp/aegis2_t8_", i64_to_str(clock_now_ns()))
    let mut g: AegisGateway = aegis_open(dir).unwrap_or(aegis_empty(dir))
    g = aegis_add_route(g, "/db", "127.0.0.1:1001", 50).unwrap_or(g)
    g = aegis_add_route(g, "/db/hot", "127.0.0.1:1002", 50).unwrap_or(g)
    g = aegis_add_route(g, "/kv/", "127.0.0.1:1003", 50).unwrap_or(g)
    assert_str_eq(aegis_match_route(g, "/db"), "127.0.0.1:1001")
    assert_str_eq(aegis_match_route(g, "/db/q"), "127.0.0.1:1001")
    assert_str_eq(aegis_match_route(g, "/db/hot/q"), "127.0.0.1:1002")
    assert_str_eq(aegis_match_route(g, "/kv/greeting"), "127.0.0.1:1003")
    assert_str_eq(aegis_match_route(g, "/dbadmin"), "")
}

pub fn test_aegis_headers_are_case_insensitive() uses [FS.Read, FS.Write, Clock] {
    let dir: str = str_concat("/tmp/aegis2_t9_", i64_to_str(clock_now_ns()))
    let g: AegisGateway = aegis_open(dir).unwrap_or(aegis_empty(dir))
    let ok: HttpDispatchResult = aegis_http_dispatch(g, "GET /metrics HTTP/1.1\r\nauthorization: Bearer tok\r\n\r\n", "tok", false)
    assert(str_contains(ok.response, "200 OK"))
    let in_body: HttpDispatchResult = aegis_http_dispatch(g, "GET /metrics HTTP/1.1\r\n\r\nAuthorization: Bearer tok\r\n", "tok", false)
    assert(str_contains(in_body.response, "401 Unauthorized"))
}

pub fn test_aegis_rate_limit_ignores_untrusted_client_ip() uses [FS.Read, FS.Write, Clock] {
    let dir: str = str_concat("/tmp/aegis2_t10_", i64_to_str(clock_now_ns()))
    let mut g: AegisGateway = aegis_open(dir).unwrap_or(aegis_empty(dir))
    g = aegis_add_route(g, "/a", "127.0.0.1:1001", 2).unwrap_or(g)
    g = aegis_add_route(g, "/b", "127.0.0.1:1002", 2).unwrap_or(g)
    g = aegis_add_route(g, "/c", "127.0.0.1:1003", 2).unwrap_or(g)
    assert(count_allowed_with_rotating_ip(g, "/a", false) == 2)
    let after_a: AegisGateway = aegis_open(dir).unwrap_or(aegis_empty(dir))
    assert(count_allowed_with_rotating_ip(after_a, "/c", true) == 5)
    let mut fresh: AegisGateway = aegis_open(dir).unwrap_or(aegis_empty(dir))
    fresh = aegis_admit(fresh, "direct", "/a", "Bearer tok", "tok").gw
    fresh = aegis_admit(fresh, "direct", "/a", "Bearer tok", "tok").gw
    assert(aegis_admit(fresh, "direct", "/a", "Bearer tok", "tok").status == 429)
    assert(aegis_admit(fresh, "direct", "/b", "Bearer tok", "tok").allowed)
}

pub fn test_aegis_validated_port_boundaries() {
    let fixed: ListenPort = ListenPort(7435)
    assert_eq(fixed.raw(), 7435)
    match parse_listen_port("0") {
        Ok(p) => assert_eq(p.raw(), 0),
        Err(_) => assert(false),
    }
    match parse_listen_port("65535") {
        Ok(p) => assert_eq(p.raw(), 65535),
        Err(_) => assert(false),
    }
    match parse_listen_port("-1") {
        Ok(_) => assert(false),
        Err(_) => assert(true),
    }
    match parse_listen_port("65536") {
        Ok(_) => assert(false),
        Err(_) => assert(true),
    }
    match parse_listen_port("+7435") {
        Ok(_) => assert(false),
        Err(_) => assert(true),
    }
    match parse_listen_port(" 7435") {
        Ok(_) => assert(false),
        Err(_) => assert(true),
    }
    match parse_listen_port("secret-bad-port-sentinel") {
        Ok(_) => assert(false),
        Err(msg) => assert(!str_contains(msg, "secret-bad-port-sentinel")),
    }
}

pub fn test_aegis_restart_replay_and_tamper_detection() uses [FS.Read, FS.Write, Clock] {
    let dir: str = str_concat("/tmp/aegis2_t12_", i64_to_str(clock_now_ns()))
    let mut g: AegisGateway = aegis_open(dir).unwrap_or(aegis_empty(dir))
    g = aegis_add_route(g, "/api", "127.0.0.1:8080", 20).unwrap_or(g)
    g = aegis_add_route(g, "/api", "127.0.0.1:8081", 25).unwrap_or(g)
    let adm: AdmissionOutcome = aegis_admit(g, "direct", "/api/v1", "Bearer tok", "tok")
    assert(adm.allowed)
    let lease: ConnLease = aegis_begin_lease(adm.upstream, adm.lease_id)
    g = aegis_release_lease(adm.gw, lease, 200).unwrap_or(adm.gw)

    let reopened: AegisGateway = aegis_open(dir).unwrap_or(aegis_empty(dir))
    assert_str_eq(aegis_match_route(reopened, "/api/v1"), "127.0.0.1:8081")
    assert(aegis_verify_on_disk(reopened).ok)

    let wal_path: str = str_concat(dir, "/wal.aegis")
    let raw: str = fs_read(wal_path).unwrap_or("")
    assert(str_len(raw) > 0)
    let tampered: str = str_concat(raw, "999|1700000000000|ACCESS|tampered|200|0000000000000000|deadbeefdeadbeef
")
    let _wr: res[i64, str] = fs_write(wal_path, tampered)
    assert(aegis_open(dir).is_err())
    assert(!aegis_verify_on_disk(reopened).ok)
}

pub fn test_aegis_fail_closed_empty_auth_token() uses [FS.Read, FS.Write, Clock] {
    assert(!policy_verify_bearer("Bearer anything", ""))
    let dir: str = str_concat("/tmp/aegis2_t13_", i64_to_str(clock_now_ns()))
    let g: AegisGateway = aegis_open(dir).unwrap_or(aegis_empty(dir))
    let r_metrics: HttpDispatchResult = aegis_http_dispatch(g, "GET /metrics HTTP/1.1
Authorization: Bearer anything

", "", false)
    assert(str_contains(r_metrics.response, "401 Unauthorized"))
    let r_admin: HttpDispatchResult = aegis_http_dispatch(g, "POST /admin/cmd HTTP/1.1
Authorization: Bearer anything

STATS", "", false)
    assert(str_contains(r_admin.response, "401 Unauthorized"))
}

pub fn test_aegis_fake_clock_deterministic_edge_proof() uses [Clock] {
    provide { FakeClock } {
        let ts: i64 = clock_now_ms()
        assert_eq(ts, 1700000000000)
        let salt: bytes[16] = bytes_zero()
        let k: secret[bytes[32]] = crypto_kdf(secret("edge-deterministic-key"), salt, 32)
        let sig1: str = policy_sign_edge_proof(k, "acme", "/db/query", ts)
        let sig2: str = policy_sign_edge_proof(k, "acme", "/db/query", 1700000000000)
        assert_str_eq(sig1, sig2)
        assert(policy_verify_edge_proof(k, "acme", "/db/query", ts, sig1))
        assert_str_eq(aegis_client_id("GET /db HTTP/1.1
X-Client-IP: 10.9.9.9

", false), "direct")
    }
}

pub fn test_http_keep_alive_headers() {
    assert(http_should_keep_alive("GET /health HTTP/1.1\r\nHost: localhost\r\n\r\n"))
    assert(!http_should_keep_alive("GET /health HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n"))
    assert(!http_should_keep_alive("GET /health HTTP/1.0\r\nHost: localhost\r\n\r\n"))
    assert(http_should_keep_alive("GET /health HTTP/1.0\r\nHost: localhost\r\nConnection: Keep-Alive\r\n\r\n"))
    let base: str = http_resp_sec(200, "application/json", "{\"ok\":true}")
    let kept: str = http_apply_connection_header(base, true)
    let closed: str = http_apply_connection_header(base, false)
    assert(str_contains(kept, "Connection: keep-alive"))
    assert(str_contains(kept, "Keep-Alive: timeout=1, max=64"))
    assert(str_contains(closed, "Connection: close"))
}
