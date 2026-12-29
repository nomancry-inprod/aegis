mod main

import types
import merkle
import policy
import engine
import aql
import server

pub fn print_usage() uses [IO] {
    print("Aegis v0.2.0 — Zero-Trust Edge Gateway & Reverse Proxy (Pure NC)")
    print("Commands: init | exec --q <AegisQL> | stats | verify | metrics | serve --dir <path> [--port 7435] [--auth-token <tok>]")
}

pub fn main() -> i64
    uses [IO, FS.Read, FS.Write, Clock, CLI, Net.Listen]
{
    if args_len() < 2 { print_usage() return 0 }
    let cmd: str = args_get(1).unwrap_or("")
    let dir: str = cli_flag("--dir").unwrap_or("./aegis_data")
    let auth: str = cli_flag("--auth-token").unwrap_or("")
    let port: i64 = parse_i64(cli_flag("--port").unwrap_or("7435"))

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
                let sr: res[i64, str] = aegis_serve(g, "127.0.0.1", port, 0, 5000, auth)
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
    let r1: HttpDispatchResult = aegis_http_dispatch(g, "POST /admin/cmd HTTP/1.1\r\nAuthorization: Bearer tok\r\n\r\nROUTE ADD /api 127.0.0.1:7433 2", "tok")
    g = r1.gw
    assert(str_contains(r1.response, "200 OK"))
    let deny_veil: HttpDispatchResult = aegis_http_dispatch(g, "POST /admin/cmd HTTP/1.1\r\nAuthorization: Bearer tok\r\n\r\nROUTE ADD /kms 127.0.0.1:7434 10", "tok")
    assert(str_contains(deny_veil.response, "403 Forbidden"))
    let bad: HttpDispatchResult = aegis_http_dispatch(g, "GET /api/../../etc/passwd HTTP/1.1\r\nAuthorization: Bearer tok\r\n\r\n", "tok")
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
    let r_low: HttpDispatchResult = aegis_http_dispatch(g, "POST /reflex/inspect HTTP/1.1\r\nAuthorization: Bearer tok\r\n\r\naaaaaaaaaaaaaaaa", "tok")
    assert(str_contains(r_low.response, "200 OK"))
    assert(str_contains(r_low.response, "\"high_entropy\":false"))
    let r_high: HttpDispatchResult = aegis_http_dispatch(g, "POST /reflex/inspect HTTP/1.1\r\nAuthorization: Bearer tok\r\n\r\naB3$xK9!qW2@mZ7#pL5^", "tok")
    assert(str_contains(r_high.response, "200 OK"))
    assert(str_contains(r_high.response, "\"high_entropy\":true"))
    assert(str_contains(r_high.response, "\"simhash\":"))
}
