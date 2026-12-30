mod server

import types
import merkle
import policy
import engine
import nc_reflex
import aql

pub struct HttpDispatchResult {
    gw: AegisGateway,
    response: str,
}

pub fn http_extract_body(raw_req: str) -> str {
    let n: i64 = str_len(raw_req)
    let mut i: i64 = 0
    while i + 3 < n {
        if str_eq(str_slice(raw_req, i, i + 4), "\r\n\r\n") { return str_slice(raw_req, i + 4, n) }
        i = i + 1
    }
    return ""
}

pub fn http_resp_sec(status: i64, content_type: str, body: str) -> str {
    let reason: str = http_status_reason(status)
    let mut r: str = "HTTP/1.1 "
    r = str_concat(r, i64_to_str(status))
    r = str_concat(r, " ")
    r = str_concat(r, reason)
    r = str_concat(r, "\r\nContent-Type: ")
    r = str_concat(r, content_type)
    r = str_concat(r, "\r\nContent-Length: ")
    r = str_concat(r, i64_to_str(str_len(body)))
    r = str_concat(r, "\r\n")
    r = str_concat(r, policy_security_headers())
    r = str_concat(r, "Connection: close\r\n\r\n")
    return str_concat(r, body)
}

// NC exposes no peer address, so X-Client-IP is the only per-client identity. Any client
// can forge it: without a trusted proxy in front, all callers share one bucket.
pub fn aegis_client_id(raw_req: str, trust_client_ip: bool) -> str
    post (out) => trust_client_ip || str_eq(out, "direct")
{
    if !trust_client_ip { return "direct" }
    return http_parse_header(raw_req, "X-Client-IP").unwrap_or("direct")
}

pub fn aegis_http_dispatch(g_in: AegisGateway, raw_req: str, auth_token: str, trust_client_ip: bool) -> HttpDispatchResult
    uses [FS.Read, FS.Write, Clock]
{
    let method: str = http_parse_method(raw_req)
    let raw_path: str = http_parse_path(raw_req)
    let body: str = http_extract_body(raw_req)
    if str_eq(raw_path, "/health") {
        return HttpDispatchResult { gw: g_in, response: http_resp_sec(200, "application/json", "{\"ok\":true,\"engine\":\"aegis\",\"version\":\"0.2.0\"}") }
    }
    let auth: str = http_parse_header(raw_req, "Authorization").unwrap_or("")
    if str_eq(raw_path, "/metrics") {
        if !policy_verify_bearer(auth, auth_token) {
            return HttpDispatchResult { gw: g_in, response: http_resp_sec(401, "application/json", "{\"ok\":false,\"error\":\"unauthorized\"}") }
        }
        return HttpDispatchResult { gw: g_in, response: http_resp_sec(200, "text/plain; version=0.0.4", aegis_metrics_prom(g_in)) }
    }
    if str_eq(raw_path, "/reflex/inspect") && str_eq(method, "POST") {
        if !policy_verify_bearer(auth, auth_token) {
            return HttpDispatchResult { gw: g_in, response: http_resp_sec(401, "application/json", "{\"ok\":false,\"error\":\"unauthorized\"}") }
        }
        return HttpDispatchResult { gw: g_in, response: http_resp_sec(200, "application/json", aegis_reflex_inspect_json(body)) }
    }
    if str_eq(raw_path, "/admin/cmd") && str_eq(method, "POST") {
        if !policy_verify_bearer(auth, auth_token) {
            return HttpDispatchResult { gw: g_in, response: http_resp_sec(401, "application/json", "{\"ok\":false,\"error\":\"unauthorized\"}") }
        }
        let ar: AqlResult = aegis_exec_aql(g_in, body)
        return HttpDispatchResult { gw: ar.gw, response: http_resp_sec(ar.status, "application/json", ar.body_json) }
    }
    let ip: str = aegis_client_id(raw_req, trust_client_ip)
    let adm: AdmissionOutcome = aegis_admit(g_in, ip, raw_path, auth, auth_token)
    if !adm.allowed {
        let j: str = str_concat("{\"ok\":false,\"reason\":", str_concat(json_quote(adm.reason), "}"))
        return HttpDispatchResult { gw: adm.gw, response: http_resp_sec(adm.status, "application/json", j) }
    }
    let lease: ConnLease = aegis_begin_lease(adm.upstream, adm.lease_id)
    let rel: res[AegisGateway, str] = aegis_release_lease(adm.gw, lease, 200)
    match rel {
        Ok(ng) => {
            let j: str = str_concat("{\"ok\":true,\"upstream\":", str_concat(json_quote(adm.upstream), str_concat(",\"lease\":", str_concat(json_quote(adm.lease_id), "}"))))
            return HttpDispatchResult { gw: ng, response: http_resp_sec(200, "application/json", j) }
        }
        Err(e) => return HttpDispatchResult { gw: adm.gw, response: http_resp_sec(500, "application/json", str_concat("{\"ok\":false,\"error\":", str_concat(json_quote(e), "}"))) },
    }
}


pub fn aegis_reflex_inspect_json(payload: str) -> str {
    let trimmed: str = str_trim(payload)
    let n: i64 = str_len(trimmed)
    let ent: f64 = shannon_entropy_bits(trimmed)
    let high_ent: bool = n >= 16 && ent >= 3.8
    let sh: str = simhash32_bits(trimmed)
    let s1: str = str_concat("{\"ok\":true,\"len\":", i64_to_str(n))
    let s2: str = str_concat(s1, str_concat(",\"entropy_bits\":", f64_to_str(ent)))
    let s3: str = str_concat(s2, str_concat(",\"high_entropy\":", json_encode_bool(high_ent)))
    return str_concat(s3, str_concat(",\"simhash\":", str_concat(json_quote(sh), "}")))
}

pub fn http_should_keep_alive(raw_req: str) -> bool {
    let conn: str = str_trim(http_parse_header(raw_req, "Connection").unwrap_or(""))
    if str_contains(conn, "close") || str_contains(conn, "Close") || str_contains(conn, "CLOSE") {
        return false
    }
    let crlf: i64 = find_char(raw_req, "\n", 0)
    let first_line: str = if crlf > 0 { str_slice(raw_req, 0, crlf) } else { raw_req }
    if str_contains(first_line, "HTTP/1.0") {
        return str_contains(conn, "keep-alive") || str_contains(conn, "Keep-Alive") || str_contains(conn, "KEEP-ALIVE")
    }
    return true
}

pub fn http_apply_connection_header(resp: str, keep_alive: bool) -> str {
    if !keep_alive { return resp }
    let marker: str = "Connection: close\r\n\r\n"
    let n: i64 = str_len(resp)
    let mlen: i64 = str_len(marker)
    let mut i: i64 = 0
    while i + mlen <= n {
        if str_eq(str_slice(resp, i, i + mlen), marker) {
            let head: str = str_slice(resp, 0, i)
            let tail: str = str_slice(resp, i + mlen, n)
            return str_concat(str_concat(head, "Connection: keep-alive\r\nKeep-Alive: timeout=1, max=64\r\n\r\n"), tail)
        }
        i = i + 1
    }
    return resp
}

pub fn aegis_serve(g_in: AegisGateway, host: str, port: i64, max_reqs: i64, timeout_ms: i64, auth_token: str, trust_client_ip: bool) -> res[i64, str]
    uses [IO, FS.Read, FS.Write, Clock, Net.Listen]
{
    let mut g: AegisGateway = g_in
    let listen_fd: i64 = tcp_listen_addr(host, port)
    if listen_fd < 0 { return Err("failed to bind TCP listener") }
    defer tcp_close(listen_fd)
    let bound: i64 = tcp_listen_port(listen_fd)
    print(str_concat(str_concat("Aegis Edge Gateway v0.2.0 listening on http://", host), str_concat(":", i64_to_str(bound))))
    let mut served: i64 = 0
    let mut running: bool = true
    let max_ka_reqs: i64 = 64
    let ka_idle_ms: i64 = if timeout_ms < 25 { timeout_ms } else { 25 }
    while running {
        let cli_fd: i64 = tcp_accept_timeout(listen_fd, timeout_ms)
        if cli_fd >= 0 {
            defer tcp_close(cli_fd)
            let _rc0: i64 = http_set_sock_timeouts(cli_fd, timeout_ms, timeout_ms)
            let mut conn_reqs: i64 = 0
            let mut keep_alive: bool = true
            while keep_alive && conn_reqs < max_ka_reqs {
                if conn_reqs > 0 {
                    let _rck: i64 = http_set_sock_timeouts(cli_fd, ka_idle_ms, timeout_ms)
                }
                let raw_req: str = reactor_recv_nb(cli_fd, 65536)
                if str_len(raw_req) == 0 {
                    keep_alive = false
                } else {
                    let disp: HttpDispatchResult = aegis_http_dispatch(g, raw_req, auth_token, trust_client_ip)
                    g = disp.gw
                    let next_served: i64 = served + 1
                    let next_conn_reqs: i64 = conn_reqs + 1
                    let can_continue: bool = http_should_keep_alive(raw_req) && next_conn_reqs < max_ka_reqs && (max_reqs <= 0 || next_served < max_reqs)
                    let out_resp: str = http_apply_connection_header(disp.response, can_continue)
                    let wr: res[i64, str] = tcp_write_all_timeout(cli_fd, out_resp, timeout_ms)
                    served = next_served
                    conn_reqs = next_conn_reqs
                    match wr {
                        Ok(_) => { keep_alive = can_continue }
                        Err(_) => { keep_alive = false }
                    }
                }
            }
        }
        if max_reqs > 0 && served >= max_reqs { running = false }
    }
    return Ok(served)
}
