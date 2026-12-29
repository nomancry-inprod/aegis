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

pub fn http_extract_header(raw_req: str, header_name: str) -> str {
    let prefix: str = str_concat(header_name, ":")
    let plen: i64 = str_len(prefix)
    let n: i64 = str_len(raw_req)
    let mut pos: i64 = 0
    while pos < n {
        let eol: i64 = find_char(raw_req, "\n", pos)
        let mut end: i64 = n
        if eol >= 0 { end = eol }
        let line: str = str_trim(str_slice(raw_req, pos, end))
        if str_len(line) == 0 { return "" }
        if str_len(line) >= plen && str_eq(str_slice(line, 0, plen), prefix) {
            return str_trim(str_slice(line, plen, str_len(line)))
        }
        if eol < 0 { return "" }
        pos = eol + 1
    }
    return ""
}

pub fn aegis_http_dispatch(g_in: AegisGateway, raw_req: str, auth_token: str) -> HttpDispatchResult
    uses [FS.Read, FS.Write, Clock]
{
    let method: str = http_parse_method(raw_req)
    let raw_path: str = http_parse_path(raw_req)
    let body: str = http_extract_body(raw_req)
    if str_eq(raw_path, "/health") {
        return HttpDispatchResult { gw: g_in, response: http_resp_sec(200, "application/json", "{\"ok\":true,\"engine\":\"aegis\",\"version\":\"0.2.0\"}") }
    }
    let auth: str = http_extract_header(raw_req, "Authorization")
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
    let ip: str = http_extract_header(raw_req, "X-Client-IP")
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

pub fn aegis_serve(g_in: AegisGateway, host: str, port: i64, max_reqs: i64, timeout_ms: i64, auth_token: str) -> res[i64, str]
    uses [IO, FS.Read, FS.Write, Clock, Net.Listen]
{
    let mut g: AegisGateway = g_in
    let listen_fd: i64 = tcp_listen_addr(host, port)
    if listen_fd < 0 { return Err("failed to bind TCP listener") }
    let bound: i64 = tcp_listen_port(listen_fd)
    print(str_concat(str_concat("Aegis Edge Gateway v0.2.0 listening on http://", host), str_concat(":", i64_to_str(bound))))
    let mut served: i64 = 0
    let mut running: bool = true
    while running {
        let cli_fd: i64 = tcp_accept_timeout(listen_fd, timeout_ms)
        if cli_fd >= 0 {
            let _rc: i64 = http_set_sock_timeouts(cli_fd, timeout_ms, timeout_ms)
            let raw_req: str = reactor_recv_nb(cli_fd, 65536)
            if str_len(raw_req) > 0 {
                let disp: HttpDispatchResult = aegis_http_dispatch(g, raw_req, auth_token)
                g = disp.gw
                let _wr: res[i64, str] = tcp_write_all_timeout(cli_fd, disp.response, timeout_ms)
                served = served + 1
            }
            tcp_close(cli_fd)
        }
        if max_reqs > 0 && served >= max_reqs { running = false }
    }
    tcp_close(listen_fd)
    return Ok(served)
}
