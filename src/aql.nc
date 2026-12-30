mod aql

import types
import merkle
import policy
import engine

pub struct AqlResult {
    gw: AegisGateway,
    ok: bool,
    status: i64,
    body_json: str,
}

pub fn aql_tok(s: str, idx: i64) -> str {
    let trimmed: str = str_trim(s)
    let n: i64 = str_len(trimmed)
    let mut cur: i64 = 0
    let mut pos: i64 = 0
    while pos < n {
        while pos < n && str_eq(str_slice(trimmed, pos, pos + 1), " ") { pos = pos + 1 }
        if pos >= n { return "" }
        let start: i64 = pos
        while pos < n && !str_eq(str_slice(trimmed, pos, pos + 1), " ") { pos = pos + 1 }
        if cur == idx { return str_slice(trimmed, start, pos) }
        cur = cur + 1
    }
    return ""
}

pub fn aegis_exec_aql(g_in: AegisGateway, query: str) -> AqlResult
    uses [FS.Read, FS.Write, Clock]
{
    let op: str = aql_tok(query, 0)
    if str_eq(op, "ROUTE") {
        let sub: str = aql_tok(query, 1)
        if str_eq(sub, "ADD") {
            let pref: str = aql_tok(query, 2)
            let up: str = aql_tok(query, 3)
            let rps: i64 = parse_i64(aql_tok(query, 4))
            let ar: res[AegisGateway, str] = aegis_add_route(g_in, pref, up, rps)
            match ar {
                Ok(ng) => return AqlResult { gw: ng, ok: true, status: 200, body_json: str_concat("{\"ok\":true,\"prefix\":", str_concat(json_quote(pref), str_concat(",\"upstream\":", str_concat(json_quote(up), "}")))) },
                Err(e) => return AqlResult { gw: g_in, ok: false, status: if str_starts_with(e, "policy deny") { 403 } else { 400 }, body_json: str_concat("{\"ok\":false,\"error\":", str_concat(json_quote(e), "}")) },
            }
        }
        if str_eq(sub, "MATCH") {
            let p: str = aql_tok(query, 2)
            let up: str = aegis_match_route(g_in, p)
            return AqlResult { gw: g_in, ok: str_len(up) > 0, status: 200, body_json: str_concat("{\"ok\":true,\"upstream\":", str_concat(json_quote(up), "}")) }
        }
    }
    if str_eq(op, "STATS") {
        let st: GatewayStats = aegis_stats(g_in)
        return AqlResult { gw: g_in, ok: true, status: 200, body_json: str_concat("{\"ok\":true,\"routes\":", str_concat(i64_to_str(st.route_count), str_concat(",\"admitted\":", str_concat(i64_to_str(st.admitted_total), "}")))) }
    }
    if str_eq(op, "VERIFY") {
        let vr: VerifyResult = aegis_verify_on_disk(g_in)
        return AqlResult { gw: g_in, ok: vr.ok, status: 200, body_json: str_concat("{\"ok\":", str_concat(json_encode_bool(vr.ok), str_concat(",\"frames\":", str_concat(i64_to_str(vr.checked_frames), "}")))) }
    }
    return AqlResult { gw: g_in, ok: false, status: 400, body_json: "{\"ok\":false,\"error\":\"unknown AegisQL command\"}" }
}
