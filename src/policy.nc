mod policy

import merkle

// Pure Zero-Trust Edge Policy Engine (uses [] — zero I/O).

pub fn waf_is_safe_path(raw_path: str) -> bool {
    if str_len(raw_path) == 0 { return false }
    if str_contains(raw_path, "..") { return false }
    if str_contains(raw_path, "\\") { return false }
    if str_contains(raw_path, "\r") || str_contains(raw_path, "\n") { return false }
    return waf_is_safe_percent_encoding(raw_path)
}

fn hex_digit(ch: str) -> i64 {
    if str_len(ch) != 1 { return -1 }
    let lower: i64 = find_char("0123456789abcdef", ch, 0)
    if lower >= 0 { return lower }
    let upper: i64 = find_char("ABCDEF", ch, 0)
    if upper >= 0 { return upper + 10 }
    return -1
}

// Decodes the two hex digits at `pos`, or returns -1 when they are not hex.
fn hex_byte_at(s: str, pos: i64) -> i64 {
    if pos + 2 > str_len(s) { return -1 }
    let hi: i64 = hex_digit(str_slice(s, pos, pos + 1))
    let lo: i64 = hex_digit(str_slice(s, pos + 1, pos + 2))
    if hi < 0 || lo < 0 { return -1 }
    return hi * 16 + lo
}

// Rejects malformed escapes and any escape that yields a control byte, '.', '/'
// or '\\'. "%25" is followed through so nested encodings (%252e) are caught too.
pub fn waf_is_safe_percent_encoding(path: str) -> bool {
    let mut pct: i64 = find_char(path, "%", 0)
    while pct >= 0 {
        let mut next: i64 = pct + 1
        let mut code: i64 = hex_byte_at(path, next)
        if code < 0 { return false }
        next = next + 2
        while code == 37 {
            code = hex_byte_at(path, next)
            if code >= 0 { next = next + 2 }
        }
        if code >= 0 && code < 32 { return false }
        if code == 46 || code == 47 || code == 92 || code == 127 { return false }
        pct = find_char(path, "%", next)
    }
    return true
}

// A prefix matches whole path segments only: "/db" covers "/db" and "/db/x", not "/dbadmin".
pub fn policy_prefix_matches(path: str, prefix: str) -> bool {
    if str_len(prefix) == 0 || !str_starts_with(path, prefix) { return false }
    if str_len(path) == str_len(prefix) || str_ends_with(prefix, "/") { return true }
    return str_eq(str_slice(path, str_len(prefix), str_len(prefix) + 1), "/")
}

pub fn policy_valid_route_prefix(prefix: str) -> bool {
    if !str_starts_with(prefix, "/") { return false }
    return !has_reserved_char(prefix)
}

// Returns the port of a "host:port" upstream, or -1 when the upstream is malformed.
pub fn policy_upstream_port(upstream: str) -> i64
    post (out) => out == -1 || (out >= 1 && out <= 65535)
{
    let sep: i64 = find_char(upstream, ":", 0)
    if sep <= 0 || has_reserved_char(upstream) { return -1 }
    if str_contains(upstream, "/") || str_contains(upstream, "@") { return -1 }
    let port_s: str = str_slice(upstream, sep + 1, str_len(upstream))
    let n: i64 = str_len(port_s)
    if n == 0 || n > 5 { return -1 }
    let mut i: i64 = 0
    while i < n {
        if find_char("0123456789", str_slice(port_s, i, i + 1), 0) < 0 { return -1 }
        i = i + 1
    }
    let port: i64 = parse_i64(port_s)
    if port < 1 || port > 65535 { return -1 }
    return port
}

// '|' and line breaks delimit WAL frames; spaces and tabs delimit AegisQL tokens.
fn has_reserved_char(s: str) -> bool {
    return str_contains(s, "|") || str_contains(s, "\n") || str_contains(s, "\r") || str_contains(s, " ") || str_contains(s, "\t")
}

pub fn waf_is_safe_header_val(val: str) -> bool {
    if str_contains(val, "\r") || str_contains(val, "\n") { return false }
    return true
}

pub fn policy_verify_bearer(auth_header: str, expected_token: str) -> bool
    post (out) => str_len(expected_token) > 0 || !out
{
    if str_len(expected_token) == 0 { return false }
    if !str_starts_with(auth_header, "Bearer ") { return false }
    return ct_eq(str_slice(auth_header, 7, str_len(auth_header)), expected_token)
}

pub fn policy_security_headers() -> str {
    return "X-Content-Type-Options: nosniff\r\nX-Frame-Options: DENY\r\nStrict-Transport-Security: max-age=63072000; includeSubDomains\r\nReferrer-Policy: no-referrer\r\n"
}

pub fn policy_sign_edge_proof(secret_key: secret[bytes[32]], tenant: str, path: str, ts_ms: i64) -> str {
    let msg: str = str_concat("EDGE1|", str_concat(tenant, str_concat("|", str_concat(path, str_concat("|", i64_to_str(ts_ms))))))
    return str_slice(crypto_bytes_to_hex(crypto_blake2b_keyed(secret_key, msg)), 0, 32)
}

pub fn policy_verify_edge_proof(secret_key: secret[bytes[32]], tenant: str, path: str, ts_ms: i64, sig: str) -> bool {
    return ct_eq(sig, policy_sign_edge_proof(secret_key, tenant, path, ts_ms))
}
