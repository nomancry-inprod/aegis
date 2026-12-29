mod policy

import merkle

// Pure Zero-Trust Edge Policy Engine (uses [] — zero I/O).

pub fn waf_is_safe_path(raw_path: str) -> bool {
    if str_len(raw_path) == 0 { return false }
    if str_contains(raw_path, "..") { return false }
    if str_contains(raw_path, "\\") { return false }
    if str_contains(raw_path, "%2e") || str_contains(raw_path, "%2E") { return false }
    if str_contains(raw_path, "%2f") || str_contains(raw_path, "%2F") { return false }
    if str_contains(raw_path, "%0d") || str_contains(raw_path, "%0a") { return false }
    if str_contains(raw_path, "\r") || str_contains(raw_path, "\n") { return false }
    return true
}

pub fn waf_is_safe_header_val(val: str) -> bool {
    if str_contains(val, "\r") || str_contains(val, "\n") { return false }
    return true
}

pub fn policy_verify_bearer(auth_header: str, expected_token: str) -> bool {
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
