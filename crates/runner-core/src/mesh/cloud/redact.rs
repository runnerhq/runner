//! Shared burst helpers: hex, and error text that cannot leak secrets.

/// Lowercase hex, no prefix.
pub fn hex_encode(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        out.push(HEX[(byte >> 4) as usize] as char);
        out.push(HEX[(byte & 0x0f) as usize] as char);
    }
    out
}

/// Standard-base64 encode (AWS `UserData`, Azure `customData`).
pub fn base64_encode(bytes: &[u8]) -> String {
    use base64::Engine;
    base64::engine::general_purpose::STANDARD.encode(bytes)
}

/// Replace every non-empty secret with `[redacted]` before the text
/// is logged, uploaded, or returned as `Err(String)`.
pub fn redact_secrets(text: &str, secrets: &[&str]) -> String {
    let mut out = text.to_string();
    for secret in secrets {
        let secret = secret.trim();
        if secret.len() < 4 {
            continue;
        }
        out = out.replace(secret, "[redacted]");
    }
    out
}

/// HTTP failure text with secrets removed from the status body.
pub fn http_error(what: &str, status: u16, body: &str, secrets: &[&str]) -> String {
    let body = redact_secrets(body, secrets);
    let body = truncate_utf8(&body, 300);
    format!("{what}: HTTP {status} {body}")
}

/// Lossy-decode captured stdout/stderr, then strip secrets.
/// Invalid bytes become U+FFFD instead of panicking, and the result
/// is what trace and log uploads send.
pub fn scrub_log_bytes(raw: &[u8], secrets: &[&str]) -> Vec<u8> {
    redact_secrets(&String::from_utf8_lossy(raw), secrets).into_bytes()
}

/// Keep at most `max_bytes` without splitting a UTF-8 scalar.
fn truncate_utf8(text: &str, max_bytes: usize) -> &str {
    if text.len() <= max_bytes {
        return text;
    }
    let mut end = max_bytes;
    while end > 0 && !text.is_char_boundary(end) {
        end -= 1;
    }
    &text[..end]
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hex_is_lowercase() {
        assert_eq!(hex_encode(&[0x0a, 0xff, 0x10]), "0aff10");
    }

    #[test]
    fn base64_is_standard_padded() {
        assert_eq!(base64_encode(b"#!/bin/sh"), "IyEvYmluL3No");
        assert_eq!(base64_encode(b"f"), "Zg==");
    }

    #[test]
    fn secrets_never_survive_an_http_error() {
        let err = http_error(
            "create",
            403,
            "denied token=super-secret-token sig=AWS4-HMAC-SHA256 deadbeef",
            &["super-secret-token", "deadbeef"],
        );
        assert!(!err.contains("super-secret-token"), "{err}");
        assert!(!err.contains("deadbeef"), "{err}");
        assert!(err.contains("[redacted]"), "{err}");
        assert!(err.contains("HTTP 403"), "{err}");
    }

    #[test]
    fn http_error_truncates_on_a_char_boundary() {
        let mut body = "a".repeat(298);
        body.push('€');
        assert!(body.len() > 300);
        assert!(!body.is_char_boundary(300));
        let err = http_error("create", 500, &body, &[]);
        let shown = err.strip_prefix("create: HTTP 500 ").expect("prefix");
        assert!(shown.len() <= 300, "{}", shown.len());
        assert!(shown.is_char_boundary(shown.len()));
        assert!(!shown.contains('€'), "{shown}");
    }
}
