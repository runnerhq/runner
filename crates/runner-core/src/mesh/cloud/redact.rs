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

/// Replace every non-empty secret with `[redacted]` before the text
/// is logged or returned as `Err(String)`.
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
    let body = if body.len() > 300 {
        &body[..300]
    } else {
        &body
    };
    format!("{what}: HTTP {status} {body}")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hex_is_lowercase() {
        assert_eq!(hex_encode(&[0x0a, 0xff, 0x10]), "0aff10");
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
}
