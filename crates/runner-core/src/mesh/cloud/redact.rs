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

/// Placeholder marking a redacted secret on cloud/burst surfaces.
pub const REDACTED: &str = "[redacted]";
/// Needles shorter than this are skipped so scrubbing never mangles
/// ordinary words.
const MIN_SECRET_LEN: usize = 4;

/// Normalize secrets for scrubbing: trim, drop shorts, dedup, sort
/// longest-first so a `user:token` pair is replaced before either half.
pub fn normalize_secrets(secrets: &[&str]) -> Vec<String> {
    let mut out: Vec<String> = secrets
        .iter()
        .map(|secret| secret.trim().to_string())
        .filter(|secret| secret.len() >= MIN_SECRET_LEN)
        .collect();
    out.sort_by_key(|secret| std::cmp::Reverse(secret.len()));
    out.dedup();
    out
}

/// Every textual disguise of one secret: the raw form, RFC 3986
/// percent-encoded (upper- and lower-case hex, covering `%2B`/`%2F`/
/// `%3D` style smuggling), base64 Standard (`Basic` auth blobs),
/// JSON-escaped, and JSON-escaped with solidus `\/` (valid JSON;
/// some endpoints echo secrets in that form). Longest-first.
fn secret_variants(secret: &str) -> Vec<String> {
    let mut variants = vec![
        secret.to_string(),
        percent_encode(secret, true),
        percent_encode(secret, false),
        base64_encode(secret.as_bytes()),
        json_escape(secret),
        json_escape_solidus(secret),
    ];
    variants.sort_by_key(|variant| std::cmp::Reverse(variant.len()));
    variants.dedup();
    variants
}

/// All variants of all secrets, longest-first, deduped: one ordered
/// needle list for every scrubber in the tree.
fn all_variants(secrets: &[&str]) -> Vec<String> {
    let mut all = Vec::new();
    for secret in normalize_secrets(secrets) {
        all.extend(secret_variants(&secret));
    }
    all.sort_by_key(|variant| std::cmp::Reverse(variant.len()));
    all.dedup();
    all
}

/// RFC 3986 percent-encoding: unreserved bytes pass through, every
/// other byte becomes `%HH` (upper- or lower-case hex).
fn percent_encode(text: &str, upper: bool) -> String {
    const UPPER: &[u8; 16] = b"0123456789ABCDEF";
    const LOWER: &[u8; 16] = b"0123456789abcdef";
    let hex = if upper { UPPER } else { LOWER };
    let mut out = String::new();
    for byte in text.bytes() {
        if byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.' | b'~') {
            out.push(byte as char);
        } else {
            out.push('%');
            out.push(hex[(byte >> 4) as usize] as char);
            out.push(hex[(byte & 0x0f) as usize] as char);
        }
    }
    out
}

/// [`json_escape`] plus `/` rendered as `\/`.
fn json_escape_solidus(text: &str) -> String {
    json_escape(text).replace('/', "\\/")
}

/// JSON string escaping without the surrounding quotes.
fn json_escape(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for ch in text.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            ch if (ch as u32) < 0x20 => out.push_str(&format!("\\u{:04x}", ch as u32)),
            ch => out.push(ch),
        }
    }
    out
}

/// Replace every secret (plus its encoded variants) with `[redacted]`
/// before the text is logged, uploaded, or returned as `Err(String)`.
pub fn redact_secrets(text: &str, secrets: &[&str]) -> String {
    redact_secrets_with_placeholder(text, secrets, REDACTED)
}

/// [`redact_secrets`] with a caller-chosen placeholder (the git
/// mirror keeps its historic `***` marker).
pub fn redact_secrets_with_placeholder(text: &str, secrets: &[&str], placeholder: &str) -> String {
    let mut out = text.to_string();
    for variant in all_variants(secrets) {
        out = out.replace(&variant, placeholder);
    }
    out
}

/// Replace URL userinfo (`scheme://user:pass@host`) with
/// `scheme://[redacted]@host`. Pure scan, no regex; schemeless text
/// (bare `user@host`, emails) is left untouched.
pub fn scrub_url_userinfo(text: &str) -> String {
    let bytes = text.as_bytes();
    let mut out = String::with_capacity(text.len());
    let mut i = 0;
    while i < bytes.len() {
        if let Some(user_start) = match_scheme(text, i) {
            let mut j = user_start;
            let mut at = None;
            while j < bytes.len() {
                let byte = bytes[j];
                if byte == b'@' {
                    at = Some(j);
                    break;
                }
                if byte == b'/' || byte == b'?' || byte == b'#' || byte.is_ascii_whitespace() {
                    break;
                }
                j += 1;
            }
            // Non-empty userinfo before the `@`: scrub it wholesale
            // (it may carry raw UTF-8 credentials, not just ASCII).
            if let Some(at) = at.filter(|at| *at > user_start) {
                out.push_str(&text[i..user_start]);
                out.push_str(REDACTED);
                out.push('@');
                i = at + 1;
                continue;
            }
        }
        let ch = text[i..].chars().next().unwrap_or('\u{FFFD}');
        out.push(ch);
        i += ch.len_utf8();
    }
    out
}

/// Byte offset just past `://` when a `scheme://` starts at `i`.
fn match_scheme(text: &str, i: usize) -> Option<usize> {
    let bytes = text.as_bytes();
    if i >= bytes.len() || !bytes[i].is_ascii_alphabetic() {
        return None;
    }
    let mut j = i;
    while j < bytes.len()
        && (bytes[j].is_ascii_alphanumeric() || matches!(bytes[j], b'+' | b'-' | b'.'))
    {
        j += 1;
    }
    if text[j..].starts_with("://") {
        Some(j + 3)
    } else {
        None
    }
}

/// Fold `\r` and `\n` to spaces so one error stays one log line.
fn strip_line_breaks(text: &str) -> String {
    text.chars()
        .map(|ch| if ch == '\r' || ch == '\n' { ' ' } else { ch })
        .collect()
}

/// HTTP failure text with secrets removed from both the `{what}`
/// label and the status body: known-secret redaction first, then
/// generic URL-userinfo scrubbing for unknown credentials, then
/// control-character folding so the error stays single-line.
pub fn http_error(what: &str, status: u16, body: &str, secrets: &[&str]) -> String {
    let what = strip_line_breaks(&scrub_url_userinfo(&redact_secrets(what, secrets)));
    let body = strip_line_breaks(&scrub_url_userinfo(&redact_secrets(body, secrets)));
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

/// Longest-first byte replacement over pre-sorted patterns.
fn replace_bytes(haystack: &[u8], patterns: &[Vec<u8>], placeholder: &[u8]) -> Vec<u8> {
    if patterns.is_empty() {
        return haystack.to_vec();
    }
    let mut out = Vec::with_capacity(haystack.len());
    let mut i = 0;
    while i < haystack.len() {
        let mut matched: Option<usize> = None;
        for pattern in patterns {
            if haystack[i..].starts_with(pattern) {
                matched = Some(pattern.len());
                break;
            }
        }
        if let Some(len) = matched {
            out.extend_from_slice(placeholder);
            i += len;
        } else {
            out.push(haystack[i]);
            i += 1;
        }
    }
    out
}

/// Overwrite a buffer so secret bytes do not linger in memory.
/// Volatile so the wipe survives dead-store elimination.
fn wipe(bytes: &mut [u8]) {
    for slot in bytes {
        // SAFETY: `slot` is a valid, uniquely borrowed byte; the
        // volatile write only affects that byte.
        unsafe {
            std::ptr::write_volatile(slot, 0);
        }
    }
}

/// Chunk-wise secret scrubber: holds the last `max_secret_len - 1`
/// bytes across [`push`](Self::push) calls so a secret split over a
/// read boundary is still redacted — never emitted half-scrubbed.
/// Byte-oriented (never assumes UTF-8); secret pattern buffers are
/// wiped on drop.
pub struct StreamingRedactor {
    patterns: Vec<Vec<u8>>,
    placeholder: Vec<u8>,
    max_len: usize,
    tail: Vec<u8>,
}

impl StreamingRedactor {
    /// Build from secrets (same normalization plus encoded variants
    /// as [`redact_secrets`]); empty secrets mean passthrough.
    pub fn new(secrets: &[&str]) -> Self {
        Self::with_placeholder(secrets, REDACTED)
    }

    pub fn with_placeholder(secrets: &[&str], placeholder: &str) -> Self {
        let patterns: Vec<Vec<u8>> = all_variants(secrets)
            .into_iter()
            .map(String::into_bytes)
            .collect();
        let max_len = patterns.iter().map(Vec::len).max().unwrap_or(0);
        Self {
            patterns,
            placeholder: placeholder.as_bytes().to_vec(),
            max_len,
            tail: Vec::new(),
        }
    }

    /// Scrub one chunk, returning flushed bytes. Only bytes that are
    /// fully decided (no future input can change their scrubbing)
    /// leave the buffer; up to `max_secret_len - 1` trailing bytes
    /// are held back. Call [`finish`](Self::finish) at end of stream.
    pub fn push(&mut self, chunk: &[u8]) -> Vec<u8> {
        self.tail.extend_from_slice(chunk);
        let hold = self.max_len.saturating_sub(1).min(self.tail.len());
        let split = self.tail.len() - hold;
        let mut out = Vec::new();
        let mut i = 0;
        while i < self.tail.len() {
            let mut matched: Option<usize> = None;
            for pattern in &self.patterns {
                if self.tail[i..].starts_with(pattern) {
                    matched = Some(pattern.len());
                    break;
                }
            }
            match matched {
                Some(len) if i + len <= split => {
                    out.extend_from_slice(&self.placeholder);
                    i += len;
                }
                // Straddles the hold line: wait for more input.
                Some(_) => break,
                None if i < split => {
                    out.push(self.tail[i]);
                    i += 1;
                }
                // Inside the hold window: wait for more input.
                None => break,
            }
        }
        self.tail.drain(..i);
        out
    }

    /// Scrub the held tail plus any remainder; the redactor is empty
    /// afterwards.
    pub fn finish(&mut self) -> Vec<u8> {
        let rest = std::mem::take(&mut self.tail);
        replace_bytes(&rest, &self.patterns, &self.placeholder)
    }
}

impl Drop for StreamingRedactor {
    fn drop(&mut self) {
        for pattern in &mut self.patterns {
            wipe(pattern);
        }
        wipe(&mut self.tail);
    }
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

    #[test]
    fn overlapping_secrets_scrub_longest_first() {
        let out = redact_secrets(
            "leak user:token-here end",
            &["token-here", "user:token-here"],
        );
        assert_eq!(out, "leak [redacted] end");
        // Order-independent: short secret listed first still loses.
        let out = redact_secrets(
            "leak user:token-here end",
            &["user:token-here", "token-here"],
        );
        assert_eq!(out, "leak [redacted] end");
        // Short needles (< 4) are skipped, never mangling prose.
        assert_eq!(redact_secrets("abc", &["abc"]), "abc");
        assert_eq!(redact_secrets("plain", &["  ", ""]), "plain");
    }

    #[test]
    fn encoded_variants_cannot_smuggle_secrets() {
        // RFC 3986 percent-encoded (either hex case).
        assert_eq!(redact_secrets("q=a%2B%2F%3D", &["a+/="]), "q=[redacted]");
        assert_eq!(redact_secrets("q=a%2b%2f%3d", &["a+/="]), "q=[redacted]");
        // Base64 Basic blob.
        let blob = base64_encode(b"hunter42");
        let out = redact_secrets(&format!("Basic {blob}"), &["hunter42"]);
        assert!(!out.contains(&blob), "{out}");
        assert!(!out.contains("hunter42"), "{out}");
        // JSON-escaped.
        let out = redact_secrets(r#"{"k":"a\"b1"}"#, &["a\"b1"]);
        assert!(!out.contains("a\\\"b1"), "{out}");
        assert!(out.contains("[redacted]"), "{out}");
        // Custom placeholder path (git mirror marker).
        assert_eq!(
            redact_secrets_with_placeholder("tok hunter42!", &["hunter42"], "***"),
            "tok ***!"
        );
    }

    #[test]
    fn lowercase_percent_and_solidus_echoes_are_stripped() {
        // Lowercase query-encoding of every escapable byte.
        assert_eq!(
            redact_secrets("next=a%2b%2f%3d&x=1", &["a+/="]),
            "next=[redacted]&x=1"
        );
        // Uppercase twin still stripped.
        assert_eq!(
            redact_secrets("next=a%2B%2F%3D&x=1", &["a+/="]),
            "next=[redacted]&x=1"
        );
        // JSON solidus-escaped echo (`\/` is valid JSON).
        let out = redact_secrets(r#"{"k":"a\/b1"}"#, &["a/b1"]);
        assert!(!out.contains("a\\/b1"), "{out}");
        assert!(out.contains("[redacted]"), "{out}");
        // Streaming twin agrees, even split mid-escape.
        let mut redactor = StreamingRedactor::new(&["a/b1"]);
        let mut out = redactor.push(br#"{"k":"a\/"#);
        out.extend_from_slice(&redactor.push(br#"b1"}"#));
        out.extend_from_slice(&redactor.finish());
        let text = String::from_utf8(out).unwrap();
        assert!(!text.contains("a\\/b1"), "{text}");
        assert!(text.contains("[redacted]"), "{text}");
    }

    #[test]
    fn userinfo_is_scrubbed_but_emails_survive() {
        assert_eq!(
            scrub_url_userinfo("clone https://user:s3cret@host/x.git done"),
            "clone https://[redacted]@host/x.git done"
        );
        assert_eq!(
            scrub_url_userinfo("https://token-only@host/"),
            "https://[redacted]@host/"
        );
        // No userinfo, no @ before the path: untouched.
        assert_eq!(
            scrub_url_userinfo("get https://host/a@b done"),
            "get https://host/a@b done"
        );
        assert_eq!(
            scrub_url_userinfo("mail me@example.com"),
            "mail me@example.com"
        );
        assert_eq!(scrub_url_userinfo("https://host/"), "https://host/");
    }

    #[test]
    fn http_error_scrubs_what_and_folds_line_breaks() {
        let err = http_error(
            "push https://u:pw@h/r",
            500,
            "bad\nline\r\nhttps://a:b@c/d hunter42",
            &["hunter42"],
        );
        assert!(!err.contains("pw@h"), "{err}");
        assert!(!err.contains("a:b@c"), "{err}");
        assert!(!err.contains("hunter42"), "{err}");
        assert!(!err.contains('\n'), "{err}");
        assert!(!err.contains('\r'), "{err}");
        assert_eq!(err.lines().count(), 1);
    }

    #[test]
    fn streaming_redactor_catches_boundary_split_secrets() {
        let mut redactor = StreamingRedactor::new(&["super-secret"]);
        let mut out = redactor.push(b"prefix super-");
        // The partial secret stays held back, never flushed raw.
        assert!(
            !out.windows(b"super-".len()).any(|w| w == b"super-"),
            "{}",
            String::from_utf8_lossy(&out)
        );
        out.extend_from_slice(&redactor.push(b"secret suffix"));
        out.extend_from_slice(&redactor.finish());
        let text = String::from_utf8(out).unwrap();
        assert_eq!(text, "prefix [redacted] suffix");
    }

    #[test]
    fn streaming_redactor_matches_one_shot_on_every_split() {
        let secrets = &["alpha-token", "beta"];
        let input = b"a alpha-token b beta c alpha-token".to_vec();
        let expected = redact_secrets(&String::from_utf8_lossy(&input), secrets);
        // Every 1-byte / 2-byte chunking agrees with one-shot output.
        for width in [1usize, 2, 3, 5, 7] {
            let mut redactor = StreamingRedactor::new(secrets);
            let mut out = Vec::new();
            for chunk in input.chunks(width) {
                out.extend_from_slice(&redactor.push(chunk));
            }
            out.extend_from_slice(&redactor.finish());
            assert_eq!(String::from_utf8(out).unwrap(), expected, "width {width}");
        }
    }

    #[test]
    fn streaming_redactor_handles_empty_and_invalid_utf8() {
        let mut passthrough = StreamingRedactor::new(&[]);
        assert_eq!(passthrough.push(b"raw \xff bytes"), b"raw \xff bytes");
        assert_eq!(passthrough.finish(), b"");
        let mut redactor = StreamingRedactor::new(&["tok"]);
        assert_eq!(redactor.push(b""), b"");
        // Invalid bytes flow through; secrets still scrubbed.
        let mut out = redactor.push(b"\xffsecret-tok");
        out.extend_from_slice(&redactor.push(b"en\xfe"));
        out.extend_from_slice(&redactor.finish());
        // "tok" is too short to scrub; "token" never appears whole... but
        // "secret-token" contains no listed secret either: passthrough.
        assert_eq!(out, b"\xffsecret-token\xfe");
    }
}
