//! W3C `traceparent` identifiers. No external tracing crate.

/// 16-byte trace id. A wrong length is rejected.
pub fn trace_id(bytes: &[u8]) -> Result<[u8; 16], String> {
    bytes
        .try_into()
        .map_err(|_| format!("trace id must be 16 bytes, got {}", bytes.len()))
}

/// 8-byte span id. A wrong length is rejected.
pub fn span_id(bytes: &[u8]) -> Result<[u8; 8], String> {
    bytes
        .try_into()
        .map_err(|_| format!("span id must be 8 bytes, got {}", bytes.len()))
}

/// `00-{trace}-{span}-01` using lowercase hex.
pub fn traceparent(trace: &[u8; 16], span: &[u8; 8]) -> String {
    format!("00-{}-{}-01", hex_encode(trace), hex_encode(span))
}

pub fn hex_encode(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        out.push(HEX[(byte >> 4) as usize] as char);
        out.push(HEX[(byte & 0x0f) as usize] as char);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ids_reject_the_wrong_length_and_format_traceparent() {
        assert!(trace_id(&[0u8; 15]).is_err());
        assert!(span_id(&[1u8; 7]).is_err());
        let trace = trace_id(&[0xab; 16]).unwrap();
        let span = span_id(&[0xcd; 8]).unwrap();
        assert_eq!(
            traceparent(&trace, &span),
            format!("00-{}-{}-01", "ab".repeat(16), "cd".repeat(8))
        );
    }
}
