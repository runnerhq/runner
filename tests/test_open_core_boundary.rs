//! Open-core boundary: core crates do not depend on enterprise, and
//! production sources do not embed a private signing key.

use std::fs;
use std::path::Path;

#[test]
fn core_crates_do_not_depend_on_runner_enterprise() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR"));
    for name in [
        "runner-core",
        "runner-sandbox",
        "runner-telemetry",
        "runner-providers",
        "runner-guest-agent",
    ] {
        let path = root.join("crates").join(name).join("Cargo.toml");
        let text =
            fs::read_to_string(&path).unwrap_or_else(|err| panic!("{}: {err}", path.display()));
        assert!(
            !text.contains("runner-enterprise"),
            "{name} must not depend on runner-enterprise"
        );
    }
}

#[test]
fn production_sources_embed_no_private_key() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("crates");
    let mut offenders = Vec::new();
    walk(&root, &mut offenders);
    assert!(
        offenders.is_empty(),
        "PRIVATE KEY outside a test module: {}",
        offenders.join(", ")
    );
}

fn walk(dir: &Path, offenders: &mut Vec<String>) {
    let entries = match fs::read_dir(dir) {
        Ok(entries) => entries,
        Err(_) => return,
    };
    for entry in entries.flatten() {
        let path = entry.path();
        if path.is_dir() {
            if path.file_name().and_then(|name| name.to_str()) == Some("target") {
                continue;
            }
            walk(&path, offenders);
            continue;
        }
        if path.extension().and_then(|ext| ext.to_str()) != Some("rs") {
            continue;
        }
        let text = match fs::read_to_string(&path) {
            Ok(text) => text,
            Err(_) => continue,
        };
        if production_text(&text).contains("PRIVATE KEY") {
            offenders.push(path.display().to_string());
        }
    }
}

/// Persistent lexer state across lines: block comments, strings, and
/// raw strings all span lines in Rust, so single-line scanning would
/// miscount braces (and misread attributes) after an opener.
#[derive(Default)]
struct LexState {
    /// Nested `/* … */` depth (line comments never nest or span).
    block: u32,
    /// Inside a `"…"` string (backslash escapes honored).
    string: bool,
    /// Inside a `r#"…"#` raw string with this many hashes.
    raw_hashes: Option<usize>,
    /// Inside a `'x'` char literal.
    chars: bool,
    /// Previous char was a backslash inside a string/char literal.
    escaped: bool,
}

/// Lex one line: return its code text (comments, strings, and char
/// literals blanked, so `#[cfg(test)]` / `mod` detection only sees
/// real code) plus its brace delta. `state` carries multi-line
/// constructs across calls.
fn lex_line(line: &str, state: &mut LexState) -> (String, i32) {
    let bytes = line.as_bytes();
    let mut code = String::with_capacity(line.len());
    let mut delta = 0i32;
    let mut i = 0;
    while i < bytes.len() {
        let byte = bytes[i];
        // Inside a raw string: only `"###…` (at least the opening
        // count, exactly that many consumed) can close it.
        if let Some(n) = state.raw_hashes {
            if byte == b'"' && hashes_at(bytes, i + 1) >= n {
                state.raw_hashes = None;
                i += 1 + n;
                continue;
            }
            i += 1;
            continue;
        }
        // Inside a regular string: backslash escapes, `"` closes.
        if state.string {
            if state.escaped {
                state.escaped = false;
            } else if byte == b'\\' {
                state.escaped = true;
            } else if byte == b'"' {
                state.string = false;
            }
            i += 1;
            continue;
        }
        // Inside a char literal: same escape rules, `'` closes.
        if state.chars {
            if state.escaped {
                state.escaped = false;
            } else if byte == b'\\' {
                state.escaped = true;
            } else if byte == b'\'' {
                state.chars = false;
            }
            i += 1;
            continue;
        }
        // Inside a block comment: nesting counts, `*/` unwinds.
        if state.block > 0 {
            if byte == b'/' && bytes.get(i + 1) == Some(&b'*') {
                state.block += 1;
                i += 2;
                continue;
            }
            if byte == b'*' && bytes.get(i + 1) == Some(&b'/') {
                state.block -= 1;
                i += 2;
                continue;
            }
            i += 1;
            continue;
        }
        // Code: comments, strings, chars, braces.
        if byte == b'/' && bytes.get(i + 1) == Some(&b'/') {
            break;
        }
        if byte == b'/' && bytes.get(i + 1) == Some(&b'*') {
            state.block = 1;
            i += 2;
            continue;
        }
        if let Some(n) = raw_open_at(bytes, i) {
            state.raw_hashes = Some(n);
            i += 1 + n + 1;
            continue;
        }
        if byte == b'"' {
            state.string = true;
            i += 1;
            continue;
        }
        if byte == b'\'' && char_open_at(line, i) {
            state.chars = true;
            i += 1;
            continue;
        }
        if byte == b'{' {
            delta += 1;
        } else if byte == b'}' {
            delta -= 1;
        }
        // Code bytes are ASCII here; anything else is a UTF-8 scalar
        // (identifiers, literals) copied whole, never split.
        if byte < 0x80 {
            code.push(byte as char);
            i += 1;
        } else {
            let ch = line[i..].chars().next().unwrap_or('\u{FFFD}');
            code.push(ch);
            i += ch.len_utf8();
        }
    }
    (code, delta)
}

/// Count of `#` bytes starting at `i`.
fn hashes_at(bytes: &[u8], i: usize) -> usize {
    let mut n = 0;
    while bytes.get(i + n) == Some(&b'#') {
        n += 1;
    }
    n
}

/// Hash count when a raw string opens at `i` (`r"`, `r#"`, …,
/// plus byte forms `br"`, `br#"`): an `r` immediately followed by
/// hashes then `"`. Byte `r` inside a longer identifier cannot start
/// a raw string.
fn raw_open_at(bytes: &[u8], i: usize) -> Option<usize> {
    if bytes[i] != b'r' {
        return None;
    }
    if i > 0 && (bytes[i - 1].is_ascii_alphanumeric() || bytes[i - 1] == b'_') {
        // `br"` / `br#"` byte raw strings still open here.
        if bytes[i - 1] != b'b'
            || (i > 1 && (bytes[i - 2].is_ascii_alphanumeric() || bytes[i - 2] == b'_'))
        {
            return None;
        }
    }
    let n = hashes_at(bytes, i + 1);
    if bytes.get(i + 1 + n) == Some(&b'"') {
        Some(n)
    } else {
        None
    }
}

/// True when `'` at `i` opens a char literal rather than a lifetime:
/// the lookahead must match `'c'`, a single-char escape, `'\xNN'`,
/// or `'\u{…}'` exactly (lifetimes like `'a` or `&'static` never
/// have a closing quote that soon).
fn char_open_at(line: &str, i: usize) -> bool {
    let rest = &line[i + 1..];
    match rest.chars().next() {
        Some('\\') => {
            let after = &rest[1..];
            if let Some(hex) = after.strip_prefix("u{") {
                hex.split_once('}')
                    .is_some_and(|(_, tail)| tail.starts_with('\''))
            } else if let Some(hex) = after.strip_prefix('x') {
                let digits = hex.as_bytes();
                digits.len() >= 3
                    && digits[0].is_ascii_hexdigit()
                    && digits[1].is_ascii_hexdigit()
                    && digits[2] == b'\''
            } else {
                match after.chars().next() {
                    Some(ch) if ch != '\n' => after[ch.len_utf8()..].starts_with('\''),
                    _ => false,
                }
            }
        }
        Some(ch) => rest[ch.len_utf8()..].starts_with('\''),
        None => false,
    }
}

/// Drop `#[cfg(test)] mod … { … }` regions, including nested braces.
/// Attribute and `mod` detection runs on lexed code text, so markers
/// inside comments or strings never trigger, and braces inside
/// comments, strings, chars, or raw strings never move the depth.
fn production_text(source: &str) -> String {
    let mut out = String::new();
    let mut state = LexState::default();
    let mut skip_until: Option<i32> = None;
    let mut depth: i32 = 0;
    let mut pending_test = false;
    for line in source.lines() {
        let (code, delta) = lex_line(line, &mut state);
        let trimmed = code.trim();
        if skip_until.is_none() && !pending_test && trimmed.starts_with("#[cfg(test)]") {
            pending_test = true;
            depth += delta;
            continue;
        }
        if pending_test && skip_until.is_none() {
            if trimmed.is_empty() || trimmed.starts_with("#[") {
                depth += delta;
                continue;
            }
            if is_mod_decl(trimmed) {
                pending_test = false;
                skip_until = Some(depth);
            } else {
                pending_test = false;
                out.push_str(line);
                out.push('\n');
                depth += delta;
                continue;
            }
        }
        if let Some(start) = skip_until {
            depth += delta;
            if depth <= start {
                skip_until = None;
            }
            continue;
        }
        depth += delta;
        out.push_str(line);
        out.push('\n');
    }
    out
}

/// `mod name` with an optional `pub…` prefix and optional
/// `unsafe` (attribute lines were filtered by the caller).
fn is_mod_decl(trimmed: &str) -> bool {
    let rest = trimmed
        .strip_prefix("pub")
        .map(|rest| {
            let rest = rest.trim_start();
            if let Some(inner) = rest.strip_prefix('(') {
                inner
                    .split_once(')')
                    .map(|(_, after)| after)
                    .unwrap_or(rest)
            } else {
                rest
            }
        })
        .unwrap_or(trimmed);
    let rest = rest.trim_start().strip_prefix("mod ").unwrap_or("");
    !rest.is_empty()
        && rest
            .chars()
            .next()
            .is_some_and(|ch| ch == '_' || ch.is_alphabetic())
}

/// Brace delta of one line, lexed standalone (block comments,
/// strings, chars, and raw strings that both open and close on the
/// line are honored; use [`production_text`] for multi-line state).
fn brace_delta(line: &str) -> i32 {
    lex_line(line, &mut LexState::default()).1
}

#[cfg(test)]
mod lexer_tests {
    use super::*;

    #[test]
    fn braces_hide_in_comments_strings_chars_and_raw_strings() {
        // Line comment braces never count.
        assert_eq!(brace_delta("fn f() { // } {"), 1);
        // Block comments (nested) hide braces, even unterminated.
        assert_eq!(brace_delta("/* { /* } */ */ fn g() {"), 1);
        assert_eq!(brace_delta("/* {"), 0);
        // String braces never count, including escaped quotes.
        assert_eq!(brace_delta(r#"let s = "{ \"}"; fn h() {"#), 1);
        // Char literals never count; lifetimes are not literals.
        assert_eq!(brace_delta("let (a, b) = ('{', '}'); fn k() {"), 1);
        assert_eq!(brace_delta("fn l<'a>(x: &'a str) -> &'a str {"), 1);
        assert_eq!(brace_delta("let e = 'é'; let x = '\\''; fn o() {"), 1);
        assert_eq!(
            brace_delta(r"let u = '\u{7B}'; let h = '\x7B'; fn p() {"),
            1
        );
        // Raw strings (plain, hashed, byte) hide braces and hashes.
        assert_eq!(brace_delta(r#"let s = r"{"; fn m() {"#), 1);
        assert_eq!(brace_delta(r##"let s = r#"{ "} "#; fn n() {"##), 1);
        assert_eq!(brace_delta(r#"let s = br"{"; fn q() {"#), 1);
        // A `#[cfg(test)]` marker inside a string is not an attribute.
        let (code, _) = lex_line(r##"let s = "#[cfg(test)]";"##, &mut LexState::default());
        assert!(!code.contains("cfg(test)"), "{code:?}");
    }

    #[test]
    fn multiline_constructs_carry_state() {
        // A block comment opened on one line still hides braces later.
        let mut state = LexState::default();
        assert_eq!(lex_line("/* open {", &mut state).1, 0);
        assert_eq!(lex_line("still } comment {", &mut state).1, 0);
        assert_eq!(lex_line("close */ fn f() {", &mut state).1, 1);
        // A multi-line string hides braces until its closer.
        let mut state = LexState::default();
        assert_eq!(lex_line(r#"let s = "a{"#, &mut state).1, 0);
        assert_eq!(lex_line(r#"b}c""#, &mut state).1, 0);
        assert_eq!(lex_line("fn g() {", &mut state).1, 1);
        // A multi-line raw string hides braces until `"#`.
        let mut state = LexState::default();
        assert_eq!(lex_line(r##"let s = r#"a{"##, &mut state).1, 0);
        assert_eq!(lex_line(r##"b}"#"##, &mut state).1, 0);
        assert_eq!(lex_line("fn h() {", &mut state).1, 1);
    }

    #[test]
    fn test_modules_drop_including_pub_and_braced_strings() {
        let source = r#"
pub fn keep() -> &'static str { "PRIVATE KEY in prod string?" }
#[cfg(test)]
mod tests {
    const K: &str = "PRIVATE KEY";
    fn braces() { let _ = "{ }"; }
}
#[cfg(test)]
pub mod extra {
    const J: &str = "PRIVATE KEY";
}
// #[cfg(test)]
// mod commented { "PRIVATE KEY" }
fn tail() { }
"#;
        let prod = production_text(source);
        assert!(prod.contains("fn keep"), "{prod:?}");
        assert!(prod.contains("fn tail"), "{prod:?}");
        // Both test modules (plain and `pub`) are gone with their keys.
        assert!(!prod.contains("const K"), "{prod:?}");
        assert!(!prod.contains("const J"), "{prod:?}");
        // Commented-out markers never trigger a skip.
        assert!(prod.contains("mod commented"), "{prod:?}");
    }

    #[test]
    fn non_module_test_items_stay() {
        let source = "#[cfg(test)]\nfn helper() { let _ = 1; }\n";
        assert!(production_text(source).contains("fn helper"));
    }
}
