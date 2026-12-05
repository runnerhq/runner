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

/// Drop `#[cfg(test)] mod ... { ... }` regions, including nested braces.
fn production_text(source: &str) -> String {
    let mut out = String::new();
    let mut skip_until: Option<i32> = None;
    let mut depth: i32 = 0;
    let mut pending_test = false;
    for line in source.lines() {
        let trimmed = line.trim();
        if skip_until.is_none() && !pending_test && trimmed.starts_with("#[cfg(test)]") {
            pending_test = true;
            continue;
        }
        if pending_test && skip_until.is_none() {
            if trimmed.is_empty() || trimmed.starts_with("//") || trimmed.starts_with("#[") {
                continue;
            }
            if trimmed.starts_with("mod ") {
                pending_test = false;
                skip_until = Some(depth);
            } else {
                pending_test = false;
                out.push_str(line);
                out.push('\n');
                depth += brace_delta(line);
                continue;
            }
        }
        if let Some(start) = skip_until {
            depth += brace_delta(line);
            if depth <= start {
                skip_until = None;
            }
            continue;
        }
        depth += brace_delta(line);
        out.push_str(line);
        out.push('\n');
    }
    out
}

fn brace_delta(line: &str) -> i32 {
    let mut delta = 0;
    let mut in_str = false;
    let mut escaped = false;
    for ch in line.chars() {
        if in_str {
            if escaped {
                escaped = false;
            } else if ch == '\\' {
                escaped = true;
            } else if ch == '"' {
                in_str = false;
            }
            continue;
        }
        match ch {
            '"' => in_str = true,
            '{' => delta += 1,
            '}' => delta -= 1,
            _ => {}
        }
    }
    delta
}
