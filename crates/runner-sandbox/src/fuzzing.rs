//! Panic-free invariant drivers shared by `tests/test_fuzz_corpus.rs`
//! and the isolated `fuzz/` targets. Hostile bytes return `Err`
//! from the production parsers. An assertion fires only when an
//! invariant is broken.

use std::fs;
use std::path::{Component, Path};

use runner_core::cache::server::{
    advance_upload_offset, parse_content_range, parse_range, MAX_CHUNK_BYTES,
};
use runner_core::mesh::proto::{unwrap_ipv4, PeerMessage};
use runner_core::mesh::relay::{
    decode_frames, encode_frames, host_is_ip_literal, parse_relay_url, parse_session_id,
    MAX_RESPONSE_BYTES, MAX_RESPONSE_FRAMES,
};
use runner_core::mesh::stun::{parse_binding_response, STUN_TXID_LEN};
use runner_core::test_support::TempDir;
use runner_guest_agent::decode_line;

use crate::microvm::parse_http_response_head;
use crate::oci::cdi::{parse_cdi_spec_bytes, select_requested};
use crate::oci::registry::{
    parse_bearer_challenge, parse_token_response, select_platform, validate_token_realm, OciIndex,
    OciManifest, OciReference,
};
use crate::oci::unpack::{unpack_layers_with_limits, UnpackLimits};
use crate::secret_proxy::{
    check_connect_sni, fuzz_exercise_dummy_binding, fuzz_parse_request_head, parse_authority,
    parse_tls_client_hello_sni, verify_proxy_auth,
};
use crate::worker::preflight_zip_bytes;
use runner_guest_agent::{ExecRequest, SecretProxySpec};

const UNPACK_LIMITS: UnpackLimits = UnpackLimits {
    max_bytes: 256 * 1024,
    max_entries: 128,
    ratio_floor: 32 * 1024,
    max_ratio: 32,
};

/// Unpack one blob under tight limits and preflight it as a ZIP.
/// A sibling canary outside the rootfs must survive, and every
/// created path stays under the canonical root.
pub fn oci_unpack_and_zip(data: &[u8]) {
    let _ = preflight_zip_bytes(data, &UNPACK_LIMITS);
    if data.is_empty() {
        return;
    }
    let Ok(dir) = TempDir::new("fuzz-oci") else {
        return;
    };
    let rootfs = dir.path().join("rootfs");
    let canary_path = dir.path().join("canary");
    let canary = b"fuzz-canary";
    if fs::write(&canary_path, canary).is_err() {
        return;
    }
    let layer = dir.path().join("layer.bin");
    if fs::write(&layer, data).is_err() {
        return;
    }
    let _ = unpack_layers_with_limits(std::slice::from_ref(&layer), &rootfs, UNPACK_LIMITS);
    match fs::read(&canary_path) {
        Ok(bytes) => assert_eq!(bytes, canary, "unpack touched the sibling canary"),
        Err(err) => panic!("canary disappeared: {err}"),
    }
    if let Ok(canonical_root) = fs::canonicalize(&rootfs) {
        assert_tree_inside(&canonical_root, &canonical_root);
    }
}

fn assert_tree_inside(canonical_root: &Path, dir: &Path) {
    let Ok(entries) = fs::read_dir(dir) else {
        return;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        let Ok(meta) = fs::symlink_metadata(&path) else {
            continue;
        };
        if meta.file_type().is_symlink() {
            assert!(
                lexical_link_stays_inside(canonical_root, &path),
                "symlink escapes {}",
                path.display()
            );
            if let Ok(canon) = fs::canonicalize(&path) {
                assert!(
                    canon.starts_with(canonical_root),
                    "{} resolved outside {}",
                    canon.display(),
                    canonical_root.display()
                );
            }
            continue;
        }
        if let Ok(canon) = fs::canonicalize(&path) {
            assert!(
                canon.starts_with(canonical_root),
                "{} is outside {}",
                canon.display(),
                canonical_root.display()
            );
        }
        if meta.is_dir() {
            assert_tree_inside(canonical_root, &path);
        }
    }
}

fn lexical_link_stays_inside(canonical_root: &Path, link_path: &Path) -> bool {
    let Ok(target) = fs::read_link(link_path) else {
        return true;
    };
    if target.is_absolute() {
        return false;
    }
    let Some(parent) = link_path.parent() else {
        return false;
    };
    let Ok(parent) = parent.canonicalize() else {
        return target
            .components()
            .all(|component| matches!(component, Component::Normal(_) | Component::CurDir));
    };
    let Ok(relative) = parent.strip_prefix(canonical_root) else {
        return false;
    };
    let mut stack: Vec<std::ffi::OsString> = relative
        .components()
        .map(|component| component.as_os_str().to_os_string())
        .collect();
    for component in target.components() {
        match component {
            Component::Normal(part) => stack.push(part.to_os_string()),
            Component::CurDir => {}
            Component::ParentDir => {
                if stack.pop().is_none() {
                    return false;
                }
            }
            Component::RootDir | Component::Prefix(_) => return false,
        }
    }
    true
}

/// Registry, token-realm, HTTP head, and cache-range parsers.
pub fn registry_and_http_framing(data: &[u8]) {
    let text = String::from_utf8_lossy(data);
    let _ = OciReference::parse(&text);
    let _ = parse_bearer_challenge(&text);
    let _ = validate_token_realm(&text, "ghcr.io");
    if let Ok(value) = serde_json::from_slice::<serde_json::Value>(data) {
        let _ = parse_token_response(&value);
        if let Ok(index) = serde_json::from_slice::<OciIndex>(data) {
            let _ = select_platform(&index, "linux", "amd64");
        }
        let _ = serde_json::from_slice::<OciManifest>(data);
    }
    let _ = parse_http_response_head(data);
    if let Ok((start, end)) = parse_content_range(&text) {
        let Some(span) = end
            .checked_sub(start)
            .and_then(|width| width.checked_add(1))
        else {
            panic!("accepted Content-Range span overflowed");
        };
        assert!(
            span <= MAX_CHUNK_BYTES,
            "accepted span {span} exceeds the cap"
        );
        assert!(
            start.checked_add(span).is_some(),
            "accepted range exclusive end overflowed"
        );
        let Some(len) = usize::try_from(span).ok() else {
            panic!("accepted span does not fit usize");
        };
        assert!(advance_upload_offset(start, len).is_some());
    }
    let _ = parse_range(&text);
    let rejected = [
        ("https://169.254.169.254/token", "ghcr.io"),
        ("https://10.1.2.3/token", "ghcr.io"),
        ("https://192.168.1.9/token", "ghcr.io"),
        ("https://172.16.0.4/token", "ghcr.io"),
        ("https://127.0.0.1/token", "ghcr.io"),
        ("https://[fc00::1]/token", "ghcr.io"),
        ("https://user:pass@ghcr.io/token", "ghcr.io"),
        ("http://ghcr.io/token", "ghcr.io"),
    ];
    for (realm, host) in rejected {
        assert!(
            validate_token_realm(realm, host).is_err(),
            "realm {realm} was accepted for {host}"
        );
    }
}

/// Relay, STUN, CDI, and guest-agent framing. Hook and UNC specs
/// fail closed without reading a device node.
pub fn mesh_stun_cdi_wire(data: &[u8]) {
    if let Ok(frames) = decode_frames(data) {
        assert!(frames.len() <= MAX_RESPONSE_FRAMES);
        match encode_frames(&frames) {
            Ok(encoded) => {
                assert!(encoded.len() <= MAX_RESPONSE_BYTES);
                assert_eq!(decode_frames(&encoded).ok().as_ref(), Some(&frames));
            }
            Err(err) => panic!("decoded relay frames did not re-encode: {err}"),
        }
    }
    let text = String::from_utf8_lossy(data);
    let _ = parse_session_id(&text);
    let _ = parse_relay_url(&text);
    let _ = host_is_ip_literal(&text);
    let _ = serde_json::from_slice::<PeerMessage>(data);
    let _ = unwrap_ipv4(data);
    let txid = [0u8; STUN_TXID_LEN];
    let _ = parse_binding_response(data, &txid);
    if let Ok(spec) = parse_cdi_spec_bytes(Path::new("fuzz.json"), data) {
        let _ = select_requested(std::slice::from_ref(&spec), &["all".into()]);
    }
    let _ = decode_line::<serde_json::Value>(&text);
    assert_cdi_fails_closed(
        Path::new("hooks.json"),
        br#"{"cdiVersion":"0.5.0","kind":"nvidia.com/gpu","devices":[{"name":"0","containerEdits":{"hooks":[{"hook":"/bin/true"}]}}]}"#,
        "0",
        "hooks",
    );
    assert_cdi_fails_closed(
        Path::new("unc.json"),
        br#"{"cdiVersion":"0.5.0","kind":"nvidia.com/gpu","devices":[{"name":"1","containerEdits":{"mounts":[{"hostPath":"\\\\server\\share\\data","path":"/data"}]}}]}"#,
        "nvidia.com/gpu=1",
        "UNC",
    );
    assert_cdi_fails_closed(
        Path::new("profile.json"),
        br#"{"cdiVersion":"0.5.0","kind":"nvidia.com/gpu","devices":[{"name":"0","containerEdits":{"mounts":[{"hostPath":"C:\\Users\\Alice\\secrets","path":"/secrets"}]}}]}"#,
        "nvidia.com/gpu=0",
        "profile",
    );
}

/// Secret-proxy framing, TLS SNI, and guest `secret_proxy` decoding.
pub fn secret_proxy_and_tls_sni(data: &[u8]) {
    const MAX_FUZZ_BYTES: usize = 16 * 1024 + 5;
    let data = if data.len() > MAX_FUZZ_BYTES {
        &data[..MAX_FUZZ_BYTES]
    } else {
        data
    };
    match parse_tls_client_hello_sni(data) {
        Ok(Some(sni)) => {
            assert!(!sni.is_empty(), "accepted empty SNI");
            assert!(
                std::str::from_utf8(sni.as_bytes()).is_ok(),
                "accepted non-UTF-8 SNI"
            );
            let _ = check_connect_sni(
                Some(&sni),
                "api.example.com",
                &["api.example.com".to_string()],
            );
        }
        Ok(None) | Err(_) => {
            let _ = check_connect_sni(None, "api.example.com", &["api.example.com".to_string()]);
        }
    }
    fuzz_parse_request_head(data);
    if let Ok(text) = std::str::from_utf8(data) {
        let _ = parse_authority(text, 443);
        let _ = verify_proxy_auth(Some(text), "fuzz-proxy-token");
        fuzz_exercise_dummy_binding(text);
        if let Ok(request) = decode_line::<ExecRequest>(text) {
            if let Some(spec) = request.secret_proxy.as_ref() {
                let _ = spec.validate();
            }
        }
        let token: String = text.chars().take(64).collect();
        let spec = SecretProxySpec {
            vsock_port: data.first().copied().unwrap_or(0) as u32,
            proxy_auth_token: token,
            secret_env_names: text
                .split([',', '\n'])
                .take(8)
                .map(str::to_string)
                .collect(),
        };
        let _ = spec.validate();
    }
}

fn assert_cdi_fails_closed(path: &Path, bytes: &[u8], request: &str, label: &str) {
    let spec = match parse_cdi_spec_bytes(path, bytes) {
        Ok(spec) => spec,
        Err(err) => panic!("{label} spec did not parse: {err}"),
    };
    match select_requested(&[spec], &[request.to_string()]) {
        Ok(_) => panic!("{label} CDI spec was selected"),
        Err(err) => {
            if label == "hooks" {
                assert!(err.contains("hook"), "{err}");
            }
        }
    }
}
