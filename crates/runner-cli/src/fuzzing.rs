//! Git credential helper invariants. Lookup runs against an
//! in-memory table; nothing reads the auth file.

use std::io::Cursor;

use runner_core::auth::store::{DeviceCredential, SecretString};

use crate::commands::git_credential::{
    git_credential_lookup, host_is_loopback, parse_credential_request, read_credential_block,
    render_credential_answer, CredentialRequest,
};

/// Parse a credential block and look it up. Non-loopback HTTP
/// discloses nothing, a bare host never receives a tenant token,
/// and rendered answers cannot inject `quit=` or raw breaks.
pub fn git_credential(data: &[u8]) {
    let mut cursor = Cursor::new(data);
    let block = read_credential_block(&mut cursor);
    let from_block = parse_credential_request(&block);
    let lossy = String::from_utf8_lossy(data);
    let from_text = parse_credential_request(&lossy);
    let entries = fixtures();
    check_request(&entries, &from_block);
    check_request(&entries, &from_text);
    check_rendered(&lossy);
    check_canned(&entries);
}

fn fixtures() -> Vec<(String, DeviceCredential)> {
    vec![
        entry("github.com", "octo", "https-token"),
        entry("127.0.0.1", "loop", "loop-token"),
        entry("github.com/acme", "tenant", "tenant-token"),
        entry("example.com", "remote", "cleartext-token"),
        entry("127.0.0.1.evil.com", "look", "lookalike-token"),
    ]
}

fn entry(key: &str, user: &str, token: &str) -> (String, DeviceCredential) {
    (
        key.to_string(),
        DeviceCredential {
            forge: "github".to_string(),
            host: key.to_string(),
            username: user.to_string(),
            scopes: Vec::new(),
            access_token: SecretString::new(token),
        },
    )
}

fn check_request(entries: &[(String, DeviceCredential)], request: &CredentialRequest) {
    let found = git_credential_lookup(entries, request);
    let scheme = request
        .protocol
        .as_deref()
        .map(|protocol| protocol.to_ascii_lowercase());
    if scheme.as_deref() == Some("http") {
        let host = request.host.as_deref().unwrap_or("");
        if !host_is_loopback(host) {
            assert!(found.is_none(), "http token disclosed for {host}");
        }
    }
    let remote = request
        .path
        .as_deref()
        .unwrap_or("")
        .trim()
        .trim_matches('/');
    if remote.is_empty() {
        if let Some(credential) = found {
            assert_ne!(
                credential.access_token.expose(),
                "tenant-token",
                "bare host received the tenant token"
            );
        }
    }
    if let Some(credential) = found {
        assert_answer_is_clean(&credential.username, credential.access_token.expose());
    }
}

fn check_rendered(text: &str) {
    assert!(render_credential_answer("a\nb", "p").is_none());
    assert!(render_credential_answer("a", "p\rq").is_none());
    assert!(render_credential_answer("a\0b", "p").is_none());
    if let Some(answer) = render_credential_answer(text, text) {
        assert_rendered(&answer);
    }
}

fn check_canned(entries: &[(String, DeviceCredential)]) {
    let tenant = CredentialRequest {
        protocol: Some("https".to_string()),
        host: Some("github.com".to_string()),
        path: Some("acme/repo".to_string()),
    };
    let found = git_credential_lookup(entries, &tenant);
    assert_eq!(
        found.map(|credential| credential.access_token.expose()),
        Some("tenant-token")
    );
    let bare = CredentialRequest {
        protocol: Some("https".to_string()),
        host: Some("github.com".to_string()),
        path: None,
    };
    let found = git_credential_lookup(entries, &bare);
    assert_eq!(
        found.map(|credential| credential.access_token.expose()),
        Some("https-token")
    );
    let clear = CredentialRequest {
        protocol: Some("http".to_string()),
        host: Some("example.com".to_string()),
        path: None,
    };
    assert!(git_credential_lookup(entries, &clear).is_none());
    let local = CredentialRequest {
        protocol: Some("http".to_string()),
        host: Some("127.0.0.1".to_string()),
        path: None,
    };
    assert_eq!(
        git_credential_lookup(entries, &local).map(|credential| credential.access_token.expose()),
        Some("loop-token")
    );
    assert!(!host_is_loopback("127.0.0.1.evil.com"));
    let lookalike = CredentialRequest {
        protocol: Some("http".to_string()),
        host: Some("127.0.0.1.evil.com".to_string()),
        path: None,
    };
    assert!(
        git_credential_lookup(entries, &lookalike).is_none(),
        "lookalike http host received a token"
    );
}

fn assert_answer_is_clean(username: &str, password: &str) {
    if let Some(answer) = render_credential_answer(username, password) {
        assert_rendered(&answer);
    }
}

fn assert_rendered(answer: &str) {
    assert!(!answer.contains('\r'), "CR in credential answer");
    assert!(!answer.contains('\0'), "NUL in credential answer");
    assert!(
        !answer.split('\n').any(|line| line.starts_with("quit=")),
        "quit= injected into credential answer: {answer:?}"
    );
}
