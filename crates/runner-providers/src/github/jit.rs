//! Just-in-time runner configuration (`generate-jitconfig`).
//!
//! Generating a JIT config requires `administration:write`. The returned
//! `encoded_jit_config` is single-use and pre-scoped: no reusable
//! registration token ever touches the worker host.

use serde::{Deserialize, Serialize};

/// Required token scope for JIT issuance.
pub const REQUIRED_SCOPE: &str = "administration:write";
/// Cap on `generate-jitconfig` response bodies: a runner identity
/// plus one blob, never megabytes.
pub const MAX_JIT_RESPONSE_BYTES: usize = 1024 * 1024;
/// Cap on the base64 `encoded_jit_config` blob: length-checked
/// before decoding so a hostile string never allocates.
pub const MAX_JIT_CONFIG_BYTES: usize = 1024 * 1024;

/// One path segment of a JIT URL (`org`, `owner`, `repo`):
/// non-empty, no traversal, no separators, no query/fragment or
/// encoding smuggling, no whitespace or control bytes. Static
/// errors: the value is attacker-influenced and never echoed.
fn validate_jit_segment(label: &str, value: &str) -> Result<(), String> {
    if value.trim().is_empty() {
        return Err(format!("invalid jit {label}: must not be empty"));
    }
    if value == "." || value == ".." {
        return Err(format!("invalid jit {label}: must not be a path traversal"));
    }
    if value.bytes().any(|b| {
        b == b'/'
            || b == b'\\'
            || b == b'?'
            || b == b'#'
            || b == b'%'
            || b.is_ascii_whitespace()
            || b.is_ascii_control()
    }) {
        return Err(format!("invalid jit {label}: illegal characters"));
    }
    Ok(())
}

/// Fail closed on redirect statuses: a `generate-jitconfig` 3xx
/// must surface as an error, never carry the bearer to the
/// redirect target.
fn refuse_jit_redirect(status: reqwest::StatusCode) -> Result<(), String> {
    if status.is_redirection() {
        return Err(format!(
            "generate-jitconfig refused redirect (HTTP {status})"
        ));
    }
    Ok(())
}

/// Bounded JIT response read: refuses an over-cap declared
/// `Content-Length` upfront, then accumulates chunks and fails
/// closed past `cap` for lengthless bodies.
async fn read_bounded_jit_json(
    mut response: reqwest::Response,
    cap: usize,
) -> Result<JitResponse, String> {
    if let Some(declared) = response.content_length() {
        let declared = usize::try_from(declared).unwrap_or(usize::MAX);
        if declared > cap {
            return Err(format!(
                "generate-jitconfig body too large: {declared} bytes (cap {cap})"
            ));
        }
    }
    let mut body = Vec::new();
    loop {
        let chunk = response
            .chunk()
            .await
            .map_err(|e| format!("generate-jitconfig body: {e}"))?;
        let Some(chunk) = chunk else {
            break;
        };
        if body.len() + chunk.len() > cap {
            return Err(format!(
                "generate-jitconfig body too large (cap {cap} bytes)"
            ));
        }
        body.extend_from_slice(&chunk);
    }
    serde_json::from_slice(&body).map_err(|e| format!("generate-jitconfig body: {e}"))
}

/// `POST /orgs/{org}/actions/runners/generate-jitconfig` path.
pub fn org_jit_path(org: &str) -> String {
    format!("/orgs/{org}/actions/runners/generate-jitconfig")
}

/// `POST /repos/{owner}/{repo}/actions/runners/generate-jitconfig` path.
pub fn repo_jit_path(owner: &str, repo: &str) -> String {
    format!("/repos/{owner}/{repo}/actions/runners/generate-jitconfig")
}

/// JIT config request body.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct JitRequest {
    pub name: String,
    pub runner_group_id: u64,
    pub labels: Vec<String>,
    #[serde(default = "default_work_folder")]
    pub work_folder: String,
}

fn default_work_folder() -> String {
    "_work".to_string()
}

/// JIT config response (`encoded_jit_config` passed to `run.sh`).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct JitResponse {
    pub runner: JitRunner,
    pub encoded_jit_config: String,
}

/// Runner identity embedded in the JIT response.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct JitRunner {
    pub id: u64,
    pub name: String,
}

/// Generate a JIT config for an org runner.
pub async fn generate_org_jit(
    client: &super::client::GithubClient,
    org: &str,
    req: &JitRequest,
) -> Result<JitResponse, String> {
    validate_jit_segment("org", org)?;
    post_jit(&client.org_jit_url(org), client, req, org).await
}

/// Generate a JIT config for a single-repo runner.
pub async fn generate_repo_jit(
    client: &super::client::GithubClient,
    owner: &str,
    repo: &str,
    req: &JitRequest,
) -> Result<JitResponse, String> {
    validate_jit_segment("owner", owner)?;
    validate_jit_segment("repo", repo)?;
    post_jit(&client.repo_jit_url(owner, repo), client, req, owner).await
}

async fn post_jit(
    url: &str,
    client: &super::client::GithubClient,
    req: &JitRequest,
    scope: &str,
) -> Result<JitResponse, String> {
    let _permit = client
        .pacer()
        .acquire(scope, crate::providers::pacing::ForgeLane::Claim)
        .await;
    let res = client
        .authed(client.http().post(url))
        .json(req)
        .send()
        .await
        .map_err(|e| format!("generate-jitconfig failed: {e}"))?;
    let status = res.status();
    crate::providers::pacing::record_if_limited(client.pacer(), scope, status, res.headers());
    refuse_jit_redirect(status)?;
    if status == reqwest::StatusCode::FORBIDDEN || status == reqwest::StatusCode::NOT_FOUND {
        return Err(format!(
            "generate-jitconfig rejected (HTTP {status}): token needs {REQUIRED_SCOPE}"
        ));
    }
    if !status.is_success() {
        return Err(format!("generate-jitconfig: HTTP {status}"));
    }
    read_bounded_jit_json(res, MAX_JIT_RESPONSE_BYTES).await
}

/// Base64-decode the single-use `encoded_jit_config` blob, verifying it is
/// well-formed before handing it to the worker.
pub fn decode_jit_config(encoded: &str) -> Result<Vec<u8>, String> {
    use base64::Engine;
    if encoded.trim().is_empty() {
        return Err("empty encoded_jit_config".to_string());
    }
    // Length-checked before decoding: the blob is never echoed and
    // never allocates past the cap.
    if encoded.trim().len() > MAX_JIT_CONFIG_BYTES {
        return Err(format!(
            "encoded_jit_config exceeds {MAX_JIT_CONFIG_BYTES} bytes"
        ));
    }
    base64::engine::general_purpose::STANDARD
        .decode(encoded.trim())
        .map_err(|e| format!("malformed encoded_jit_config: {e}"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn paths_match_github_api() {
        assert_eq!(
            org_jit_path("acme"),
            "/orgs/acme/actions/runners/generate-jitconfig"
        );
        assert_eq!(
            repo_jit_path("acme", "web"),
            "/repos/acme/web/actions/runners/generate-jitconfig"
        );
    }

    #[test]
    fn request_serializes_required_fields() {
        let req = JitRequest {
            name: "runner-1".to_string(),
            runner_group_id: 2,
            labels: vec!["self-hosted".to_string(), "runner".to_string()],
            work_folder: "_work".to_string(),
        };
        let json = serde_json::to_value(&req).unwrap();
        assert_eq!(json["name"], "runner-1");
        assert_eq!(json["runner_group_id"], 2);
        assert_eq!(json["labels"][1], "runner");
        assert_eq!(json["work_folder"], "_work");
    }

    fn jit_request() -> JitRequest {
        JitRequest {
            name: "runner-1".to_string(),
            runner_group_id: 2,
            labels: vec![],
            work_folder: "_work".to_string(),
        }
    }

    /// Client pointed at a dead port: validation failures prove
    /// refusal-before-dialing, while a dial failure proves a value
    /// passed validation.
    fn dead_client() -> crate::github::client::GithubClient {
        crate::github::client::GithubClient::new("test-token")
            .unwrap()
            .with_base_url("http://127.0.0.1:1")
    }

    #[test]
    fn jit_segments_reject_hostile_values() {
        for hostile in [
            "", "   ", ".", "..", "a/b", "a\\b", "a?x=1", "a#f", "a%2f", "a b", "a\tb", "a\nb",
            "a\x7fb",
        ] {
            for label in ["org", "owner", "repo"] {
                let err = validate_jit_segment(label, hostile).expect_err("must refuse");
                assert!(err.contains("invalid jit"), "{hostile:?}: {err}");
                // Static errors: the hostile value never echoes.
                assert!(
                    hostile.trim().is_empty() || !err.contains(hostile.trim()),
                    "{hostile:?}: {err}"
                );
            }
        }
        for clean in ["acme", "my-org_2", "a.b", "UPPER-09_.x"] {
            assert!(validate_jit_segment("org", clean).is_ok(), "{clean}");
        }
    }

    #[tokio::test]
    async fn generate_jit_rejects_hostile_segments_before_dialing() {
        let client = dead_client();
        let req = jit_request();
        for hostile in ["", "..", "a/b", "a?x=1", "a#f", "a%2f", "a b"] {
            let err = generate_org_jit(&client, hostile, &req)
                .await
                .expect_err("must refuse");
            assert!(err.contains("invalid jit org"), "{hostile:?}: {err}");
            let err = generate_repo_jit(&client, hostile, "repo", &req)
                .await
                .expect_err("must refuse");
            assert!(err.contains("invalid jit owner"), "{hostile:?}: {err}");
            let err = generate_repo_jit(&client, "owner", hostile, &req)
                .await
                .expect_err("must refuse");
            assert!(err.contains("invalid jit repo"), "{hostile:?}: {err}");
        }
        // Clean values pass validation and reach the (dead) network.
        let err = generate_repo_jit(&client, "owner", "repo", &req)
            .await
            .expect_err("dead port must fail");
        assert!(err.contains("generate-jitconfig failed"), "{err}");
    }

    /// Raw-socket mock: drains one request (head + body), then serves
    /// fixed bytes and holds the socket past the client's verdict.
    async fn serve_fixed_response(response: Vec<u8>) -> (String, tokio::task::JoinHandle<()>) {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let base = format!("http://127.0.0.1:{}", listener.local_addr().unwrap().port());
        let serve = tokio::spawn(async move {
            use tokio::io::{AsyncReadExt, AsyncWriteExt};
            let Ok((mut sock, _)) = listener.accept().await else {
                return;
            };
            let mut head = Vec::new();
            let mut byte = [0u8; 1];
            while !head.ends_with(b"\r\n\r\n") && head.len() < 8192 {
                match sock.read(&mut byte).await {
                    Ok(1) => head.push(byte[0]),
                    _ => return,
                }
            }
            let len: usize = String::from_utf8_lossy(&head)
                .lines()
                .filter_map(|line| line.split_once(':'))
                .find(|(key, _)| key.trim().eq_ignore_ascii_case("content-length"))
                .and_then(|(_, value)| value.trim().parse().ok())
                .unwrap_or(0);
            let mut body = vec![0u8; len];
            let _ = sock.read_exact(&mut body).await;
            let _ = sock.write_all(&response).await;
            // Held past the verdict so no early-EOF can mask the
            // refusal under test (aborted below).
            tokio::time::sleep(std::time::Duration::from_secs(5)).await;
        });
        (base, serve)
    }

    #[tokio::test]
    async fn jit_response_bounds_refuse_oversize_upfront_and_streamed() {
        // Shared with every loopback-stub test: stub requests must
        // never overlap the bogus proxy env in sibling tests.
        let _proxy = crate::test_stub::PROXY_ENV_MUTEX.lock().await;
        let client = reqwest::Client::builder()
            .redirect(reqwest::redirect::Policy::none())
            .build()
            .unwrap();
        // Lying length: huge declared, tiny sent.
        let (base, serve) = serve_fixed_response(
            b"HTTP/1.1 200 OK\r\ncontent-length: 999999999\r\nconnection: close\r\n\r\ntiny"
                .to_vec(),
        )
        .await;
        let response = client.get(format!("{base}/jit")).send().await.unwrap();
        assert_eq!(response.content_length(), Some(999_999_999));
        let err = read_bounded_jit_json(response, 64)
            .await
            .expect_err("lying length must refuse");
        assert!(err.contains("too large"), "{err}");
        assert!(err.contains("999999999"), "{err}");
        serve.abort();
        // Lengthless chunked stream past the cap.
        let mut streamed =
            b"HTTP/1.1 200 OK\r\ntransfer-encoding: chunked\r\nconnection: close\r\n\r\n".to_vec();
        for _ in 0..65 {
            streamed.extend_from_slice(b"1\r\nx\r\n");
        }
        streamed.extend_from_slice(b"0\r\n\r\n");
        let (base, serve) = serve_fixed_response(streamed).await;
        let response = client.get(format!("{base}/jit")).send().await.unwrap();
        assert_eq!(response.content_length(), None);
        let err = read_bounded_jit_json(response, 64)
            .await
            .expect_err("stream past cap must refuse");
        assert!(err.contains("too large"), "{err}");
        serve.abort();
    }

    #[tokio::test]
    async fn generate_repo_jit_refuses_oversize_response_end_to_end() {
        // Shared with every loopback-stub test: stub requests must
        // never overlap the bogus proxy env in sibling tests.
        let _proxy = crate::test_stub::PROXY_ENV_MUTEX.lock().await;
        let (base, serve) = serve_fixed_response(
            b"HTTP/1.1 200 OK\r\ncontent-length: 999999999\r\nconnection: close\r\n\r\ntiny"
                .to_vec(),
        )
        .await;
        let client = crate::github::client::GithubClient::new("test-token")
            .unwrap()
            .with_base_url(base);
        let err = generate_repo_jit(&client, "owner", "repo", &jit_request())
            .await
            .expect_err("oversize must refuse");
        assert!(err.contains("too large"), "{err}");
        serve.abort();
    }

    #[tokio::test]
    async fn jit_redirect_guard_refuses_3xx_statuses() {
        // Shared with every loopback-stub test: stub requests must
        // never overlap the bogus proxy env in sibling tests.
        let _proxy = crate::test_stub::PROXY_ENV_MUTEX.lock().await;
        // Status matrix first: only redirections refuse.
        for status in [301, 302, 303, 307, 308] {
            let status = reqwest::StatusCode::from_u16(status).unwrap();
            let err = refuse_jit_redirect(status).expect_err("must refuse");
            assert_eq!(
                err,
                format!("generate-jitconfig refused redirect (HTTP {status})")
            );
        }
        for status in [200, 201, 400, 403, 404, 500] {
            let status = reqwest::StatusCode::from_u16(status).unwrap();
            assert!(refuse_jit_redirect(status).is_ok());
        }
        // Then over the wire: a no-redirect client surfaces 302/307
        // responses for the guard (no assumption about the base
        // `GithubClient` redirect policy).
        let client = reqwest::Client::builder()
            .redirect(reqwest::redirect::Policy::none())
            .build()
            .unwrap();
        for status in ["302 Found", "307 Temporary Redirect"] {
            let (base, serve) = serve_fixed_response(
                format!("HTTP/1.1 {status}\r\nlocation: /trap\r\ncontent-length: 0\r\nconnection: close\r\n\r\n")
                    .into_bytes(),
            )
            .await;
            let response = client.get(format!("{base}/jit")).send().await.unwrap();
            assert!(response.status().is_redirection());
            let err = refuse_jit_redirect(response.status()).expect_err("must refuse");
            assert!(err.contains("refused redirect"), "{err}");
            serve.abort();
        }
    }

    #[test]
    fn decode_jit_config_enforces_cap_and_shape() {
        assert!(decode_jit_config("").is_err());
        assert!(decode_jit_config("   ").is_err());
        assert!(decode_jit_config("!!!not-base64!!!").is_err());
        assert_eq!(decode_jit_config("aGk=").unwrap(), b"hi");
        let over = "a".repeat(MAX_JIT_CONFIG_BYTES + 1);
        let err = decode_jit_config(&over).expect_err("over-cap must refuse");
        assert!(err.contains("exceeds"), "{err}");
        assert!(!err.contains(&over[..64]), "blob echoed");
    }

    #[tokio::test]
    async fn jit_retry_after_floors_the_next_mint() {
        let _proxy = crate::test_stub::PROXY_ENV_MUTEX.lock().await;
        let (base, stub) = crate::test_stub::serve_many(2, |request| {
            static STEP: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
            let _ = request;
            if STEP.fetch_add(1, std::sync::atomic::Ordering::SeqCst) == 0 {
                (429, "Too Many Requests", &[("Retry-After", "1")], "{}")
            } else {
                (
                    201,
                    "Created",
                    &[],
                    r#"{"runner":{"id":1,"name":"runner-1"},"encoded_jit_config":"e30="}"#,
                )
            }
        });
        let client = crate::github::client::GithubClient::new("test-token")
            .unwrap()
            .with_base_url(base);
        let err = generate_repo_jit(&client, "owner", "repo", &jit_request())
            .await
            .unwrap_err();
        assert!(err.contains("429"), "{err}");
        let start = std::time::Instant::now();
        generate_repo_jit(&client, "owner", "repo", &jit_request())
            .await
            .unwrap();
        assert!(
            start.elapsed() >= std::time::Duration::from_millis(900),
            "next mint ignored Retry-After floor: {:?}",
            start.elapsed()
        );
        stub.join();
    }
}
