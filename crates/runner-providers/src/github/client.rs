//! GitHub API client (PAT with `administration:write` for JIT issuance).

/// GitHub REST API base.
pub const API_BASE: &str = "https://api.github.com";
/// Required on every call: GitHub rejects API requests without a UA (403).
pub const USER_AGENT: &str = concat!("runner/", env!("CARGO_PKG_VERSION"));
/// Connect timeout for API calls: unreachable hosts fail fast
/// instead of hanging the poll loop.
pub(crate) const CONNECT_TIMEOUT_SECS: u64 = 10;
/// Whole-request timeout for API calls.
pub(crate) const REQUEST_TIMEOUT_SECS: u64 = 30;
/// Upper bound for parsed `Retry-After` delays (honest for real
/// 60–300s values, bounded against garbage).
const MAX_RETRY_AFTER_SECS: u64 = 3600;

/// Token scope verdict for JIT issuance.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ScopeVerdict {
    /// Classic PAT advertises a sufficient scope (`admin:org` or `repo`).
    ClassicSufficient,
    /// Fine-grained PAT or GitHub App token: scopes are not advertised in
    /// `x-oauth-scopes`, so sufficiency is proven only by the API call
    /// itself (403/404 on failure).
    UnverifiableOffline,
    /// Classic PAT with an insufficient scope set.
    Insufficient { scopes: String },
}

/// Check a classic `x-oauth-scopes` header value for JIT rights (pure).
/// An empty header means fine-grained/App token (unverifiable offline).
pub fn classic_scopes_verdict(header: &str) -> ScopeVerdict {
    let header = header.trim();
    if header.is_empty() {
        return ScopeVerdict::UnverifiableOffline;
    }
    let scopes: Vec<&str> = header.split(',').map(str::trim).collect();
    if scopes.iter().any(|s| *s == "admin:org" || *s == "repo") {
        ScopeVerdict::ClassicSufficient
    } else {
        ScopeVerdict::Insufficient {
            scopes: header.to_string(),
        }
    }
}

/// Minimal client holding auth + base URL.
#[derive(Debug, Clone)]
pub struct GithubClient {
    base_url: String,
    token: String,
    http: reqwest::Client,
    pacer: std::sync::Arc<crate::providers::pacing::ForgePacer>,
}

/// Shared HTTP client builder: versioned UA plus connect and
/// request timeouts. Returned unbuilt so tests can chain
/// `.no_proxy()`; production builds it directly.
pub(crate) fn http_client_builder(
    connect_timeout: std::time::Duration,
    request_timeout: std::time::Duration,
) -> reqwest::ClientBuilder {
    reqwest::Client::builder()
        .user_agent(USER_AGENT)
        .connect_timeout(connect_timeout)
        .timeout(request_timeout)
}

/// Reject hostile REST path segments before URL construction:
/// empty values, separators (`/`, `\`), query/fragment markers
/// (`?`, `#`), whitespace/control characters, parent traversal
/// (`..` anywhere), and `%` (encoded-traversal smuggling). Pure
/// and total over all inputs.
pub(crate) fn validate_path_segment(label: &str, value: &str) -> Result<(), String> {
    let hostile = value.is_empty()
        || value.contains("..")
        || value.chars().any(|ch| {
            matches!(ch, '/' | '\\' | '?' | '#' | '%') || ch.is_whitespace() || ch.is_control()
        });
    if hostile {
        return Err(format!("{label} must be a single safe path segment"));
    }
    Ok(())
}

/// Parse a `Retry-After` delay in seconds, clamped to
/// `MAX_RETRY_AFTER_SECS`. HTTP-date form, garbage, and missing
/// headers yield `None` (the caller falls back to its default).
/// Pure and total over all inputs.
pub(crate) fn parse_retry_after_secs(headers: &reqwest::header::HeaderMap) -> Option<u64> {
    let value = headers
        .get(reqwest::header::RETRY_AFTER)?
        .to_str()
        .ok()?
        .trim();
    value
        .parse::<u64>()
        .ok()
        .map(|secs| secs.min(MAX_RETRY_AFTER_SECS))
}

impl GithubClient {
    /// Build a client. The token must have `administration:write`
    /// (classic PAT with `repo` scope / `admin:org`, or fine-grained PAT
    /// with Administration R&W) to call `generate-jitconfig`.
    pub fn new(token: impl Into<String>) -> Result<Self, String> {
        let token = token.into();
        if token.trim().is_empty() {
            return Err("github token must not be empty".to_string());
        }
        let http = http_client_builder(
            std::time::Duration::from_secs(CONNECT_TIMEOUT_SECS),
            std::time::Duration::from_secs(REQUEST_TIMEOUT_SECS),
        )
        .build()
        .map_err(|e| format!("failed to build http client: {e}"))?;
        Ok(Self {
            base_url: API_BASE.to_string(),
            token,
            http,
            pacer: std::sync::Arc::new(crate::providers::pacing::ForgePacer::new()),
        })
    }

    /// Share a pacer across clients and forges.
    pub fn with_pacer(
        mut self,
        pacer: std::sync::Arc<crate::providers::pacing::ForgePacer>,
    ) -> Self {
        self.pacer = pacer;
        self
    }

    pub fn pacer(&self) -> &std::sync::Arc<crate::providers::pacing::ForgePacer> {
        &self.pacer
    }

    /// Point the client at a custom API base (tests, GHES).
    pub fn with_base_url(mut self, base_url: impl Into<String>) -> Self {
        self.base_url = base_url.into();
        self
    }

    pub fn base_url(&self) -> &str {
        &self.base_url
    }

    pub(crate) fn http(&self) -> &reqwest::Client {
        &self.http
    }

    pub fn auth_header_value(&self) -> String {
        format!("Bearer {}", self.token)
    }

    /// Raw token for a child process environment. Callers must not
    /// log it or place it on a command line.
    pub(crate) fn token(&self) -> &str {
        &self.token
    }

    pub(crate) fn authed(&self, req: reqwest::RequestBuilder) -> reqwest::RequestBuilder {
        // Belt-and-suspenders: the builder already sets the UA client-wide,
        // the per-request header guarantees it on every call.
        req.bearer_auth(&self.token)
            .header(reqwest::header::USER_AGENT, USER_AGENT)
    }

    pub fn org_jit_url(&self, org: &str) -> String {
        format!("{}{}", self.base_url, crate::github::jit::org_jit_path(org))
    }

    pub fn repo_jit_url(&self, owner: &str, repo: &str) -> String {
        format!(
            "{}{}",
            self.base_url,
            crate::github::jit::repo_jit_path(owner, repo)
        )
    }

    /// Authenticated identity (`GET /user` → login). Proves the token
    /// is live and reports who it belongs to.
    pub async fn whoami(&self) -> Result<String, String> {
        let res = self
            .authed(self.http.get(format!("{}/user", self.base_url)))
            .send()
            .await
            .map_err(|e| format!("github user lookup failed: {e}"))?;
        if res.status() == reqwest::StatusCode::UNAUTHORIZED {
            return Err("github token rejected (401 unauthorized)".to_string());
        }
        if !res.status().is_success() {
            return Err(format!("github user lookup: HTTP {}", res.status()));
        }
        let body: serde_json::Value = res
            .json()
            .await
            .map_err(|e| format!("github user body: {e}"))?;
        body.get("login")
            .and_then(|v| v.as_str())
            .map(|s| s.to_string())
            .ok_or_else(|| "github user lookup: missing login".to_string())
    }

    /// Validate token scope via the advertised `x-oauth-scopes` header on a
    /// cheap authenticated call. Fine-grained tokens carry no header, so
    /// they report [`ScopeVerdict::UnverifiableOffline`] and are proven by
    /// the JIT call itself.
    pub async fn validate_token_scope(&self) -> Result<ScopeVerdict, String> {
        let res = self
            .authed(self.http.get(format!("{}/rate_limit", self.base_url)))
            .send()
            .await
            .map_err(|e| format!("scope check failed: {e}"))?;
        if res.status() == reqwest::StatusCode::UNAUTHORIZED
            || res.status() == reqwest::StatusCode::FORBIDDEN
        {
            return Ok(ScopeVerdict::Insufficient {
                scopes: "(rejected)".to_string(),
            });
        }
        let header = res
            .headers()
            .get("x-oauth-scopes")
            .and_then(|v| v.to_str().ok())
            .unwrap_or("");
        Ok(classic_scopes_verdict(header))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn whoami_reports_login_and_rejects_401() {
        let _proxy = crate::test_stub::PROXY_ENV_MUTEX.lock().await;
        let (base, server) = crate::test_stub::serve_once(200, "OK", &[], r#"{"login":"octo"}"#);
        let client = GithubClient::new("tok").unwrap().with_base_url(base);
        assert_eq!(client.whoami().await.unwrap(), "octo");
        server.join().unwrap();

        let (base, server) = crate::test_stub::serve_once(401, "Unauthorized", &[], "{}");
        let client = GithubClient::new("bad").unwrap().with_base_url(base);
        assert!(client.whoami().await.unwrap_err().contains("401"));
        server.join().unwrap();
    }

    /// Stalled loopback sockets fail through the request timeout
    /// (production 10s connect / 30s request asserted below):
    /// the client waits the full budget, never hangs, and never
    /// consults env proxies for the request.
    #[tokio::test]
    async fn client_request_timeout_bounds_stalled_sockets() {
        assert_eq!(CONNECT_TIMEOUT_SECS, 10);
        assert_eq!(REQUEST_TIMEOUT_SECS, 30);
        // Shared with every loopback-stub test: the bogus proxy
        // below must never overlap a sibling stub request.
        let _proxy_lock = crate::test_stub::PROXY_ENV_MUTEX.lock().await;
        // Bogus proxy env: the request must still fail with a
        // timeout (not a proxy error), proving `.no_proxy()`.
        let saved_http = std::env::var("HTTP_PROXY").ok();
        let saved_https = std::env::var("HTTPS_PROXY").ok();
        let saved_lower_http = std::env::var("http_proxy").ok();
        let saved_lower_https = std::env::var("https_proxy").ok();
        std::env::set_var("HTTP_PROXY", "http://127.0.0.1:9/");
        std::env::set_var("HTTPS_PROXY", "http://127.0.0.1:9/");
        std::env::set_var("http_proxy", "http://127.0.0.1:9/");
        std::env::set_var("https_proxy", "http://127.0.0.1:9/");
        // Stalled socket: accepts and holds forever without a byte.
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        std::thread::spawn(move || {
            let _held = listener.accept();
            std::thread::sleep(std::time::Duration::from_secs(30));
        });
        let http = http_client_builder(
            std::time::Duration::from_secs(2),
            std::time::Duration::from_secs(1),
        )
        .no_proxy()
        .build()
        .unwrap();
        let started = std::time::Instant::now();
        let result = http.get(format!("http://{addr}/")).send().await;
        let elapsed = started.elapsed();
        // Restore proxy env before asserting (a failure must not
        // leak the bogus proxy into sibling tests).
        for (key, saved) in [
            ("HTTP_PROXY", saved_http),
            ("HTTPS_PROXY", saved_https),
            ("http_proxy", saved_lower_http),
            ("https_proxy", saved_lower_https),
        ] {
            match saved {
                Some(value) => std::env::set_var(key, value),
                None => std::env::remove_var(key),
            }
        }
        let err = result.expect_err("stalled socket unexpectedly answered");
        assert!(err.is_timeout(), "expected timeout, got: {err}");
        assert!(
            elapsed >= std::time::Duration::from_secs(1),
            "returned before the budget burned ({}ms)",
            elapsed.as_millis()
        );
        assert!(
            elapsed < std::time::Duration::from_secs(6),
            "hung past its timeout ({}ms)",
            elapsed.as_millis()
        );
    }

    #[tokio::test]
    async fn scope_verdict_reads_advertised_header() {
        let _proxy = crate::test_stub::PROXY_ENV_MUTEX.lock().await;
        let (base, server) =
            crate::test_stub::serve_once(200, "OK", &[("x-oauth-scopes", "repo, gist")], "{}");
        let client = GithubClient::new("tok").unwrap().with_base_url(base);
        assert_eq!(
            client.validate_token_scope().await.unwrap(),
            ScopeVerdict::ClassicSufficient
        );
        server.join().unwrap();
    }

    #[test]
    fn rejects_empty_token() {
        assert!(GithubClient::new("").is_err());
        assert!(GithubClient::new("ghp_x").is_ok());
    }

    #[test]
    fn user_agent_is_versioned() {
        assert_eq!(USER_AGENT, format!("runner/{}", env!("CARGO_PKG_VERSION")));
    }

    #[test]
    fn scope_header_verdicts() {
        assert_eq!(
            classic_scopes_verdict("admin:org, repo"),
            ScopeVerdict::ClassicSufficient
        );
        assert_eq!(
            classic_scopes_verdict("repo"),
            ScopeVerdict::ClassicSufficient
        );
        assert_eq!(
            classic_scopes_verdict(""),
            ScopeVerdict::UnverifiableOffline
        );
        assert!(matches!(
            classic_scopes_verdict("read:org"),
            ScopeVerdict::Insufficient { .. }
        ));
    }

    #[test]
    fn path_segments_reject_traversal_and_smuggling() {
        for valid in [
            "acme",
            "repo",
            "web",
            "step-1",
            "runner-1",
            "OWNER",
            "o.malley",
            "{a1b2c3d4-9abc-4def-8123-456789abcdef}",
            "under_score",
            "1999",
        ] {
            assert!(validate_path_segment("seg", valid).is_ok(), "{valid:?}");
        }
        for hostile in [
            "", "a/b", "a\\b", "a?b", "a#b", "a b", "a\tb", "a\nb", "a\0b", "..", "../x", "x/..",
            "..%2f..", "a%2fb", "%",
        ] {
            let err = validate_path_segment("seg", hostile).unwrap_err();
            assert!(err.contains("seg"), "{err}");
        }
    }

    #[test]
    fn retry_after_parses_digits_and_clamps() {
        use reqwest::header::{HeaderMap, HeaderValue, RETRY_AFTER};
        let with = |value: &str| {
            let mut headers = HeaderMap::new();
            headers.insert(RETRY_AFTER, HeaderValue::from_str(value).unwrap());
            parse_retry_after_secs(&headers)
        };
        assert_eq!(with("0"), Some(0));
        assert_eq!(with("120"), Some(120));
        assert_eq!(with("  30  "), Some(30));
        assert_eq!(with("3600"), Some(3600));
        // Absurd delays clamp; overflow, dates and garbage yield None.
        assert_eq!(with("99999"), Some(MAX_RETRY_AFTER_SECS));
        assert_eq!(with("99999999999999999999"), None);
        assert_eq!(with("Wed, 21 Oct 2015 07:28:00 GMT"), None);
        assert_eq!(with("soon"), None);
        assert_eq!(with("-1"), None);
        assert_eq!(with(""), None);
        assert_eq!(parse_retry_after_secs(&HeaderMap::new()), None);
    }
}
