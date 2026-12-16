//! Enterprise OIDC single sign-on (Okta, Keycloak, Google Workspace).
//!
//! Authorization-code flow with real RS256 ID-token verification against
//! the issuer's JWKS document, plus short-lived in-memory bearer sessions
//! for the control plane API.

use std::collections::HashMap;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};

/// Identity provider configuration (Super Admin provisioned).
#[derive(Debug, Clone)]
pub struct OidcConfig {
    /// Issuer base URL, e.g. `https://tenant.okta.com`.
    pub issuer_url: String,
    pub client_id: String,
    pub client_secret: String,
    /// Registered callback, e.g. `https://runner.internal/auth/callback`.
    pub redirect_uri: String,
}

/// Verified ID-token claims subset.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Claims {
    pub sub: String,
    #[serde(default)]
    pub email: Option<String>,
    #[serde(default)]
    pub groups: Vec<String>,
    pub exp: u64,
    /// Echo of the login attempt's nonce (replay binding).
    #[serde(default)]
    pub nonce: Option<String>,
}

/// Minimal percent-encoding for query parameters (RFC 3986 unreserved set).
fn percent_encode(value: &str) -> String {
    let mut out = String::with_capacity(value.len());
    for byte in value.bytes() {
        if byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.' | b'~') {
            out.push(byte as char);
        } else {
            out.push_str(&format!("%{byte:02X}"));
        }
    }
    out
}

/// PKCE `S256` code challenge: base64url-no-pad over the
/// SHA-256 digest of the verifier bytes (RFC 7636).
pub fn pkce_challenge(verifier: &str) -> String {
    use base64::Engine;
    use sha2::Digest;
    let digest = sha2::Sha256::digest(verifier.as_bytes());
    base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(digest)
}

/// Exact loopback hosts allowed the `http` test exception (the
/// bracketed form is how URL hosts report IPv6 literals).
fn is_loopback_host(host: Option<&str>) -> bool {
    let bare = host.map(|name| name.trim_start_matches('[').trim_end_matches(']'));
    matches!(bare, Some("127.0.0.1" | "localhost" | "::1"))
}

/// Reject insecure or unparseable `jwks_uri` documents fail-closed:
/// real issuers must serve JWKS over `https`; `http` is allowed only
/// for exact loopback hosts backing loopback test issuers (never as
/// a downgrade beneath an `https` issuer).
pub fn validate_jwks_uri(jwks_uri: &str, issuer_url: &str) -> Result<(), String> {
    let jwks =
        reqwest::Url::parse(jwks_uri).map_err(|_| format!("insecure jwks_uri: {jwks_uri}"))?;
    if jwks.scheme() == "https" {
        return Ok(());
    }
    if jwks.scheme() != "http" {
        return Err(format!("insecure jwks_uri: {jwks_uri}"));
    }
    let loopback = is_loopback_host(jwks.host_str());
    let issuer = reqwest::Url::parse(issuer_url)
        .map_err(|_| format!("unparseable issuer url: {issuer_url}"))?;
    let issuer_loopback_http = issuer.scheme() == "http" && is_loopback_host(issuer.host_str());
    if loopback && issuer_loopback_http {
        Ok(())
    } else {
        Err(format!("insecure jwks_uri: {jwks_uri}"))
    }
}

/// Require the ID token's `nonce` claim to echo the expected login
/// nonce; fails closed on mismatch or a missing claim whenever a
/// nonce is expected.
pub fn verify_claims_nonce(claims: &Claims, expected: Option<&str>) -> Result<(), String> {
    match (expected, claims.nonce.as_deref()) {
        (None, _) => Ok(()),
        (Some(want), Some(got)) if got == want => Ok(()),
        _ => Err("id token nonce mismatch".to_string()),
    }
}

#[derive(Debug, Deserialize)]
struct DiscoveryDocument {
    jwks_uri: String,
}

#[derive(Debug, Deserialize)]
struct JwksDocument {
    keys: Vec<Jwk>,
}

#[derive(Debug, Deserialize)]
struct Jwk {
    #[serde(default)]
    kid: Option<String>,
    #[serde(default)]
    kty: Option<String>,
    #[serde(default)]
    n: Option<String>,
    #[serde(default)]
    e: Option<String>,
}

#[derive(Debug, Deserialize)]
struct TokenResponse {
    id_token: String,
    #[serde(default)]
    access_token: String,
}

/// OIDC flow driver: authorize URL, code exchange, JWT verification.
#[derive(Debug, Clone)]
pub struct OidcManager {
    config: OidcConfig,
    http: reqwest::Client,
}

impl OidcManager {
    pub fn new(config: OidcConfig) -> Self {
        Self {
            config,
            http: reqwest::Client::builder()
                .connect_timeout(Duration::from_secs(10))
                .timeout(Duration::from_secs(30))
                .build()
                .unwrap_or_else(|_| reqwest::Client::new()),
        }
    }

    /// Authorization redirect target with caller-supplied state + nonce.
    pub fn authorization_url(&self, state: &str, nonce: &str) -> String {
        format!(
            "{}/oauth/authorize?response_type=code&client_id={}&redirect_uri={}\
             &scope=openid%20email%20profile&state={}&nonce={}",
            self.config.issuer_url.trim_end_matches('/'),
            percent_encode(&self.config.client_id),
            percent_encode(&self.config.redirect_uri),
            percent_encode(state),
            percent_encode(nonce),
        )
    }

    /// Authorization redirect target with a PKCE `S256` challenge.
    pub fn authorization_url_with_pkce(
        &self,
        state: &str,
        nonce: &str,
        code_challenge: &str,
    ) -> String {
        format!(
            "{}&code_challenge={}&code_challenge_method=S256",
            self.authorization_url(state, nonce),
            percent_encode(code_challenge),
        )
    }

    /// Exchange an authorization code for ID/access tokens.
    pub async fn exchange_code(&self, code: &str) -> Result<(String, String), String> {
        self.exchange_code_with_verifier(code, None).await
    }

    /// Exchange an authorization code, presenting the PKCE verifier
    /// when the login attempt minted one.
    pub async fn exchange_code_with_verifier(
        &self,
        code: &str,
        code_verifier: Option<&str>,
    ) -> Result<(String, String), String> {
        let mut form = vec![
            ("grant_type", "authorization_code"),
            ("code", code),
            ("redirect_uri", self.config.redirect_uri.as_str()),
            ("client_id", self.config.client_id.as_str()),
            ("client_secret", self.config.client_secret.as_str()),
        ];
        if let Some(verifier) = code_verifier {
            form.push(("code_verifier", verifier));
        }
        let res = self
            .http
            .post(format!(
                "{}/oauth/token",
                self.config.issuer_url.trim_end_matches('/')
            ))
            .form(&form)
            .send()
            .await
            .map_err(|e| format!("oidc token exchange failed: {e}"))?;
        if !res.status().is_success() {
            return Err(format!("oidc token exchange: HTTP {}", res.status()));
        }
        let body: TokenResponse = res
            .json()
            .await
            .map_err(|e| format!("oidc token body: {e}"))?;
        Ok((body.id_token, body.access_token))
    }

    /// Decode JWT claims without signature checks (structure/expiry
    /// pre-validation; pure apart from the clock).
    pub fn decode_claims_unverified(token: &str) -> Result<Claims, String> {
        use base64::Engine;
        let payload_b64 = token.split('.').nth(1).ok_or("malformed jwt")?;
        let payload = base64::engine::general_purpose::URL_SAFE_NO_PAD
            .decode(payload_b64)
            .map_err(|_| "malformed jwt payload")?;
        let claims: Claims =
            serde_json::from_slice(&payload).map_err(|_| "malformed jwt claims")?;
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);
        if claims.exp <= now {
            return Err("jwt expired".to_string());
        }
        Ok(claims)
    }

    /// Verify an RS256 ID token against the issuer JWKS (signature +
    /// expiry + audience) and return its claims.
    pub async fn verify_id_token(&self, token: &str) -> Result<Claims, String> {
        self.verify_id_token_with_nonce(token, None).await
    }

    /// Verify an RS256 ID token and additionally require its `nonce`
    /// claim to echo the login attempt's nonce when one is expected.
    pub async fn verify_id_token_with_nonce(
        &self,
        token: &str,
        expected_nonce: Option<&str>,
    ) -> Result<Claims, String> {
        let header = jsonwebtoken::decode_header(token).map_err(|e| format!("jwt header: {e}"))?;
        let kid = header.kid.ok_or("jwt missing kid")?;
        let issuer = self.config.issuer_url.trim_end_matches('/');
        let discovery: DiscoveryDocument = self
            .http
            .get(format!("{issuer}/.well-known/openid-configuration"))
            .send()
            .await
            .map_err(|e| format!("oidc discovery failed: {e}"))?
            .json()
            .await
            .map_err(|e| format!("oidc discovery body: {e}"))?;
        validate_jwks_uri(&discovery.jwks_uri, issuer)?;
        let jwks: JwksDocument = self
            .http
            .get(&discovery.jwks_uri)
            .send()
            .await
            .map_err(|e| format!("jwks fetch failed: {e}"))?
            .json()
            .await
            .map_err(|e| format!("jwks body: {e}"))?;
        let jwk = jwks
            .keys
            .iter()
            .find(|k| k.kid.as_deref() == Some(&kid) && k.kty.as_deref() == Some("RSA"))
            .ok_or("no matching RSA key in jwks")?;
        let (n, e) = match (&jwk.n, &jwk.e) {
            (Some(n), Some(e)) => (n, e),
            _ => return Err("jwks RSA key missing n/e".to_string()),
        };
        let key = jsonwebtoken::DecodingKey::from_rsa_components(n, e)
            .map_err(|e| format!("bad jwks key: {e}"))?;
        let mut validation = jsonwebtoken::Validation::new(jsonwebtoken::Algorithm::RS256);
        validation.set_audience(&[self.config.client_id.as_str()]);
        validation.set_issuer(&[issuer]);
        let data = jsonwebtoken::decode::<Claims>(token, &key, &validation)
            .map_err(|e| format!("jwt verification failed: {e}"))?;
        verify_claims_nonce(&data.claims, expected_nonce)?;
        Ok(data.claims)
    }
}

/// Generate random hex (session tokens, OAuth state/nonce).
pub fn random_hex(bytes: usize) -> String {
    use rand::RngCore;
    let mut buf = vec![0u8; bytes];
    rand::rngs::OsRng.fill_bytes(&mut buf);
    buf.iter().map(|b| format!("{b:02x}")).collect()
}

/// Control-plane role, least to most privilege: Viewers read,
/// Operators run, Admins govern.
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Role {
    Viewer,
    Operator,
    Admin,
}

impl Role {
    /// Operators and admins may call operational endpoints
    /// (control actions; observation stays open to Viewers).
    pub fn can_operate(&self) -> bool {
        !matches!(self, Role::Viewer)
    }

    /// Only admins may govern (policy, users, secrets).
    pub fn can_admin(&self) -> bool {
        matches!(self, Role::Admin)
    }
}

/// Resolve the strongest role from OIDC group membership.
/// Case-insensitive; Admin wins over Operator, anything else
/// (including no groups) reads as Viewer.
pub fn role_for_groups(groups: &[String]) -> Role {
    let mut role = Role::Viewer;
    for group in groups {
        if group.eq_ignore_ascii_case("admin")
            || group.eq_ignore_ascii_case("admins")
            || group.eq_ignore_ascii_case("runner-admin")
            || group.eq_ignore_ascii_case("runner-admins")
        {
            return Role::Admin;
        }
        if group.eq_ignore_ascii_case("operator")
            || group.eq_ignore_ascii_case("operators")
            || group.eq_ignore_ascii_case("ops")
            || group.eq_ignore_ascii_case("runner-operator")
            || group.eq_ignore_ascii_case("runner-operators")
        {
            role = Role::Operator;
        }
    }
    role
}

/// Granted access: the caller's role, identity, and lapse time.
/// `expires_at: None` never expires (the per-run local console
/// token); `actor: None` likewise identifies it.
#[derive(Debug, Clone)]
pub struct Grant {
    pub role: Role,
    pub actor: Option<String>,
    pub expires_at: Option<std::time::Instant>,
}

/// True once a time-boxed grant has lapsed (local console
/// grants never lapse).
pub fn grant_expired(expires_at: Option<std::time::Instant>, now: std::time::Instant) -> bool {
    expires_at.is_some_and(|end| now >= end)
}

/// Short-lived control plane bearer session.
#[derive(Debug, Clone)]
pub struct SessionToken {
    pub token: String,
    pub email: Option<String>,
    pub groups: Vec<String>,
    /// Resolved once at issuance from `groups`.
    pub role: Role,
    /// OIDC subject (present for SSO-issued sessions).
    pub sub: Option<String>,
    pub expires_at: Instant,
}

impl SessionToken {
    /// Audit identity: verified email first, else the SSO
    /// subject (`None` only for the local console token, which
    /// is the sole caller that may read as local).
    pub fn actor(&self) -> Option<String> {
        if let Some(email) = &self.email {
            return Some(email.clone());
        }
        self.sub.as_ref().map(|sub| format!("sso:{sub}"))
    }
}

/// Cap on concurrent OAuth login attempts awaiting callback.
pub const MAX_PENDING_STATES: usize = 4096;
/// Lifetime of one OAuth login attempt (CSRF state + PKCE data).
pub const PENDING_STATE_TTL_SECS: u64 = 600;
/// Cap on live control-plane bearer sessions.
pub const MAX_ACTIVE_SESSIONS: usize = 16384;

/// One OAuth login attempt awaiting callback: the CSRF state maps to
/// the nonce the ID token must echo plus the PKCE verifier the token
/// exchange must present.
#[derive(Debug, Clone)]
struct PendingOAuth {
    nonce: String,
    code_verifier: Option<String>,
    issued_at: Instant,
}

impl PendingOAuth {
    fn expired(&self, now: Instant) -> bool {
        now.duration_since(self.issued_at) >= Duration::from_secs(PENDING_STATE_TTL_SECS)
    }
}

/// Drop expired login attempts, then make room for one more insert at
/// capacity by evicting a single arbitrary survivor.
fn make_pending_room(pending: &mut HashMap<String, PendingOAuth>) {
    let now = Instant::now();
    pending.retain(|_, attempt| !attempt.expired(now));
    if pending.len() >= MAX_PENDING_STATES {
        if let Some(victim) = pending.keys().next().cloned() {
            pending.remove(&victim);
        }
    }
}

/// In-memory session store with TTL eviction.
#[derive(Debug)]
pub struct SessionStore {
    ttl: Duration,
    sessions: tokio::sync::Mutex<HashMap<String, SessionToken>>,
    /// OAuth login attempts awaiting callback (CSRF state → nonce +
    /// PKCE verifier); bounded with TTL eviction.
    pending_states: tokio::sync::Mutex<HashMap<String, PendingOAuth>>,
}

impl SessionStore {
    pub fn new(ttl: Duration) -> Self {
        Self {
            ttl,
            sessions: tokio::sync::Mutex::new(HashMap::new()),
            pending_states: tokio::sync::Mutex::new(HashMap::new()),
        }
    }

    pub fn issue_state(&self) -> String {
        random_hex(16)
    }

    pub async fn remember_state(&self, state: String) {
        let mut guard = self.pending_states.lock().await;
        make_pending_room(&mut guard);
        guard.insert(
            state,
            PendingOAuth {
                nonce: String::new(),
                code_verifier: None,
                issued_at: Instant::now(),
            },
        );
    }

    /// Consume a state once; false = unknown, replayed, or expired.
    pub async fn take_state(&self, state: &str) -> bool {
        self.pending_states
            .lock()
            .await
            .remove(state)
            .is_some_and(|attempt| !attempt.expired(Instant::now()))
    }

    /// Remember one OAuth login attempt (CSRF state → expected nonce
    /// + PKCE verifier) for the callback to consume.
    pub async fn remember_oauth_challenge(
        &self,
        state: String,
        nonce: String,
        code_verifier: String,
    ) {
        let mut guard = self.pending_states.lock().await;
        make_pending_room(&mut guard);
        guard.insert(
            state,
            PendingOAuth {
                nonce,
                code_verifier: Some(code_verifier),
                issued_at: Instant::now(),
            },
        );
    }

    /// Atomically consume one OAuth attempt, returning its expected
    /// nonce plus PKCE verifier; `None` = unknown, replayed, or expired.
    pub async fn take_oauth_challenge(&self, state: &str) -> Option<(String, Option<String>)> {
        let attempt = self.pending_states.lock().await.remove(state)?;
        if attempt.expired(Instant::now()) {
            return None;
        }
        Some((attempt.nonce, attempt.code_verifier))
    }

    pub async fn create(&self, email: Option<String>, groups: Vec<String>) -> SessionToken {
        self.create_with_sub(email, groups, None).await
    }

    /// Issue a session carrying its OIDC subject (SSO logins).
    pub async fn create_with_sub(
        &self,
        email: Option<String>,
        groups: Vec<String>,
        sub: Option<String>,
    ) -> SessionToken {
        let session = SessionToken {
            token: random_hex(32),
            email,
            role: role_for_groups(&groups),
            groups,
            sub,
            expires_at: Instant::now() + self.ttl,
        };
        let mut guard = self.sessions.lock().await;
        let now = Instant::now();
        guard.retain(|_, session| session.expires_at > now);
        if guard.len() >= MAX_ACTIVE_SESSIONS {
            if let Some(victim) = guard.keys().next().cloned() {
                guard.remove(&victim);
            }
        }
        guard.insert(session.token.clone(), session.clone());
        session
    }

    pub async fn validate(&self, token: &str) -> Option<SessionToken> {
        let mut guard = self.sessions.lock().await;
        match guard.get(token) {
            Some(session) if session.expires_at > Instant::now() => Some(session.clone()),
            Some(_) => {
                guard.remove(token);
                None
            }
            None => None,
        }
    }

    pub async fn cleanup_expired(&self) -> usize {
        let now = Instant::now();
        let mut guard = self.sessions.lock().await;
        let before = guard.len();
        guard.retain(|_, session| session.expires_at > now);
        before - guard.len()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn manager() -> OidcManager {
        OidcManager::new(OidcConfig {
            issuer_url: "https://idp.example.com".to_string(),
            client_id: "cid".to_string(),
            client_secret: "sec".to_string(),
            redirect_uri: "https://runner.internal/auth/callback".to_string(),
        })
    }

    #[test]
    fn auth_url_carries_state_and_nonce() {
        let url = manager().authorization_url("state-1", "nonce-2");
        assert!(url.starts_with("https://idp.example.com/oauth/authorize?"));
        assert!(url.contains("state=state-1"));
        assert!(url.contains("nonce=nonce-2"));
        assert!(url.contains("client_id=cid"));
        assert!(url.contains("scope=openid%20email%20profile"));
    }

    fn unsigned_jwt(exp: u64) -> String {
        use base64::Engine;
        let b64 = base64::engine::general_purpose::URL_SAFE_NO_PAD;
        format!(
            "{}.{}.{}",
            b64.encode(r#"{"alg":"none"}"#),
            b64.encode(format!(
                r#"{{"sub":"u1","email":"a@b.c","groups":["ops"],"exp":{exp}}}"#
            )),
            b64.encode("sig")
        )
    }

    #[test]
    fn unverified_decode_checks_expiry() {
        let future = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs()
            + 3600;
        let claims = OidcManager::decode_claims_unverified(&unsigned_jwt(future)).unwrap();
        assert_eq!(claims.sub, "u1");
        assert_eq!(claims.groups, vec!["ops".to_string()]);
        assert!(OidcManager::decode_claims_unverified(&unsigned_jwt(1)).is_err());
        assert!(OidcManager::decode_claims_unverified("bogus").is_err());
    }

    #[tokio::test]
    async fn sessions_validate_and_expire() {
        let store = SessionStore::new(Duration::from_millis(50));
        let session = store.create(Some("a@b.c".to_string()), vec![]).await;
        assert!(store.validate(&session.token).await.is_some());
        assert!(store.validate("bogus").await.is_none());
        tokio::time::sleep(Duration::from_millis(80)).await;
        assert!(store.validate(&session.token).await.is_none());
    }

    #[tokio::test]
    async fn oauth_states_are_single_use() {
        let store = SessionStore::new(Duration::from_secs(60));
        store.remember_state("s1".to_string()).await;
        assert!(store.take_state("s1").await);
        assert!(!store.take_state("s1").await);
    }

    #[test]
    fn role_hierarchy_orders_viewer_operator_admin() {
        assert!(!Role::Viewer.can_operate());
        assert!(!Role::Viewer.can_admin());
        assert!(Role::Operator.can_operate());
        assert!(!Role::Operator.can_admin());
        assert!(Role::Admin.can_operate());
        assert!(Role::Admin.can_admin());
    }

    #[test]
    fn group_resolution_folds_case_and_prefers_admin() {
        let groups = |names: &[&str]| {
            names
                .iter()
                .map(|name| name.to_string())
                .collect::<Vec<_>>()
        };
        assert_eq!(role_for_groups(&groups(&[])), Role::Viewer);
        assert_eq!(role_for_groups(&groups(&["everyone"])), Role::Viewer);
        for name in [
            "ops",
            "OPS",
            "Ops",
            "operator",
            "OPERATORS",
            "runner-operator",
        ] {
            assert_eq!(role_for_groups(&groups(&[name])), Role::Operator, "{name}");
        }
        for name in ["admin", "ADMINS", "Admin", "runner-admins"] {
            assert_eq!(role_for_groups(&groups(&[name])), Role::Admin, "{name}");
        }
        // Admin wins mixed membership in either order.
        assert_eq!(role_for_groups(&groups(&["ops", "admin"])), Role::Admin);
        assert_eq!(role_for_groups(&groups(&["admin", "ops"])), Role::Admin);
    }

    #[test]
    fn grant_expiry_lapses_only_timeboxed_grants() {
        let now = std::time::Instant::now();
        assert!(!grant_expired(None, now));
        assert!(!grant_expired(Some(now + Duration::from_secs(60)), now));
        assert!(grant_expired(Some(now), now));
        assert!(grant_expired(Some(now - Duration::from_secs(1)), now));
    }

    #[tokio::test]
    async fn actor_prefers_email_then_sso_subject() {
        let store = SessionStore::new(Duration::from_secs(60));
        let both = store
            .create_with_sub(
                Some("a@b.c".to_string()),
                vec![],
                Some("user-1".to_string()),
            )
            .await;
        assert_eq!(both.actor().as_deref(), Some("a@b.c"));
        let subject_only = store
            .create_with_sub(None, vec![], Some("user-1".to_string()))
            .await;
        assert_eq!(subject_only.actor().as_deref(), Some("sso:user-1"));
        let neither = store.create(None, vec![]).await;
        assert_eq!(neither.actor(), None);
    }

    #[tokio::test]
    async fn sessions_carry_resolved_role() {
        let store = SessionStore::new(Duration::from_secs(60));
        let viewer = store.create(Some("v@x.y".to_string()), vec![]).await;
        assert_eq!(viewer.role, Role::Viewer);
        let operator = store
            .create(Some("o@x.y".to_string()), vec!["ops".to_string()])
            .await;
        assert_eq!(operator.role, Role::Operator);
        assert_eq!(
            store.validate(&operator.token).await.unwrap().role,
            Role::Operator
        );
    }

    #[test]
    fn pkce_challenge_matches_rfc7636_vector() {
        assert_eq!(
            pkce_challenge("dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk"),
            "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM"
        );
    }

    #[test]
    fn pkce_authorize_url_carries_s256_challenge() {
        let url = manager().authorization_url_with_pkce("s-1", "n-1", "CHALLENGE-1_~");
        assert!(url.contains("state=s-1"));
        assert!(url.contains("nonce=n-1"));
        assert!(url.contains("code_challenge=CHALLENGE-1_~"));
        assert!(url.contains("code_challenge_method=S256"));
    }

    #[test]
    fn jwks_uri_validation_pins_https_except_loopback_tests() {
        assert!(
            validate_jwks_uri("https://idp.example.com/jwks", "https://idp.example.com").is_ok()
        );
        assert!(validate_jwks_uri("http://127.0.0.1:8080/jwks", "http://127.0.0.1:8080").is_ok());
        assert!(validate_jwks_uri("http://localhost:8080/jwks", "http://localhost:8080").is_ok());
        assert!(validate_jwks_uri("http://[::1]:8080/jwks", "http://[::1]:8080").is_ok());
        assert!(
            validate_jwks_uri("http://evil.example.com/jwks", "http://127.0.0.1:8080").is_err()
        );
        assert!(
            validate_jwks_uri("http://127.0.0.1:8080/jwks", "https://idp.example.com").is_err()
        );
        assert!(
            validate_jwks_uri("ftp://idp.example.com/jwks", "https://idp.example.com").is_err()
        );
        assert!(validate_jwks_uri("not a url", "https://idp.example.com").is_err());
    }

    #[test]
    fn nonce_verification_fails_closed() {
        let claims = |nonce: Option<&str>| Claims {
            sub: "u1".to_string(),
            email: None,
            groups: vec![],
            exp: u64::MAX,
            nonce: nonce.map(str::to_string),
        };
        assert!(verify_claims_nonce(&claims(Some("n1")), Some("n1")).is_ok());
        assert!(verify_claims_nonce(&claims(Some("n1")), Some("n2")).is_err());
        assert!(verify_claims_nonce(&claims(None), Some("n1")).is_err());
        assert!(verify_claims_nonce(&claims(Some("n1")), None).is_ok());
        assert!(verify_claims_nonce(&claims(None), None).is_ok());
    }

    #[tokio::test]
    async fn pending_oauth_challenges_are_single_use_bounded_and_expiring() {
        let store = SessionStore::new(Duration::from_secs(60));
        store
            .remember_oauth_challenge("st-1".to_string(), "nonce-1".to_string(), "v-1".to_string())
            .await;
        assert_eq!(
            store.take_oauth_challenge("st-1").await,
            Some(("nonce-1".to_string(), Some("v-1".to_string())))
        );
        assert_eq!(store.take_oauth_challenge("st-1").await, None);
        // Expired attempts fail closed on both take paths.
        {
            let mut guard = store.pending_states.lock().await;
            guard.insert(
                "stale".to_string(),
                PendingOAuth {
                    nonce: "n".to_string(),
                    code_verifier: None,
                    issued_at: Instant::now() - Duration::from_secs(PENDING_STATE_TTL_SECS + 1),
                },
            );
        }
        assert!(!store.take_state("stale").await);
        // At capacity the oldest insert path still fits: one
        // arbitrary survivor is evicted for the newcomer.
        {
            let mut guard = store.pending_states.lock().await;
            let now = Instant::now();
            for i in 0..MAX_PENDING_STATES {
                guard.insert(
                    format!("fill-{i}"),
                    PendingOAuth {
                        nonce: "n".to_string(),
                        code_verifier: None,
                        issued_at: now,
                    },
                );
            }
        }
        store
            .remember_oauth_challenge("fresh".to_string(), "n".to_string(), "v".to_string())
            .await;
        let guard = store.pending_states.lock().await;
        assert_eq!(guard.len(), MAX_PENDING_STATES);
        assert!(guard.contains_key("fresh"));
    }

    #[tokio::test]
    async fn oidc_client_times_out_on_stalled_socket() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        // Accept and then hold every socket open without replying.
        tokio::spawn(async move {
            while let Ok((socket, _)) = listener.accept().await {
                tokio::spawn(async move {
                    tokio::time::sleep(Duration::from_secs(120)).await;
                    drop(socket);
                });
            }
        });
        let stalled = OidcManager::new(OidcConfig {
            issuer_url: format!("http://127.0.0.1:{port}"),
            client_id: "cid".to_string(),
            client_secret: "sec".to_string(),
            redirect_uri: "http://127.0.0.1/callback".to_string(),
        });
        let start = Instant::now();
        let outcome =
            tokio::time::timeout(Duration::from_secs(55), stalled.exchange_code("code-1")).await;
        assert!(outcome
            .expect("client must bound the stall itself")
            .is_err());
        assert!(start.elapsed() < Duration::from_secs(55));
    }
}
