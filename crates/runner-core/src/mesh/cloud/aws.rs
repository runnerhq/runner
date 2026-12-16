//! AWS EC2 spot burst client (Query API, SigV4).
//!
//! Credentials come from `RUNNER_AWS_*`, falling back to the standard
//! `AWS_*` variables. Nothing secret is stored in `[cloud.aws]`.

use hmac::{Hmac, Mac};
use sha2::{Digest, Sha256};

use super::redact::{base64_encode, hex_encode, http_error, redact_secrets};

type HmacSha256 = Hmac<Sha256>;

const EC2_VERSION: &str = "2016-11-15";

/// Non-secret EC2 shape.
#[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
pub struct AwsConfig {
    #[serde(default = "default_region")]
    pub region: String,
    #[serde(default = "default_instance_type")]
    pub instance_type: String,
    #[serde(default)]
    pub ami_id: String,
    #[serde(default)]
    pub subnet_id: String,
    #[serde(default)]
    pub security_group_id: String,
    #[serde(default)]
    pub iam_instance_profile: String,
    #[serde(default)]
    pub spot_max_price: String,
    #[serde(default)]
    pub hourly_rate_usd: Option<f64>,
    /// GPU instance shapes (`[[cloud.aws.gpu_profiles]]`).
    /// Empty (default) disables GPU bursting on AWS.
    #[serde(default)]
    pub gpu_profiles: Vec<super::CloudGpuProfile>,
}

fn default_region() -> String {
    "us-east-1".to_string()
}
fn default_instance_type() -> String {
    "t3.small".to_string()
}

impl Default for AwsConfig {
    fn default() -> Self {
        Self {
            region: default_region(),
            instance_type: default_instance_type(),
            ami_id: String::new(),
            subnet_id: String::new(),
            security_group_id: String::new(),
            iam_instance_profile: String::new(),
            spot_max_price: String::new(),
            hourly_rate_usd: None,
            gpu_profiles: Vec::new(),
        }
    }
}

#[derive(Debug, Clone)]
pub struct AwsCreds {
    pub access_key: String,
    pub secret_key: String,
    pub session_token: Option<String>,
}

#[derive(Debug, Clone)]
pub struct AwsClient {
    creds: AwsCreds,
    http: reqwest::Client,
    base_url: String,
    config: AwsConfig,
}

/// Inputs for one SigV4 signature. `query` is already canonical.
pub struct SigV4Input<'a> {
    pub method: &'a str,
    pub host: &'a str,
    pub uri: &'a str,
    pub query: &'a str,
    pub extra_headers: &'a [(&'a str, &'a str)],
    pub body: &'a [u8],
    pub amz_date: &'a str,
    pub region: &'a str,
    pub service: &'a str,
    pub access_key: &'a str,
    pub secret_key: &'a str,
    pub session_token: Option<&'a str>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SigV4Output {
    pub authorization: String,
    pub payload_hash: String,
    pub signature: String,
}

impl AwsClient {
    pub fn new(creds: AwsCreds, config: AwsConfig) -> Result<Self, String> {
        if creds.access_key.trim().is_empty() || creds.secret_key.trim().is_empty() {
            return Err("aws access key and secret must not be empty".to_string());
        }
        Ok(Self {
            creds,
            http: reqwest::Client::new(),
            base_url: format!("https://ec2.{}.amazonaws.com", config.region),
            config,
        })
    }

    pub fn with_base_url(mut self, base_url: impl Into<String>) -> Self {
        self.base_url = base_url.into().trim_end_matches('/').to_string();
        self
    }

    pub fn hourly_rate_usd(&self) -> Option<f64> {
        self.config.hourly_rate_usd
    }

    /// Configured GPU instance shapes.
    pub fn gpu_profiles(&self) -> &[super::CloudGpuProfile] {
        &self.config.gpu_profiles
    }

    pub async fn run_instances(&self, name: &str) -> Result<String, String> {
        self.run_instances_with_type(name, &self.config.instance_type)
            .await
    }

    /// [`Self::run_instances`] with an explicit instance type
    /// (GPU profiles provision their own shape; the AMI,
    /// subnet, security group, and spot options stay shared).
    pub async fn run_instances_with_type(
        &self,
        name: &str,
        instance_type: &str,
    ) -> Result<String, String> {
        self.run_instances_impl(name, instance_type, None).await
    }

    /// [`Self::run_instances`] carrying cloud-init bootstrap as
    /// base64 `UserData` (one more signed Query API parameter —
    /// covered by the SigV4 signature like every other field).
    pub async fn run_instances_with_bootstrap(
        &self,
        name: &str,
        bootstrap: &super::bootstrap::RenderedBootstrap,
    ) -> Result<String, String> {
        let instance_type = self.config.instance_type.clone();
        self.run_instances_impl(name, &instance_type, Some(bootstrap))
            .await
    }

    /// [`Self::run_instances_with_type`] carrying cloud-init
    /// bootstrap as base64 `UserData`.
    pub async fn run_instances_with_type_and_bootstrap(
        &self,
        name: &str,
        instance_type: &str,
        bootstrap: &super::bootstrap::RenderedBootstrap,
    ) -> Result<String, String> {
        self.run_instances_impl(name, instance_type, Some(bootstrap))
            .await
    }

    async fn run_instances_impl(
        &self,
        name: &str,
        instance_type: &str,
        bootstrap: Option<&super::bootstrap::RenderedBootstrap>,
    ) -> Result<String, String> {
        self.require_shape()?;
        let mut params = vec![
            ("Action".to_string(), "RunInstances".to_string()),
            ("Version".to_string(), EC2_VERSION.to_string()),
            ("ImageId".to_string(), self.config.ami_id.clone()),
            ("InstanceType".to_string(), instance_type.to_string()),
            ("MinCount".to_string(), "1".to_string()),
            ("MaxCount".to_string(), "1".to_string()),
            ("SubnetId".to_string(), self.config.subnet_id.clone()),
            (
                "SecurityGroupId.1".to_string(),
                self.config.security_group_id.clone(),
            ),
            (
                "InstanceMarketOptions.MarketType".to_string(),
                "spot".to_string(),
            ),
            (
                "TagSpecification.1.ResourceType".to_string(),
                "instance".to_string(),
            ),
            (
                "TagSpecification.1.Tag.1.Key".to_string(),
                "runner".to_string(),
            ),
            (
                "TagSpecification.1.Tag.1.Value".to_string(),
                "true".to_string(),
            ),
            (
                "TagSpecification.1.Tag.2.Key".to_string(),
                "Name".to_string(),
            ),
            (
                "TagSpecification.1.Tag.2.Value".to_string(),
                name.to_string(),
            ),
        ];
        if let Some(boot) = bootstrap {
            params.push((
                "UserData".to_string(),
                base64_encode(boot.user_data.as_bytes()),
            ));
        }
        if bootstrap.is_some_and(|boot| boot.require_imdsv2) {
            // Instance metadata isolation: token-based metadata
            // only, single-hop responses (a container behind a
            // bridge cannot reach the metadata service), endpoint
            // on. Opt-out via the bootstrap config; legacy
            // bootstrap-less launches stay byte-identical.
            params.push((
                "MetadataOptions.HttpEndpoint".to_string(),
                "enabled".to_string(),
            ));
            params.push((
                "MetadataOptions.HttpTokens".to_string(),
                "required".to_string(),
            ));
            params.push((
                "MetadataOptions.HttpPutResponseHopLimit".to_string(),
                "1".to_string(),
            ));
        }
        if !self.config.iam_instance_profile.is_empty() {
            params.push((
                "IamInstanceProfile.Name".to_string(),
                self.config.iam_instance_profile.clone(),
            ));
        }
        if !self.config.spot_max_price.is_empty() {
            params.push((
                "InstanceMarketOptions.SpotOptions.MaxPrice".to_string(),
                self.config.spot_max_price.clone(),
            ));
        }
        let xml = self.query_with_bootstrap(&params, bootstrap).await?;
        xml_text(&xml, "instanceId")
            .map(str::to_string)
            .ok_or_else(|| "aws RunInstances response has no instanceId".to_string())
    }

    pub async fn describe_runner_instances(&self) -> Result<Vec<String>, String> {
        let params = vec![
            ("Action".to_string(), "DescribeInstances".to_string()),
            ("Version".to_string(), EC2_VERSION.to_string()),
            ("Filter.1.Name".to_string(), "tag:runner".to_string()),
            ("Filter.1.Value.1".to_string(), "true".to_string()),
        ];
        let xml = self.query(&params).await?;
        Ok(xml_texts(&xml, "instanceId"))
    }

    pub async fn terminate_instances(&self, id: &str) -> Result<(), String> {
        let params = vec![
            ("Action".to_string(), "TerminateInstances".to_string()),
            ("Version".to_string(), EC2_VERSION.to_string()),
            ("InstanceId.1".to_string(), id.to_string()),
        ];
        let _xml = self.query(&params).await?;
        Ok(())
    }

    async fn query(&self, params: &[(String, String)]) -> Result<String, String> {
        self.query_with_bootstrap(params, None).await
    }

    /// [`Self::query`] redacting a bootstrap payload from every
    /// error: the script and the join secret it embeds never
    /// appear in logs even when AWS echoes the request.
    async fn query_with_bootstrap(
        &self,
        params: &[(String, String)],
        bootstrap: Option<&super::bootstrap::RenderedBootstrap>,
    ) -> Result<String, String> {
        let query = canonical_query(params);
        let amz_date = super::ledger::format_amz_date(super::now_epoch_secs());
        let host = host_of(&self.base_url);
        let signed = sign_v4(&SigV4Input {
            method: "GET",
            host: &host,
            uri: "/",
            query: &query,
            extra_headers: &[],
            body: b"",
            amz_date: &amz_date,
            region: &self.config.region,
            service: "ec2",
            access_key: &self.creds.access_key,
            secret_key: &self.creds.secret_key,
            session_token: self.creds.session_token.as_deref(),
        })?;
        let url = format!("{}/?{query}", self.base_url);
        let mut request = self
            .http
            .get(&url)
            .header("authorization", &signed.authorization)
            .header("x-amz-date", &amz_date)
            .header("host", &host);
        if let Some(token) = &self.creds.session_token {
            request = request.header("x-amz-security-token", token);
        }
        let mut secrets = secret_list(&self.creds, &signed.signature);
        // AWS echoes the query string (base64 UserData) in error
        // payloads: the encoded script embeds the join token in a
        // form the plaintext redacts never match, so redact the
        // exact transmitted form too.
        let user_data_b64 = bootstrap.map(|boot| base64_encode(boot.user_data.as_bytes()));
        // Transport errors print the full GET URL, whose
        // UserData value is percent-encoded (`=` -> `%3D`):
        // redact the query form too, or the encoded blob
        // leaks through the URL the plaintext never matches.
        let user_data_query = user_data_b64.as_deref().map(aws_encode);
        if let Some(boot) = bootstrap {
            secrets.push(boot.user_data.as_str());
            secrets.push(boot.join_token.as_str());
        }
        if let Some(encoded) = user_data_b64.as_deref() {
            secrets.push(encoded);
        }
        if let Some(encoded_query) = user_data_query.as_deref() {
            secrets.push(encoded_query);
        }
        let response = request
            .send()
            .await
            .map_err(|err| redact_secrets(&err.to_string(), &secrets))?;
        let status = response.status();
        let text = response
            .text()
            .await
            .map_err(|err| redact_secrets(&err.to_string(), &secrets))?;
        if !status.is_success() {
            return Err(http_error("aws query", status.as_u16(), &text, &secrets));
        }
        Ok(text)
    }

    fn require_shape(&self) -> Result<(), String> {
        for (name, value) in [
            ("ami_id", self.config.ami_id.as_str()),
            ("subnet_id", self.config.subnet_id.as_str()),
            ("security_group_id", self.config.security_group_id.as_str()),
        ] {
            if value.trim().is_empty() {
                return Err(format!("aws {name} is required"));
            }
        }
        Ok(())
    }
}

fn secret_list<'a>(creds: &'a AwsCreds, signature: &'a str) -> Vec<&'a str> {
    let mut secrets = vec![
        creds.access_key.as_str(),
        creds.secret_key.as_str(),
        signature,
    ];
    if let Some(token) = creds.session_token.as_deref() {
        secrets.push(token);
    }
    secrets
}

fn host_of(base: &str) -> String {
    base.trim_start_matches("https://")
        .trim_start_matches("http://")
        .split('/')
        .next()
        .unwrap_or(base)
        .to_string()
}

/// `AWS4-HMAC-SHA256` over an already-canonical query string.
pub fn sign_v4(input: &SigV4Input<'_>) -> Result<SigV4Output, String> {
    let payload_hash = hex_encode(&Sha256::digest(input.body));
    let date = input.amz_date.get(..8).unwrap_or(input.amz_date);
    let mut headers = vec![
        ("host".to_string(), input.host.trim().to_string()),
        ("x-amz-date".to_string(), input.amz_date.trim().to_string()),
    ];
    if let Some(token) = input.session_token {
        headers.push(("x-amz-security-token".to_string(), token.trim().to_string()));
    }
    for (name, value) in input.extra_headers {
        headers.push((name.to_ascii_lowercase(), value.trim().to_string()));
    }
    headers.sort_by(|left, right| left.0.cmp(&right.0));
    let canonical_headers = headers
        .iter()
        .map(|(name, value)| format!("{name}:{value}\n"))
        .collect::<String>();
    let signed_headers = headers
        .iter()
        .map(|(name, _)| name.as_str())
        .collect::<Vec<_>>()
        .join(";");
    let canonical = format!(
        "{method}\n{uri}\n{query}\n{canonical_headers}\n{signed_headers}\n{payload_hash}",
        method = input.method,
        uri = input.uri,
        query = input.query,
    );
    let scope = format!("{date}/{}/{}/aws4_request", input.region, input.service);
    let string_to_sign = format!(
        "AWS4-HMAC-SHA256\n{}\n{scope}\n{}",
        input.amz_date,
        hex_encode(&Sha256::digest(canonical.as_bytes()))
    );
    let signing_key = derive_signing_key(input.secret_key, date, input.region, input.service)?;
    let signature = hex_encode(&hmac_sha256(&signing_key, string_to_sign.as_bytes())?);
    let authorization = format!(
        "AWS4-HMAC-SHA256 Credential={}/{}, SignedHeaders={signed_headers}, Signature={signature}",
        input.access_key, scope
    );
    Ok(SigV4Output {
        authorization,
        payload_hash,
        signature,
    })
}

fn derive_signing_key(
    secret: &str,
    date: &str,
    region: &str,
    service: &str,
) -> Result<[u8; 32], String> {
    let secret = format!("AWS4{secret}");
    let date_key = hmac_sha256(secret.as_bytes(), date.as_bytes())?;
    let region_key = hmac_sha256(&date_key, region.as_bytes())?;
    let service_key = hmac_sha256(&region_key, service.as_bytes())?;
    hmac_sha256(&service_key, b"aws4_request")
}

fn hmac_sha256(key: &[u8], data: &[u8]) -> Result<[u8; 32], String> {
    let mut mac = HmacSha256::new_from_slice(key).map_err(|err| format!("aws hmac: {err}"))?;
    mac.update(data);
    let bytes = mac.finalize().into_bytes();
    let mut out = [0u8; 32];
    out.copy_from_slice(&bytes);
    Ok(out)
}

pub fn canonical_query(params: &[(String, String)]) -> String {
    let mut pairs: Vec<(String, String)> = params
        .iter()
        .map(|(key, value)| (aws_encode(key), aws_encode(value)))
        .collect();
    pairs.sort();
    pairs
        .into_iter()
        .map(|(key, value)| format!("{key}={value}"))
        .collect::<Vec<_>>()
        .join("&")
}

pub(crate) fn aws_encode(value: &str) -> String {
    let mut out = String::new();
    for byte in value.bytes() {
        match byte {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => {
                out.push(byte as char);
            }
            _ => out.push_str(&format!("%{byte:02X}")),
        }
    }
    out
}

/// First `<tag>text</tag>` in a Query API XML body.
pub fn xml_text<'a>(xml: &'a str, tag: &str) -> Option<&'a str> {
    let open = format!("<{tag}>");
    let close = format!("</{tag}>");
    let start = xml.find(&open)? + open.len();
    let end = start + xml[start..].find(&close)?;
    Some(&xml[start..end])
}

/// Every `<tag>text</tag>` in document order.
pub fn xml_texts(xml: &str, tag: &str) -> Vec<String> {
    let open = format!("<{tag}>");
    let close = format!("</{tag}>");
    let mut out = Vec::new();
    let mut rest = xml;
    while let Some(start) = rest.find(&open) {
        rest = &rest[start + open.len()..];
        let Some(end) = rest.find(&close) else {
            break;
        };
        out.push(rest[..end].to_string());
        rest = &rest[end + close.len()..];
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sigv4_matches_the_iam_list_users_vector() {
        let signed = sign_v4(&SigV4Input {
            method: "GET",
            host: "iam.amazonaws.com",
            uri: "/",
            query: "Action=ListUsers&Version=2010-05-08",
            extra_headers: &[(
                "content-type",
                "application/x-www-form-urlencoded; charset=utf-8",
            )],
            body: b"",
            amz_date: "20150830T123600Z",
            region: "us-east-1",
            service: "iam",
            access_key: "AKIDEXAMPLE",
            secret_key: "wJalrXUtnFEMI/K7MDENG+bPxRfiCYEXAMPLEKEY",
            session_token: None,
        })
        .unwrap();
        assert_eq!(
            signed.payload_hash,
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        );
        assert_eq!(
            signed.signature,
            "5d672d79c15b13162d9279b0855cfba6789a8edb4c82c400e06b5924a6f2b5d7"
        );
        assert!(signed
            .authorization
            .contains("SignedHeaders=content-type;host;x-amz-date"));
    }

    #[test]
    fn xml_extracts_every_instance_id() {
        let xml = r#"<DescribeInstancesResponse><instancesSet><item><instanceId>i-1</instanceId></item><item><instanceId>i-2</instanceId></item></instancesSet></DescribeInstancesResponse>"#;
        assert_eq!(xml_text(xml, "instanceId"), Some("i-1"));
        assert_eq!(
            xml_texts(xml, "instanceId"),
            vec!["i-1".to_string(), "i-2".to_string()]
        );
        assert!(xml_text(xml, "missing").is_none());
    }

    #[test]
    fn query_encodes_and_sorts() {
        let query = canonical_query(&[
            ("Filter.1.Name".to_string(), "tag:runner".to_string()),
            ("Action".to_string(), "DescribeInstances".to_string()),
        ]);
        assert!(query.starts_with("Action=DescribeInstances&"), "{query}");
        assert!(query.contains("Filter.1.Name=tag%3Arunner"), "{query}");
    }
}
