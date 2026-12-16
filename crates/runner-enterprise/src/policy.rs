//! Multi-tenant fleet policy: per-tenant resource ceilings, provider
//! allow-lists, and cloud-burst gates evaluated before dispatch.

use serde::{Deserialize, Serialize};

/// Resource + provider envelope for one tenant.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct TenantPolicy {
    pub tenant: String,
    pub max_cores: f64,
    pub max_ram_mb: u64,
    /// Provider names this tenant may consume (`github`, `local`, ...).
    /// Empty means all providers allowed.
    #[serde(default)]
    pub providers: Vec<String>,
    /// Whether cloud bursting is allowed for this tenant.
    #[serde(default = "default_true")]
    pub allow_cloud_burst: bool,
    /// `0` means unlimited. Missing keys in old policy files stay unlimited.
    #[serde(default)]
    pub max_concurrent_jobs: u32,
    /// `0.0` means unlimited monthly compute plus cloud spend.
    #[serde(default)]
    pub monthly_budget_usd: f64,
    /// `0.0` means unlimited cloud spend. Checked only when the request bursts.
    #[serde(default)]
    pub max_cloud_spend_usd: f64,
    /// Transfer price for this tenant. `None` leaves pricing to the caller.
    #[serde(default)]
    pub rate_usd_per_core_hour: Option<f64>,
}

fn default_true() -> bool {
    true
}

/// Fleet-wide policy with per-tenant overrides.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct FleetPolicy {
    #[serde(default)]
    pub default_max_cores: f64,
    #[serde(default)]
    pub default_max_ram_mb: u64,
    /// `0` means unlimited concurrent jobs for tenants without their own row.
    #[serde(default)]
    pub default_max_concurrent_jobs: u32,
    /// `0.0` means no monthly budget for tenants without their own row.
    #[serde(default)]
    pub default_monthly_budget_usd: f64,
    #[serde(default)]
    pub tenants: Vec<TenantPolicy>,
}

impl FleetPolicy {
    /// Permissive default: 0 cores/RAM means "no ceiling".
    pub fn permissive() -> Self {
        Self::default()
    }
}

/// Default fleet policy file (`~/.config/runner/fleet-policy.toml`).
pub fn default_policy_path() -> Option<std::path::PathBuf> {
    std::env::var_os("HOME").map(|home| {
        std::path::PathBuf::from(home)
            .join(".config")
            .join("runner")
            .join("fleet-policy.toml")
    })
}

/// Load a fleet policy.
///
/// Cap on policy file reads: policies are small TOML, never megabytes.
pub const MAX_POLICY_FILE_BYTES: usize = 1024 * 1024;

/// A missing file is permissive. An existing file that cannot be read
/// or parsed is an error (fail closed). The path is judged without
/// following links (leaf only, so symlinked ancestors keep working);
/// symlinks, non-regular files, and oversize files fail closed
/// instead of feeding the parser.
pub fn load_checked(path: &std::path::Path) -> Result<(FleetPolicy, String), String> {
    let meta = match std::fs::symlink_metadata(path) {
        Ok(meta) => meta,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
            return Ok((
                FleetPolicy::permissive(),
                format!(
                    "no policy file at {} — permissive fleet defaults",
                    path.display()
                ),
            ));
        }
        Err(err) => {
            return Err(format!("unreadable {} ({err})", path.display()));
        }
    };
    if meta.file_type().is_symlink() {
        return Err(format!(
            "refusing symlink policy {}: resolve the link to a regular file",
            path.display()
        ));
    }
    if !meta.file_type().is_file() {
        return Err(format!(
            "refusing non-regular policy {}: expected a regular file",
            path.display()
        ));
    }
    let file = std::fs::File::open(path)
        .map_err(|err| format!("unreadable {} ({err})", path.display()))?;
    // Re-verify the opened fd: open and check are two syscalls, so
    // a swapped path must fail here instead. (No `O_NOFOLLOW`:
    // `runner-enterprise` has no `libc` dependency.)
    if !file
        .metadata()
        .map_err(|err| format!("unreadable {} ({err})", path.display()))?
        .file_type()
        .is_file()
    {
        return Err(format!(
            "refusing non-regular policy {}: expected a regular file",
            path.display()
        ));
    }
    use std::io::Read as _;
    let mut bytes = Vec::new();
    file.take(MAX_POLICY_FILE_BYTES as u64 + 1)
        .read_to_end(&mut bytes)
        .map_err(|err| format!("unreadable {} ({err})", path.display()))?;
    if bytes.len() > MAX_POLICY_FILE_BYTES {
        return Err(format!(
            "policy file exceeds {MAX_POLICY_FILE_BYTES} bytes: {}",
            path.display()
        ));
    }
    let text =
        String::from_utf8(bytes).map_err(|err| format!("unreadable {} ({err})", path.display()))?;
    let policy = toml::from_str::<FleetPolicy>(&text)
        .map_err(|err| format!("rejecting {} ({err})", path.display()))?;
    Ok((
        policy,
        format!("loaded fleet policy from {}", path.display()),
    ))
}

/// Compatibility loader: a present but unreadable or unparseable file
/// still returns [`FleetPolicy::permissive`], with the failure in the note.
/// Critical paths use [`load_checked`] and fail closed instead.
pub fn load_or_permissive(path: &std::path::Path) -> (FleetPolicy, String) {
    match load_checked(path) {
        Ok(pair) => pair,
        Err(err) => (
            FleetPolicy::permissive(),
            format!("{err} — permissive fleet defaults"),
        ),
    }
}

/// Human-readable inspection of ceilings, provider allow-lists,
/// concurrency caps, USD budgets, and cloud-burst gates.
pub fn describe(policy: &FleetPolicy) -> String {
    let mut out = String::new();
    out.push_str(&format!(
        "fleet defaults: {} cores, {} MB RAM, {} concurrent jobs, {} USD/month\n",
        ceiling(policy.default_max_cores),
        ceiling_mb(policy.default_max_ram_mb),
        ceiling_jobs(policy.default_max_concurrent_jobs),
        ceiling_usd(policy.default_monthly_budget_usd),
    ));
    if policy.tenants.is_empty() {
        out.push_str("tenants: none configured (fleet defaults apply to all)\n");
    } else {
        for tenant in &policy.tenants {
            let providers = if tenant.providers.is_empty() {
                "all".to_string()
            } else {
                tenant.providers.join(", ")
            };
            let rate = match tenant.rate_usd_per_core_hour {
                Some(rate) => format!("{rate} USD/core-hour"),
                None => "unset".to_string(),
            };
            out.push_str(&format!(
                "tenant '{}': {} cores, {} MB RAM, providers [{}], cloud burst: {}, {} concurrent jobs, {} USD/month, {} USD cloud, rate {}\n",
                tenant.tenant,
                ceiling(tenant.max_cores),
                ceiling_mb(tenant.max_ram_mb),
                providers,
                if tenant.allow_cloud_burst {
                    "allowed"
                } else {
                    "denied"
                },
                ceiling_jobs(tenant.max_concurrent_jobs),
                ceiling_usd(tenant.monthly_budget_usd),
                ceiling_usd(tenant.max_cloud_spend_usd),
                rate,
            ));
        }
    }
    out
}

fn ceiling(cores: f64) -> String {
    if cores > 0.0 {
        format!("{cores}")
    } else {
        "unlimited".to_string()
    }
}

fn ceiling_mb(ram_mb: u64) -> String {
    if ram_mb > 0 {
        format!("{ram_mb}")
    } else {
        "unlimited".to_string()
    }
}

fn ceiling_jobs(jobs: u32) -> String {
    if jobs > 0 {
        format!("{jobs}")
    } else {
        "unlimited".to_string()
    }
}

fn ceiling_usd(amount: f64) -> String {
    if amount > 0.0 && amount.is_finite() {
        format!("{amount}")
    } else {
        "unlimited".to_string()
    }
}

/// Live counters the quota gate reads. Dollars are month-to-date.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct TenantUsage {
    pub active_jobs: u32,
    pub month_compute_usd: f64,
    pub month_cloud_usd: f64,
}

struct EffectiveQuota {
    max_concurrent_jobs: u32,
    monthly_budget_usd: f64,
    max_cloud_spend_usd: f64,
}

impl FleetPolicy {
    fn quota_for(&self, tenant: &str) -> EffectiveQuota {
        match self.tenant_policy(tenant) {
            Some(row) => EffectiveQuota {
                max_concurrent_jobs: row.max_concurrent_jobs,
                monthly_budget_usd: row.monthly_budget_usd,
                max_cloud_spend_usd: row.max_cloud_spend_usd,
            },
            None => EffectiveQuota {
                max_concurrent_jobs: self.default_max_concurrent_jobs,
                monthly_budget_usd: self.default_monthly_budget_usd,
                max_cloud_spend_usd: 0.0,
            },
        }
    }

    /// Monthly budget used by chargeback: the tenant row, or the fleet
    /// default when the tenant is unknown.
    pub fn monthly_budget_for(&self, tenant: &str) -> f64 {
        self.quota_for(tenant).monthly_budget_usd
    }

    /// Ceilings from [`Self::evaluate`], then concurrency and USD quotas.
    /// `0` caps are unlimited. A positive budget denies non-finite money.
    pub fn evaluate_with_usage(
        &self,
        req: &JobRequest,
        usage: &TenantUsage,
        est_compute_usd: f64,
        est_cloud_usd: f64,
    ) -> PolicyDecision {
        let base = self.evaluate(req);
        if !base.allowed() {
            return base;
        }
        let quota = self.quota_for(&req.tenant);
        if quota.max_concurrent_jobs > 0 && usage.active_jobs >= quota.max_concurrent_jobs {
            return PolicyDecision::Deny(format!(
                "tenant '{}' has {} active jobs, cap is {}",
                req.tenant, usage.active_jobs, quota.max_concurrent_jobs
            ));
        }
        if quota.monthly_budget_usd > 0.0 {
            let amounts = [
                usage.month_compute_usd,
                usage.month_cloud_usd,
                est_compute_usd,
                est_cloud_usd,
            ];
            if amounts.iter().any(|amount| !amount.is_finite()) {
                return PolicyDecision::Deny(format!(
                    "tenant '{}' budget check refused a non-finite amount",
                    req.tenant
                ));
            }
            let projected =
                usage.month_compute_usd + usage.month_cloud_usd + est_compute_usd + est_cloud_usd;
            if !projected.is_finite() || projected > quota.monthly_budget_usd {
                return PolicyDecision::Deny(format!(
                    "tenant '{}' projected ${projected} exceeds monthly budget ${}",
                    req.tenant, quota.monthly_budget_usd
                ));
            }
        }
        if req.cloud && quota.max_cloud_spend_usd > 0.0 {
            if !usage.month_cloud_usd.is_finite() || !est_cloud_usd.is_finite() {
                return PolicyDecision::Deny(format!(
                    "tenant '{}' cloud budget check refused a non-finite amount",
                    req.tenant
                ));
            }
            let projected = usage.month_cloud_usd + est_cloud_usd;
            if !projected.is_finite() || projected > quota.max_cloud_spend_usd {
                return PolicyDecision::Deny(format!(
                    "tenant '{}' projected cloud ${projected} exceeds cap ${}",
                    req.tenant, quota.max_cloud_spend_usd
                ));
            }
        }
        PolicyDecision::Allow
    }
}

/// A dispatch request awaiting a policy decision.
#[derive(Debug, Clone)]
pub struct JobRequest {
    pub tenant: String,
    pub cores: f64,
    pub ram_mb: u64,
    pub provider: String,
    pub cloud: bool,
}

/// Policy verdict.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PolicyDecision {
    Allow,
    Deny(String),
}

impl PolicyDecision {
    pub fn allowed(&self) -> bool {
        matches!(self, PolicyDecision::Allow)
    }
}

impl FleetPolicy {
    fn tenant_policy(&self, tenant: &str) -> Option<&TenantPolicy> {
        self.tenants.iter().find(|t| t.tenant == tenant)
    }

    /// Evaluate a dispatch request against fleet + tenant ceilings.
    /// Unknown tenants fall back to the fleet defaults.
    pub fn evaluate(&self, req: &JobRequest) -> PolicyDecision {
        let (max_cores, max_ram_mb, providers, allow_cloud) = match self.tenant_policy(&req.tenant)
        {
            Some(t) => (
                t.max_cores,
                t.max_ram_mb,
                t.providers.clone(),
                t.allow_cloud_burst,
            ),
            None => (
                self.default_max_cores,
                self.default_max_ram_mb,
                Vec::new(),
                true,
            ),
        };
        if max_cores > 0.0 && req.cores > max_cores {
            return PolicyDecision::Deny(format!(
                "tenant '{}' requests {cores} cores, ceiling is {max_cores}",
                req.tenant,
                cores = req.cores,
            ));
        }
        if max_ram_mb > 0 && req.ram_mb > max_ram_mb {
            return PolicyDecision::Deny(format!(
                "tenant '{}' requests {}MB RAM, ceiling is {max_ram_mb}MB",
                req.tenant, req.ram_mb,
            ));
        }
        if !providers.is_empty() && !providers.iter().any(|p| p == &req.provider) {
            return PolicyDecision::Deny(format!(
                "tenant '{}' may not use provider '{}'",
                req.tenant, req.provider,
            ));
        }
        if req.cloud && !allow_cloud {
            return PolicyDecision::Deny(
                format!("tenant '{}' may not burst to cloud", req.tenant,),
            );
        }
        PolicyDecision::Allow
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn policy() -> FleetPolicy {
        FleetPolicy {
            default_max_cores: 8.0,
            default_max_ram_mb: 16384,
            default_max_concurrent_jobs: 0,
            default_monthly_budget_usd: 0.0,
            tenants: vec![TenantPolicy {
                tenant: "acme".to_string(),
                max_cores: 2.0,
                max_ram_mb: 4096,
                providers: vec!["github".to_string()],
                allow_cloud_burst: false,
                max_concurrent_jobs: 0,
                monthly_budget_usd: 0.0,
                max_cloud_spend_usd: 0.0,
                rate_usd_per_core_hour: None,
            }],
        }
    }

    fn req(tenant: &str, cores: f64, ram_mb: u64, provider: &str, cloud: bool) -> JobRequest {
        JobRequest {
            tenant: tenant.to_string(),
            cores,
            ram_mb,
            provider: provider.to_string(),
            cloud,
        }
    }

    #[test]
    fn tenant_ceilings_provider_and_burst_gates() {
        let policy = policy();
        assert!(policy
            .evaluate(&req("acme", 2.0, 2048, "github", false))
            .allowed());
        assert!(!policy
            .evaluate(&req("acme", 4.0, 2048, "github", false))
            .allowed());
        assert!(!policy
            .evaluate(&req("acme", 2.0, 8192, "github", false))
            .allowed());
        assert!(!policy
            .evaluate(&req("acme", 2.0, 2048, "gitlab", false))
            .allowed());
        assert!(!policy
            .evaluate(&req("acme", 2.0, 2048, "github", true))
            .allowed());
    }

    #[test]
    fn unknown_tenants_fall_back_to_fleet_defaults() {
        let policy = policy();
        assert!(policy
            .evaluate(&req("newco", 8.0, 16384, "bitbucket", true))
            .allowed());
        assert!(!policy
            .evaluate(&req("newco", 16.0, 1024, "github", false))
            .allowed());
    }

    fn usage(active_jobs: u32, compute: f64, cloud: f64) -> TenantUsage {
        TenantUsage {
            active_jobs,
            month_compute_usd: compute,
            month_cloud_usd: cloud,
        }
    }

    #[test]
    fn concurrency_budget_and_unknown_tenant_quotas() {
        let mut policy = policy();
        policy.default_max_concurrent_jobs = 2;
        policy.default_monthly_budget_usd = 10.0;
        policy.tenants[0].max_concurrent_jobs = 1;
        policy.tenants[0].monthly_budget_usd = 5.0;
        policy.tenants[0].max_cloud_spend_usd = 1.0;
        policy.tenants[0].allow_cloud_burst = true;

        let acme = req("acme", 1.0, 512, "github", false);
        assert!(policy
            .evaluate_with_usage(&acme, &usage(0, 0.0, 0.0), 1.0, 0.0)
            .allowed());
        assert!(!policy
            .evaluate_with_usage(&acme, &usage(1, 0.0, 0.0), 0.0, 0.0)
            .allowed());
        assert!(!policy
            .evaluate_with_usage(&acme, &usage(0, 4.5, 0.0), 1.0, 0.0)
            .allowed());
        assert!(!policy
            .evaluate_with_usage(&acme, &usage(0, f64::NAN, 0.0), 0.0, 0.0)
            .allowed());
        assert!(!policy
            .evaluate_with_usage(&acme, &usage(0, f64::INFINITY, 0.0), 0.0, 0.0)
            .allowed());

        let burst = req("acme", 1.0, 512, "github", true);
        assert!(policy
            .evaluate_with_usage(&burst, &usage(0, 0.0, 0.4), 0.0, 0.5)
            .allowed());
        assert!(!policy
            .evaluate_with_usage(&burst, &usage(0, 0.0, 0.8), 0.0, 0.3)
            .allowed());
        assert!(!policy
            .evaluate_with_usage(&burst, &usage(0, 0.0, f64::NAN), 0.0, 0.1)
            .allowed());
        // A host-only job does not trip the cloud cap, even when
        // month-to-date cloud spend is already over that cap.
        assert!(policy
            .evaluate_with_usage(&acme, &usage(0, 0.0, 1.5), 0.0, 0.0)
            .allowed());

        let unknown = req("newco", 1.0, 512, "github", true);
        assert!(policy
            .evaluate_with_usage(&unknown, &usage(1, 0.0, 0.0), 1.0, 0.0)
            .allowed());
        assert!(!policy
            .evaluate_with_usage(&unknown, &usage(2, 0.0, 0.0), 0.0, 0.0)
            .allowed());
        assert!(!policy
            .evaluate_with_usage(&unknown, &usage(0, 9.0, 0.0), 2.0, 0.0)
            .allowed());
        // Unknown tenants do not inherit a cloud cap. This stays under
        // the fleet monthly budget, so only a cloud cap could deny it.
        assert!(policy
            .evaluate_with_usage(&unknown, &usage(0, 0.0, 4.0), 0.0, 4.0)
            .allowed());

        let rendered = describe(&policy);
        assert!(rendered.contains("concurrent jobs"));
        assert!(rendered.contains("USD/month"));
        assert!(rendered.contains("USD cloud"));
    }

    #[test]
    fn old_policy_toml_keeps_unlimited_quotas() {
        let policy: FleetPolicy = toml::from_str(
            "default_max_cores = 4\n[[tenants]]\ntenant = \"acme\"\nmax_cores = 1\nmax_ram_mb = 512\n",
        )
        .unwrap();
        assert_eq!(policy.default_max_concurrent_jobs, 0);
        assert_eq!(policy.default_monthly_budget_usd, 0.0);
        assert_eq!(policy.tenants[0].max_concurrent_jobs, 0);
        assert_eq!(policy.tenants[0].monthly_budget_usd, 0.0);
        assert_eq!(policy.tenants[0].max_cloud_spend_usd, 0.0);
        assert_eq!(policy.tenants[0].rate_usd_per_core_hour, None);
        assert!(policy
            .evaluate_with_usage(
                &req("acme", 1.0, 256, "github", true),
                &usage(100, f64::NAN, f64::NAN),
                f64::NAN,
                f64::NAN,
            )
            .allowed());
    }

    #[test]
    fn existing_corrupt_policy_fails_closed() {
        let dir = runner_core::test_support::TempDir::new("policy-closed").unwrap();
        let path = dir.path().join("fleet-policy.toml");
        assert!(load_checked(&path).unwrap().1.contains("no policy file"));

        std::fs::write(&path, "[[tenants\n").unwrap();
        let err = load_checked(&path).unwrap_err();
        assert!(err.contains("rejecting"), "{err}");
        assert!(!err.contains("permissive"), "{err}");

        let (fallback, note) = load_or_permissive(&path);
        assert_eq!(fallback, FleetPolicy::permissive());
        assert!(note.contains("rejecting"), "{note}");
    }

    #[cfg(unix)]
    #[test]
    fn symlinked_policy_fails_closed_without_reading_target() {
        let dir = runner_core::test_support::TempDir::new("policy-link").unwrap();
        let target = dir.path().join("target.toml");
        std::fs::write(&target, "spend_cap_cents = 1\n").unwrap();
        let path = dir.path().join("fleet-policy.toml");
        std::os::unix::fs::symlink(&target, &path).unwrap();
        let err = load_checked(&path).expect_err("link must refuse");
        assert!(err.contains("refusing symlink policy"), "{err}");
        assert!(!err.contains("permissive"), "{err}");
        // The permissive fallback still applies, with the refusal
        // carried in its note — and the target was never read.
        let (fallback, note) = load_or_permissive(&path);
        assert_eq!(fallback, FleetPolicy::permissive());
        assert!(note.contains("refusing symlink policy"), "{note}");
        assert_eq!(std::fs::read(&target).unwrap(), b"spend_cap_cents = 1\n");
    }

    #[test]
    fn non_regular_and_oversize_policy_fail_closed() {
        let dir = runner_core::test_support::TempDir::new("policy-dir").unwrap();
        // A directory at the policy path fails closed.
        let sub = dir.path().join("fleet-policy.toml");
        std::fs::create_dir(&sub).unwrap();
        let err = load_checked(&sub).expect_err("dir must refuse");
        assert!(err.contains("refusing non-regular policy"), "{err}");
        // An oversize policy fails closed before parsing.
        std::fs::remove_dir(&sub).unwrap();
        std::fs::write(&sub, vec![b'#'; MAX_POLICY_FILE_BYTES + 1]).unwrap();
        let err = load_checked(&sub).expect_err("oversize must refuse");
        assert!(err.contains("exceeds"), "{err}");
        // Both surface through the permissive fallback's note.
        let (_, note) = load_or_permissive(&sub);
        assert!(note.contains("exceeds"), "{note}");
    }
}
