//! Reservation spend accounting: billable core-hours and estimated
//! cost per host-reservation grant, plus the enterprise
//! [`ReservationHooks`] implementation the daemon installs at boot.
//!
//! Conventions mirror the cloud spend ledger: path-handle ledgers with
//! load-mutate-store ops, epoch-second timestamps, month attribution
//! by grant month. Two deliberate divergences: core-hours accrue with
//! second granularity (no whole-hour round-up — internal transfer
//! pricing, matching the envelope math exactly), and a zero monthly
//! cap means UNENFORCED (budgeting is opt-in restriction on a
//! previously free feature; cf. cloud, where zero denies).

use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use super::audit::{AuditLog, LogLevel};
use runner_core::mcp::reservation::{ReservationHooks, ReservationRequest};
use runner_core::mesh::cloud::ledger::year_month;

/// One reservation's billable lifecycle.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ReservationSpendEntry {
    pub reservation_id: String,
    pub cores: f64,
    pub memory_mb: u64,
    /// Preemption rank label at grant (`"low"`…`"critical"`).
    pub priority: String,
    pub granted_at: u64,
    pub duration_secs: u64,
    /// Unix epoch seconds, or `None` while the lease runs.
    #[serde(default)]
    pub released_at: Option<u64>,
    /// Accelerator cards held (`0` on pre-GPU entries).
    #[serde(default)]
    pub gpu_count: u32,
    /// Accelerator memory held, MiB (`0` on pre-GPU entries).
    #[serde(default)]
    pub vram_mb: u64,
    /// Set when the grant ends by preemption rather than release
    /// or natural expiry (`false` on legacy entries).
    #[serde(default)]
    pub preempted: bool,
}

impl ReservationSpendEntry {
    /// Elapsed billable seconds through `now_secs` (frozen at release).
    pub fn elapsed_secs(&self, now_secs: u64) -> u64 {
        self.released_at
            .unwrap_or(now_secs)
            .saturating_sub(self.granted_at)
    }

    /// Accrued core-hours through `now_secs`.
    pub fn accrued_core_hours(&self, now_secs: u64) -> f64 {
        self.cores * (self.elapsed_secs(now_secs) as f64 / 3600.0)
    }

    /// Accrued USD through `now_secs` at an explicit rate.
    pub fn accrued_cost_usd(&self, now_secs: u64, rate_usd_per_core_hour: f64) -> f64 {
        self.accrued_core_hours(now_secs) * rate_usd_per_core_hour
    }

    /// Accrued cost in fixed-point microdollars (exact rollups;
    /// the `f64` APIs above stay the serialized form).
    pub fn accrued_cost_microdollars(&self, now_secs: u64, rate_usd_per_core_hour: f64) -> i128 {
        usd_to_microdollars(self.accrued_cost_usd(now_secs, rate_usd_per_core_hour))
    }

    /// Estimated total cost if held for the full duration.
    pub fn estimated_total_cost_usd(&self, rate_usd_per_core_hour: f64) -> f64 {
        self.cores * (self.duration_secs as f64 / 3600.0) * rate_usd_per_core_hour
    }
}

/// Default ledger location (`~/.runner/reservation_spend.json`).
pub fn default_ledger_path() -> Option<PathBuf> {
    std::env::var_os("HOME").map(|home| {
        PathBuf::from(home)
            .join(".runner")
            .join("reservation_spend.json")
    })
}

/// Path-only reservation spend ledger handle (see module docs).
#[derive(Debug, Clone)]
pub struct ReservationSpendLedger {
    path: PathBuf,
}

impl ReservationSpendLedger {
    pub fn new(path: PathBuf) -> Self {
        Self { path }
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    pub fn load(&self) -> Result<Vec<ReservationSpendEntry>, String> {
        if !self.path.exists() {
            return Ok(Vec::new());
        }
        let text =
            std::fs::read_to_string(&self.path).map_err(|e| format!("spend ledger read: {e}"))?;
        if text.trim().is_empty() {
            return Ok(Vec::new());
        }
        serde_json::from_str(&text).map_err(|e| format!("spend ledger parse: {e}"))
    }

    pub fn store(&self, entries: &[ReservationSpendEntry]) -> Result<(), String> {
        let _lock = lock_ledger(&self.path, "spend ledger")?;
        self.persist(entries)
    }

    fn persist(&self, entries: &[ReservationSpendEntry]) -> Result<(), String> {
        let text = serde_json::to_string_pretty(entries)
            .map_err(|e| format!("spend ledger encode: {e}"))?;
        write_ledger(&self.path, text.as_bytes(), "spend ledger")
    }

    /// Record a grant (no-op for duplicate ids).
    pub fn record_grant(&self, entry: ReservationSpendEntry) -> Result<(), String> {
        let _lock = lock_ledger(&self.path, "spend ledger")?;
        let mut entries = self.load()?;
        if !entries
            .iter()
            .any(|e| e.reservation_id == entry.reservation_id)
        {
            entries.push(entry);
            self.persist(&entries)?;
        }
        Ok(())
    }

    /// Stamp a release (no-op for unknown ids).
    pub fn record_release(&self, reservation_id: &str, at: u64) -> Result<(), String> {
        let _lock = lock_ledger(&self.path, "spend ledger")?;
        let mut entries = self.load()?;
        if let Some(entry) = entries
            .iter_mut()
            .find(|e| e.reservation_id == reservation_id)
        {
            entry.released_at = Some(at);
            self.persist(&entries)?;
        }
        Ok(())
    }

    /// Stamp a preemption eviction: freezes accrual like
    /// [`Self::record_release`] and flags the entry `preempted`
    /// (no-op for unknown ids).
    pub fn record_preempt(&self, reservation_id: &str, at: u64) -> Result<(), String> {
        let _lock = lock_ledger(&self.path, "spend ledger")?;
        let mut entries = self.load()?;
        if let Some(entry) = entries
            .iter_mut()
            .find(|e| e.reservation_id == reservation_id)
        {
            entry.released_at = Some(at);
            entry.preempted = true;
            self.persist(&entries)?;
        }
        Ok(())
    }

    /// Total USD accrued by entries granted in (year, month), priced
    /// at an explicit rate.
    pub fn month_spend(
        &self,
        year: i32,
        month: u32,
        now_secs: u64,
        rate_usd_per_core_hour: f64,
    ) -> Result<f64, String> {
        Ok(self
            .load()?
            .iter()
            .filter(|e| year_month(e.granted_at) == (year, month))
            .map(|e| e.accrued_cost_usd(now_secs, rate_usd_per_core_hour))
            .sum())
    }

    /// Spend for the calendar month containing `now_secs`.
    pub fn current_month_spend(
        &self,
        now_secs: u64,
        rate_usd_per_core_hour: f64,
    ) -> Result<f64, String> {
        let (year, month) = year_month(now_secs);
        self.month_spend(year, month, now_secs, rate_usd_per_core_hour)
    }
}

fn now_secs() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

/// Enterprise accounting: budget gate + ledger + audit trail.
/// Paths are explicit (tests use temp dirs); missing paths degrade
/// gracefully — except the budget gate, which denies when a
/// configured cap cannot be verified.
#[derive(Debug)]
pub struct EnterpriseReservationHooks {
    ledger: Option<ReservationSpendLedger>,
    audit_path: Option<PathBuf>,
    monthly_cap_usd: f64,
    /// Configured transfer price, USD per core-hour.
    rate_usd_per_core_hour: f64,
}

impl EnterpriseReservationHooks {
    pub fn new(
        ledger_path: Option<PathBuf>,
        audit_path: Option<PathBuf>,
        monthly_cap_usd: f64,
        rate_usd_per_core_hour: f64,
    ) -> Self {
        Self {
            ledger: ledger_path.map(ReservationSpendLedger::new),
            audit_path,
            monthly_cap_usd,
            rate_usd_per_core_hour,
        }
    }

    pub fn from_default_paths(monthly_cap_usd: f64, rate_usd_per_core_hour: f64) -> Self {
        Self::new(
            default_ledger_path(),
            super::audit::default_audit_path(),
            monthly_cap_usd,
            rate_usd_per_core_hour,
        )
    }

    /// Best-effort audit append (mirrors every other audit call site:
    /// open failures skip silently, appends never fail).
    fn audit(&self, level: LogLevel, message: String) {
        let Some(path) = &self.audit_path else {
            return;
        };
        if let Ok(mut log) = AuditLog::open(path) {
            log.append(level, "reservation", &message);
        }
    }
}

impl ReservationHooks for EnterpriseReservationHooks {
    fn check_budget(&self, request: &ReservationRequest) -> Result<(), String> {
        if self.monthly_cap_usd <= 0.0 {
            return Ok(());
        }
        let Some(ledger) = &self.ledger else {
            return Err("cannot verify reservation spend: ledger unavailable; \
                 refusing to provision blind"
                .to_string());
        };
        let now = now_secs();
        let spent = ledger
            .current_month_spend(now, self.rate_usd_per_core_hour)
            .map_err(|e| {
            format!("cannot verify reservation spend against the ledger ({e}); refusing to provision blind")
        })?;
        let estimate = request.estimated_cost_usd(self.rate_usd_per_core_hour);
        if spent + estimate > self.monthly_cap_usd {
            return Err(format!(
                "reservation estimated ${estimate:.2} exceeds remaining monthly budget \
                 ${:.2} of ${:.2} cap",
                (self.monthly_cap_usd - spent).max(0.0),
                self.monthly_cap_usd
            ));
        }
        Ok(())
    }

    fn on_grant(
        &self,
        reservation: &runner_core::governor::supervisor::Reservation,
        request: &ReservationRequest,
    ) -> Result<(), String> {
        let priority = serde_json::to_value(reservation.priority)
            .ok()
            .and_then(|v| v.as_str().map(str::to_string))
            .unwrap_or_else(|| "normal".to_string());
        if let Some(ledger) = &self.ledger {
            // GPU dimensions stay zero: the grant carries no
            // accelerator shape, so nothing billable is claimed.
            ledger.record_grant(ReservationSpendEntry {
                reservation_id: reservation.id.clone(),
                cores: reservation.cores,
                memory_mb: reservation.ram_mb,
                priority: priority.clone(),
                granted_at: now_secs(),
                duration_secs: request.duration_secs,
                released_at: None,
                gpu_count: 0,
                vram_mb: 0,
                preempted: false,
            })?;
        }
        self.audit(
            LogLevel::Info,
            format!(
                "granted {}: {} cores, {} MiB, {priority} priority, est ${:.2}",
                reservation.id,
                reservation.cores,
                reservation.ram_mb,
                request.estimated_cost_usd(self.rate_usd_per_core_hour),
            ),
        );
        Ok(())
    }

    fn on_release(
        &self,
        reservation: &runner_core::governor::supervisor::Reservation,
    ) -> Result<(), String> {
        if let Some(ledger) = &self.ledger {
            ledger.record_release(&reservation.id, now_secs())?;
        }
        self.audit(LogLevel::Info, format!("released {}", reservation.id));
        Ok(())
    }

    fn on_released(&self, reservation_id: &str) -> Result<(), String> {
        if let Some(ledger) = &self.ledger {
            ledger.record_release(reservation_id, now_secs())?;
        }
        self.audit(
            LogLevel::Info,
            format!("reservation {reservation_id} expired naturally; headroom reclaimed"),
        );
        Ok(())
    }

    fn on_preempt(
        &self,
        victim_ids: &[String],
        incoming: &ReservationRequest,
    ) -> Result<(), String> {
        // Freeze every victim's accrual the moment it is evicted:
        // without this stamp a preempted grant accrues phantom
        // core-hours forever. Stamps land before the audit line so
        // a failed write never logs a lie, and the error
        // propagates fail-closed (the caller rolls the grant back).
        if let Some(ledger) = &self.ledger {
            let now = now_secs();
            for victim_id in victim_ids {
                ledger.record_preempt(victim_id, now)?;
            }
        }
        self.audit(
            LogLevel::Warn,
            format!(
                "preempted [{}] for {} cores, {} MiB at {:?} priority",
                victim_ids.join(", "),
                incoming.cores,
                incoming.memory_mb,
                incoming.priority,
            ),
        );
        Ok(())
    }
}

/// One finished job's cost, attributed to a tenant and a UTC month.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ChargebackEntry {
    pub entry_id: String,
    pub tenant: String,
    pub job_id: String,
    pub provider: String,
    pub cores: f64,
    pub duration_secs: u64,
    pub compute_usd: f64,
    pub cloud_usd: f64,
    pub total_usd: f64,
    pub recorded_at_secs: u64,
    /// Accelerator cards consumed (`0` on pre-GPU entries).
    #[serde(default)]
    pub gpu_count: u32,
    /// Accelerator memory consumed, MiB (`0` on pre-GPU entries).
    #[serde(default)]
    pub vram_mb: u64,
    /// Set when the job ended by preemption (`false` on legacy
    /// entries).
    #[serde(default)]
    pub preempted: bool,
}

impl ChargebackEntry {
    /// Total cost in fixed-point microdollars (exact rollups;
    /// the `f64` fields stay the serialized form).
    pub fn total_microdollars(&self) -> i128 {
        usd_to_microdollars(self.total_usd)
    }
}

/// Microdollars per USD: the fixed-point factor behind
/// [`usd_to_microdollars`] and [`microdollars_to_usd`].
pub const MICRODOLLARS_PER_USD: i128 = 1_000_000;

/// Convert USD to fixed-point microdollars (rounded). The
/// saturating float-to-int cast maps NaN to `0` and infinities
/// to the `i128` extremes instead of trapping.
pub fn usd_to_microdollars(usd: f64) -> i128 {
    (usd * MICRODOLLARS_PER_USD as f64).round() as i128
}

/// Convert fixed-point microdollars back to USD.
pub fn microdollars_to_usd(microdollars: i128) -> f64 {
    microdollars as f64 / MICRODOLLARS_PER_USD as f64
}

/// One tenant's rollup for a single UTC month.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct TenantChargebackReport {
    pub tenant: String,
    pub month: String,
    pub jobs_count: u64,
    pub core_hours: f64,
    pub compute_usd: f64,
    pub cloud_usd: f64,
    pub total_usd: f64,
    pub monthly_budget_usd: f64,
    /// `budget - total` when a budget is set. `0` when the budget is unlimited.
    pub budget_remaining_usd: f64,
    pub over_budget: bool,
}

/// Default ledger (`~/.runner/chargeback.json`).
pub fn default_chargeback_path() -> Option<PathBuf> {
    std::env::var_os("HOME").map(|home| PathBuf::from(home).join(".runner").join("chargeback.json"))
}

/// Path-only chargeback ledger. Writes are temp file, sync, then rename.
#[derive(Debug, Clone)]
pub struct ChargebackLedger {
    path: PathBuf,
}

impl ChargebackLedger {
    pub fn new(path: PathBuf) -> Self {
        Self { path }
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    pub fn load(&self) -> Result<Vec<ChargebackEntry>, String> {
        if !self.path.exists() {
            return Ok(Vec::new());
        }
        let text =
            std::fs::read_to_string(&self.path).map_err(|err| format!("chargeback read: {err}"))?;
        if text.trim().is_empty() {
            return Ok(Vec::new());
        }
        serde_json::from_str(&text).map_err(|err| format!("chargeback parse: {err}"))
    }

    fn persist(&self, entries: &[ChargebackEntry]) -> Result<(), String> {
        let text = serde_json::to_string_pretty(entries)
            .map_err(|err| format!("chargeback encode: {err}"))?;
        write_ledger(&self.path, text.as_bytes(), "chargeback")
    }

    /// Append one entry. A repeated `entry_id` is a no-op and returns `false`.
    pub fn record(&self, entry: ChargebackEntry) -> Result<bool, String> {
        let _lock = lock_ledger(&self.path, "chargeback")?;
        let mut entries = self.load()?;
        if entries.iter().any(|row| row.entry_id == entry.entry_id) {
            return Ok(false);
        }
        entries.push(entry);
        self.persist(&entries)?;
        Ok(true)
    }
}

fn lock_ledger(path: &Path, what: &str) -> Result<runner_core::auth::store::StoreLock, String> {
    runner_core::auth::store::acquire_path_lock(path).map_err(|err| format!("{what} lock: {err}"))
}

fn write_ledger(path: &Path, bytes: &[u8], what: &str) -> Result<(), String> {
    runner_core::auth::store::atomic_private_write(path, bytes)
        .map_err(|err| format!("{what} write: {err}"))
}

/// `YYYY-MM` for a UTC month. Rejects month `0` and month `13`.
pub fn month_label(year: i32, month: u32) -> Result<String, String> {
    if !(1..=12).contains(&month) {
        return Err(format!("month {month} is outside 1..=12"));
    }
    Ok(format!("{year:04}-{month:02}"))
}

/// Parse `YYYY-MM`.
pub fn parse_month_label(text: &str) -> Result<(i32, u32), String> {
    let mut parts = text.trim().split('-');
    let year_text = parts
        .next()
        .filter(|part| !part.is_empty())
        .ok_or_else(|| format!("month '{text}' must be YYYY-MM"))?;
    let month_text = parts
        .next()
        .filter(|part| !part.is_empty())
        .ok_or_else(|| format!("month '{text}' must be YYYY-MM"))?;
    if parts.next().is_some() {
        return Err(format!("month '{text}' must be YYYY-MM"));
    }
    let year: i32 = year_text
        .parse()
        .map_err(|_| format!("month '{text}' must be YYYY-MM"))?;
    let month: u32 = month_text
        .parse()
        .map_err(|_| format!("month '{text}' must be YYYY-MM"))?;
    month_label(year, month)?;
    Ok((year, month))
}

/// Roll one UTC month up by tenant. Rows are sorted by tenant name.
/// A tenant filter with no rows still yields one zero report so the
/// budget is visible.
pub fn chargeback_rollup(
    entries: &[ChargebackEntry],
    policy: &super::policy::FleetPolicy,
    year: i32,
    month: u32,
    tenant: Option<&str>,
) -> Result<Vec<TenantChargebackReport>, String> {
    let label = month_label(year, month)?;
    let mut totals: std::collections::BTreeMap<String, TenantChargebackReport> =
        std::collections::BTreeMap::new();
    for entry in entries {
        if year_month(entry.recorded_at_secs) != (year, month) {
            continue;
        }
        if let Some(only) = tenant {
            if entry.tenant != only {
                continue;
            }
        }
        let row = totals
            .entry(entry.tenant.clone())
            .or_insert_with(|| empty_report(&entry.tenant, &label, policy));
        row.jobs_count = row.jobs_count.saturating_add(1);
        row.core_hours += entry.cores * (entry.duration_secs as f64) / 3600.0;
        row.compute_usd += entry.compute_usd;
        row.cloud_usd += entry.cloud_usd;
        row.total_usd += entry.total_usd;
    }
    if let Some(only) = tenant {
        totals
            .entry(only.to_string())
            .or_insert_with(|| empty_report(only, &label, policy));
    }
    let mut rows: Vec<TenantChargebackReport> = totals.into_values().collect();
    for row in &mut rows {
        apply_budget(row, policy);
    }
    Ok(rows)
}

fn empty_report(
    tenant: &str,
    month: &str,
    policy: &super::policy::FleetPolicy,
) -> TenantChargebackReport {
    TenantChargebackReport {
        tenant: tenant.to_string(),
        month: month.to_string(),
        jobs_count: 0,
        core_hours: 0.0,
        compute_usd: 0.0,
        cloud_usd: 0.0,
        total_usd: 0.0,
        monthly_budget_usd: policy.monthly_budget_for(tenant),
        budget_remaining_usd: 0.0,
        over_budget: false,
    }
}

fn apply_budget(row: &mut TenantChargebackReport, policy: &super::policy::FleetPolicy) {
    let budget = policy.monthly_budget_for(&row.tenant);
    row.monthly_budget_usd = budget;
    if budget > 0.0 && budget.is_finite() {
        row.budget_remaining_usd = budget - row.total_usd;
        row.over_budget = row.total_usd > budget;
    } else {
        row.budget_remaining_usd = 0.0;
        row.over_budget = false;
    }
}

/// Stable JSON document. Tenants are already sorted by [`chargeback_rollup`].
pub fn render_chargeback_json(rows: &[TenantChargebackReport]) -> Result<String, String> {
    serde_json::to_string_pretty(rows).map_err(|err| format!("chargeback json: {err}"))
}

/// RFC 4180 CSV. Commas, quotes, and newlines are quoted. A cell that
/// starts with `=`, `+`, `-`, or `@` is prefixed with `'` so a spreadsheet
/// does not treat it as a formula.
pub fn render_chargeback_csv(rows: &[TenantChargebackReport]) -> String {
    let mut out = String::from(
        "tenant,month,jobs_count,core_hours,compute_usd,cloud_usd,total_usd,monthly_budget_usd,budget_remaining_usd,over_budget\n",
    );
    for row in rows {
        let cells = [
            csv_cell(&row.tenant),
            csv_cell(&row.month),
            csv_cell(&row.jobs_count.to_string()),
            csv_cell(&row.core_hours.to_string()),
            csv_cell(&row.compute_usd.to_string()),
            csv_cell(&row.cloud_usd.to_string()),
            csv_cell(&row.total_usd.to_string()),
            csv_cell(&row.monthly_budget_usd.to_string()),
            csv_cell(&row.budget_remaining_usd.to_string()),
            csv_cell(if row.over_budget { "true" } else { "false" }),
        ];
        out.push_str(&cells.join(","));
        out.push('\n');
    }
    out
}

/// Plain text used by `runner policy chargeback --format text`.
pub fn render_chargeback_text(rows: &[TenantChargebackReport]) -> String {
    if rows.is_empty() {
        return "no chargeback rows\n".to_string();
    }
    let mut out = String::new();
    for row in rows {
        out.push_str(&format!(
            "tenant '{}' {}: {} jobs, {} core-hours, compute ${}, cloud ${}, total ${}, budget ${}, remaining ${}, over_budget {}\n",
            row.tenant,
            row.month,
            row.jobs_count,
            row.core_hours,
            row.compute_usd,
            row.cloud_usd,
            row.total_usd,
            row.monthly_budget_usd,
            row.budget_remaining_usd,
            row.over_budget,
        ));
    }
    out
}

fn csv_cell(value: &str) -> String {
    let text = if value.starts_with(['=', '+', '-', '@']) {
        format!("'{value}")
    } else {
        value.to_string()
    };
    if text.contains(['"', ',', '\n', '\r']) {
        format!("\"{}\"", text.replace('"', "\"\""))
    } else {
        text
    }
}

/// Load policy and ledger, then render `text`, `json`, or `csv`.
pub fn chargeback_document(
    policy: &super::policy::FleetPolicy,
    entries: &[ChargebackEntry],
    year: i32,
    month: u32,
    tenant: Option<&str>,
    format: &str,
) -> Result<String, String> {
    let rows = chargeback_rollup(entries, policy, year, month, tenant)?;
    match format.trim().to_ascii_lowercase().as_str() {
        "text" => Ok(render_chargeback_text(&rows)),
        "json" => render_chargeback_json(&rows),
        "csv" => Ok(render_chargeback_csv(&rows)),
        other => Err(format!(
            "chargeback format '{other}' must be text, json, or csv"
        )),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use runner_core::config::DEFAULT_HOST_CORE_HOUR_USD;
    use runner_core::governor::supervisor::ReservationPriority;

    /// 2026-11-16T00:00:00Z.
    const NOV_16: u64 = 1_794_787_200;
    /// 2026-12-16T00:00:00Z.
    const DEC_16: u64 = NOV_16 + 30 * 86_400;

    fn temp_dir(tag: &str) -> runner_core::test_support::TempDir {
        runner_core::test_support::TempDir::new(tag).unwrap()
    }

    /// Retry one ledger write while it fails on lock contention
    /// (bounded): the hammer tests pin "no lost writes", not
    /// "every acquisition wins within one 2s flock budget" —
    /// under full-workspace parallel load a waiter can starve
    /// past the fixed retry budget while a holder fsyncs.
    /// Non-lock errors fail immediately; attempts are bounded so
    /// a genuinely wedged lock still fails loudly.
    fn retry_on_lock<T>(mut write: impl FnMut() -> Result<T, String>) -> Result<T, String> {
        const ATTEMPTS: u32 = 10;
        let mut attempt = 0;
        loop {
            match write() {
                Ok(value) => return Ok(value),
                Err(err) if err.contains("lock:") && attempt < ATTEMPTS => {
                    attempt += 1;
                    std::thread::sleep(std::time::Duration::from_millis(50));
                }
                Err(err) => return Err(err),
            }
        }
    }

    fn entry(id: &str, cores: f64, granted_at: u64, duration_secs: u64) -> ReservationSpendEntry {
        ReservationSpendEntry {
            reservation_id: id.to_string(),
            cores,
            memory_mb: 1024,
            priority: "normal".to_string(),
            granted_at,
            duration_secs,
            released_at: None,
            gpu_count: 0,
            vram_mb: 0,
            preempted: false,
        }
    }

    #[test]
    fn entry_math_accrues_and_freezes_at_release() {
        let mut e = entry("r1", 2.0, NOV_16, 7200);
        // One hour in: 2 core-hours at the nominal rate.
        assert_eq!(e.accrued_core_hours(NOV_16 + 3600), 2.0);
        assert_eq!(
            e.accrued_cost_usd(NOV_16 + 3600, DEFAULT_HOST_CORE_HOUR_USD),
            2.0 * DEFAULT_HOST_CORE_HOUR_USD
        );
        assert_eq!(
            e.estimated_total_cost_usd(DEFAULT_HOST_CORE_HOUR_USD),
            4.0 * DEFAULT_HOST_CORE_HOUR_USD
        );
        // Release freezes accrual: far-future cost equals release cost.
        e.released_at = Some(NOV_16 + 3600);
        assert_eq!(
            e.accrued_cost_usd(NOV_16 + 100_000, DEFAULT_HOST_CORE_HOUR_USD),
            e.accrued_cost_usd(NOV_16 + 3600, DEFAULT_HOST_CORE_HOUR_USD)
        );
    }

    #[test]
    fn ledger_roundtrip_attributes_by_grant_month() {
        let dir = temp_dir("spend-ledger");
        let ledger = ReservationSpendLedger::new(dir.path().join("spend.json"));
        assert_eq!(
            ledger
                .current_month_spend(NOV_16 + 3600, DEFAULT_HOST_CORE_HOUR_USD)
                .unwrap(),
            0.0
        );
        ledger
            .record_grant(entry("nov", 2.0, NOV_16, 7200))
            .unwrap();
        ledger
            .record_grant(entry("dec", 2.0, DEC_16, 7200))
            .unwrap();
        // Duplicate grant is a no-op (idempotent agents).
        ledger
            .record_grant(entry("nov", 2.0, NOV_16, 7200))
            .unwrap();
        assert_eq!(ledger.load().unwrap().len(), 2);
        // Only the November grant counts toward November spend.
        let spend = ledger
            .current_month_spend(NOV_16 + 3600, DEFAULT_HOST_CORE_HOUR_USD)
            .unwrap();
        assert_eq!(spend, 2.0 * DEFAULT_HOST_CORE_HOUR_USD);
        // Unknown release is a no-op.
        ledger.record_release("ghost", NOV_16 + 10).unwrap();
        ledger.record_release("nov", NOV_16 + 3600).unwrap();
        let loaded = ledger.load().unwrap();
        assert_eq!(
            loaded
                .iter()
                .find(|e| e.reservation_id == "nov")
                .unwrap()
                .released_at,
            Some(NOV_16 + 3600)
        );
    }

    fn hooks_with_cap(
        dir: &runner_core::test_support::TempDir,
        cap: f64,
    ) -> EnterpriseReservationHooks {
        EnterpriseReservationHooks::new(
            Some(dir.path().join("spend.json")),
            Some(dir.path().join("audit.jsonl")),
            cap,
            DEFAULT_HOST_CORE_HOUR_USD,
        )
    }

    fn request(cores: f64, secs: u64) -> ReservationRequest {
        ReservationRequest {
            cores,
            memory_mb: 1024,
            priority: ReservationPriority::Normal,
            duration_secs: secs,
            reason: "t".to_string(),
        }
    }

    #[test]
    fn budget_gate_enforces_remaining_cap() {
        let dir = temp_dir("spend-budget");
        // 2 cores x 1h x $0.05 = $0.10 estimate.
        let hooks = hooks_with_cap(&dir, 0.05);
        let err = hooks.check_budget(&request(2.0, 3600)).unwrap_err();
        assert!(err.contains("exceeds remaining monthly budget"), "{err}");
        let hooks = hooks_with_cap(&dir, 10.0);
        assert!(hooks.check_budget(&request(2.0, 3600)).is_ok());
        // Zero cap means unenforced (deliberate cloud divergence).
        let hooks = hooks_with_cap(&dir, 0.0);
        assert!(hooks.check_budget(&request(1024.0, 604_800)).is_ok());
    }

    #[test]
    fn budget_gate_prices_with_configured_rate() {
        let dir = temp_dir("spend-rate");
        // 2 cores x 1h = 2 core-hours: $0.10 at the nominal rate, $0.20
        // at a doubled configured rate.
        let nominal = hooks_with_cap(&dir, 0.15);
        assert!(nominal.check_budget(&request(2.0, 3600)).is_ok());
        let priced = EnterpriseReservationHooks::new(
            Some(dir.path().join("spend.json")),
            Some(dir.path().join("audit.jsonl")),
            0.15,
            2.0 * DEFAULT_HOST_CORE_HOUR_USD,
        );
        let err = priced.check_budget(&request(2.0, 3600)).unwrap_err();
        assert!(err.contains("exceeds remaining monthly budget"), "{err}");
    }

    #[test]
    fn budget_gate_denies_unreadable_ledger() {
        let dir = temp_dir("spend-corrupt");
        std::fs::write(dir.path().join("spend.json"), "{not json").unwrap();
        let hooks = hooks_with_cap(&dir, 10.0);
        let err = hooks.check_budget(&request(1.0, 60)).unwrap_err();
        assert!(err.contains("refusing to provision blind"), "{err}");
    }

    #[test]
    fn natural_expiry_stamps_ledger_and_audits_reclaim() {
        use runner_core::governor::supervisor::{ReservationPriority, SupervisorState};
        use runner_core::mcp::reservation::ReservationHooks;
        use std::sync::Arc;
        use std::time::{Duration, Instant};

        let dir = temp_dir("spend-expiry");
        let mut state = SupervisorState::new();
        state.set_reservation_hooks(Arc::new(hooks_with_cap(&dir, 0.0)));
        let now = Instant::now();
        // Seed the ledger the way on_grant would, then expire.
        let reservation = state.reserve(
            2.0,
            2048,
            Duration::from_secs(1),
            "t".into(),
            ReservationPriority::Normal,
            now,
        );
        let hooks = hooks_with_cap(&dir, 0.0);
        hooks.on_grant(&reservation, &request(2.0, 3600)).unwrap();
        state.prune_expired(now + Duration::from_secs(2));
        // Ledger stamped released; audit carries the exact reclaim line.
        let ledger = ReservationSpendLedger::new(dir.path().join("spend.json"));
        let entries = ledger.load().unwrap();
        assert_eq!(entries.len(), 1);
        assert!(entries[0].released_at.is_some());
        let trail = std::fs::read_to_string(dir.path().join("audit.jsonl")).unwrap();
        assert!(
            trail.contains(&format!(
                "reservation {} expired naturally; headroom reclaimed",
                reservation.id
            )),
            "{trail}"
        );
        let log = super::super::audit::AuditLog::open(&dir.path().join("audit.jsonl")).unwrap();
        assert!(log.verify());
    }

    #[test]
    fn grant_release_preempt_record_ledger_and_audit() {
        use runner_core::governor::supervisor::Reservation;
        let dir = temp_dir("spend-hooks");
        let hooks = hooks_with_cap(&dir, 0.0);
        let reservation = Reservation {
            id: "res-7".to_string(),
            cores: 2.0,
            ram_mb: 2048,
            reason: "t".to_string(),
            expires_at: std::time::Instant::now() + std::time::Duration::from_secs(60),
            priority: ReservationPriority::High,
        };
        hooks.on_grant(&reservation, &request(2.0, 3600)).unwrap();
        hooks
            .on_preempt(&["res-1".to_string()], &request(4.0, 60))
            .unwrap();
        hooks.on_release(&reservation).unwrap();
        // Ledger: stamped release + intact entry.
        let ledger = ReservationSpendLedger::new(dir.path().join("spend.json"));
        let entries = ledger.load().unwrap();
        assert_eq!(entries.len(), 1);
        assert!(entries[0].released_at.is_some());
        // Audit: chained trail with all three events.
        let log = super::super::audit::AuditLog::open(&dir.path().join("audit.jsonl")).unwrap();
        assert!(log.verify());
        let trail = std::fs::read_to_string(dir.path().join("audit.jsonl")).unwrap();
        assert!(trail.contains("granted res-7"), "{trail}");
        assert!(trail.contains("preempted [res-1]"), "{trail}");
        assert!(trail.contains("released res-7"), "{trail}");
    }

    #[test]
    fn preempt_freezes_victim_accrual_and_flags_preempted() {
        let dir = temp_dir("spend-preempt");
        let hooks = hooks_with_cap(&dir, 0.0);
        let ledger = ReservationSpendLedger::new(dir.path().join("spend.json"));
        ledger
            .record_grant(entry("victim", 2.0, NOV_16, 7200))
            .unwrap();
        hooks
            .on_preempt(&["victim".to_string()], &request(4.0, 60))
            .unwrap();
        let entries = ledger.load().unwrap();
        assert_eq!(entries.len(), 1);
        let victim = &entries[0];
        assert!(victim.released_at.is_some());
        assert!(victim.preempted);
        // Accrual froze at eviction: the far future costs no more
        // than the release instant (no phantom core-hours).
        let frozen = victim.released_at.unwrap();
        assert_eq!(
            victim.accrued_cost_usd(u64::MAX, DEFAULT_HOST_CORE_HOUR_USD),
            victim.accrued_cost_usd(frozen, DEFAULT_HOST_CORE_HOUR_USD)
        );
        let trail = std::fs::read_to_string(dir.path().join("audit.jsonl")).unwrap();
        assert!(trail.contains("preempted [victim]"), "{trail}");
    }

    #[test]
    fn preempt_of_unknown_victim_is_a_noop() {
        let dir = temp_dir("spend-preempt-ghost");
        let hooks = hooks_with_cap(&dir, 0.0);
        hooks
            .on_preempt(&["ghost".to_string()], &request(4.0, 60))
            .unwrap();
        let ledger = ReservationSpendLedger::new(dir.path().join("spend.json"));
        assert!(ledger.load().unwrap().is_empty());
        let trail = std::fs::read_to_string(dir.path().join("audit.jsonl")).unwrap();
        assert!(trail.contains("preempted [ghost]"), "{trail}");
    }

    #[test]
    fn preempt_propagates_ledger_failures_fail_closed() {
        let dir = temp_dir("spend-preempt-corrupt");
        std::fs::write(dir.path().join("spend.json"), "{not json").unwrap();
        let hooks = hooks_with_cap(&dir, 0.0);
        let err = hooks
            .on_preempt(&["victim".to_string()], &request(4.0, 60))
            .unwrap_err();
        assert!(err.contains("spend ledger parse"), "{err}");
        // Stamps land before the audit line: a failed write logs
        // nothing at all rather than a lie.
        assert!(!dir.path().join("audit.jsonl").exists());
    }

    #[test]
    fn legacy_entries_deserialize_with_zeroed_dimensions() {
        let spend: ReservationSpendEntry = serde_json::from_value(serde_json::json!({
            "reservation_id": "r-legacy",
            "cores": 2.0,
            "memory_mb": 1024,
            "priority": "low",
            "granted_at": NOV_16,
            "duration_secs": 3600,
            "released_at": null,
        }))
        .unwrap();
        assert_eq!(spend.gpu_count, 0);
        assert_eq!(spend.vram_mb, 0);
        assert!(!spend.preempted);
        // Identical accrual to a fully-specified twin.
        let mut twin = entry("r-legacy", 2.0, NOV_16, 3600);
        twin.priority = "low".to_string();
        assert_eq!(
            spend.accrued_cost_usd(NOV_16 + 3600, DEFAULT_HOST_CORE_HOUR_USD),
            twin.accrued_cost_usd(NOV_16 + 3600, DEFAULT_HOST_CORE_HOUR_USD)
        );
        let chargeback: ChargebackEntry = serde_json::from_value(serde_json::json!({
            "entry_id": "e-legacy",
            "tenant": "acme",
            "job_id": "job-e-legacy",
            "provider": "github",
            "cores": 2.0,
            "duration_secs": 3600,
            "compute_usd": 4.0,
            "cloud_usd": 1.0,
            "total_usd": 5.0,
            "recorded_at_secs": NOV_16,
        }))
        .unwrap();
        assert_eq!(chargeback.gpu_count, 0);
        assert_eq!(chargeback.vram_mb, 0);
        assert!(!chargeback.preempted);
        assert_eq!(chargeback.total_microdollars(), 5_000_000);
    }

    #[test]
    fn microdollar_conversions_round_trip_and_clamp() {
        assert_eq!(MICRODOLLARS_PER_USD, 1_000_000);
        assert_eq!(usd_to_microdollars(0.05), 50_000);
        assert_eq!(usd_to_microdollars(1.0), 1_000_000);
        assert_eq!(usd_to_microdollars(0.0000004), 0);
        assert_eq!(microdollars_to_usd(50_000), 0.05);
        assert_eq!(microdollars_to_usd(-1_000_000), -1.0);
        // Non-finite inputs clamp instead of trapping.
        assert_eq!(usd_to_microdollars(f64::NAN), 0);
        assert_eq!(usd_to_microdollars(f64::INFINITY), i128::MAX);
        assert_eq!(usd_to_microdollars(f64::NEG_INFINITY), i128::MIN);
        // Entry helpers agree with the f64 math.
        let e = entry("r1", 2.0, NOV_16, 7200);
        assert_eq!(
            e.accrued_cost_microdollars(NOV_16 + 3600, DEFAULT_HOST_CORE_HOUR_USD),
            usd_to_microdollars(2.0 * DEFAULT_HOST_CORE_HOUR_USD)
        );
    }

    fn charge(
        id: &str,
        tenant: &str,
        cores: f64,
        secs: u64,
        compute: f64,
        cloud: f64,
        at: u64,
    ) -> ChargebackEntry {
        ChargebackEntry {
            entry_id: id.to_string(),
            tenant: tenant.to_string(),
            job_id: format!("job-{id}"),
            provider: "github".to_string(),
            cores,
            duration_secs: secs,
            compute_usd: compute,
            cloud_usd: cloud,
            total_usd: compute + cloud,
            recorded_at_secs: at,
            gpu_count: 0,
            vram_mb: 0,
            preempted: false,
        }
    }

    #[test]
    fn chargeback_dedup_month_rollup_and_csv_are_safe() {
        use super::super::policy::FleetPolicy;
        let dir = temp_dir("chargeback");
        let path = dir.path().join("chargeback.json");
        let ledger = ChargebackLedger::new(path.clone());
        assert!(ledger
            .record(charge("e1", "=cmd", 2.0, 3600, 4.0, 1.0, NOV_16))
            .unwrap());
        assert!(!ledger
            .record(charge("e1", "=cmd", 9.0, 1, 99.0, 0.0, NOV_16))
            .unwrap());
        assert!(ledger
            .record(charge("e2", "acme, \"x\"", 1.0, 1800, 1.0, 0.0, NOV_16))
            .unwrap());
        assert!(ledger
            .record(charge("e3", "other", 1.0, 3600, 1.0, 0.0, DEC_16))
            .unwrap());
        std::fs::write(dir.path().join("chargeback.json.tmp"), b"not json").unwrap();
        let loaded = ChargebackLedger::new(path).load().unwrap();
        assert_eq!(loaded.len(), 3);

        let mut policy = FleetPolicy::permissive();
        policy.default_monthly_budget_usd = 20.0;
        policy.tenants.push(super::super::policy::TenantPolicy {
            tenant: "=cmd".to_string(),
            max_cores: 0.0,
            max_ram_mb: 0,
            providers: Vec::new(),
            allow_cloud_burst: true,
            max_concurrent_jobs: 0,
            monthly_budget_usd: 3.0,
            max_cloud_spend_usd: 0.0,
            rate_usd_per_core_hour: Some(0.5),
        });
        let (year, month) = year_month(NOV_16);
        let rows = chargeback_rollup(&loaded, &policy, year, month, None).unwrap();
        assert_eq!(rows.len(), 2);
        assert_eq!(rows[0].tenant, "=cmd");
        assert_eq!(rows[0].jobs_count, 1);
        assert_eq!(rows[0].core_hours, 2.0);
        assert_eq!(rows[0].total_usd, 5.0);
        assert!(rows[0].over_budget);
        assert_eq!(rows[0].budget_remaining_usd, 3.0 - 5.0);
        assert_eq!(rows[1].tenant, "acme, \"x\"");
        assert!(!rows[1].over_budget);

        let csv = render_chargeback_csv(&rows);
        assert!(csv.contains("'=cmd"), "{csv}");
        assert!(csv.contains("\"acme, \"\"x\"\"\""), "{csv}");
        assert!(csv.contains("'-2"), "{csv}");
        let json = render_chargeback_json(&rows).unwrap();
        assert!(json.contains("\"tenant\": \"=cmd\""));
        let text =
            chargeback_document(&policy, &loaded, year, month, Some("=cmd"), "text").unwrap();
        assert!(text.contains("tenant '=cmd'"));
        assert!(text.contains("over_budget true"));
        assert!(chargeback_document(&policy, &loaded, year, month, None, "yaml").is_err());
        assert!(parse_month_label("2026-11").is_ok());
        assert!(parse_month_label("2026-13").is_err());
        assert!(parse_month_label("nope").is_err());
    }

    #[tokio::test]
    async fn chargeback_http_requires_a_viewer() {
        use crate::control_plane::auth::SessionStore;
        use crate::control_plane::fleet::FleetRegistry;
        use crate::control_plane::server::{serve_on, AppState};
        use std::time::Duration;

        let dir = temp_dir("chargeback-http");
        let policy_path = dir.path().join("fleet-policy.toml");
        std::fs::write(
            &policy_path,
            "default_monthly_budget_usd = 10\n[[tenants]]\ntenant = \"acme\"\nmax_cores = 2\nmax_ram_mb = 1024\nmonthly_budget_usd = 4\n",
        )
        .unwrap();
        let ledger_path = dir.path().join("chargeback.json");
        let ledger = ChargebackLedger::new(ledger_path.clone());
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|elapsed| elapsed.as_secs())
            .unwrap_or(0);
        ledger
            .record(charge("h1", "acme", 1.0, 3600, 1.5, 0.5, now))
            .unwrap();
        let sessions = SessionStore::new(Duration::from_secs(60));
        let viewer = sessions
            .create(Some("view@example".to_string()), vec![])
            .await;
        let state = AppState::new(FleetRegistry::new(), sessions, None, None, None, None)
            .with_chargeback(Some(policy_path), Some(ledger_path));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let base = format!("http://{}", listener.local_addr().unwrap());
        tokio::spawn(async move {
            let _ = serve_on(listener, state).await;
        });
        let http = reqwest::Client::new();
        let missing = http
            .get(format!("{base}/api/v1/chargeback"))
            .send()
            .await
            .unwrap();
        assert_eq!(missing.status(), reqwest::StatusCode::UNAUTHORIZED);

        let json = http
            .get(format!("{base}/api/v1/chargeback?tenant=acme&format=json"))
            .header("authorization", format!("Bearer {}", viewer.token))
            .send()
            .await
            .unwrap();
        assert_eq!(json.status(), reqwest::StatusCode::OK);
        let body = json.text().await.unwrap();
        assert!(body.contains("\"tenant\": \"acme\""), "{body}");
        assert!(body.contains("\"total_usd\": 2.0"), "{body}");

        let csv = http
            .get(format!("{base}/api/v1/chargeback?format=csv"))
            .header("authorization", format!("Bearer {}", viewer.token))
            .send()
            .await
            .unwrap();
        assert_eq!(csv.status(), reqwest::StatusCode::OK);
        let csv_body = csv.text().await.unwrap();
        assert!(csv_body.contains("tenant,month"), "{csv_body}");
        assert!(csv_body.contains("acme"), "{csv_body}");
    }

    #[test]
    fn concurrent_reservation_grants_lose_no_writes() {
        let dir = temp_dir("spend-race");
        let ledger = ReservationSpendLedger::new(dir.path().join("spend.json"));
        const THREADS: usize = 8;
        const EACH: usize = 20;
        std::thread::scope(|scope| {
            for thread in 0..THREADS {
                let ledger = ledger.clone();
                scope.spawn(move || {
                    for index in 0..EACH {
                        retry_on_lock(|| {
                            ledger.record_grant(entry(
                                &format!("t{thread}-{index}"),
                                1.0,
                                NOV_16,
                                60,
                            ))
                        })
                        .unwrap();
                    }
                });
            }
        });
        let loaded = ledger.load().unwrap();
        assert_eq!(loaded.len(), THREADS * EACH);
        assert!(runner_core::auth::store::lock_path_for(ledger.path()).is_file());
    }

    #[test]
    fn concurrent_chargeback_records_lose_no_writes() {
        let dir = temp_dir("chargeback-race");
        let ledger = ChargebackLedger::new(dir.path().join("chargeback.json"));
        const THREADS: usize = 8;
        const EACH: usize = 20;
        std::thread::scope(|scope| {
            for thread in 0..THREADS {
                let ledger = ledger.clone();
                scope.spawn(move || {
                    for index in 0..EACH {
                        let inserted = retry_on_lock(|| {
                            ledger.record(charge(
                                &format!("e{thread}-{index}"),
                                "acme",
                                1.0,
                                60,
                                0.1,
                                0.0,
                                NOV_16,
                            ))
                        })
                        .unwrap();
                        assert!(inserted);
                    }
                });
            }
        });
        let loaded = ledger.load().unwrap();
        assert_eq!(loaded.len(), THREADS * EACH);
        assert!(runner_core::auth::store::lock_path_for(ledger.path()).is_file());
    }
}
