//! Official `actions/runner` worker lifecycle.
//!
//! The supervisor caches versioned worker packages (verified against
//! `github.com/actions/runner` releases), then launches ephemeral workers
//! with `./run.sh --jitconfig "<blob>"` — no `config.sh` registration step
//! on the host. The worker accepts exactly one job, then unregisters/exits.

use std::io;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use tokio::process::Command as TokioCommand;

use runner_core::governor::darwin::QosBackend;

/// Privileged root for pre-cached official worker packages.
pub const WORKER_CACHE_ROOT: &str = "/var/cache/runner";
/// Launcher script inside the extracted worker package.
#[cfg(unix)]
pub const RUN_SCRIPT: &str = "./run.sh";
/// Launcher script inside the extracted worker package.
#[cfg(windows)]
pub const RUN_SCRIPT: &str = "run.cmd";

/// Launcher file name for presence checks (`RUN_SCRIPT` without `./`).
#[cfg(unix)]
fn launcher_file_name() -> &'static str {
    "run.sh"
}
/// Launcher file name for presence checks.
#[cfg(windows)]
fn launcher_file_name() -> &'static str {
    "run.cmd"
}
/// Default worker version (verified `actions/runner` release tag).
pub const DEFAULT_WORKER_VERSION: &str = "2.338.2";
/// Absolute ceiling for one worker package download (releases are
/// ~200MB; the cap is a generous backstop, not a quota).
pub const MAX_WORKER_ARCHIVE_BYTES: u64 = 512 * 1024 * 1024;
/// Idle watchdog per download chunk (mirrors the blob stanzas).
const WORKER_CHUNK_TIMEOUT: Duration = Duration::from_secs(15);
/// Connect budget for worker downloads (mirrors the forge clients).
const WORKER_CONNECT_TIMEOUT: Duration = Duration::from_secs(10);

/// Worker-download HTTP client. Redirects are disabled: a `302`
/// from a mirror must surface as an error, never send the fetch to
/// the redirect target. No total timeout (real archives stream for
/// minutes); the per-chunk watchdog in [`stream_download_capped`]
/// keeps a stalled socket from wedging the fetch.
fn build_worker_http_client() -> Result<reqwest::Client, String> {
    reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .connect_timeout(WORKER_CONNECT_TIMEOUT)
        .build()
        .map_err(|err| format!("worker http client build failed: {err}"))
}

/// Worker-mirror URL hygiene: `https` everywhere, `http` strictly
/// for loopback (hermetic mocks). Empty hosts and embedded
/// userinfo fail closed. All errors are static: echoing the URL
/// would print embedded credentials into logs.
fn validate_worker_download_url(url: &str) -> Result<(), String> {
    let parsed = reqwest::Url::parse(url.trim())
        .map_err(|_| "worker download URL is not a URL".to_string())?;
    if !parsed.username().is_empty() || parsed.password().is_some() {
        return Err("worker download URL must not contain user credentials".to_string());
    }
    match parsed.scheme() {
        "https" => {}
        // host_str keeps IPv6 brackets; anything else here is a
        // real remote host, userinfo games included.
        "http" => match parsed.host_str() {
            Some("localhost") | Some("127.0.0.1") | Some("[::1]") => {}
            _ => {
                return Err(
                    "worker download URL must use https (http is loopback-only)".to_string()
                );
            }
        },
        _ => return Err("worker download URL must use http(s)".to_string()),
    }
    if parsed.host_str().is_none_or(|host| host.is_empty()) {
        return Err("worker download URL has no host".to_string());
    }
    Ok(())
}

/// Digest-pin hygiene: 64 ASCII hex chars, checked before any
/// download a malformed pin could never verify.
fn validate_worker_sha256(digest: &str) -> Result<(), String> {
    let digest = digest.trim();
    if digest.len() == 64 && digest.bytes().all(|byte| byte.is_ascii_hexdigit()) {
        return Ok(());
    }
    Err("worker expected_sha256 must be 64 hexadecimal characters".to_string())
}

/// Refuse symlinks at a worker cache dir and its launcher: a
/// planted link must fail the fetch, never serve or receive a
/// hijacked launcher script. Only the leaves are inspected, so a
/// symlinked cache root ancestor keeps working.
fn refuse_worker_cache_symlink(dir: &Path) -> Result<(), String> {
    if is_symlink(dir) {
        return Err(format!(
            "worker cache path is a symlink, refusing: {}",
            dir.display()
        ));
    }
    let launcher = dir.join(launcher_file_name());
    if is_symlink(&launcher) {
        return Err(format!(
            "worker launcher is a symlink, refusing: {}",
            launcher.display()
        ));
    }
    Ok(())
}

/// Unprivileged cache root (`~/.runner/cache/worker/`,
/// `%APPDATA%\runner\cache\worker` on Windows).
pub fn user_cache_root() -> Option<PathBuf> {
    #[cfg(unix)]
    {
        std::env::var_os("HOME").map(|home| {
            PathBuf::from(home)
                .join(".runner")
                .join("cache")
                .join("worker")
        })
    }
    #[cfg(windows)]
    {
        std::env::var_os("APPDATA").map(|dir| {
            PathBuf::from(dir)
                .join("runner")
                .join("cache")
                .join("worker")
        })
    }
}

/// Pick the privileged cache root when writable, else the user cache.
pub fn resolve_cache_root() -> PathBuf {
    let probe = Path::new(WORKER_CACHE_ROOT).join(".runner-write-probe");
    if std::fs::create_dir_all(WORKER_CACHE_ROOT).is_ok() && std::fs::write(&probe, b"").is_ok() {
        let _ = std::fs::remove_file(&probe);
        return PathBuf::from(WORKER_CACHE_ROOT);
    }
    user_cache_root().unwrap_or_else(|| PathBuf::from(WORKER_CACHE_ROOT))
}

/// Resolve `RUNNER_TOOL_CACHE`. Order: configured path, a non-empty
/// environment variable, the platform user cache, then
/// `.runner-toolcache`. A symlink is refused. The directory is created.
pub fn resolve_tool_cache_dir(configured: Option<&Path>) -> Result<PathBuf, String> {
    let path = if let Some(path) = configured {
        path.to_path_buf()
    } else if let Some(env) =
        std::env::var_os("RUNNER_TOOL_CACHE").filter(|value| !value.is_empty())
    {
        PathBuf::from(env)
    } else if let Some(base) = user_cache_base() {
        base.join("runner").join("toolcache")
    } else {
        PathBuf::from(".runner-toolcache")
    };
    if is_symlink(&path) {
        return Err(format!(
            "tool cache path is a symlink, refusing: {}",
            path.display()
        ));
    }
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            std::fs::create_dir_all(parent).map_err(|err| format!("tool cache dir: {err}"))?;
        }
    }
    if !path.exists() {
        std::fs::create_dir(&path).map_err(|err| format!("tool cache dir: {err}"))?;
    }
    if is_symlink(&path) || !path.is_dir() {
        return Err(format!(
            "tool cache path is not a directory, refusing: {}",
            path.display()
        ));
    }
    Ok(path)
}

fn user_cache_base() -> Option<PathBuf> {
    if let Some(xdg) = std::env::var_os("XDG_CACHE_HOME").filter(|dir| !dir.is_empty()) {
        return Some(PathBuf::from(xdg));
    }
    if let Some(home) = std::env::var_os("HOME").filter(|dir| !dir.is_empty()) {
        return Some(PathBuf::from(home).join(".cache"));
    }
    std::env::var_os("LOCALAPPDATA")
        .filter(|dir| !dir.is_empty())
        .map(PathBuf::from)
}

fn is_symlink(path: &Path) -> bool {
    std::fs::symlink_metadata(path)
        .map(|meta| meta.file_type().is_symlink())
        .unwrap_or(false)
}

/// `RUNNER_TOOL_CACHE` pair for a resolved directory.
pub fn tool_cache_pair(dir: &Path) -> (String, String) {
    (
        "RUNNER_TOOL_CACHE".to_string(),
        dir.to_string_lossy().into_owned(),
    )
}

/// Cache directory for one pinned worker version.
pub fn cache_dir(version: &str) -> PathBuf {
    cache_dir_in(&resolve_cache_root(), version)
}

/// Cache directory under an explicit root (tests).
pub fn cache_dir_in(root: &Path, version: &str) -> PathBuf {
    root.join(format!("worker-{version}"))
}

/// Release tarball name, e.g. `actions-runner-linux-x64-2.338.2.tar.gz`
/// (`actions-runner-osx-*` on macOS, `actions-runner-win-*-.zip` on
/// Windows). Names match the `actions/runner` release assets.
#[cfg(target_os = "linux")]
pub fn tarball_name(version: &str, arch: &str) -> String {
    format!("actions-runner-linux-{arch}-{version}.tar.gz")
}

/// macOS release asset (`osx`, not `linux`).
#[cfg(target_os = "macos")]
pub fn tarball_name(version: &str, arch: &str) -> String {
    format!("actions-runner-osx-{arch}-{version}.tar.gz")
}

/// Release archive name, e.g. `actions-runner-win-x64-2.338.2.zip`.
#[cfg(windows)]
pub fn tarball_name(version: &str, arch: &str) -> String {
    format!("actions-runner-win-{arch}-{version}.zip")
}

/// Download URL for a release tarball.
pub fn release_url(version: &str, arch: &str) -> String {
    format!(
        "https://github.com/actions/runner/releases/download/v{version}/{}",
        tarball_name(version, arch)
    )
}

/// Unpack a downloaded worker archive: gzip-tarball on unix, zip on
/// Windows (the `actions/runner` Windows assets ship as `.zip`).
/// Worker-package unpack ceilings (tighter than layer limits:
/// the staged archive is already capped, and worker trees hold
/// thousands of entries, not millions). Shared by the Unix tar
/// extractor and the Windows ZIP preflight.
fn worker_unpack_limits() -> crate::oci::unpack::UnpackLimits {
    crate::oci::unpack::UnpackLimits {
        max_bytes: MAX_WORKER_ARCHIVE_BYTES.saturating_mul(4),
        max_entries: 100_000,
        ratio_floor: 16 * 1024 * 1024,
        max_ratio: 100,
    }
}

/// Bounded worker-package extraction: cumulative bytes, entry
/// count, gzip ratio, and traversal/link escape checks. Stricter
/// than layer unpacking (no whiteouts, no hardlinks, no absolute
/// or `..`-carrying link targets — worker trees need none of
/// them); shares `clean_entry_path` / `ensure_within` /
/// `clear_dest` / `CountingReader` with it.
#[cfg(unix)]
fn extract_archive(stage: &Path, dir: &Path) -> Result<(), String> {
    extract_archive_with_limits(stage, dir, &worker_unpack_limits())
}

/// [`extract_archive`] with explicit limits (tests pin small
/// ceilings; production uses [`worker_unpack_limits`]).
#[cfg(unix)]
fn extract_archive_with_limits(
    stage: &Path,
    dir: &Path,
    limits: &crate::oci::unpack::UnpackLimits,
) -> Result<(), String> {
    use crate::oci::unpack::{
        clean_entry_path, clear_dest, copy_diagnostic, ensure_within, CappedReader, CountingReader,
    };
    use std::io::Read;
    let canonical_root =
        std::fs::canonicalize(dir).map_err(|e| format!("cannot resolve {}: {e}", dir.display()))?;
    let file = std::fs::File::open(stage).map_err(|e| format!("worker stage: {e}"))?;
    let compressed = std::cell::Cell::new(0u64);
    let decoded_bytes = std::cell::Cell::new(0u64);
    let metered = CountingReader {
        inner: file,
        count: &compressed,
    };
    let tar = flate2::read::GzDecoder::new(metered);
    // Shared decoded guard: padding/PAX floods and the streaming
    // ratio trip inside the reader (single-shot extraction, so the
    // configured ceiling is the entering remainder).
    let capped = CappedReader {
        inner: tar,
        consumed: &decoded_bytes,
        cap: limits.max_bytes,
        compressed: &compressed,
        ratio_floor: limits.ratio_floor,
        max_ratio: limits.max_ratio,
    };
    let mut archive = tar::Archive::new(capped);
    let entries = archive
        .entries()
        .map_err(|e| format!("cannot read worker stream: {e}"))?;
    let mut budget = limits.max_bytes;
    let mut seen: u64 = 0;
    for entry in entries {
        let mut entry = entry.map_err(|e| format!("cannot read worker entry: {e}"))?;
        seen += 1;
        if seen > limits.max_entries {
            return Err("worker package exceeds the entry budget".to_string());
        }
        let raw = entry
            .path()
            .map_err(|e| format!("cannot decode entry path: {e}"))?
            .into_owned();
        let clean = clean_entry_path(&raw).map_err(|e| format!("worker package: {e}"))?;
        if clean.as_os_str().is_empty() {
            continue;
        }
        let dest = canonical_root.join(&clean);
        ensure_within(&canonical_root, &dest).map_err(|e| format!("worker package: {e}"))?;
        let kind = entry.header().entry_type();
        if kind.is_dir() {
            clear_dest(&dest)?;
            std::fs::create_dir_all(&dest)
                .map_err(|e| format!("cannot create {}: {e}", dest.display()))?;
        } else if kind.is_file() {
            if let Some(parent) = dest.parent() {
                std::fs::create_dir_all(parent)
                    .map_err(|e| format!("cannot create {}: {e}", parent.display()))?;
            }
            clear_dest(&dest)?;
            let file = std::fs::OpenOptions::new()
                .create(true)
                .write(true)
                .truncate(true)
                .open(&dest)
                .map_err(|e| format!("cannot write {}: {e}", dest.display()))?;
            let mut limited = (&mut entry).take(budget);
            let wrote = {
                use std::io::Write;
                let mut file = file;
                let copied = std::io::copy(&mut limited, &mut file);
                let wrote = match copied {
                    Ok(wrote) => wrote,
                    Err(e) => {
                        drop(file);
                        let _ = std::fs::remove_file(&dest);
                        return Err(copy_diagnostic(
                            "worker package",
                            decoded_bytes.get(),
                            limits.max_bytes,
                            compressed.get(),
                            limits,
                            &dest,
                            &e,
                        ));
                    }
                };
                file.flush()
                    .map_err(|e| format!("cannot write {}: {e}", dest.display()))?;
                wrote
            };
            budget = budget.saturating_sub(wrote);
            let mut probe = [0u8; 1];
            if entry
                .read(&mut probe)
                .map_err(|e| format!("cannot read worker stream: {e}"))?
                != 0
            {
                let _ = std::fs::remove_file(&dest);
                return Err("worker package exceeds the byte budget".to_string());
            }
            {
                use std::os::unix::fs::PermissionsExt;
                if let Ok(mode) = entry.header().mode() {
                    let _ = std::fs::set_permissions(
                        &dest,
                        std::fs::Permissions::from_mode(mode & 0o777),
                    );
                }
            }
        } else if kind.is_symlink() {
            let target = entry
                .link_name()
                .map_err(|e| format!("cannot decode link target: {e}"))?
                .ok_or_else(|| format!("symlink without target: {}", dest.display()))?
                .into_owned();
            // Strict link bodies: relative, `..`-free (no upward
            // traversal, even redirected through planted links).
            // Resolvable targets must also land inside the root;
            // dangling `..`-free targets can only descend from an
            // already-confined parent, so they pass.
            if target.is_absolute()
                || target.components().any(|c| {
                    !matches!(
                        c,
                        std::path::Component::Normal(_) | std::path::Component::CurDir
                    )
                })
            {
                return Err(format!(
                    "worker package symlink escapes root: {}",
                    dest.display()
                ));
            }
            if let Some(parent) = dest.parent() {
                std::fs::create_dir_all(parent)
                    .map_err(|e| format!("cannot create {}: {e}", parent.display()))?;
                if let Ok(resolved) = std::fs::canonicalize(parent.join(&target)) {
                    if !resolved.starts_with(&canonical_root) {
                        return Err(format!(
                            "worker package symlink escapes root: {}",
                            dest.display()
                        ));
                    }
                }
            }
            clear_dest(&dest)?;
            std::os::unix::fs::symlink(&target, &dest)
                .map_err(|e| format!("cannot link {}: {e}", dest.display()))?;
        } else {
            return Err(format!(
                "unsupported worker entry {:?}: {}",
                kind,
                dest.display()
            ));
        }
    }
    Ok(())
}

/// Unpack a downloaded worker archive: gzip-tarball on unix, zip on
/// Windows (the `actions/runner` Windows assets ship as `.zip`).
/// Quote one path for PowerShell single-quoted strings (embedded
/// quotes doubled; backslashes are literal there). Portable on
/// purpose: production use is Windows-only, but the unit test below
/// runs on Linux CI.
#[cfg_attr(unix, allow(dead_code))]
fn ps_quote(path: &Path) -> String {
    format!("'{}'", path.display().to_string().replace('\'', "''"))
}

/// ZIP structural ceilings for the preflight read itself (the
/// central directory is untrusted input — never slurp it whole).
/// 64MB covers ~1M entries; EOCD + comment tail is 64KB + 22B.
const MAX_ZIP_CENTRAL_DIR_BYTES: u64 = 64 * 1024 * 1024;
const ZIP_EOCD_TAIL_BYTES: u64 = 66 * 1024;

/// Parsed end-of-central-directory: entry count plus the central
/// directory's file range. Multi-disk and ZIP64 archives refuse
/// outright (worker packages are neither).
struct ZipEocd {
    entries: u64,
    cd_offset: u64,
    cd_size: u64,
}

/// Preflight verdict: accepted central-directory totals.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ZipPreflight {
    entries: u64,
    compressed: u64,
    uncompressed: u64,
}

fn zip_u16_at(bytes: &[u8], at: usize) -> Result<u16, String> {
    bytes
        .get(at..at + 2)
        .and_then(|pair| <[u8; 2]>::try_from(pair).ok())
        .map(u16::from_le_bytes)
        .ok_or_else(|| "worker package: truncated zip structure".to_string())
}

fn zip_u32_at(bytes: &[u8], at: usize) -> Result<u32, String> {
    bytes
        .get(at..at + 4)
        .and_then(|quad| <[u8; 4]>::try_from(quad).ok())
        .map(u32::from_le_bytes)
        .ok_or_else(|| "worker package: truncated zip structure".to_string())
}

/// Locate the end-of-central-directory in the file tail (last
/// signature wins: comments may embed the magic) and validate its
/// shape. `tail` MUST be the file's last `min(total_len, 66KB)`
/// bytes (both callers slice exactly that); pure over bytes.
fn find_zip_eocd(tail: &[u8], total_len: u64) -> Result<ZipEocd, String> {
    const EOCD_SIG: [u8; 4] = 0x0605_4b50u32.to_le_bytes();
    const EOCD_LEN: usize = 22;
    let mut at = None;
    for start in 0..tail.len().saturating_add(1).saturating_sub(EOCD_LEN) {
        if tail[start..start + 4] == EOCD_SIG {
            at = Some(start);
        }
    }
    let Some(at) = at else {
        return Err("worker package: zip end-of-central-directory not found".to_string());
    };
    let record = &tail[at..];
    if record.len() < EOCD_LEN {
        return Err("worker package: truncated zip end record".to_string());
    }
    let entries = zip_u16_at(record, 10)? as u64;
    let cd_size = zip_u32_at(record, 12)? as u64;
    let cd_offset = zip_u32_at(record, 16)? as u64;
    if zip_u16_at(record, 4)? != 0 || zip_u16_at(record, 6)? != 0 {
        return Err("worker package: multi-disk zip archives refused".to_string());
    }
    if entries == 0xFFFF || cd_size == 0xFFFF_FFFF || cd_offset == 0xFFFF_FFFF {
        return Err("worker package: zip64 archives refused".to_string());
    }
    if cd_offset.saturating_add(cd_size) > total_len {
        return Err("worker package: zip central directory out of range".to_string());
    }
    // The EOCD must actually END the file (modulo comment): a
    // trailing garbage tail hides a second archive.
    let comment_len = zip_u16_at(record, 20)? as usize;
    if at + EOCD_LEN + comment_len != tail.len() {
        return Err("worker package: trailing bytes after zip end record".to_string());
    }
    Ok(ZipEocd {
        entries,
        cd_offset,
        cd_size,
    })
}

/// Metering sink for Deflate verification: counts decoded
/// output and fails the stream the moment the running ratio
/// trips, so bombs abort mid-decode instead of after.
struct RatioMeter {
    out_this_entry: u64,
    comp_total: u64,
    uncomp_prior: u64,
    floor: u64,
    ratio: u64,
    tripped: bool,
}

impl std::io::Write for RatioMeter {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        self.out_this_entry += buf.len() as u64;
        let total = self.uncomp_prior + self.out_this_entry;
        if total > self.floor && total > self.comp_total.max(1).saturating_mul(self.ratio) {
            self.tripped = true;
            return Err(std::io::Error::new(
                std::io::ErrorKind::QuotaExceeded,
                "worker package exceeds the decompression ratio",
            ));
        }
        Ok(buf.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

/// Check one central directory against `limits`: full entry
/// bounds, Zip64-sentinel + `:`/`NUL` refusal, local-header
/// verification, method allowlist, and metered Deflate output
/// (declared sizes are never trusted). `reader` provides random
/// access to the archive for header/data verification.
fn check_zip_central_dir<R: std::io::Read + std::io::Seek>(
    reader: &mut R,
    cd: &[u8],
    eocd: &ZipEocd,
    limits: &crate::oci::unpack::UnpackLimits,
) -> Result<ZipPreflight, String> {
    use crate::oci::unpack::clean_entry_path;
    const ENTRY_SIG: [u8; 4] = 0x0201_4b50u32.to_le_bytes();
    const ENTRY_FIXED: usize = 46;
    let mut entries: u64 = 0;
    let mut compressed: u64 = 0;
    let mut uncompressed: u64 = 0;
    let mut at: usize = 0;
    while at < cd.len() {
        if cd.len() - at < ENTRY_FIXED || cd[at..at + 4] != ENTRY_SIG {
            return Err("worker package: malformed zip central directory".to_string());
        }
        let record = &cd[at..];
        let method = zip_u16_at(record, 10)?;
        let comp_size = zip_u32_at(record, 20)? as u64;
        let uncomp_size = zip_u32_at(record, 24)? as u64;
        let name_len = zip_u16_at(record, 28)? as usize;
        let extra_len = zip_u16_at(record, 30)? as usize;
        let comment_len = zip_u16_at(record, 32)? as usize;
        let local_offset = zip_u32_at(record, 42)? as u64;
        // Full-record bounds: truncated extra/comment tails refuse
        // instead of silently dropping trailing records.
        let record_len = ENTRY_FIXED + name_len + extra_len + comment_len;
        if cd.len() - at < record_len {
            return Err("worker package: truncated zip central record".to_string());
        }
        // Per-entry Zip64 sentinels refuse outright.
        if comp_size == 0xFFFF_FFFF || uncomp_size == 0xFFFF_FFFF {
            return Err("worker package: zip64 entry refused".to_string());
        }
        let name_bytes = &cd[at + ENTRY_FIXED..at + ENTRY_FIXED + name_len];
        if name_bytes.contains(&0) {
            return Err("worker package: NUL byte in zip entry name".to_string());
        }
        // Windows-bound names: backslashes separate there even
        // though tests run on Linux, so normalize first; colons
        // refuse outright (drive spellings like `./C:/x`, NTFS ADS
        // `sub/a:b`); then the shared cleaner refuses `..` and
        // absolute spellings.
        let raw_name = String::from_utf8_lossy(name_bytes).replace('\\', "/");
        if raw_name.contains(':') {
            return Err(format!(
                "worker package zip entry has drive/ADS colon: {raw_name}"
            ));
        }
        if raw_name.is_empty() {
            return Err("worker package: empty zip entry name".to_string());
        }
        clean_entry_path(std::path::Path::new(&raw_name))
            .map_err(|e| format!("worker package: {e}"))?;
        entries += 1;
        if entries > limits.max_entries {
            return Err("worker package exceeds the entry budget".to_string());
        }
        // Local-header verification: signature, method, and name
        // must match the central record (a CD-only forgery that
        // `Expand-Archive` would read differently fails here).
        verify_zip_local_header(reader, local_offset, &raw_name, method)?;
        // Only Stored (exact sizes) and Deflate (metered decode);
        // anything else (imploded, shrunk, encrypted blobs with
        // exotic methods) refuses outright.
        let actual_out = match method {
            0 => {
                if comp_size != uncomp_size {
                    return Err("worker package: stored entry size mismatch".to_string());
                }
                uncomp_size
            }
            8 => meter_deflate_entry(
                reader,
                local_offset,
                comp_size,
                uncomp_size,
                compressed,
                uncompressed,
                limits,
            )?,
            _ => {
                return Err(format!(
                    "worker package: unsupported zip method {method} for {raw_name}"
                ))
            }
        };
        compressed = compressed.saturating_add(comp_size);
        uncompressed = uncompressed.saturating_add(actual_out);
        if uncompressed > limits.max_bytes {
            return Err("worker package exceeds the byte budget".to_string());
        }
        if uncompressed > limits.ratio_floor
            && uncompressed > compressed.max(1).saturating_mul(limits.max_ratio)
        {
            return Err("worker package exceeds the decompression ratio".to_string());
        }
        at += record_len;
    }
    if entries != eocd.entries {
        return Err("worker package: zip entry count disagrees with end record".to_string());
    }
    Ok(ZipPreflight {
        entries,
        compressed,
        uncompressed,
    })
}

/// Verify one local file header against its central record: seek
/// to the claimed offset, check the signature and method, and
/// require the stored filename to match byte-for-byte.
fn verify_zip_local_header<R: std::io::Read + std::io::Seek>(
    reader: &mut R,
    offset: u64,
    central_name: &str,
    central_method: u16,
) -> Result<(), String> {
    use std::io::SeekFrom;
    const LOCAL_SIG: [u8; 4] = 0x0403_4b50u32.to_le_bytes();
    const LOCAL_FIXED: usize = 30;
    reader
        .seek(SeekFrom::Start(offset))
        .map_err(|e| format!("worker package: bad zip local offset: {e}"))?;
    let mut fixed = [0u8; LOCAL_FIXED];
    reader
        .read_exact(&mut fixed)
        .map_err(|_| "worker package: truncated zip local header".to_string())?;
    if fixed[0..4] != LOCAL_SIG {
        return Err("worker package: zip local signature mismatch".to_string());
    }
    if u16::from_le_bytes([fixed[8], fixed[9]]) != central_method {
        return Err("worker package: zip method mismatch".to_string());
    }
    let name_len = u16::from_le_bytes([fixed[26], fixed[27]]) as usize;
    let extra_len = u16::from_le_bytes([fixed[28], fixed[29]]) as usize;
    if name_len > 64 * 1024 || extra_len > 64 * 1024 {
        return Err("worker package: absurd zip local lengths".to_string());
    }
    let mut name = vec![0u8; name_len];
    reader
        .read_exact(&mut name)
        .map_err(|_| "worker package: truncated zip local name".to_string())?;
    if name != central_name.as_bytes() {
        return Err("worker package: zip local/central name mismatch".to_string());
    }
    Ok(())
}

/// Decode one Deflate member fully (metered): data starts after
/// the local header + name + extra, exactly `comp_size` bytes are
/// consumed, and output past the running ratio aborts mid-decode.
/// Returns actual output bytes (must equal the claim).
fn meter_deflate_entry<R: std::io::Read + std::io::Seek>(
    reader: &mut R,
    local_offset: u64,
    comp_size: u64,
    uncomp_claim: u64,
    comp_prior: u64,
    uncomp_prior: u64,
    limits: &crate::oci::unpack::UnpackLimits,
) -> Result<u64, String> {
    use std::io::SeekFrom;
    const LOCAL_FIXED: usize = 30;
    reader
        .seek(SeekFrom::Start(local_offset))
        .map_err(|e| format!("worker package: bad zip local offset: {e}"))?;
    let mut fixed = [0u8; LOCAL_FIXED];
    reader
        .read_exact(&mut fixed)
        .map_err(|_| "worker package: truncated zip local header".to_string())?;
    let name_len = u16::from_le_bytes([fixed[26], fixed[27]]) as u64;
    let extra_len = u16::from_le_bytes([fixed[28], fixed[29]]) as u64;
    let data_at = local_offset + LOCAL_FIXED as u64 + name_len + extra_len;
    reader
        .seek(SeekFrom::Start(data_at))
        .map_err(|e| format!("worker package: bad zip data offset: {e}"))?;
    // Bounded input (the claim caps the take) + metered output
    // (the truth trips the ratio mid-decode, streaming).
    let take = std::io::Read::take(&mut *reader, comp_size);
    let mut decoder = flate2::read::DeflateDecoder::new(take);
    let mut meter = RatioMeter {
        out_this_entry: 0,
        comp_total: comp_prior.saturating_add(comp_size),
        uncomp_prior,
        floor: limits.ratio_floor,
        ratio: limits.max_ratio,
        tripped: false,
    };
    match std::io::copy(&mut decoder, &mut meter) {
        Ok(_) => {}
        Err(_) if meter.tripped => {
            return Err("worker package exceeds the decompression ratio".to_string());
        }
        Err(e) => return Err(format!("worker package: corrupt deflate data: {e}")),
    }
    // Forged claims fail closed even when the bytes fit: a lying
    // central directory is itself hostile-shaped.
    if meter.out_this_entry != uncomp_claim {
        return Err("worker package: deflate size disagrees with central directory".to_string());
    }
    Ok(meter.out_this_entry)
}

fn preflight_zip_stream<R: std::io::Read + std::io::Seek>(
    reader: &mut R,
    total_len: u64,
    limits: &crate::oci::unpack::UnpackLimits,
) -> Result<ZipPreflight, String> {
    use std::io::SeekFrom;
    let tail_len = total_len.min(ZIP_EOCD_TAIL_BYTES);
    reader
        .seek(SeekFrom::End(-(tail_len as i64)))
        .map_err(|e| format!("worker package: cannot read zip tail: {e}"))?;
    let mut tail = vec![0u8; tail_len as usize];
    reader
        .read_exact(&mut tail)
        .map_err(|e| format!("worker package: cannot read zip tail: {e}"))?;
    let eocd = find_zip_eocd(&tail, total_len)?;
    if eocd.cd_size > MAX_ZIP_CENTRAL_DIR_BYTES {
        return Err("worker package: zip central directory too large".to_string());
    }
    reader
        .seek(SeekFrom::Start(eocd.cd_offset))
        .map_err(|e| format!("worker package: cannot read zip directory: {e}"))?;
    let mut cd = vec![0u8; eocd.cd_size as usize];
    reader
        .read_exact(&mut cd)
        .map_err(|e| format!("worker package: cannot read zip directory: {e}"))?;
    check_zip_central_dir(reader, &cd, &eocd, limits)
}

/// Pure-Rust ZIP preflight over full bytes: the unified stream
/// helper over an in-memory cursor. Linux fuzzers and tests use
/// this so the Windows worker gate is not copied.
pub fn preflight_zip_bytes(
    bytes: &[u8],
    limits: &crate::oci::unpack::UnpackLimits,
) -> Result<ZipPreflight, String> {
    let mut cursor = std::io::Cursor::new(bytes);
    preflight_zip_stream(&mut cursor, bytes.len() as u64, limits)
}

/// Bounded file preflight: the unified helper over the stage
/// file — never slurps multi-hundred-megabyte stages.
#[cfg(windows)]
fn preflight_zip_archive(
    stage: &Path,
    limits: &crate::oci::unpack::UnpackLimits,
) -> Result<(), String> {
    let mut file = std::fs::File::open(stage).map_err(|e| format!("worker stage: {e}"))?;
    let total = file
        .metadata()
        .map_err(|e| format!("worker stage: {e}"))?
        .len();
    preflight_zip_stream(&mut file, total, limits)?;
    Ok(())
}

#[cfg(windows)]
fn extract_archive(stage: &Path, dir: &Path) -> Result<(), String> {
    // No zip crate: the `zip` 2.x line carries RustSec advisories
    // against exactly this extraction API, so unpack via the inbox
    // `Expand-Archive` cmdlet instead (zero new supply-chain surface).
    // The staged download is consumed directly (no re-write).
    // `Expand-Archive` itself is uncapped, so the preflight gate
    // above is the only bound on hostile worker zips.
    preflight_zip_archive(stage, &worker_unpack_limits())?;
    let script = format!(
        "Expand-Archive -LiteralPath {} -DestinationPath {} -Force",
        ps_quote(stage),
        ps_quote(dir),
    );
    let status = std::process::Command::new("powershell")
        .args(["-NoProfile", "-NonInteractive", "-Command", &script])
        .status()
        .map_err(|e| format!("worker extract: {e}"))?;
    // Stage cleanup belongs to the caller (runs on both arms).
    if status.success() {
        Ok(())
    } else {
        Err(format!(
            "worker extract: Expand-Archive exited {}",
            status.code().unwrap_or(-1)
        ))
    }
}

/// Host architecture label matching release assets.
pub fn host_arch() -> &'static str {
    match std::env::consts::ARCH {
        "x86_64" => "x64",
        "aarch64" => "arm64",
        "arm" => "arm",
        other => {
            eprintln!("runner: unknown arch {other}, defaulting asset to x64");
            "x64"
        }
    }
}

/// Ensure a versioned worker package is cached and return its directory.
/// Reuses a previous extraction when `run.sh` is already present.
pub async fn ensure_cached(version: &str) -> Result<PathBuf, String> {
    ensure_cached_in(&resolve_cache_root(), version, host_arch()).await
}

/// Ensure-cached under an explicit root (tests pass a temp dir; download
/// still hits the network only on cache miss).
pub async fn ensure_cached_in(root: &Path, version: &str, arch: &str) -> Result<PathBuf, String> {
    ensure_cached_checked(root, version, arch, None, false).await
}

/// `version` must be `MAJOR.MINOR.PATCH`. Rejects traversal and query text.
pub fn valid_worker_version(version: &str) -> bool {
    let mut parts = version.split('.');
    let numeric = |part: Option<&str>| {
        part.is_some_and(|text| !text.is_empty() && text.bytes().all(|byte| byte.is_ascii_digit()))
    };
    numeric(parts.next())
        && numeric(parts.next())
        && numeric(parts.next())
        && parts.next().is_none()
}

/// Published SHA-256 for `actions/runner` `v2.338.2` assets.
pub fn pinned_worker_sha256(asset: &str) -> Option<&'static str> {
    match asset {
        "actions-runner-linux-x64-2.338.2.tar.gz" => {
            Some("baebf204307bac6193480852732f0aba2ae97b6c5597c244f4d5558390147c40")
        }
        "actions-runner-linux-arm64-2.338.2.tar.gz" => {
            Some("670adb2f268fe21dcbb58b3db0e0aa9d5b3bddfe2c651481336e561ff86de945")
        }
        "actions-runner-linux-arm-2.338.2.tar.gz" => {
            Some("9677d6171f2c60040efc9111c4e7dd34fdd714cd7b24b171a7925eba7d09c5fa")
        }
        "actions-runner-win-x64-2.338.2.zip" => {
            Some("a1f17aa987fc8158bc7521d284912267a0d01b7c2c4684b33c86783b5e8221cc")
        }
        "actions-runner-win-arm64-2.338.2.zip" => {
            Some("0790e3f586c2c5388ed8e293e7cef01bd0e8a2c5c68dd0a628f848b61da4b3a7")
        }
        "actions-runner-osx-arm64-2.338.2.tar.gz" => {
            Some("25a065af409ffa317ab4d5a3b614dd15fc9c40f2172bc1b35a1b1258e919a388")
        }
        "actions-runner-osx-x64-2.338.2.tar.gz" => {
            Some("109fff505a34014a7e8d1acb850c33d404811102f572b8fb9788e2fff013cc49")
        }
        _ => None,
    }
}

/// Download `version` for this arch. A known `2.338.2` asset is checked
/// against the published digest. Any other version needs `expected_sha256`
/// or `allow_unverified` (which logs a warning).
pub async fn ensure_cached_checked(
    root: &Path,
    version: &str,
    arch: &str,
    expected_sha256: Option<&str>,
    allow_unverified: bool,
) -> Result<PathBuf, String> {
    if !valid_worker_version(version) {
        return Err(format!(
            "worker version {version:?} must be MAJOR.MINOR.PATCH"
        ));
    }
    let asset = tarball_name(version, arch);
    let expected = expected_sha256
        .map(str::trim)
        .filter(|digest| !digest.is_empty())
        .map(str::to_string)
        .or_else(|| pinned_worker_sha256(&asset).map(str::to_string));
    if expected.is_none() && !allow_unverified {
        return Err(format!(
            "worker {asset} has no pinned SHA-256; set worker_sha256 or allow_unverified_worker"
        ));
    }
    if expected.is_none() {
        eprintln!("runner: warning: downloading unverified worker {asset}");
    }
    fetch_worker(
        root,
        version,
        &release_url(version, arch),
        expected.as_deref(),
    )
    .await
}

/// Ensure-cached from an explicit URL (tests inject a loopback mock;
/// production passes [`release_url`]). Streams the archive to a
/// staging file under a byte cap — never buffers it whole in RAM.
/// Per-process disambiguator for staging dirs (pid + nanos can
/// repeat across clock jumps; the sequence closes the loop).
static STAGE_SEQ: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

/// Staged archive filename: PowerShell `Expand-Archive` refuses
/// non-`.zip` names, so the suffix is platform-selected.
fn stage_file_name() -> &'static str {
    if cfg!(windows) {
        "worker.pkg.zip"
    } else {
        "worker.pkg.tar.gz"
    }
}

/// Ensure-cached from an explicit URL (tests inject a loopback mock;
/// production passes [`release_url`]). Downloads and extracts inside
/// a unique staging dir, verifies the launcher, then atomically
/// promotes into place: partial failures never touch (or poison)
/// the cache dir, and concurrent cold fetches never collide.
pub async fn ensure_cached_from_url_in(
    root: &Path,
    version: &str,
    url: &str,
) -> Result<PathBuf, String> {
    let dir = cache_dir_in(root, version);
    refuse_worker_cache_symlink(&dir)?;
    if dir.join(launcher_file_name()).exists() {
        return Ok(dir);
    }
    // Hygiene before logging or dialing: an unclean URL never
    // reaches the log line or the socket.
    validate_worker_download_url(url)?;
    eprintln!("runner: downloading worker {version} ({url})");
    let staging = root.join(format!(
        "staging-{}-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0),
        STAGE_SEQ.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
    ));
    std::fs::create_dir_all(&staging).map_err(|e| format!("worker cache: {e}"))?;
    let result = (async {
        let stage = staging.join(stage_file_name());
        let _digest = stream_download_capped(url, &stage, MAX_WORKER_ARCHIVE_BYTES).await?;
        let tree = staging.join("tree");
        std::fs::create_dir_all(&tree).map_err(|e| format!("worker cache: {e}"))?;
        extract_archive(&stage, &tree)?;
        let launcher = launcher_file_name();
        if !tree.join(launcher).exists() {
            return Err(format!("worker package missing {launcher} after extract"));
        }
        // Atomic promotion; a lost race validates the winner (its
        // launcher must exist, unlinked) instead of failing the fetch.
        refuse_worker_cache_symlink(&dir)?;
        match std::fs::rename(&tree, &dir) {
            Ok(()) => Ok(dir.clone()),
            Err(_) if dir.join(launcher).exists() => {
                refuse_worker_cache_symlink(&dir)?;
                Ok(dir.clone())
            }
            Err(e) => Err(format!("worker promote {}: {e}", dir.display())),
        }
    })
    .await;
    let _ = std::fs::remove_dir_all(&staging);
    result
}

/// GET `url` into `stage` with a chunk idle watchdog and a byte
/// cap: upfront `Content-Length` refusal plus a mid-stream abort,
/// so hostile mirrors cannot fill disk or RAM.
async fn stream_download_capped(url: &str, stage: &Path, cap: u64) -> Result<String, String> {
    use sha2::{Digest, Sha256};
    use tokio::io::AsyncWriteExt;
    validate_worker_download_url(url)?;
    // A planted staging link must fail here, never steer the
    // download into an attacker-chosen path.
    if is_symlink(stage) {
        return Err(format!(
            "worker stage is a symlink, refusing: {}",
            stage.display()
        ));
    }
    let mut hasher = Sha256::new();
    let response = build_worker_http_client()?
        .get(url)
        .send()
        .await
        .map_err(|e| format!("worker download failed: {e}"))?;
    if response.status().is_redirection() {
        return Err(format!(
            "worker download refused redirect: HTTP {}",
            response.status()
        ));
    }
    let mut response = response
        .error_for_status()
        .map_err(|e| format!("worker download: {e}"))?;
    if let Some(declared) = response.content_length() {
        if declared > cap {
            return Err(format!(
                "worker archive declares {declared} bytes (cap {cap})"
            ));
        }
    }
    let file = tokio::fs::OpenOptions::new()
        .create(true)
        .write(true)
        .truncate(true)
        .open(stage)
        .await
        .map_err(|e| format!("worker stage {}: {e}", stage.display()))?;
    let mut writer = tokio::io::BufWriter::new(file);
    let mut staged: u64 = 0;
    let streamed: Result<(), String> = async {
        loop {
            let chunk = match tokio::time::timeout(WORKER_CHUNK_TIMEOUT, response.chunk()).await {
                Ok(Ok(Some(bytes))) => bytes,
                Ok(Ok(None)) => break,
                Ok(Err(e)) => Err(format!("worker download body: {e}"))?,
                Err(_) => Err(format!(
                    "worker download stalled: no bytes for {WORKER_CHUNK_TIMEOUT:?}"
                ))?,
            };
            let ahead = staged.saturating_add(chunk.len() as u64);
            if ahead > cap {
                Err(format!(
                    "worker archive overrun: staging {ahead} bytes would exceed cap {cap}"
                ))?;
            }
            hasher.update(&chunk);
            writer
                .write_all(&chunk)
                .await
                .map_err(|e| format!("worker stage {}: {e}", stage.display()))?;
            staged = ahead;
        }
        writer
            .flush()
            .await
            .map_err(|e| format!("worker stage {}: {e}", stage.display()))?;
        Ok(())
    }
    .await;
    // Release the stage handle before any unlink: on Windows an open
    // handle would block `remove_file` below.
    drop(writer);
    if let Err(err) = streamed {
        // Failed streams never leave a partial stage file behind
        // for a later fetch to mistake for a download.
        let _ = std::fs::remove_file(stage);
        return Err(err);
    }
    Ok(runner_core::mesh::cloud::redact::hex_encode(
        &hasher.finalize(),
    ))
}

/// Download, check the digest when one is required, then extract.
async fn fetch_worker(
    root: &Path,
    version: &str,
    url: &str,
    expected_sha256: Option<&str>,
) -> Result<PathBuf, String> {
    let dir = cache_dir_in(root, version);
    refuse_worker_cache_symlink(&dir)?;
    if dir.join(launcher_file_name()).exists() {
        return Ok(dir);
    }
    // A malformed pin can never verify: fail before staging or
    // dialing, never after a wasted download.
    if let Some(expected) = expected_sha256 {
        validate_worker_sha256(expected)?;
    }
    let staging = root.join(format!(
        "staging-{}-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0),
        STAGE_SEQ.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
    ));
    std::fs::create_dir_all(&staging).map_err(|e| format!("worker cache: {e}"))?;
    let result = (async {
        let stage = staging.join(stage_file_name());
        let digest = stream_download_capped(url, &stage, MAX_WORKER_ARCHIVE_BYTES).await?;
        if let Some(expected) = expected_sha256 {
            if !digest.eq_ignore_ascii_case(expected.trim()) {
                let _ = std::fs::remove_file(&stage);
                return Err(format!(
                    "worker archive SHA-256 mismatch: got {digest}, expected {}",
                    expected.trim()
                ));
            }
        }
        let tree = staging.join("tree");
        std::fs::create_dir_all(&tree).map_err(|e| format!("worker cache: {e}"))?;
        extract_archive(&stage, &tree)?;
        let launcher = launcher_file_name();
        if !tree.join(launcher).exists() {
            return Err(format!("worker package missing {launcher} after extract"));
        }
        refuse_worker_cache_symlink(&dir)?;
        match std::fs::rename(&tree, &dir) {
            Ok(()) => Ok(dir.clone()),
            Err(_) if dir.join(launcher).exists() => {
                refuse_worker_cache_symlink(&dir)?;
                Ok(dir.clone())
            }
            Err(e) => Err(format!("worker promote {}: {e}", dir.display())),
        }
    })
    .await;
    let _ = std::fs::remove_dir_all(&staging);
    result
}

/// Ephemeral single-job worker launch specification.
#[derive(Debug, Clone)]
pub struct WorkerLaunch {
    /// Working directory (extracted worker package).
    pub work_dir: PathBuf,
    /// Single-use JIT config blob from `generate-jitconfig`.
    pub jit_config: String,
    /// Sandbox workspace setup for the child (mount namespaces + tmpfs).
    /// `None` runs unsandboxed (hosts blocking unprivileged userns).
    pub sandbox: Option<crate::mounts::SandboxSpec>,
    /// Fail the spawn when the pre-exec sandbox setup fails, instead
    /// of running the worker unsandboxed.
    pub strict: bool,
    /// Enforce the outbound network boundary for this worker (live WFP
    /// session on Windows, validated filter program elsewhere). Guard
    /// failures abort the spawn — never run unfiltered.
    pub network_egress_filtering: bool,
    /// Optional per-sandbox egress profile. `None` keeps the existing
    /// [`Self::network_egress_filtering`] path.
    pub network_profile: Option<crate::network::NetworkProfile>,
    /// Optional secret bindings for the loopback placeholder proxy.
    pub secret_bindings: Vec<crate::secret_proxy::SecretBindingSpec>,
    /// Extra environment for the child (e.g. cache endpoint injection).
    pub env: Vec<(String, String)>,
    /// GPU identity sinks for VRAM hold attribution (`None`
    /// disables): filled right after spawn with the worker root
    /// PID (and the per-job object handle on Windows).
    pub spawn_pids: Option<runner_core::governor::vram::SpawnPidSinks>,
    /// Sandbox or process spawn latency in `f64` bits (`as_secs_f64().to_bits()`).
    /// `None` leaves the measurement unrecorded. `WorkerOutcome` stays unchanged.
    pub sandbox_start_secs: Option<Arc<std::sync::atomic::AtomicU64>>,
}

impl WorkerLaunch {
    pub fn new(work_dir: PathBuf, jit_config: impl Into<String>) -> Self {
        Self {
            work_dir,
            jit_config: jit_config.into(),
            sandbox: None,
            strict: false,
            network_egress_filtering: false,
            network_profile: None,
            secret_bindings: Vec::new(),
            env: Vec::new(),
            spawn_pids: None,
            sandbox_start_secs: None,
        }
    }

    pub fn sandboxed(mut self, spec: crate::mounts::SandboxSpec) -> Self {
        self.sandbox = Some(spec);
        self
    }

    pub fn env(mut self, key: impl Into<String>, value: impl Into<String>) -> Self {
        self.env.push((key.into(), value.into()));
        self
    }

    /// Exact argv: `./run.sh --jitconfig <blob>`.
    pub fn argv(&self) -> Vec<String> {
        vec![
            RUN_SCRIPT.to_string(),
            "--jitconfig".to_string(),
            self.jit_config.clone(),
        ]
    }

    /// Build the spawn command with sandbox env clamps applied.
    pub fn command(&self) -> std::process::Command {
        let mut cmd = std::process::Command::new(RUN_SCRIPT);
        cmd.current_dir(&self.work_dir)
            .arg("--jitconfig")
            .arg(&self.jit_config);
        for (key, value) in runner_core::governor::topology::sandbox_env_clamps() {
            cmd.env(key, value);
        }
        for (key, value) in &self.env {
            if skip_secret_proxy_env_key(key, &self.secret_bindings) {
                continue;
            }
            cmd.env(key, value);
        }
        if let Some(spec) = &self.sandbox {
            let tmp = crate::mounts::job_tmp_path(&spec.workspace);
            cmd.env("TMPDIR", &tmp);
            cmd.env("TMP", &tmp);
            cmd.env("TEMP", &tmp);
        }
        cmd
    }
}

/// Skip `NO_PROXY` and bound secret keys only when the proxy is opted in.
fn skip_secret_proxy_env_key(
    key: &str,
    bindings: &[crate::secret_proxy::SecretBindingSpec],
) -> bool {
    !bindings.is_empty()
        && (key.eq_ignore_ascii_case("NO_PROXY")
            || bindings
                .iter()
                .any(|binding| binding.env_name.eq_ignore_ascii_case(key)))
}

/// Worker exit outcome.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct WorkerOutcome {
    /// Exit code when the worker exited by itself.
    pub exit_code: Option<i32>,
    /// True when the supervisor killed the worker (timeout/shutdown).
    pub killed: bool,
}

/// Attach a pid to the supervisor slice (best-effort: logs, never fails).
#[cfg(unix)]
pub(crate) fn attach_to_slice(slice: &runner_core::governor::cgroup::CgroupSlice, pid: u32) {
    let procs = slice.path().join("cgroup.procs");
    if let Err(e) = std::fs::write(&procs, pid.to_string()) {
        eprintln!("runner: cgroup attach of pid {pid} failed ({e}); unsliced");
    }
}

/// No cgroup slices on Windows; silently skipped (the governor-disabled
/// notice is emitted once by the dispatch path, not per spawn).
#[cfg(windows)]
pub(crate) fn attach_to_slice(_slice: &runner_core::governor::cgroup::CgroupSlice, _pid: u32) {}

/// Best-effort fork-bomb ceiling on a supervisor slice. Idempotent
/// (same value every spawn); loud when rootless `pids` is
/// undelegated, never fatal.
#[cfg(unix)]
pub(crate) fn constrain_slice_forks(slice: &runner_core::governor::cgroup::CgroupSlice) {
    use runner_core::governor::cgroup::DEFAULT_PIDS_MAX;
    if let Err(e) = slice.set_pids_max(DEFAULT_PIDS_MAX) {
        eprintln!(
            "runner: pids.max {DEFAULT_PIDS_MAX} refused on {} ({e}); fork-bomb cap unset",
            slice.path().display()
        );
    }
}

/// Per-job nested Windows job with a fork-bomb ceiling, held by the
/// spawner across the child's lifetime. `None` when restricted
/// (loud); the daemon-job assignment still applies.
#[cfg(windows)]
pub(crate) fn constrain_child_forks(pid: u32) -> Option<runner_core::governor::windows::JobObject> {
    use runner_core::governor::cgroup::DEFAULT_PIDS_MAX;
    let limit = u32::try_from(DEFAULT_PIDS_MAX).unwrap_or(u32::MAX);
    match runner_core::governor::windows::JobObject::with_process_limit(limit) {
        Ok(job) => {
            if let Err(e) = job.assign(pid) {
                eprintln!("[runner] worker pid {pid} not capped: {e}");
                return None;
            }
            Some(job)
        }
        Err(e) => {
            eprintln!("[runner] per-job process cap unavailable: {e}");
            None
        }
    }
}

/// Backoff delays between `ExecutableFileBusy` spawn retries.
/// Ten delays cover 11 attempts and cap total sleep at 630ms.
const BUSY_RETRY_DELAYS_MS: [u64; 10] = [10, 20, 40, 80, 80, 80, 80, 80, 80, 80];

/// Retry `op` only while it returns `ExecutableFileBusy`.
/// Every other error returns on the first attempt with zero sleep.
/// After the delay table is exhausted, the last busy error is returned.
async fn retry_executable_file_busy<T, F>(mut op: F) -> io::Result<T>
where
    F: FnMut() -> io::Result<T>,
{
    let mut retries = 0;
    loop {
        match op() {
            Ok(value) => return Ok(value),
            Err(err)
                if err.kind() == io::ErrorKind::ExecutableFileBusy
                    && retries < BUSY_RETRY_DELAYS_MS.len() =>
            {
                tokio::time::sleep(Duration::from_millis(BUSY_RETRY_DELAYS_MS[retries])).await;
                retries += 1;
            }
            Err(err) => return Err(err),
        }
    }
}

/// Spawn with `ETXTBSY` tolerance: under parallel load the kernel may
/// report a just-written executable busy (errno 26). Retry only
/// `ExecutableFileBusy` on the bounded delay table; every other error
/// returns immediately so genuine spawn failures stay loud and fast.
pub(crate) async fn spawn_with_busy_retry(
    cmd: &mut TokioCommand,
) -> io::Result<tokio::process::Child> {
    retry_executable_file_busy(|| cmd.spawn()).await
}

/// Resolve the worker executable image for WFP app scoping. The
/// official packages lay out `bin/Runner.Worker.exe` (Windows) —
/// with a top-level fallback for repacked trees. Existence-gated:
/// anything unrecognized (scripts like `run.cmd` have no image of
/// their own) yields `None` and the guard falls back to unscoped
/// session filters, never to unfiltered execution.
fn worker_app_path(work_dir: &std::path::Path) -> Option<String> {
    for candidate in [
        work_dir.join("bin").join("Runner.Worker.exe"),
        work_dir.join("Runner.Worker.exe"),
    ] {
        if candidate.is_file() {
            return candidate.to_str().map(str::to_string);
        }
    }
    None
}

/// Clears the shared job-object slot when supervision ends so a
/// dead job's object is never measured again (in-flight
/// measurements hold their own clone and are unaffected).
#[cfg(windows)]
struct ClearJobSinkOnExit {
    sinks: Option<runner_core::governor::vram::SpawnPidSinks>,
}

#[cfg(windows)]
impl Drop for ClearJobSinkOnExit {
    fn drop(&mut self) {
        if let Some(sinks) = self.sinks.as_ref() {
            if let Ok(mut slot) = sinks.job_object.lock() {
                *slot = None;
            }
        }
    }
}

fn record_sandbox_start(launch: &WorkerLaunch, spawn_started: std::time::Instant) {
    if let Some(slot) = &launch.sandbox_start_secs {
        slot.store(
            spawn_started.elapsed().as_secs_f64().to_bits(),
            std::sync::atomic::Ordering::Relaxed,
        );
    }
}

/// WinBox must not install a second permissive WFP session when a
/// profile guard is already holding restricted rules.
pub(crate) fn spawn_confined_egress_flag(
    filtering_enabled: bool,
    profile_guard_active: bool,
) -> bool {
    filtering_enabled && !profile_guard_active
}

#[cfg(windows)]
async fn supervise_confined(launch: &WorkerLaunch, timeout: Duration) -> io::Result<WorkerOutcome> {
    let spawn_started = std::time::Instant::now();
    let spec = launch
        .sandbox
        .as_ref()
        .ok_or_else(|| io::Error::other("confined worker launch has no workspace"))?;
    let tag = spec
        .workspace
        .file_name()
        .and_then(|name| name.to_str())
        .unwrap_or("job");
    let mut writable_dirs = Vec::new();
    if let Some((_, value)) = launch
        .env
        .iter()
        .find(|(key, _)| key == "RUNNER_TOOL_CACHE")
    {
        writable_dirs.push(PathBuf::from(value));
    }
    let plan = crate::winbox::WindowsSandboxPlan::new(
        tag,
        spec.workspace.clone(),
        launch.work_dir.clone(),
        vec![launch.work_dir.clone()],
        writable_dirs,
        crate::winbox::WindowsCapabilityFlags {
            internet_client: true,
        },
    )
    .map_err(io::Error::other)?;
    let command = vec![
        RUN_SCRIPT.to_string(),
        "--jitconfig".to_string(),
        launch.jit_config.clone(),
    ];
    let mut env: Vec<(String, String)> = runner_core::governor::topology::sandbox_env_clamps()
        .into_iter()
        .map(|(key, value)| (key.to_string(), value.to_string()))
        .collect();
    env.extend(
        launch
            .env
            .iter()
            .filter(|(key, _)| !skip_secret_proxy_env_key(key, &launch.secret_bindings))
            .cloned(),
    );
    let proxy = start_worker_secret_proxy(launch).await?;
    if let Some(proxy) = proxy.as_ref() {
        env.retain(|(key, _)| {
            key != "NO_PROXY"
                && key != "no_proxy"
                && !launch
                    .secret_bindings
                    .iter()
                    .any(|binding| binding.env_name == *key)
        });
        env.extend(proxy.sandbox_env());
    }
    if launch.sandbox.is_some() {
        let tmp = crate::mounts::job_tmp_path(&spec.workspace);
        env.retain(|(key, _)| {
            !key.eq_ignore_ascii_case("TMPDIR")
                && !key.eq_ignore_ascii_case("TMP")
                && !key.eq_ignore_ascii_case("TEMP")
        });
        let tmp = tmp.to_string_lossy().into_owned();
        env.push(("TMPDIR".to_string(), tmp.clone()));
        env.push(("TMP".to_string(), tmp.clone()));
        env.push(("TEMP".to_string(), tmp));
    }
    let app_path = worker_app_path(&launch.work_dir);
    let _profile_guard = if launch.network_profile.is_some() {
        crate::egress::EgressGuard::acquire_for_launch(
            launch.network_egress_filtering,
            launch.network_profile.as_ref(),
            app_path.as_deref(),
            launch.strict,
            false,
        )
        .await
        .map_err(io::Error::other)?
    } else if launch.network_egress_filtering {
        crate::egress::EgressGuard::acquire_scoped(true, app_path.as_deref())
            .map_err(io::Error::other)?
    } else {
        None
    };
    if launch.strict {
        crate::egress::EgressGuard::require_live_enforcement(
            _profile_guard.as_ref(),
            launch.network_egress_filtering || launch.network_profile.is_some(),
            false,
        )
        .map_err(io::Error::other)?;
    }
    let confined = crate::winbox::spawn_confined(
        &command,
        &plan,
        &env,
        app_path.as_deref(),
        spawn_confined_egress_flag(launch.network_egress_filtering, _profile_guard.is_some()),
        launch.strict,
    )
    .map_err(io::Error::other)?;
    record_sandbox_start(launch, spawn_started);
    let confinement = match confined.mode {
        crate::winbox::WindowsIsolationMode::AppContainer => {
            crate::egress::Confinement::AppContainer
        }
        crate::winbox::WindowsIsolationMode::RestrictedToken => {
            crate::egress::Confinement::RestrictedToken
        }
    };
    let egress_live =
        _profile_guard.as_ref().is_some_and(|guard| guard.is_live()) || confined.egress_live();
    crate::egress::log_isolation_attestation("process", confinement, launch.strict, egress_live);
    if let Some(sinks) = launch.spawn_pids.as_ref() {
        sinks
            .pid
            .store(confined.id(), std::sync::atomic::Ordering::Relaxed);
    }
    let per_job_cap = constrain_child_forks(confined.id()).map(std::sync::Arc::new);
    let _clear_job_sink = ClearJobSinkOnExit {
        sinks: launch.spawn_pids.clone(),
    };
    if let (Some(cap), Some(sinks)) = (per_job_cap.as_ref(), launch.spawn_pids.as_ref()) {
        if let Ok(mut slot) = sinks.job_object.lock() {
            *slot = Some(std::sync::Arc::clone(cap));
        }
    }
    let _cap = per_job_cap;
    if let Err(err) = runner_core::governor::windows::assign_to_system_job(confined.id()) {
        eprintln!("runner: windows job assign failed ({err})");
    }
    let started = std::time::Instant::now();
    loop {
        match confined.try_wait()? {
            Some(code) => {
                if let Some(proxy) = proxy {
                    proxy.shutdown().await;
                }
                return Ok(WorkerOutcome {
                    exit_code: Some(code),
                    killed: false,
                });
            }
            None if started.elapsed() >= timeout => {
                confined.kill();
                if let Some(proxy) = proxy {
                    proxy.shutdown().await;
                }
                return Ok(WorkerOutcome {
                    exit_code: None,
                    killed: true,
                });
            }
            None => tokio::time::sleep(Duration::from_millis(50)).await,
        }
    }
}

async fn start_worker_secret_proxy(
    launch: &WorkerLaunch,
) -> io::Result<Option<crate::secret_proxy::SecretProxyHandle>> {
    if launch.secret_bindings.is_empty() {
        return Ok(None);
    }
    let config = crate::secret_proxy::SecretProxyConfig::from_network_profile(
        launch.network_profile.as_ref(),
        launch.secret_bindings.clone(),
    )
    .map_err(io::Error::other)?;
    crate::secret_proxy::SecretProxyHandle::start(config)
        .await
        .map(Some)
        .map_err(io::Error::other)
}

/// completion. Kills the child on timeout. Never freezes: a stuck worker
/// is killed, never suspended mid-test.
pub async fn run_supervised(
    launch: &WorkerLaunch,
    slice: Option<&runner_core::governor::cgroup::CgroupSlice>,
    timeout: Duration,
    qos: Arc<dyn QosBackend>,
) -> io::Result<WorkerOutcome> {
    let spawn_started = std::time::Instant::now();
    // Keep the helper live on every OS; WinBox consumes it on Windows.
    let _ = spawn_confined_egress_flag(
        launch.network_egress_filtering,
        launch.network_profile.is_some(),
    );
    #[cfg(windows)]
    if launch.sandbox.is_some() {
        return supervise_confined(launch, timeout).await;
    }
    let mut cmd = TokioCommand::new(RUN_SCRIPT);
    cmd.current_dir(&launch.work_dir)
        .arg("--jitconfig")
        .arg(&launch.jit_config)
        .kill_on_drop(true);
    for (key, value) in runner_core::governor::topology::sandbox_env_clamps() {
        cmd.env(key, value);
    }
    for (key, value) in &launch.env {
        if skip_secret_proxy_env_key(key, &launch.secret_bindings) {
            continue;
        }
        cmd.env(key, value);
    }
    if let Some(spec) = launch.sandbox.as_ref() {
        let tmp = crate::mounts::job_tmp_path(&spec.workspace);
        cmd.env("TMPDIR", &tmp);
        cmd.env("TMP", &tmp);
        cmd.env("TEMP", &tmp);
    }
    let proxy = start_worker_secret_proxy(launch).await?;
    if let Some(proxy) = proxy.as_ref() {
        for binding in &launch.secret_bindings {
            cmd.env_remove(&binding.env_name);
        }
        cmd.env_remove("NO_PROXY");
        cmd.env_remove("no_proxy");
        for (key, value) in proxy.sandbox_env() {
            cmd.env(key, value);
        }
    }
    // QoS hook always installed (no-op off macOS); sandbox setup rides
    // along only when the launch carries a spec. A strict pre-exec
    // failure aborts the spawn (the error below), never soft-fails.
    let strict = launch.strict;
    let network_egress_filtering = launch.network_egress_filtering;
    runner_core::governor::darwin::install_child_hook(
        &mut cmd,
        qos,
        launch.sandbox.clone().map(|mut spec| {
            // Carry the egress flag into the child spec (Seatbelt
            // network verbs on macOS; inert elsewhere).
            spec.network_egress_filtering = network_egress_filtering;
            move || crate::mounts::sandbox_pre_exec(&spec, strict)
        }),
    );
    // Egress boundary: acquire before spawn and hold across the
    // job; any failure aborts instead of running unfiltered. The
    // worker image scopes Windows filters when resolvable.
    let app_path = worker_app_path(&launch.work_dir);
    let egress_guard = if launch.network_profile.is_some() {
        crate::egress::EgressGuard::acquire_for_launch(
            launch.network_egress_filtering,
            launch.network_profile.as_ref(),
            app_path.as_deref(),
            launch.strict,
            false,
        )
        .await
        .map_err(io::Error::other)?
    } else {
        crate::egress::EgressGuard::acquire_scoped(
            launch.network_egress_filtering,
            app_path.as_deref(),
        )
        .map_err(io::Error::other)?
    };
    if launch.strict {
        crate::egress::EgressGuard::require_live_enforcement(
            egress_guard.as_ref(),
            launch.network_egress_filtering || launch.network_profile.is_some(),
            launch.sandbox.is_some(),
        )
        .map_err(io::Error::other)?;
    }
    let confined = if launch.sandbox.is_some() {
        #[cfg(windows)]
        {
            crate::egress::Confinement::AppContainer
        }
        #[cfg(target_os = "macos")]
        {
            crate::egress::Confinement::Seatbelt
        }
        #[cfg(all(unix, not(target_os = "macos")))]
        {
            crate::egress::Confinement::UserNs
        }
    } else {
        crate::egress::Confinement::Unconfined
    };
    crate::egress::log_isolation_attestation(
        "process",
        confined,
        launch.strict,
        egress_guard.as_ref().is_some_and(|guard| guard.is_live()),
    );
    let _egress_guard = egress_guard;
    let mut child = spawn_with_busy_retry(&mut cmd).await?;
    record_sandbox_start(launch, spawn_started);
    if let (Some(pid), Some(sinks)) = (child.id(), launch.spawn_pids.as_ref()) {
        sinks.pid.store(pid, std::sync::atomic::Ordering::Relaxed);
    }
    if let (Some(pid), Some(slice)) = (child.id(), slice) {
        attach_to_slice(slice, pid);
    }
    #[cfg(unix)]
    if let Some(slice) = slice {
        constrain_slice_forks(slice);
    }
    // Per-job fork-bomb cap first (held across supervision), then
    // the existing daemon-job assignment (nesting forms when
    // allowed; refusal logs and continues as before).
    // The cap lives in an `Arc` shared with the attribution sinks:
    // measurement clones it per query, so the object outlives any
    // concurrent syscall by construction. The guard below clears
    // the shared slot on every exit path past this point, so a
    // dead job's object is never measured again.
    #[cfg(windows)]
    let _per_job_cap: Option<std::sync::Arc<runner_core::governor::windows::JobObject>> = child
        .id()
        .and_then(constrain_child_forks)
        .map(std::sync::Arc::new);
    #[cfg(windows)]
    let _clear_job_sink = ClearJobSinkOnExit {
        sinks: launch.spawn_pids.clone(),
    };
    #[cfg(windows)]
    if let (Some(cap), Some(sinks)) = (_per_job_cap.as_ref(), launch.spawn_pids.as_ref()) {
        if let Ok(mut slot) = sinks.job_object.lock() {
            *slot = Some(std::sync::Arc::clone(cap));
        }
    }
    // Automatic containment in the daemon job; a refusal (rare:
    // nesting covers CI-agent jobs) logs and continues governed-direct.
    #[cfg(windows)]
    if let Some(pid) = child.id() {
        if let Err(e) = runner_core::governor::windows::assign_to_system_job(pid) {
            eprintln!("[runner] worker pid {pid} not governed: {e}");
        }
    }
    let outcome = match tokio::time::timeout(timeout, child.wait()).await {
        Ok(Ok(status)) => Ok(WorkerOutcome {
            exit_code: status.code(),
            killed: false,
        }),
        Ok(Err(e)) => Err(e),
        Err(_) => {
            child.kill().await.ok();
            Ok(WorkerOutcome {
                exit_code: None,
                killed: true,
            })
        }
    };
    if let Some(proxy) = proxy {
        proxy.shutdown().await;
    }
    outcome
}

#[cfg(test)]
mod tests {
    use super::*;
    #[cfg(unix)]
    use runner_core::governor::darwin::{DarwinQos, MockQos};

    #[test]
    fn spawn_confined_egress_flag_covers_all_combinations() {
        assert!(!spawn_confined_egress_flag(true, true));
        assert!(spawn_confined_egress_flag(true, false));
        assert!(!spawn_confined_egress_flag(false, true));
        assert!(!spawn_confined_egress_flag(false, false));
    }

    fn tool_cache_env_lock() -> std::sync::MutexGuard<'static, ()> {
        static LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());
        LOCK.lock().unwrap_or_else(|err| err.into_inner())
    }

    struct EnvRestore {
        key: &'static str,
        prev: Option<std::ffi::OsString>,
    }

    impl EnvRestore {
        fn capture(key: &'static str) -> Self {
            Self {
                key,
                prev: std::env::var_os(key),
            }
        }
    }

    impl Drop for EnvRestore {
        fn drop(&mut self) {
            match self.prev.take() {
                Some(value) => std::env::set_var(self.key, value),
                None => std::env::remove_var(self.key),
            }
        }
    }

    #[test]
    fn tool_cache_prefers_configured_then_env_then_default() {
        let _lock = tool_cache_env_lock();
        let _tool = EnvRestore::capture("RUNNER_TOOL_CACHE");
        let _xdg = EnvRestore::capture("XDG_CACHE_HOME");
        let dir = runner_core::test_support::TempDir::new("toolcache").unwrap();
        let configured = dir.path().join("configured");
        std::env::set_var("RUNNER_TOOL_CACHE", dir.path().join("ignored-env"));
        let resolved = resolve_tool_cache_dir(Some(&configured)).unwrap();
        assert_eq!(resolved, configured);
        assert!(resolved.is_dir());
        let from_env = dir.path().join("from-env");
        std::env::set_var("RUNNER_TOOL_CACHE", &from_env);
        let resolved = resolve_tool_cache_dir(None).unwrap();
        assert_eq!(resolved, from_env);
        let (key, value) = tool_cache_pair(&resolved);
        assert_eq!(key, "RUNNER_TOOL_CACHE");
        assert_eq!(value, resolved.to_string_lossy());
        std::env::set_var("RUNNER_TOOL_CACHE", "");
        let xdg = dir.path().join("xdg");
        std::env::set_var("XDG_CACHE_HOME", &xdg);
        let resolved = resolve_tool_cache_dir(None).unwrap();
        assert_eq!(resolved, xdg.join("runner").join("toolcache"));
        assert!(resolved.is_dir());
    }

    #[cfg(unix)]
    #[test]
    fn tool_cache_refuses_a_symlink() {
        let dir = runner_core::test_support::TempDir::new("toolcache-link").unwrap();
        let real = dir.path().join("real");
        std::fs::create_dir(&real).unwrap();
        let link = dir.path().join("link");
        std::os::unix::fs::symlink(&real, &link).unwrap();
        let err = resolve_tool_cache_dir(Some(&link)).unwrap_err();
        assert!(err.contains("symlink"), "{err}");
    }

    /// Write a test script and force it to stable storage before launch,
    /// closing the ETXTBSY race on the writer side.
    #[cfg(unix)]
    fn write_script(path: &Path, contents: &str) {
        use std::io::Write;
        let mut file = std::fs::File::create(path).unwrap();
        file.write_all(contents.as_bytes()).unwrap();
        file.sync_all().unwrap();
    }

    #[test]
    fn worker_app_path_prefers_packaged_exe() {
        let dir = runner_core::test_support::TempDir::new("worker-app").unwrap();
        // Bare tree (scripts only): no image, unscoped fallback.
        assert_eq!(worker_app_path(dir.path()), None);
        // Top-level repack fallback.
        let top = dir.path().join("Runner.Worker.exe");
        std::fs::write(&top, b"fake").unwrap();
        assert_eq!(
            worker_app_path(dir.path()),
            Some(top.to_str().unwrap().to_string())
        );
        // Official bin/ layout wins when present.
        let bin = dir.path().join("bin");
        std::fs::create_dir_all(&bin).unwrap();
        let packaged = bin.join("Runner.Worker.exe");
        std::fs::write(&packaged, b"fake").unwrap();
        assert_eq!(
            worker_app_path(dir.path()),
            Some(packaged.to_str().unwrap().to_string())
        );
        // Directories named like the exe do not count.
        std::fs::remove_file(&packaged).unwrap();
        std::fs::remove_file(&top).unwrap();
        std::fs::create_dir_all(&top).unwrap();
        assert_eq!(worker_app_path(dir.path()), None);
    }

    #[tokio::test]
    async fn busy_retry_ignores_other_errors_fast() {
        // Nonexistent binary: NotFound must propagate immediately with no
        // retry backoff (well under the 5x10ms busy budget).
        let start = std::time::Instant::now();
        let mut cmd = TokioCommand::new("/no/such/binary-xyz");
        let err = spawn_with_busy_retry(&mut cmd).await.unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::NotFound);
        assert!(start.elapsed() < Duration::from_millis(50));
    }

    #[tokio::test]
    async fn busy_retry_succeeds_after_transient_etxtbsy() {
        let mut attempts = 0u32;
        let result = retry_executable_file_busy(|| {
            attempts += 1;
            if attempts <= 3 {
                Err(io::Error::from(io::ErrorKind::ExecutableFileBusy))
            } else {
                Ok(attempts)
            }
        })
        .await
        .unwrap();
        assert_eq!(result, 4);
        assert_eq!(attempts, 4);
    }

    #[tokio::test]
    async fn busy_retry_exhausts_and_returns_busy() {
        let mut attempts = 0u32;
        let err = retry_executable_file_busy(|| {
            attempts += 1;
            Err::<(), _>(io::Error::from(io::ErrorKind::ExecutableFileBusy))
        })
        .await
        .unwrap_err();
        assert_eq!(attempts, 11);
        assert_eq!(err.kind(), io::ErrorKind::ExecutableFileBusy);
    }

    #[tokio::test]
    async fn busy_retry_fails_immediately_on_non_busy_error() {
        let mut attempts = 0u32;
        let err = retry_executable_file_busy(|| {
            attempts += 1;
            Err::<(), _>(io::Error::from(io::ErrorKind::PermissionDenied))
        })
        .await
        .unwrap_err();
        assert_eq!(attempts, 1);
        assert_eq!(err.kind(), io::ErrorKind::PermissionDenied);
    }

    #[test]
    fn jit_launch_argv_has_no_config_step() {
        let launch = WorkerLaunch::new("/tmp/w".into(), "BLOB");
        #[cfg(unix)]
        assert_eq!(launch.argv(), vec!["./run.sh", "--jitconfig", "BLOB"]);
        #[cfg(windows)]
        assert_eq!(launch.argv(), vec!["run.cmd", "--jitconfig", "BLOB"]);
    }

    fn command_env_value<'a>(
        cmd: &'a std::process::Command,
        name: &str,
    ) -> Option<&'a std::ffi::OsStr> {
        cmd.get_envs()
            .find(|(key, _)| key.eq_ignore_ascii_case(name))
            .and_then(|(_, value)| value)
    }

    #[test]
    fn command_preserves_no_proxy_without_bindings_and_strips_case_variants() {
        let mut launch = WorkerLaunch::new("/tmp/w".into(), "BLOB");
        launch.env = vec![
            ("NO_PROXY".to_string(), "localhost".to_string()),
            ("KEEP".to_string(), "1".to_string()),
        ];
        let cmd = launch.command();
        assert_eq!(
            command_env_value(&cmd, "NO_PROXY"),
            Some(std::ffi::OsStr::new("localhost"))
        );
        assert_eq!(
            command_env_value(&cmd, "KEEP"),
            Some(std::ffi::OsStr::new("1"))
        );

        launch.secret_bindings = vec![crate::secret_proxy::SecretBindingSpec {
            env_name: "API_TOKEN".to_string(),
            allowed_host: "api.example.com".to_string(),
            secret: runner_core::auth::SecretString::new("raw-secret-value"),
        }];
        launch.env = vec![
            ("No_Proxy".to_string(), "localhost".to_string()),
            ("api_token".to_string(), "raw-secret-value".to_string()),
            ("KEEP".to_string(), "1".to_string()),
        ];
        let cmd = launch.command();
        assert!(command_env_value(&cmd, "No_Proxy").is_none());
        assert!(command_env_value(&cmd, "api_token").is_none());
        assert_eq!(
            command_env_value(&cmd, "KEEP"),
            Some(std::ffi::OsStr::new("1"))
        );
    }

    #[test]
    fn release_asset_names_match_github() {
        #[cfg(target_os = "linux")]
        assert_eq!(
            tarball_name("2.338.2", "x64"),
            "actions-runner-linux-x64-2.338.2.tar.gz"
        );
        #[cfg(target_os = "linux")]
        assert_eq!(
            release_url("2.338.2", "x64"),
            "https://github.com/actions/runner/releases/download/\
             v2.338.2/actions-runner-linux-x64-2.338.2.tar.gz"
        );
        #[cfg(target_os = "macos")]
        assert_eq!(
            tarball_name("2.338.2", "arm64"),
            "actions-runner-osx-arm64-2.338.2.tar.gz"
        );
        // Windows assets ship as zips (verified against the live
        // `actions/runner` release listing).
        #[cfg(windows)]
        assert_eq!(
            tarball_name("2.338.2", "x64"),
            "actions-runner-win-x64-2.338.2.zip"
        );
        #[cfg(windows)]
        assert_eq!(
            release_url("2.338.2", "x64"),
            "https://github.com/actions/runner/releases/download/\
             v2.338.2/actions-runner-win-x64-2.338.2.zip"
        );
    }

    #[test]
    fn cache_dir_is_versioned() {
        assert_eq!(
            cache_dir_in(Path::new("/cache"), "2.338.2"),
            PathBuf::from("/cache/worker-2.338.2")
        );
    }

    /// Serve one canned download body (honest or chunked framing).
    async fn serve_bytes(body: Vec<u8>, chunked: bool) -> String {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let base = format!("127.0.0.1:{}", listener.local_addr().unwrap().port());
        tokio::spawn(async move {
            let Ok((mut sock, _)) = listener.accept().await else {
                return;
            };
            let mut head = Vec::new();
            let mut byte = [0u8; 1];
            while head.len() < 8192 {
                match sock.read(&mut byte).await {
                    Ok(1) => {
                        head.push(byte[0]);
                        if head.ends_with(b"\r\n\r\n") {
                            break;
                        }
                    }
                    _ => break,
                }
            }
            if chunked {
                let _ = sock
                    .write_all(
                        b"HTTP/1.1 200 OK\r\ntransfer-encoding: chunked\r\nconnection: close\r\n\r\n",
                    )
                    .await;
                let _ = sock
                    .write_all(format!("{:X}\r\n", body.len()).as_bytes())
                    .await;
                let _ = sock.write_all(&body).await;
                let _ = sock.write_all(b"\r\n0\r\n\r\n").await;
                return;
            }
            let _ = sock
                .write_all(
                    format!(
                        "HTTP/1.1 200 OK\r\ncontent-length: {}\r\nconnection: close\r\n\r\n",
                        body.len()
                    )
                    .as_bytes(),
                )
                .await;
            let _ = sock.write_all(&body).await;
        });
        base
    }

    /// Minimal valid worker package: a tar.gz holding run.sh.
    #[cfg(unix)]
    fn tiny_worker_tarball() -> Vec<u8> {
        use std::io::Write;
        let mut tar_data = Vec::new();
        {
            let mut archive = tar::Builder::new(&mut tar_data);
            let contents = b"#!/bin/sh\nexit 0\n";
            let mut header = tar::Header::new_gnu();
            header.set_size(contents.len() as u64);
            header.set_mode(0o755);
            header.set_cksum();
            archive
                .append_data(&mut header, "run.sh", &contents[..])
                .unwrap();
            archive.finish().unwrap();
        }
        let mut gz = Vec::new();
        {
            let mut enc = flate2::write::GzEncoder::new(&mut gz, flate2::Compression::default());
            enc.write_all(&tar_data).unwrap();
            enc.finish().unwrap();
        }
        gz
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn worker_sha256_accepts_a_match_and_rejects_a_tamper() {
        use sha2::{Digest, Sha256};
        let body = tiny_worker_tarball();
        let digest = runner_core::mesh::cloud::redact::hex_encode(&Sha256::digest(&body));
        let dir = runner_core::test_support::TempDir::new("worker-sha").unwrap();
        let base = serve_bytes(body.clone(), false).await;
        let cached = super::fetch_worker(
            dir.path(),
            "9.9.9",
            &format!("http://{base}/pkg"),
            Some(&digest),
        )
        .await
        .unwrap();
        assert!(cached.join(launcher_file_name()).exists());

        let mut tampered = body;
        let last = tampered.len() - 1;
        tampered[last] ^= 0x01;
        let base = serve_bytes(tampered, false).await;
        let err = super::fetch_worker(
            &dir.path().join("tamper"),
            "9.9.7",
            &format!("http://{base}/pkg"),
            Some(&digest),
        )
        .await
        .unwrap_err();
        assert!(err.contains("mismatch"), "{err}");

        let err = ensure_cached_checked(dir.path(), "9.9.8", "x64", None, false)
            .await
            .unwrap_err();
        assert!(err.contains("no pinned"), "{err}");
        assert!(!valid_worker_version("../2.338.2"));
        assert!(!valid_worker_version("2.338.2?x=1"));
        assert!(valid_worker_version("2.338.2"));
    }

    /// Build one worker-style tar.gz: files, dirs, symlinks.
    #[cfg(unix)]
    #[cfg(unix)]
    fn worker_tarball(
        files: &[(&str, &[u8])],
        dirs: &[&str],
        symlinks: &[(&str, &str)],
    ) -> Vec<u8> {
        use std::io::Write;
        let mut tar_data = Vec::new();
        {
            let mut archive = tar::Builder::new(&mut tar_data);
            for dir in dirs {
                let mut header = tar::Header::new_gnu();
                header.set_entry_type(tar::EntryType::Directory);
                header.set_mode(0o755);
                header.set_path(dir).unwrap();
                header.set_size(0);
                header.set_cksum();
                archive.append(&header, std::io::empty()).unwrap();
            }
            for (path, link) in symlinks {
                let mut header = tar::Header::new_gnu();
                header.set_entry_type(tar::EntryType::Symlink);
                header.set_path(path).unwrap();
                header.set_link_name(link).unwrap();
                header.set_size(0);
                header.set_cksum();
                archive.append(&header, std::io::empty()).unwrap();
            }
            for (path, bytes) in files {
                let mut header = tar::Header::new_gnu();
                header.set_entry_type(tar::EntryType::Regular);
                header.set_mode(0o755);
                header.set_path(path).unwrap();
                header.set_size(bytes.len() as u64);
                header.set_cksum();
                archive.append(&header, *bytes).unwrap();
            }
            archive.into_inner().unwrap();
        }
        let mut gz = Vec::new();
        {
            let mut enc = flate2::write::GzEncoder::new(&mut gz, flate2::Compression::default());
            enc.write_all(&tar_data).unwrap();
            enc.finish().unwrap();
        }
        gz
    }

    /// Raw tar member writer (bypasses `tar::Builder`'s own
    /// guards so hostile shapes reach the extractor).
    #[cfg(unix)]
    #[cfg(unix)]
    fn raw_member(name: &[u8], body: &[u8]) -> Vec<u8> {
        let mut header = [0u8; 512];
        header[..name.len()].copy_from_slice(name);
        header[100..108].copy_from_slice(format!("{:07o}\0", 0o644).as_bytes());
        header[124..136].copy_from_slice(format!("{:011o}\0", body.len()).as_bytes());
        header[156] = b'0';
        header[148..156].copy_from_slice(b"        ");
        let sum: u32 = header.iter().map(|b| *b as u32).sum();
        header[148..156].copy_from_slice(format!("{:06o}\0 ", sum).as_bytes());
        let mut out = header.to_vec();
        out.extend_from_slice(body);
        while out.len() % 512 != 0 {
            out.push(0);
        }
        out
    }

    /// Gzip-compress raw tar bytes into a stageable archive.
    #[cfg(unix)]
    #[cfg(unix)]
    fn gzip_tar(tar: &[u8]) -> Vec<u8> {
        use std::io::Write;
        let mut gz = Vec::new();
        let mut enc = flate2::write::GzEncoder::new(&mut gz, flate2::Compression::default());
        enc.write_all(tar).unwrap();
        enc.finish().unwrap();
        gz
    }

    /// Stage bytes to a temp file for extractor tests.
    #[cfg(unix)]
    #[cfg(unix)]
    fn stage_bytes(dir: &std::path::Path, name: &str, bytes: &[u8]) -> std::path::PathBuf {
        let stage = dir.join(name);
        std::fs::write(&stage, bytes).unwrap();
        stage
    }

    #[cfg(unix)]
    #[test]
    fn worker_extract_accepts_plain_tree_with_relative_link() {
        use crate::oci::unpack::UnpackLimits;
        let dir = runner_core::test_support::TempDir::new("worker-xtree").unwrap();
        let stage = stage_bytes(
            dir.path(),
            "w.tgz",
            &worker_tarball(
                &[("run.sh", b"#!/bin/sh\nexit 0\n"), ("bin/tool", b"tool")],
                &["bin"],
                &[("latest", "run.sh")],
            ),
        );
        let out = dir.path().join("out");
        std::fs::create_dir_all(&out).unwrap();
        extract_archive_with_limits(&stage, &out, &UnpackLimits::default()).unwrap();
        assert_eq!(
            std::fs::read(out.join("run.sh")).unwrap(),
            b"#!/bin/sh\nexit 0\n"
        );
        assert_eq!(
            std::fs::read_link(out.join("latest")).unwrap(),
            std::path::PathBuf::from("run.sh")
        );
    }

    #[cfg(unix)]
    #[test]
    fn worker_extract_refuses_escapes_and_exotic_links() {
        use crate::oci::unpack::UnpackLimits;
        let dir = runner_core::test_support::TempDir::new("worker-xesc").unwrap();
        let limits = UnpackLimits::default();
        // `..` member refused.
        let mut hostile = raw_member(b"../evil", b"x");
        hostile.extend_from_slice(&[0u8; 1024]);
        let stage = stage_bytes(dir.path(), "a.tgz", &gzip_tar(&hostile));
        let out = dir.path().join("o1");
        std::fs::create_dir_all(&out).unwrap();
        assert!(extract_archive_with_limits(&stage, &out, &limits).is_err());
        // Absolute symlink target refused.
        let stage = stage_bytes(
            dir.path(),
            "b.tgz",
            &worker_tarball(&[], &[], &[("l", "/etc/passwd")]),
        );
        let out = dir.path().join("o2");
        std::fs::create_dir_all(&out).unwrap();
        assert!(extract_archive_with_limits(&stage, &out, &limits).is_err());
        // `..`-carrying symlink target refused.
        let stage = stage_bytes(
            dir.path(),
            "c.tgz",
            &worker_tarball(&[], &[], &[("l", "sub/../../etc")]),
        );
        let out = dir.path().join("o3");
        std::fs::create_dir_all(&out).unwrap();
        assert!(extract_archive_with_limits(&stage, &out, &limits).is_err());
        // Inner-`..` member refused by the lexical cleaner (the
        // ancestor walk alone would pass it: every visited ancestor
        // is absent until the root itself).
        let mut sneaky = raw_member(b"sub/../../evil", b"x");
        sneaky.extend_from_slice(&[0u8; 1024]);
        let stage = stage_bytes(dir.path(), "d.tgz", &gzip_tar(&sneaky));
        let out = dir.path().join("o4");
        std::fs::create_dir_all(&out).unwrap();
        let err = extract_archive_with_limits(&stage, &out, &limits).unwrap_err();
        assert!(err.contains("escapes rootfs"), "{err}");
        assert!(!dir.path().join("evil").exists());
        assert!(!out.join("evil").exists());
    }

    #[cfg(unix)]
    #[test]
    fn worker_extract_enforces_entry_and_ratio_budgets() {
        use crate::oci::unpack::UnpackLimits;
        let dir = runner_core::test_support::TempDir::new("worker-xbud").unwrap();
        // Entry flood: 50 files against a 10-entry ceiling.
        let files: Vec<(String, Vec<u8>)> =
            (0..50).map(|n| (format!("f{n}"), vec![b'x'; 4])).collect();
        let file_refs: Vec<(&str, &[u8])> = files
            .iter()
            .map(|(n, b)| (n.as_str(), b.as_slice()))
            .collect();
        let stage = stage_bytes(
            dir.path(),
            "flood.tgz",
            &worker_tarball(&file_refs, &[], &[]),
        );
        let out = dir.path().join("o1");
        std::fs::create_dir_all(&out).unwrap();
        let limits = UnpackLimits {
            max_entries: 10,
            ..UnpackLimits::default()
        };
        let err = extract_archive_with_limits(&stage, &out, &limits).unwrap_err();
        assert!(err.contains("entry budget"), "{err}");
        // Ratio bomb: 2MB of zeros (~2KB gzipped) at a 1MB floor
        // and 10:1 ceiling trips; defaults would pass it.
        let stage = stage_bytes(
            dir.path(),
            "bomb.tgz",
            &worker_tarball(&[("bomb.bin", &vec![0u8; 2 * 1024 * 1024])], &[], &[]),
        );
        let out = dir.path().join("o2");
        std::fs::create_dir_all(&out).unwrap();
        let limits = UnpackLimits {
            ratio_floor: 1024 * 1024,
            max_ratio: 10,
            ..UnpackLimits::default()
        };
        let err = extract_archive_with_limits(&stage, &out, &limits).unwrap_err();
        assert!(err.contains("decompression ratio"), "{err}");
        assert!(!out.join("bomb.bin").exists());
    }

    /// Build a zip with one method for all members (STORED = no
    /// compression; DEFLATE compresses member bytes honestly).
    fn zip_archive_with(entries: &[(&str, &[u8])], method: u16) -> Vec<u8> {
        let mut out = Vec::new();
        let mut central = Vec::new();
        for (name, data) in entries {
            let stored: Vec<u8>;
            let payload: &[u8] = if method == 8 {
                use std::io::Write;
                let mut enc =
                    flate2::write::DeflateEncoder::new(Vec::new(), flate2::Compression::default());
                enc.write_all(data).unwrap();
                stored = enc.finish().unwrap();
                &stored
            } else {
                data
            };
            let offset = out.len() as u32;
            out.extend_from_slice(&0x0403_4b50u32.to_le_bytes());
            out.extend_from_slice(&20u16.to_le_bytes());
            out.extend_from_slice(&0u16.to_le_bytes());
            out.extend_from_slice(&method.to_le_bytes());
            out.extend_from_slice(&0u16.to_le_bytes());
            out.extend_from_slice(&0u16.to_le_bytes());
            out.extend_from_slice(&0u32.to_le_bytes());
            out.extend_from_slice(&(payload.len() as u32).to_le_bytes());
            out.extend_from_slice(&(data.len() as u32).to_le_bytes());
            out.extend_from_slice(&(name.len() as u16).to_le_bytes());
            out.extend_from_slice(&0u16.to_le_bytes());
            out.extend_from_slice(name.as_bytes());
            out.extend_from_slice(payload);
            central.extend_from_slice(&0x0201_4b50u32.to_le_bytes());
            central.extend_from_slice(&20u16.to_le_bytes());
            central.extend_from_slice(&20u16.to_le_bytes());
            central.extend_from_slice(&0u16.to_le_bytes());
            central.extend_from_slice(&method.to_le_bytes());
            central.extend_from_slice(&0u16.to_le_bytes());
            central.extend_from_slice(&0u16.to_le_bytes());
            central.extend_from_slice(&0u32.to_le_bytes());
            central.extend_from_slice(&(payload.len() as u32).to_le_bytes());
            central.extend_from_slice(&(data.len() as u32).to_le_bytes());
            central.extend_from_slice(&(name.len() as u16).to_le_bytes());
            central.extend_from_slice(&0u16.to_le_bytes());
            central.extend_from_slice(&0u16.to_le_bytes());
            central.extend_from_slice(&0u16.to_le_bytes());
            central.extend_from_slice(&0u16.to_le_bytes());
            central.extend_from_slice(&0u32.to_le_bytes());
            central.extend_from_slice(&offset.to_le_bytes());
            central.extend_from_slice(name.as_bytes());
        }
        let cd_offset = out.len() as u32;
        out.extend_from_slice(&central);
        let cd_size = central.len() as u32;
        out.extend_from_slice(&0x0605_4b50u32.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&(entries.len() as u16).to_le_bytes());
        out.extend_from_slice(&(entries.len() as u16).to_le_bytes());
        out.extend_from_slice(&cd_size.to_le_bytes());
        out.extend_from_slice(&cd_offset.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out
    }

    /// STORED-method shorthand (existing traversal/count tests).
    fn zip_archive(entries: &[(&str, &[u8])]) -> Vec<u8> {
        zip_archive_with(entries, 0)
    }

    /// Overwrite the first central entry's compressed/uncompressed
    /// sizes (forging the exact shape of a real ratio bomb).
    fn patch_central_sizes(zip: &mut [u8], comp: u32, uncomp: u32) {
        const SIG: [u8; 4] = 0x0201_4b50u32.to_le_bytes();
        let at = zip
            .windows(4)
            .position(|w| w == SIG)
            .expect("central entry");
        zip[at + 20..at + 24].copy_from_slice(&comp.to_le_bytes());
        zip[at + 24..at + 28].copy_from_slice(&uncomp.to_le_bytes());
    }

    #[test]
    fn zip_preflight_accepts_plain_tree_with_totals() {
        use crate::oci::unpack::UnpackLimits;
        let zip = zip_archive(&[("run.cmd", b"@exit 0"), ("bin/tool.exe", b"tool")]);
        let verdict = preflight_zip_bytes(&zip, &UnpackLimits::default()).unwrap();
        assert_eq!(
            verdict,
            ZipPreflight {
                entries: 2,
                compressed: 11,
                uncompressed: 11,
            }
        );
    }

    #[test]
    fn zip_preflight_refuses_traversal_spellings() {
        use crate::oci::unpack::UnpackLimits;
        let limits = UnpackLimits::default();
        for hostile in [
            "../evil.exe",
            "/abs/evil.exe",
            "C:/evil.exe",
            "a\\..\\..\\evil.exe",
            "./C:/evil.exe",
            "sub/a:b",
            "a\0b.exe",
        ] {
            let zip = zip_archive(&[(hostile, b"x")]);
            assert!(
                preflight_zip_bytes(&zip, &limits).is_err(),
                "{hostile} must refuse"
            );
        }
    }

    #[test]
    fn zip_preflight_enforces_entry_and_ratio_budgets() {
        use crate::oci::unpack::UnpackLimits;
        // Entry flood: 50 members against a 10-entry ceiling.
        let names: Vec<String> = (0..50).map(|n| format!("f{n}.bin")).collect();
        let entries: Vec<(&str, &[u8])> = names
            .iter()
            .map(|n| (n.as_str(), b"x".as_slice()))
            .collect();
        let zip = zip_archive(&entries);
        let limits = UnpackLimits {
            max_entries: 10,
            ..UnpackLimits::default()
        };
        let err = preflight_zip_bytes(&zip, &limits).unwrap_err();
        assert!(err.contains("entry budget"), "{err}");
        // Real ratio bomb: 2MB of zeros (~2KB deflated) at a 1MB
        // floor and 10:1 ceiling trips on metered truth.
        let zip = zip_archive_with(&[("bomb.bin", &vec![0u8; 2 * 1024 * 1024])], 8);
        let limits = UnpackLimits {
            ratio_floor: 1024 * 1024,
            max_ratio: 10,
            ..UnpackLimits::default()
        };
        let err = preflight_zip_bytes(&zip, &limits).unwrap_err();
        assert!(err.contains("decompression ratio"), "{err}");
        // Forged SMALL claim (uncomp = 1) with real 2MB output
        // refuses on the lie even though the bytes would fit.
        let mut zip = zip_archive_with(&[("bomb.bin", &vec![0u8; 2048])], 8);
        patch_central_sizes(&mut zip, 64, 1);
        let err = preflight_zip_bytes(&zip, &UnpackLimits::default()).unwrap_err();
        assert!(err.contains("disagrees"), "{err}");
    }

    #[test]
    fn zip_preflight_verifies_local_headers() {
        use crate::oci::unpack::UnpackLimits;
        let limits = UnpackLimits::default();
        // Local/central name mismatch refuses.
        let mut zip = zip_archive(&[("run.cmd", b"@exit 0")]);
        let local_at = zip
            .windows(b"run.cmd".len())
            .position(|w| w == b"run.cmd")
            .unwrap();
        zip[local_at] = b'X';
        let err = preflight_zip_bytes(&zip, &limits).unwrap_err();
        assert!(err.contains("name mismatch"), "{err}");
        // Truncated trailing record (inflated extra length on the
        // LAST entry) refuses instead of dropping silently.
        let mut zip = zip_archive(&[("a.bin", b"a"), ("b.bin", b"b")]);
        const SIG: [u8; 4] = 0x0201_4b50u32.to_le_bytes();
        let starts: Vec<usize> = zip
            .windows(4)
            .enumerate()
            .filter(|(_, w)| *w == SIG)
            .map(|(i, _)| i)
            .collect();
        assert_eq!(starts.len(), 2);
        let at = starts[1];
        zip[at + 30..at + 32].copy_from_slice(&5000u16.to_le_bytes());
        let err = preflight_zip_bytes(&zip, &limits).unwrap_err();
        assert!(err.contains("truncated zip central record"), "{err}");
    }

    #[test]
    fn zip_preflight_refuses_structural_damage() {
        use crate::oci::unpack::UnpackLimits;
        let limits = UnpackLimits::default();
        // No EOCD at all.
        assert!(preflight_zip_bytes(b"not a zip", &limits).is_err());
        // Truncated EOCD signature.
        let mut zip = zip_archive(&[("a", b"b")]);
        zip.truncate(zip.len() - 10);
        assert!(preflight_zip_bytes(&zip, &limits).is_err());
        // Trailing garbage after the end record.
        let mut zip = zip_archive(&[("a", b"b")]);
        zip.extend_from_slice(b"junk");
        assert!(preflight_zip_bytes(&zip, &limits).is_err());
    }

    #[tokio::test]
    async fn worker_fetch_caps_declared_size_upfront() {
        let dir = runner_core::test_support::TempDir::new("worker-cap").unwrap();
        // Declared 512MB+1 with only 16 bytes behind it: the header
        // alone must refuse (no test can stage half a gigabyte).
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let base = format!("127.0.0.1:{}", listener.local_addr().unwrap().port());
        tokio::spawn(async move {
            use tokio::io::{AsyncReadExt, AsyncWriteExt};
            let Ok((mut sock, _)) = listener.accept().await else {
                return;
            };
            let mut head = Vec::new();
            let mut byte = [0u8; 1];
            while head.len() < 8192 {
                match sock.read(&mut byte).await {
                    Ok(1) => {
                        head.push(byte[0]);
                        if head.ends_with(b"\r\n\r\n") {
                            break;
                        }
                    }
                    _ => break,
                }
            }
            let _ = sock
                .write_all(
                    format!(
                        "HTTP/1.1 200 OK\r\ncontent-length: {}\r\nconnection: close\r\n\r\n",
                        MAX_WORKER_ARCHIVE_BYTES + 1
                    )
                    .as_bytes(),
                )
                .await;
            let _ = sock.write_all(&[0u8; 16]).await;
        });
        let err =
            ensure_cached_from_url_in(dir.path(), "9.9.9-test", &format!("http://{base}/pkg"))
                .await
                .unwrap_err();
        assert!(err.contains("declares"), "{err}");
        // Failed fetch: no cache dir, no staging leftovers.
        assert!(!cache_dir_in(dir.path(), "9.9.9-test").exists());
        assert_no_staging_leftovers(dir.path());
    }

    #[tokio::test]
    async fn worker_stream_aborts_past_cap_mid_body() {
        let dir = runner_core::test_support::TempDir::new("worker-mid").unwrap();
        let base = serve_bytes(vec![5u8; 1024], true).await;
        let stage = dir.path().join("s.part");
        let err = stream_download_capped(&format!("http://{base}/pkg"), &stage, 16)
            .await
            .unwrap_err();
        assert!(err.contains("overrun"), "{err}");
    }

    #[tokio::test]
    #[cfg(unix)]
    async fn worker_fetch_streams_small_package_cleanly() {
        let dir = runner_core::test_support::TempDir::new("worker-ok").unwrap();
        let base = serve_bytes(tiny_worker_tarball(), false).await;
        let cached =
            ensure_cached_from_url_in(dir.path(), "9.9.9-test", &format!("http://{base}/pkg"))
                .await
                .unwrap();
        assert!(cached.join("run.sh").exists());
        assert_no_staging_leftovers(dir.path());
    }

    /// No `staging-*` dirs survive a fetch (success or failure).
    fn assert_no_staging_leftovers(root: &std::path::Path) {
        let leftovers: Vec<_> = std::fs::read_dir(root)
            .unwrap()
            .filter_map(|entry| entry.ok().map(|e| e.file_name()))
            .filter(|name| name.to_string_lossy().starts_with("staging-"))
            .collect();
        assert!(leftovers.is_empty(), "{leftovers:?}");
    }

    /// A poisoned archive (valid run.sh, then a traversal bomb)
    /// fails the fetch WITHOUT poisoning the cache: no version dir
    /// materializes, and a subsequent good fetch for the same
    /// version succeeds cleanly.
    #[tokio::test]
    #[cfg(unix)]
    async fn worker_fetch_poison_leaves_cache_clean() {
        let dir = runner_core::test_support::TempDir::new("worker-poison").unwrap();
        let mut hostile = raw_member(b"run.sh", b"#!/bin/sh\nexit 0\n");
        hostile.extend_from_slice(&raw_member(b"../evil", b"x"));
        hostile.extend_from_slice(&[0u8; 1024]);
        let bad = serve_bytes(gzip_tar(&hostile), false).await;
        let err =
            ensure_cached_from_url_in(dir.path(), "9.9.9-poison", &format!("http://{bad}/pkg"))
                .await
                .unwrap_err();
        assert!(err.contains("escapes rootfs"), "{err}");
        assert!(!cache_dir_in(dir.path(), "9.9.9-poison").exists());
        assert_no_staging_leftovers(dir.path());
        // Retry with a good package: full success, no residue.
        let good = serve_bytes(tiny_worker_tarball(), false).await;
        let cached =
            ensure_cached_from_url_in(dir.path(), "9.9.9-poison", &format!("http://{good}/pkg"))
                .await
                .unwrap();
        assert!(cached.join("run.sh").exists());
        assert_no_staging_leftovers(dir.path());
    }

    #[tokio::test]
    #[cfg(unix)] // executes a fixture `run.sh` via the Unix shell contract
    async fn supervises_fake_worker_exit_codes() {
        // Fake worker package: a run.sh honoring --jitconfig and exiting 0/3.
        let dir = runner_core::test_support::TempDir::new("worker").unwrap();
        let pkg = dir.path().join("pkg");
        std::fs::create_dir_all(&pkg).unwrap();
        write_script(&pkg.join("run.sh"), "#!/bin/sh\nexit ${FAKE_EXIT:-0}\n");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(pkg.join("run.sh"), std::fs::Permissions::from_mode(0o755))
                .unwrap();
        }
        let launch = WorkerLaunch::new(pkg, "BLOB");
        let outcome = run_supervised(&launch, None, Duration::from_secs(10), Arc::new(DarwinQos))
            .await
            .unwrap();
        assert_eq!(
            outcome,
            WorkerOutcome {
                exit_code: Some(0),
                killed: false
            }
        );
    }

    /// Supervised spawns apply the fork-bomb ceiling to the
    /// passed slice (fake cgroupfs: the write lands verbatim).
    #[tokio::test]
    #[cfg(unix)]
    async fn supervised_spawn_constrains_slice_pids() {
        let dir = runner_core::test_support::TempDir::new("worker-pids").unwrap();
        let pkg = dir.path().join("pkg");
        std::fs::create_dir_all(&pkg).unwrap();
        write_script(&pkg.join("run.sh"), "#!/bin/sh\nexit 0\n");
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(pkg.join("run.sh"), std::fs::Permissions::from_mode(0o755))
                .unwrap();
        }
        let slice_dir = dir.path().join("runner.slice");
        std::fs::create_dir_all(&slice_dir).unwrap();
        let slice = runner_core::governor::cgroup::CgroupSlice::new(slice_dir);
        let launch = WorkerLaunch::new(pkg, "BLOB");
        run_supervised(
            &launch,
            Some(&slice),
            Duration::from_secs(10),
            Arc::new(DarwinQos),
        )
        .await
        .unwrap();
        assert_eq!(
            std::fs::read_to_string(slice.path().join("pids.max")).unwrap(),
            "512"
        );
    }

    #[tokio::test]
    #[cfg(unix)] // executes a fixture `run.sh` that sleeps
    async fn kills_worker_on_timeout() {
        let dir = runner_core::test_support::TempDir::new("worker-timeout").unwrap();
        let pkg = dir.path().join("pkg");
        std::fs::create_dir_all(&pkg).unwrap();
        write_script(&pkg.join("run.sh"), "#!/bin/sh\nsleep 30\n");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(pkg.join("run.sh"), std::fs::Permissions::from_mode(0o755))
                .unwrap();
        }
        let launch = WorkerLaunch::new(pkg, "BLOB");
        let outcome = run_supervised(
            &launch,
            None,
            Duration::from_millis(300),
            Arc::new(DarwinQos),
        )
        .await
        .unwrap();
        assert!(outcome.killed);
    }

    #[tokio::test]
    #[cfg(unix)] // executes a fixture `run.sh` via the Unix shell contract
    async fn supervised_spawn_applies_qos_best_effort() {
        let dir = runner_core::test_support::TempDir::new("worker-qos").unwrap();
        let pkg = dir.path().join("pkg");
        std::fs::create_dir_all(&pkg).unwrap();
        write_script(&pkg.join("run.sh"), "#!/bin/sh\nexit 0\n");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(pkg.join("run.sh"), std::fs::Permissions::from_mode(0o755))
                .unwrap();
        }
        // File-backed mock: the hook runs post-fork, so only the log
        // file proves placement.
        let log = dir.path().join("qos.log");
        let mock = Arc::new(MockQos::with_log(log.clone()));
        let launch = WorkerLaunch::new(pkg.clone(), "BLOB");
        let outcome = run_supervised(&launch, None, Duration::from_secs(10), mock)
            .await
            .unwrap();
        assert_eq!(outcome.exit_code, Some(0));
        // The hook applies once per spawn attempt, and the deliberate
        // ETXTBSY retry (spawn_with_busy_retry) may legitimately apply
        // it twice under parallel CI load — so assert placement
        // (nonempty, all lines valid), not an exact count.
        let logged = std::fs::read_to_string(&log).unwrap();
        assert!(
            !logged.is_empty() && logged.lines().all(|line| line == "process"),
            "QoS hook must apply at least once per spawn; got: {logged:?}"
        );
        // A failing backend never fails the spawn.
        let failing = Arc::new(MockQos::new());
        failing.set_failing();
        let launch = WorkerLaunch::new(pkg, "BLOB");
        let outcome = run_supervised(&launch, None, Duration::from_secs(10), failing)
            .await
            .unwrap();
        assert_eq!(outcome.exit_code, Some(0));
    }

    #[test]
    fn ps_quote_wraps_spaces_and_doubles_quotes() {
        // Backslashes pass through literally (single-quoted PowerShell).
        assert_eq!(
            ps_quote(Path::new(r"C:\Users\Ada Runner\App\worker.zip")),
            "'C:\\Users\\Ada Runner\\App\\worker.zip'"
        );
        assert_eq!(ps_quote(Path::new("C:\\o'ne")), "'C:\\o''ne'");
    }

    #[test]
    fn worker_download_url_validation_matrix() {
        for url in [
            "https://github.com/actions/runner/releases/download/v1/x",
            "https://host:8443/x",
            "http://localhost/x",
            "http://localhost:9/x",
            "http://127.0.0.1/x",
            "http://127.0.0.1:9/x",
            "http://[::1]/x",
            "http://[::1]:9/x",
        ] {
            assert!(validate_worker_download_url(url).is_ok(), "{url}");
        }
        for url in [
            "",
            "not a url",
            "ftp://host/x",
            "http://host/x",
            "http://localhost.evil.com/x",
            "http://127.0.0.10/x",
            "http://10.0.0.2/x",
            "http://user@localhost:9/x",
            "http://user:pass@127.0.0.1:9/x",
            "http://",
            "https://",
        ] {
            assert!(validate_worker_download_url(url).is_err(), "{url}");
        }
        // The userinfo error names the rule, never the URL: the
        // embedded secret must not echo into logs.
        let err = validate_worker_download_url("http://user:s3krit@127.0.0.1:9/x").unwrap_err();
        assert!(err.contains("user credentials"), "{err}");
        assert!(!err.contains("s3krit"), "{err}");
        assert!(!err.contains("127.0.0.1"), "{err}");
    }

    #[tokio::test]
    async fn worker_download_rejects_unclean_url_before_dialing() {
        let dir = runner_core::test_support::TempDir::new("worker-url").unwrap();
        let stage = dir.path().join("s.part");
        for url in [
            "ftp://mirror.test/pkg",
            "http://user:s3krit@127.0.0.1:9/pkg",
            "http://remote.test/pkg",
        ] {
            let err = stream_download_capped(url, &stage, 1024).await.unwrap_err();
            assert!(err.contains("worker download URL"), "{url}: {err}");
            assert!(!err.contains("s3krit"), "{url}: {err}");
            assert!(!stage.exists());
        }
        // The cached-fetch path validates before logging or staging.
        let err = ensure_cached_from_url_in(
            dir.path(),
            "9.9.9-test",
            "http://user:s3krit@127.0.0.1:9/pkg",
        )
        .await
        .unwrap_err();
        assert!(!err.contains("s3krit"), "{err}");
        assert!(!cache_dir_in(dir.path(), "9.9.9-test").exists());
        assert_no_staging_leftovers(dir.path());
    }

    /// Loopback mirror answering `status` (302/307) redirects to
    /// `/trap`; returns the `host:port` base and the trap counter.
    async fn serve_redirect_trap(status: &str) -> (String, Arc<std::sync::atomic::AtomicUsize>) {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let base = format!("127.0.0.1:{}", listener.local_addr().unwrap().port());
        let hits = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let trap_hits = hits.clone();
        let status = status.to_string();
        tokio::spawn(async move {
            loop {
                let Ok((mut sock, _)) = listener.accept().await else {
                    return;
                };
                let mut head = Vec::new();
                let mut byte = [0u8; 1];
                while head.len() < 8192 {
                    match sock.read(&mut byte).await {
                        Ok(1) => {
                            head.push(byte[0]);
                            if head.ends_with(b"\r\n\r\n") {
                                break;
                            }
                        }
                        _ => break,
                    }
                }
                let head = String::from_utf8_lossy(&head).to_string();
                if head.contains("/trap") {
                    trap_hits.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                    let _ = sock
                        .write_all(
                            b"HTTP/1.1 200 OK\r\ncontent-length: 2\r\nconnection: close\r\n\r\nok",
                        )
                        .await;
                } else {
                    let _ = sock
                        .write_all(
                            format!(
                                "HTTP/1.1 {status}\r\nlocation: /trap\r\ncontent-length: 0\r\nconnection: close\r\n\r\n"
                            )
                            .as_bytes(),
                        )
                        .await;
                }
                let _ = sock.shutdown().await;
            }
        });
        (base, hits)
    }

    #[tokio::test]
    async fn worker_download_refuses_redirects_without_following() {
        for (status, digits) in [("302 Found", "302"), ("307 Temporary Redirect", "307")] {
            let dir = runner_core::test_support::TempDir::new("worker-redir").unwrap();
            let (base, hits) = serve_redirect_trap(status).await;
            let stage = dir.path().join("s.part");
            let err = stream_download_capped(&format!("http://{base}/pkg"), &stage, 1024)
                .await
                .unwrap_err();
            assert!(err.contains("refused redirect"), "{err}");
            assert!(err.contains(digits), "{err}");
            assert_eq!(
                hits.load(std::sync::atomic::Ordering::SeqCst),
                0,
                "redirect followed"
            );
            assert!(!stage.exists());
        }
    }

    #[tokio::test]
    async fn fetch_worker_rejects_malformed_sha_before_dialing() {
        let dir = runner_core::test_support::TempDir::new("worker-pin").unwrap();
        let short = "a".repeat(63);
        let long = "a".repeat(65);
        let nonhex = "g".repeat(64);
        for pin in [
            "",
            "zzz",
            "ab",
            short.as_str(),
            long.as_str(),
            nonhex.as_str(),
        ] {
            let err = super::fetch_worker(
                dir.path(),
                "9.9.9-test",
                "http://127.0.0.1:1/pkg",
                Some(pin),
            )
            .await
            .unwrap_err();
            assert!(err.contains("64 hexadecimal"), "{pin}: {err}");
        }
        // Well-formed pins (case-insensitive, padded) reach the
        // network instead: the dead port fails closed on dial.
        let padded = format!("  {}  ", "A".repeat(64));
        let err = super::fetch_worker(
            dir.path(),
            "9.9.9-test",
            "http://127.0.0.1:1/pkg",
            Some(&padded),
        )
        .await
        .unwrap_err();
        assert!(err.contains("download failed"), "{err}");
        assert!(!cache_dir_in(dir.path(), "9.9.9-test").exists());
        assert_no_staging_leftovers(dir.path());
    }

    #[tokio::test]
    async fn worker_stream_unlinks_partial_stage_on_error() {
        let dir = runner_core::test_support::TempDir::new("worker-partial").unwrap();
        // Chunked: no upfront length, so the stream starts, writes
        // nothing past the cap, and must unlink the stage file.
        let base = serve_bytes(vec![5u8; 1024], true).await;
        let stage = dir.path().join("s.part");
        let err = stream_download_capped(&format!("http://{base}/pkg"), &stage, 16)
            .await
            .unwrap_err();
        assert!(err.contains("overrun"), "{err}");
        assert!(!stage.exists(), "partial stage left behind");
    }

    #[tokio::test]
    #[cfg(unix)]
    async fn worker_cache_refuses_symlinked_dir_and_launcher() {
        let dir = runner_core::test_support::TempDir::new("worker-link").unwrap();
        // A symlinked version dir refuses the cache-hit fast path.
        let real = dir.path().join("real");
        std::fs::create_dir_all(&real).unwrap();
        std::fs::write(real.join(launcher_file_name()), b"#!/bin/sh\n").unwrap();
        let link = cache_dir_in(dir.path(), "9.9.9-link");
        std::os::unix::fs::symlink(&real, &link).unwrap();
        let err = ensure_cached_from_url_in(dir.path(), "9.9.9-link", "http://127.0.0.1:1/pkg")
            .await
            .unwrap_err();
        assert!(err.contains("symlink"), "{err}");
        let err = super::fetch_worker(dir.path(), "9.9.9-link", "http://127.0.0.1:1/pkg", None)
            .await
            .unwrap_err();
        assert!(err.contains("symlink"), "{err}");
        std::fs::remove_file(&link).unwrap();
        // Real dir, symlinked launcher: refuses too.
        let version_dir = cache_dir_in(dir.path(), "9.9.9-link");
        std::fs::create_dir_all(&version_dir).unwrap();
        std::os::unix::fs::symlink(
            real.join(launcher_file_name()),
            version_dir.join(launcher_file_name()),
        )
        .unwrap();
        let err = ensure_cached_from_url_in(dir.path(), "9.9.9-link", "http://127.0.0.1:1/pkg")
            .await
            .unwrap_err();
        assert!(err.contains("symlink"), "{err}");
        assert!(real.join(launcher_file_name()).exists());
    }

    #[tokio::test]
    #[cfg(unix)]
    async fn worker_stream_refuses_symlinked_stage_before_dialing() {
        let dir = runner_core::test_support::TempDir::new("worker-stage").unwrap();
        let target = dir.path().join("target");
        std::fs::write(&target, b"original").unwrap();
        let stage = dir.path().join("s.part");
        std::os::unix::fs::symlink(&target, &stage).unwrap();
        // Valid loopback URL: the refusal is the stage link, and it
        // fires before any socket is opened.
        let err = stream_download_capped("http://127.0.0.1:1/pkg", &stage, 1024)
            .await
            .unwrap_err();
        assert!(err.contains("symlink"), "{err}");
        assert_eq!(std::fs::read(&target).unwrap(), b"original");
    }
}
