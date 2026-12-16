//! Streaming OCI blob downloads: bearer-authed chunk streaming
//! with an idle watchdog, in-flight SHA-256 verification, and atomic
//! commit into the [`LayerCache`]. Digest mismatches fail closed and
//! scrub the staging file.

use super::cache::{read_bounded_regular, refuse_symlink_or_non_regular, LayerCache};
use super::registry::{OciReference, RegistryClient};

/// Idle watchdog: no chunk bytes for 15s aborts the blob transfer.
/// (No total timeout by design: the job-level timeout bounds the
/// whole pull, and layers legitimately stream for minutes.)
pub const BLOB_CHUNK_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(15);

/// Staging write buffer (matches the cache pump).
const STAGE_BUF_BYTES: usize = 64 * 1024;

/// Absolute ceiling for one blob: no single layer may exceed the
/// total unpack budget (backstop for lying manifests; the exact
/// manifest size is the primary bound).
pub const MAX_BLOB_BYTES: u64 = 10 * 1024 * 1024 * 1024;

/// Fetch one blob into the cache, verifying bytes + digest + size.
/// Cache hits return without touching the network; every failure
/// leaves no staging file behind.
pub async fn download_blob(
    client: &RegistryClient,
    reference: &OciReference,
    digest: &str,
    expected_size: u64,
    cache: &LayerCache,
) -> Result<std::path::PathBuf, String> {
    if cache.contains(digest, expected_size) {
        return cache.path_for(digest);
    }
    cache.ensure_dir()?;
    let tmp = cache.tmp_path(digest)?;
    let outcome = download_blob_inner(
        client,
        reference,
        digest,
        expected_size,
        cache,
        &tmp,
        BLOB_CHUNK_TIMEOUT,
    )
    .await;
    match outcome {
        Ok(path) => Ok(path),
        Err(e) => {
            let _ = std::fs::remove_file(&tmp);
            Err(e)
        }
    }
}

async fn download_blob_inner(
    client: &RegistryClient,
    reference: &OciReference,
    digest: &str,
    expected_size: u64,
    cache: &LayerCache,
    tmp: &std::path::Path,
    chunk_timeout: std::time::Duration,
) -> Result<std::path::PathBuf, String> {
    use sha2::Digest;
    use tokio::io::AsyncWriteExt;

    let url = format!(
        "{}://{}/v2/{}/blobs/{}",
        reference.scheme(),
        reference.registry,
        reference.repository,
        digest
    );
    // Absurd manifests refuse before any fetch (zero bytes staged).
    if expected_size > MAX_BLOB_BYTES {
        return Err(format!(
            "blob manifest size {expected_size} exceeds cap {MAX_BLOB_BYTES}"
        ));
    }
    // A planted staging link fails before the dial, never steers
    // the download into an attacker-chosen path.
    refuse_symlink_or_non_regular(tmp, "staging blob")?;
    let mut response = client.get_blob(&url).await?;
    // Defense-in-depth: pinned clients surface redirects instead
    // of following them, so a 3xx here fails closed.
    if response.status().is_redirection() {
        return Err(format!(
            "blob download refused redirect: HTTP {}",
            response.status()
        ));
    }
    // Upfront length check: OCI sizes are exact, so any declared
    // disagreement (or a declaration past the cap) aborts now.
    if let Some(declared) = response.content_length() {
        if declared != expected_size || declared > MAX_BLOB_BYTES {
            return Err(format!(
                "blob content-length {declared} disagrees with manifest {expected_size}"
            ));
        }
    }
    let mut options = tokio::fs::OpenOptions::new();
    options.create(true).write(true).truncate(true);
    #[cfg(unix)]
    options.custom_flags(libc::O_NOFOLLOW);
    let file = options
        .open(tmp)
        .await
        .map_err(|e| format!("cannot stage blob {}: {e}", tmp.display()))?;
    let mut writer = tokio::io::BufWriter::with_capacity(STAGE_BUF_BYTES, file);
    let mut hasher = sha2::Sha256::new();
    let mut staged: u64 = 0;
    loop {
        let chunk = match tokio::time::timeout(chunk_timeout, response.chunk()).await {
            Ok(Ok(Some(bytes))) => bytes,
            Ok(Ok(None)) => break,
            Ok(Err(e)) => return Err(format!("blob stream failed: {e}")),
            Err(_) => {
                return Err(format!(
                    "blob stream stalled: no bytes for {chunk_timeout:?}"
                ))
            }
        };
        // Mid-stream abort (chunked/lying servers have no usable
        // upfront length): never hash or stage past the bound.
        let ahead = staged.saturating_add(chunk.len() as u64);
        if ahead > expected_size || ahead > MAX_BLOB_BYTES {
            return Err(format!(
                "blob overrun: staging {ahead} bytes would exceed manifest {expected_size}"
            ));
        }
        hasher.update(&chunk);
        writer
            .write_all(&chunk)
            .await
            .map_err(|e| format!("cannot stage blob {}: {e}", tmp.display()))?;
        staged = ahead;
    }
    writer
        .flush()
        .await
        .map_err(|e| format!("cannot stage blob {}: {e}", tmp.display()))?;
    drop(writer);
    if staged != expected_size {
        return Err(format!(
            "blob size mismatch: got {staged} bytes, manifest declares {expected_size}"
        ));
    }
    let actual = format!("{:x}", hasher.finalize());
    verify_blob_digest(&actual, digest)?;
    cache.commit_tmp(tmp, digest)
}

/// Canonical whole-blob SHA-256 gate: every download path (fresh,
/// resumed, complete-prefix) commits through this one comparison.
fn verify_blob_digest(actual_hex: &str, digest: &str) -> Result<(), String> {
    let want = digest
        .strip_prefix("sha256:")
        .ok_or_else(|| format!("invalid blob digest '{digest}'"))?;
    if actual_hex != want {
        return Err(format!(
            "blob digest mismatch for {digest} (stream hashed to sha256:{actual_hex})"
        ));
    }
    Ok(())
}

/// Resume sidecar: what one digest staged before stalling, so the
/// next attempt continues with a conditional `Range` instead of
/// restarting. The validators arm the `If-Range` precondition: an
/// append happens only after the server confirms the staged prefix
/// still describes the live representation (a `206` against the
/// sent validator), and the whole-blob digest gates the commit on
/// top of that.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct ResumeSidecar {
    pub digest: String,
    pub expected_size: u64,
    pub staged: u64,
    /// Strong `ETag` of the representation (weak tags are dropped
    /// at capture: servers must ignore them in `If-Range`).
    #[serde(default)]
    pub etag: Option<String>,
    /// `Last-Modified` date, the fallback `If-Range` value.
    #[serde(default)]
    pub last_modified: Option<String>,
}

/// Sidecar read cap: three scalars in JSON; anything bigger is
/// corruption and restarts the pull fresh.
const MAX_SIDECAR_BYTES: u64 = 4096;

/// Parse one `Content-Range: bytes {start}-{end}/{total|*}` value
/// into `(start, end, total)`. Strict: single ranges only, and a
/// known total must cover the range end.
pub(crate) fn parse_content_range(value: &str) -> Result<(u64, u64, Option<u64>), String> {
    let range = value
        .strip_prefix("bytes ")
        .ok_or_else(|| format!("unsupported content-range unit: '{value}'"))?;
    let (span, total) = range
        .split_once('/')
        .ok_or_else(|| format!("malformed content-range: '{value}'"))?;
    let (start, end) = span
        .split_once('-')
        .ok_or_else(|| format!("malformed content-range span: '{value}'"))?;
    let start: u64 = start
        .parse()
        .map_err(|_| format!("malformed content-range start: '{value}'"))?;
    let end: u64 = end
        .parse()
        .map_err(|_| format!("malformed content-range end: '{value}'"))?;
    if start > end {
        return Err(format!("content-range starts past its end: '{value}'"));
    }
    let total = if total == "*" {
        None
    } else {
        Some(
            total
                .parse()
                .map_err(|_| format!("malformed content-range total: '{value}'"))?,
        )
    };
    if let Some(known) = total {
        if known <= end {
            return Err(format!("content-range total excludes its end: '{value}'"));
        }
    }
    Ok((start, end, total))
}

/// Delete one digest's resume state (prefix body plus sidecar).
/// Best-effort: scrubbing must never mask the error that caused it.
fn scrub_resume(cache: &LayerCache, digest: &str) {
    if let Ok(part) = cache.part_path(digest) {
        let _ = std::fs::remove_file(&part);
    }
    if let Ok(sidecar) = cache.resume_path(digest) {
        let _ = std::fs::remove_file(&sidecar);
    }
}

/// Pick the `If-Range` value: a strong ETag wins, else the
/// `Last-Modified` date. Weak ETags (`W/...`) are unusable for
/// `If-Range` (servers must ignore them), so they read as absent —
/// and with no validator at all the pull restarts clean instead of
/// appending blind.
fn if_range_value(etag: Option<&str>, last_modified: Option<&str>) -> Option<String> {
    if let Some(tag) = etag.filter(|tag| !tag.starts_with("W/")) {
        return Some(tag.to_string());
    }
    last_modified.map(str::to_string)
}

/// Capture validators off a response for the stall sidecar. Only
/// visible-ASCII values are kept (a control byte would fail the
/// next request build; dropping it resumes clean instead), and
/// weak ETags are dropped (unusable in `If-Range`).
fn capture_validators(response: &reqwest::Response) -> (Option<String>, Option<String>) {
    let clean = |value: &str| {
        !value.is_empty()
            && value
                .bytes()
                .all(|b| b == b'\t' || (0x20..0x7f).contains(&b))
    };
    let etag = response
        .headers()
        .get(reqwest::header::ETAG)
        .and_then(|value| value.to_str().ok())
        .filter(|tag| !tag.starts_with("W/") && clean(tag))
        .map(str::to_string);
    let last_modified = response
        .headers()
        .get(reqwest::header::LAST_MODIFIED)
        .and_then(|value| value.to_str().ok())
        .filter(|date| clean(date))
        .map(str::to_string);
    (etag, last_modified)
}

/// Load validated resume state: sidecar and prefix agree with the
/// manifest, or everything is scrubbed and the pull restarts at 0
/// (returned as a zeroed sidecar). Any disagreement — torn JSON,
/// wrong digest/size, missing or overlong prefix — fails safe
/// toward a fresh download.
fn load_resume_state(cache: &LayerCache, digest: &str, expected_size: u64) -> ResumeSidecar {
    let fresh = || ResumeSidecar {
        digest: digest.to_string(),
        expected_size,
        staged: 0,
        etag: None,
        last_modified: None,
    };
    let (Ok(part), Ok(sidecar_path)) = (cache.part_path(digest), cache.resume_path(digest)) else {
        return fresh();
    };
    // Bounded, link-safe sidecar read: missing, oversize, linked,
    // and non-regular sidecars all read as unclaimable (the loud
    // refusal for planted links happens upfront in the download
    // leg; here everything unclaimable restarts fresh).
    let bytes =
        match read_bounded_regular(&sidecar_path, MAX_SIDECAR_BYTES as usize, "resume sidecar") {
            Ok(Some(bytes)) => bytes,
            _ => {
                // No claimable sidecar: any orphan prefix is unclaimed too.
                let _ = std::fs::remove_file(&part);
                return fresh();
            }
        };
    let sidecar: ResumeSidecar = match serde_json::from_slice(&bytes) {
        Ok(sidecar) => sidecar,
        Err(_) => {
            scrub_resume(cache, digest);
            return fresh();
        }
    };
    if sidecar.digest != digest
        || sidecar.expected_size != expected_size
        || sidecar.staged == 0
        || sidecar.staged > expected_size
    {
        scrub_resume(cache, digest);
        return fresh();
    }
    // Judged without following links: a linked prefix never resumes.
    let exact = std::fs::symlink_metadata(&part)
        .map(|meta| {
            !meta.file_type().is_symlink()
                && meta.file_type().is_file()
                && meta.len() == sidecar.staged
        })
        .unwrap_or(false);
    if !exact {
        scrub_resume(cache, digest);
        return fresh();
    }
    sidecar
}

/// Hash exactly `staged` prefix bytes (no more, no less): the hash
/// gate covers resumed bytes identically to fresh ones. A prefix
/// that shrank or grew underfoot fails instead of hashing short.
async fn hash_prefix(
    part: &std::path::Path,
    staged: u64,
    hasher: &mut sha2::Sha256,
) -> Result<(), String> {
    use sha2::Digest;
    use tokio::io::AsyncReadExt;
    refuse_symlink_or_non_regular(part, "resume part")?;
    let mut options = tokio::fs::OpenOptions::new();
    options.read(true);
    #[cfg(unix)]
    options.custom_flags(libc::O_NOFOLLOW);
    let mut file = options
        .open(part)
        .await
        .map_err(|e| format!("cannot read resume prefix {}: {e}", part.display()))?;
    if !file
        .metadata()
        .await
        .map_err(|e| format!("cannot read resume prefix {}: {e}", part.display()))?
        .file_type()
        .is_file()
    {
        return Err(format!(
            "resume part is not a regular file: {}",
            part.display()
        ));
    }
    let mut remaining = staged;
    let mut buf = vec![0u8; STAGE_BUF_BYTES];
    while remaining > 0 {
        let want = remaining.min(STAGE_BUF_BYTES as u64) as usize;
        let mut read = 0;
        while read < want {
            let n = file
                .read(&mut buf[read..want])
                .await
                .map_err(|e| format!("cannot read resume prefix {}: {e}", part.display()))?;
            if n == 0 {
                return Err(format!(
                    "resume prefix truncated: {part} holds fewer than {staged} bytes",
                    part = part.display(),
                ));
            }
            read += n;
        }
        hasher.update(&buf[..want]);
        remaining -= want as u64;
    }
    let mut extra = [0u8; 1];
    let overlong = file
        .read(&mut extra)
        .await
        .map_err(|e| format!("cannot read resume prefix {}: {e}", part.display()))?;
    if overlong > 0 {
        return Err(format!(
            "resume prefix overlong: {part} holds more than {staged} bytes",
            part = part.display(),
        ));
    }
    Ok(())
}

/// Fetch one blob into the cache with conditional stall resume: a
/// previous attempt's staged prefix continues via `Range` +
/// `If-Range` (strong ETag, else `Last-Modified`) instead of
/// restarting, and a stall keeps its prefix plus a validator-armed
/// sidecar for the next attempt. ONLY a stall timeout preserves
/// resume state: transport failures, integrity failures (size,
/// digest, overrun, range disagreement), and validator drift scrub
/// all resume state and fail closed (drift and ignored ranges get
/// one clean full-download restart in-call). Concurrent
/// same-digest pulls share one prefix file, so callers must not run
/// two resumable pulls of one digest at once (the digest gate still
/// prevents a corrupt commit, but the losers restart).
pub async fn download_blob_resumable(
    client: &RegistryClient,
    reference: &OciReference,
    digest: &str,
    expected_size: u64,
    cache: &LayerCache,
) -> Result<std::path::PathBuf, String> {
    if cache.contains(digest, expected_size) {
        return cache.path_for(digest);
    }
    if expected_size > MAX_BLOB_BYTES {
        return Err(format!(
            "blob manifest size {expected_size} exceeds cap {MAX_BLOB_BYTES}"
        ));
    }
    cache.ensure_dir()?;
    let part = cache.part_path(digest)?;
    download_blob_resumable_inner(
        client,
        reference,
        digest,
        expected_size,
        cache,
        &part,
        BLOB_CHUNK_TIMEOUT,
    )
    .await
}

async fn download_blob_resumable_inner(
    client: &RegistryClient,
    reference: &OciReference,
    digest: &str,
    expected_size: u64,
    cache: &LayerCache,
    part: &std::path::Path,
    chunk_timeout: std::time::Duration,
) -> Result<std::path::PathBuf, String> {
    use sha2::Digest;

    let url = format!(
        "{}://{}/v2/{}/blobs/{}",
        reference.scheme(),
        reference.registry,
        reference.repository,
        digest
    );
    // Planted links fail closed loudly here, instead of being
    // silently scrubbed or followed further down.
    refuse_symlink_or_non_regular(part, "resume part")?;
    if let Ok(resume_path) = cache.resume_path(digest) {
        refuse_symlink_or_non_regular(&resume_path, "resume sidecar")?;
    }
    let sidecar = load_resume_state(cache, digest, expected_size);
    let mut staged = sidecar.staged;
    let mut validators = (sidecar.etag, sidecar.last_modified);
    // A stalled attempt staged the full body but died before the
    // commit (or the blob is empty): hash what's staged and commit
    // with no network at all.
    if staged == expected_size {
        let mut hasher = sha2::Sha256::new();
        if staged > 0 {
            if let Err(e) = hash_prefix(part, staged, &mut hasher).await {
                scrub_resume(cache, digest);
                return Err(e);
            }
        } else {
            refuse_symlink_or_non_regular(part, "resume part")?;
            let mut options = tokio::fs::OpenOptions::new();
            options.create(true).write(true).truncate(true);
            #[cfg(unix)]
            options.custom_flags(libc::O_NOFOLLOW);
            options
                .open(part)
                .await
                .map_err(|e| format!("cannot stage blob {}: {e}", part.display()))?;
        }
        let actual = format!("{:x}", hasher.finalize());
        if let Err(e) = verify_blob_digest(&actual, digest) {
            scrub_resume(cache, digest);
            return Err(e);
        }
        let committed = cache.commit_tmp(part, digest)?;
        if let Ok(sidecar) = cache.resume_path(digest) {
            let _ = std::fs::remove_file(sidecar);
        }
        return Ok(committed);
    }

    let mut hasher = sha2::Sha256::new();
    let mut restarts = 0u32;
    // At most one in-call restart (a server that ignores `Range` or
    // reports validator drift gets one fresh attempt); every other
    // disagreement errors out. `stream_suffix` commits on success,
    // so breaking the loop means the blob is verified and installed.
    // Resume state survives ONLY a stall timeout: every other
    // failure path scrubs the prefix and sidecar outright.
    let _: u64 = loop {
        if staged > 0 {
            if let Err(e) = hash_prefix(part, staged, &mut hasher).await {
                scrub_resume(cache, digest);
                if restarts >= 1 {
                    return Err(e);
                }
                restarts += 1;
                staged = 0;
                validators = (None, None);
                hasher = sha2::Sha256::new();
                continue;
            }
        }
        // Conditional resume: the staged offset goes out only with
        // an `If-Range` validator. Without one a verified append is
        // impossible, so the prefix is discarded for a clean full
        // download instead of resuming blind.
        let if_range = if staged > 0 {
            if_range_value(validators.0.as_deref(), validators.1.as_deref())
        } else {
            None
        };
        let range = if staged > 0 && if_range.is_some() {
            Some(format!("bytes={staged}-"))
        } else {
            if staged > 0 {
                // Discarded prefix: the fresh request below sends
                // no validators, and its response re-arms them.
                scrub_resume(cache, digest);
                staged = 0;
                hasher = sha2::Sha256::new();
            }
            None
        };
        let response = match client
            .get_blob_range_conditional(&url, range.as_deref(), if_range.as_deref())
            .await
        {
            Ok(response) => response,
            Err(e) => {
                scrub_resume(cache, digest);
                return Err(e);
            }
        };
        // Validators ride the stall sidecar when this attempt
        // stalls; a drifted representation fails the resume leg
        // before any byte is appended.
        validators = capture_validators(&response);
        let status = response.status();
        // Defense-in-depth: a 3xx is server confusion like a 416,
        // so it scrubs and fails closed instead of streaming.
        if status.is_redirection() {
            scrub_resume(cache, digest);
            return Err(format!(
                "blob range request refused redirect: HTTP {status}"
            ));
        }
        if status == reqwest::StatusCode::PARTIAL_CONTENT {
            let content_range = response
                .headers()
                .get(reqwest::header::CONTENT_RANGE)
                .and_then(|value| value.to_str().ok())
                .unwrap_or("");
            let (start, end, total) = match parse_content_range(content_range) {
                Ok(parsed) => parsed,
                Err(e) => {
                    scrub_resume(cache, digest);
                    return Err(e);
                }
            };
            // The suffix must continue exactly where the prefix
            // stopped, and a known total must match the manifest.
            if start != staged || total.is_some_and(|known| known != expected_size) {
                scrub_resume(cache, digest);
                if restarts >= 1 {
                    return Err(format!(
                        "blob range disagreement: server sent {content_range} for staged {staged}/{expected_size}"
                    ));
                }
                restarts += 1;
                staged = 0;
                validators = (None, None);
                hasher = sha2::Sha256::new();
                continue;
            }
            if let Some(declared) = response.content_length() {
                if declared != end - start + 1 {
                    scrub_resume(cache, digest);
                    return Err(format!(
                        "blob range length {declared} disagrees with {content_range}"
                    ));
                }
            }
            break stream_suffix(
                response,
                cache,
                digest,
                expected_size,
                part,
                staged,
                hasher,
                chunk_timeout,
                validators,
            )
            .await?;
        }
        if status == reqwest::StatusCode::OK && staged == 0 {
            if let Some(declared) = response.content_length() {
                if declared != expected_size || declared > MAX_BLOB_BYTES {
                    scrub_resume(cache, digest);
                    return Err(format!(
                        "blob content-length {declared} disagrees with manifest {expected_size}"
                    ));
                }
            }
            break stream_suffix(
                response,
                cache,
                digest,
                expected_size,
                part,
                0,
                hasher,
                chunk_timeout,
                validators,
            )
            .await?;
        }
        // A `412` reports validator drift (the representation changed
        // under the staged prefix): fall back to a clean full
        // download, exactly like a server that ignored `Range`.
        if status == reqwest::StatusCode::PRECONDITION_FAILED
            || (status == reqwest::StatusCode::OK && staged > 0)
        {
            scrub_resume(cache, digest);
            if restarts >= 1 {
                return Err(format!(
                    "blob server refused range resume (HTTP {status}); retry the pull"
                ));
            }
            restarts += 1;
            staged = 0;
            validators = (None, None);
            hasher = sha2::Sha256::new();
            continue;
        }
        // Anything else (notably `416` against a valid offset) is
        // server confusion: scrub and fail closed, loudly.
        scrub_resume(cache, digest);
        return Err(format!(
            "blob range request failed: HTTP {status} for staged {staged}/{expected_size}"
        ));
    };
    cache.path_for(digest)
}

/// Stream one response body onto the prefix file: appends when
/// `staged > 0`, truncates for fresh starts. ONLY a stall timeout
/// preserves resume state (flushed prefix plus a validator-armed
/// sidecar for the next attempt); transport and integrity failures
/// scrub everything. Commits (and clears the sidecar) only after
/// the size + digest gates pass.
#[allow(clippy::too_many_arguments)]
async fn stream_suffix(
    response: reqwest::Response,
    cache: &LayerCache,
    digest: &str,
    expected_size: u64,
    part: &std::path::Path,
    staged: u64,
    hasher: sha2::Sha256,
    chunk_timeout: std::time::Duration,
    validators: (Option<String>, Option<String>),
) -> Result<u64, String> {
    use tokio::io::AsyncSeekExt;

    refuse_symlink_or_non_regular(part, "resume part")?;
    let mut options = tokio::fs::OpenOptions::new();
    options
        .create(true)
        .write(true)
        .append(staged > 0)
        .truncate(staged == 0);
    #[cfg(unix)]
    options.custom_flags(libc::O_NOFOLLOW);
    let mut file = options
        .open(part)
        .await
        .map_err(|e| format!("cannot stage blob {}: {e}", part.display()))?;
    if staged > 0 {
        // Another writer grew the prefix underfoot: scrub and fail
        // fast instead of interleaving streams.
        let end = file
            .seek(std::io::SeekFrom::End(0))
            .await
            .map_err(|e| format!("cannot stage blob {}: {e}", part.display()))?;
        if end != staged {
            scrub_resume(cache, digest);
            return Err(format!(
                "resume prefix changed underfoot: {part} holds {end} bytes, sidecar claims {staged}",
                part = part.display(),
            ));
        }
    }
    stream_suffix_body(
        response,
        cache,
        digest,
        expected_size,
        part,
        staged,
        hasher,
        chunk_timeout,
        file,
        validators,
    )
    .await
}

/// Response-body pump shared by fresh and resumed streams.
#[allow(clippy::too_many_arguments)]
async fn stream_suffix_body(
    mut response: reqwest::Response,
    cache: &LayerCache,
    digest: &str,
    expected_size: u64,
    part: &std::path::Path,
    staged: u64,
    mut hasher: sha2::Sha256,
    chunk_timeout: std::time::Duration,
    file: tokio::fs::File,
    validators: (Option<String>, Option<String>),
) -> Result<u64, String> {
    use sha2::Digest;
    use tokio::io::AsyncWriteExt;

    // Persist the sidecar beside a flushed prefix; a sidecar that
    // cannot be written voids the prefix it would describe. The
    // write goes through an exclusive temp sibling plus atomic
    // rename, so a planted link at the sidecar path can neither be
    // followed nor leave a torn file behind.
    fn persist_sidecar(
        cache: &LayerCache,
        digest: &str,
        expected_size: u64,
        staged: u64,
        validators: &(Option<String>, Option<String>),
    ) -> Result<(), String> {
        let sidecar = ResumeSidecar {
            digest: digest.to_string(),
            expected_size,
            staged,
            etag: validators.0.clone(),
            last_modified: validators.1.clone(),
        };
        let bytes = serde_json::to_vec(&sidecar)
            .map_err(|e| format!("cannot encode resume sidecar: {e}"))?;
        let path = cache.resume_path(digest)?;
        refuse_symlink_or_non_regular(&path, "resume sidecar")?;
        static SIDECAR_SEQ: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
        let tmp = cache.dir().join(format!(
            "sidecar-{}-{}-{}.tmp",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0),
            SIDECAR_SEQ.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
        ));
        let staged_write = (|| -> std::io::Result<()> {
            #[cfg(unix)]
            let mut staged_file = {
                use std::os::unix::fs::OpenOptionsExt;
                std::fs::OpenOptions::new()
                    .create_new(true)
                    .write(true)
                    .custom_flags(libc::O_NOFOLLOW)
                    .open(&tmp)?
            };
            #[cfg(not(unix))]
            let mut staged_file = std::fs::OpenOptions::new()
                .create_new(true)
                .write(true)
                .open(&tmp)?;
            use std::io::Write as _;
            staged_file.write_all(&bytes)?;
            staged_file.sync_all()?;
            drop(staged_file);
            std::fs::rename(&tmp, &path)?;
            Ok(())
        })();
        if staged_write.is_err() {
            // Handles are dropped above, so this unlink succeeds
            // even on Windows file locking.
            let _ = std::fs::remove_file(&tmp);
        }
        staged_write.map_err(|e| format!("cannot write resume sidecar {}: {e}", path.display()))
    }

    let mut writer = tokio::io::BufWriter::with_capacity(STAGE_BUF_BYTES, file);
    let mut received: u64 = 0;
    loop {
        let chunk = match tokio::time::timeout(chunk_timeout, response.chunk()).await {
            Ok(Ok(Some(bytes))) => bytes,
            Ok(Ok(None)) => break,
            Ok(Err(e)) => {
                // Transport failure: scrub (only a clean stall
                // preserves resume state).
                scrub_resume(cache, digest);
                return Err(format!("blob stream failed: {e} (resume state scrubbed)"));
            }
            Err(_) => {
                let _ = writer.flush().await;
                let total = staged + received;
                if let Err(sidecar_err) =
                    persist_sidecar(cache, digest, expected_size, total, &validators)
                {
                    scrub_resume(cache, digest);
                    return Err(format!(
                        "blob stream stalled: no bytes for {chunk_timeout:?} ({sidecar_err})"
                    ));
                }
                return Err(format!(
                    "blob stream stalled: no bytes for {chunk_timeout:?} ({total}/{expected_size} bytes staged; resume state kept)"
                ));
            }
        };
        let ahead = staged
            .saturating_add(received)
            .saturating_add(chunk.len() as u64);
        if ahead > expected_size || ahead > MAX_BLOB_BYTES {
            scrub_resume(cache, digest);
            return Err(format!(
                "blob overrun: staging {ahead} bytes would exceed manifest {expected_size}"
            ));
        }
        hasher.update(&chunk);
        writer
            .write_all(&chunk)
            .await
            .map_err(|e| format!("cannot stage blob {}: {e}", part.display()))?;
        received += chunk.len() as u64;
    }
    writer
        .flush()
        .await
        .map_err(|e| format!("cannot stage blob {}: {e}", part.display()))?;
    drop(writer);
    if staged + received != expected_size {
        scrub_resume(cache, digest);
        return Err(format!(
            "blob size mismatch: got {} bytes, manifest declares {expected_size}",
            staged + received
        ));
    }
    let actual = format!("{:x}", hasher.finalize());
    if let Err(e) = verify_blob_digest(&actual, digest) {
        scrub_resume(cache, digest);
        return Err(e);
    }
    cache.commit_tmp(part, digest)?;
    if let Ok(sidecar) = cache.resume_path(digest) {
        let _ = std::fs::remove_file(sidecar);
    }
    Ok(expected_size)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sha256_hex(bytes: &[u8]) -> String {
        use sha2::Digest;
        let mut hasher = sha2::Sha256::new();
        hasher.update(bytes);
        format!("sha256:{:x}", hasher.finalize())
    }

    /// Scripted blob endpoint: which digest it serves, what bytes,
    /// whether it stalls, whether it demands a bearer token, and
    /// whether it honors `Range` suffix requests with `206`.
    #[derive(Clone)]
    struct BlobScript {
        digest: String,
        body: Vec<u8>,
        stall_after: Option<usize>,
        require_auth: bool,
        chunked: bool,
        range: bool,
        etag: Option<String>,
        last_modified: Option<String>,
        /// When set, ranged requests must carry a matching
        /// `If-Range` (else `412`); full requests ignore it.
        require_validator: Option<String>,
    }

    struct MockBlobs {
        base: String,
        hits: std::sync::Arc<std::sync::atomic::AtomicUsize>,
        saw_if_range: std::sync::Arc<std::sync::atomic::AtomicBool>,
    }

    async fn respond(sock: &mut tokio::net::TcpStream, head: &str, body: &[u8]) {
        use tokio::io::AsyncWriteExt;
        let _ = sock
            .write_all(
                format!(
                    "{head}\r\ncontent-length: {}\r\nconnection: close\r\n\r\n",
                    body.len()
                )
                .as_bytes(),
            )
            .await;
        let _ = sock.write_all(body).await;
    }

    async fn spawn_mock_blobs(script: BlobScript) -> MockBlobs {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let base = format!("127.0.0.1:{port}");
        let hits = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let served = hits.clone();
        let saw_if_range = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
        let observed = saw_if_range.clone();
        let challenge_base = base.clone();
        tokio::spawn(async move {
            let base = challenge_base;
            use tokio::io::{AsyncReadExt, AsyncWriteExt};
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
                if head.contains("GET /token") {
                    respond(
                        &mut sock,
                        "HTTP/1.1 200 OK",
                        br#"{"token":"mock-blob-token"}"#,
                    )
                    .await;
                    continue;
                }
                let blob_path = format!("/blobs/{}", script.digest);
                if !head.contains(&blob_path) {
                    respond(&mut sock, "HTTP/1.1 404 Not Found", b"").await;
                    continue;
                }
                served.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                if script.require_auth
                    && !head.to_ascii_lowercase().contains("authorization: bearer ")
                {
                    respond(
                        &mut sock,
                        &format!("HTTP/1.1 401 Unauthorized\r\nWWW-Authenticate: Bearer realm=\"http://{base}/token\",scope=\"repository:library/blob:pull\""),
                        b"",
                    )
                    .await;
                    continue;
                }
                let lower = head.to_ascii_lowercase();
                if lower.contains("if-range:") {
                    observed.store(true, std::sync::atomic::Ordering::SeqCst);
                }
                // Ranged suffix when the script honors offsets
                // (open-ended `bytes=N-` only; anything past the end
                // is unsatisfiable). Gated scripts demand a matching
                // `If-Range` (`412` on drift); an absent one falls
                // through to a full `200` below.
                if script.range {
                    if let Some(rest) = lower.split("range: bytes=").nth(1) {
                        let mut gated = true;
                        if let Some(want) = &script.require_validator {
                            let sent = lower
                                .split("if-range:")
                                .nth(1)
                                .and_then(|rest| rest.split("\r\n").next())
                                .map(str::trim)
                                .unwrap_or("");
                            if sent.is_empty() {
                                gated = false;
                            } else if sent != want.to_ascii_lowercase() {
                                respond(&mut sock, "HTTP/1.1 412 Precondition Failed", b"").await;
                                continue;
                            }
                        }
                        if gated {
                            let start: usize = rest
                                .split('-')
                                .next()
                                .unwrap_or("")
                                .trim()
                                .parse()
                                .unwrap_or(usize::MAX);
                            if start >= script.body.len() {
                                respond(&mut sock, "HTTP/1.1 416 Range Not Satisfiable", b"").await;
                                continue;
                            }
                            let suffix = &script.body[start..];
                            let mut head = format!(
                                "HTTP/1.1 206 Partial Content\r\ncontent-range: bytes {start}-{}/{}\r\ncontent-length: {}",
                                script.body.len() - 1,
                                script.body.len(),
                                suffix.len()
                            );
                            if let Some(etag) = &script.etag {
                                head.push_str(&format!("\r\netag: {etag}"));
                            }
                            if let Some(date) = &script.last_modified {
                                head.push_str(&format!("\r\nlast-modified: {date}"));
                            }
                            head.push_str("\r\nconnection: close");
                            let _ = sock.write_all(format!("{head}\r\n\r\n").as_bytes()).await;
                            let _ = sock.write_all(suffix).await;
                            continue;
                        }
                    }
                }
                // Declared length is the FULL body even when stalling.
                let prefix = match script.stall_after {
                    Some(n) => &script.body[..n.min(script.body.len())],
                    None => &script.body[..],
                };
                if script.chunked {
                    let _ = sock
                        .write_all(
                            b"HTTP/1.1 200 OK\r\ntransfer-encoding: chunked\r\nconnection: close\r\n\r\n",
                        )
                        .await;
                    let _ = sock
                        .write_all(format!("{:X}\r\n", prefix.len()).as_bytes())
                        .await;
                    let _ = sock.write_all(prefix).await;
                    let _ = sock.write_all(b"\r\n0\r\n\r\n").await;
                    continue;
                }
                let mut head = format!("HTTP/1.1 200 OK\r\ncontent-length: {}", script.body.len());
                if let Some(etag) = &script.etag {
                    head.push_str(&format!("\r\netag: {etag}"));
                }
                if let Some(date) = &script.last_modified {
                    head.push_str(&format!("\r\nlast-modified: {date}"));
                }
                head.push_str("\r\nconnection: close");
                let _ = sock.write_all(format!("{head}\r\n\r\n").as_bytes()).await;
                let _ = sock.write_all(prefix).await;
                if script.stall_after.is_some() {
                    // Stall past any test watchdog; teardown drops us.
                    tokio::time::sleep(std::time::Duration::from_secs(30)).await;
                }
            }
        });
        MockBlobs {
            base,
            hits,
            saw_if_range,
        }
    }

    fn blob_ref(base: &str) -> OciReference {
        OciReference::parse(&format!("{base}/library/blob:latest")).unwrap()
    }

    fn test_cache(dir: &std::path::Path) -> LayerCache {
        LayerCache::new(dir.join("layers"))
    }

    #[tokio::test]
    async fn download_commits_verified_blob() {
        let dir = runner_core::test_support::TempDir::new("blob-ok").unwrap();
        let body = vec![9u8; 4096];
        let digest = sha256_hex(&body);
        let blobs = spawn_mock_blobs(BlobScript {
            digest: digest.clone(),
            body: body.clone(),
            stall_after: None,
            require_auth: true,
            chunked: false,
            range: false,
            etag: None,
            last_modified: None,
            require_validator: None,
        })
        .await;
        let cache = test_cache(dir.path());
        let path = download_blob(
            &RegistryClient::new(),
            &blob_ref(&blobs.base),
            &digest,
            body.len() as u64,
            &cache,
        )
        .await
        .unwrap();
        assert_eq!(std::fs::read(&path).unwrap(), body);
        // Staging file is gone (renamed, not copied).
        assert!(!cache.tmp_path(&digest).unwrap().exists());
        // Two blob hits: the 401 probe plus the authed fetch.
        assert_eq!(blobs.hits.load(std::sync::atomic::Ordering::SeqCst), 2);
    }

    #[tokio::test]
    async fn cache_hit_skips_network_entirely() {
        let dir = runner_core::test_support::TempDir::new("blob-hit").unwrap();
        let body = vec![7u8; 1024];
        let digest = sha256_hex(&body);
        let blobs = spawn_mock_blobs(BlobScript {
            digest: digest.clone(),
            body: body.clone(),
            stall_after: None,
            require_auth: false,
            chunked: false,
            range: false,
            etag: None,
            last_modified: None,
            require_validator: None,
        })
        .await;
        let cache = test_cache(dir.path());
        // First fetch populates...
        download_blob(
            &RegistryClient::new(),
            &blob_ref(&blobs.base),
            &digest,
            body.len() as u64,
            &cache,
        )
        .await
        .unwrap();
        assert_eq!(blobs.hits.load(std::sync::atomic::Ordering::SeqCst), 1);
        // ...second fetch never touches the socket.
        let path = download_blob(
            &RegistryClient::new(),
            &blob_ref(&blobs.base),
            &digest,
            body.len() as u64,
            &cache,
        )
        .await
        .unwrap();
        assert_eq!(std::fs::read(&path).unwrap(), body);
        assert_eq!(blobs.hits.load(std::sync::atomic::Ordering::SeqCst), 1);
        // Wrong size is NOT a hit (truncated impostor re-downloads).
        assert!(!cache.contains(&digest, body.len() as u64 + 1));
    }

    #[tokio::test]
    async fn digest_mismatch_fails_closed_and_scrubs_tmp() {
        let dir = runner_core::test_support::TempDir::new("blob-liar").unwrap();
        // Serve bytes whose hash differs from the declared digest.
        let body = vec![1u8; 512];
        let declared = sha256_hex(&[2u8; 512]);
        let blobs = spawn_mock_blobs(BlobScript {
            digest: declared.clone(),
            body: body.clone(),
            stall_after: None,
            require_auth: false,
            chunked: false,
            range: false,
            etag: None,
            last_modified: None,
            require_validator: None,
        })
        .await;
        let cache = test_cache(dir.path());
        let err = download_blob(
            &RegistryClient::new(),
            &blob_ref(&blobs.base),
            &declared,
            body.len() as u64,
            &cache,
        )
        .await
        .unwrap_err();
        assert!(err.contains("digest mismatch"), "{err}");
        assert!(!cache.tmp_path(&declared).unwrap().exists());
        assert!(cache.path_for(&declared).is_ok());
        assert!(!cache.path_for(&declared).unwrap().exists());
    }

    #[tokio::test]
    async fn short_stream_fails_on_size_before_hash() {
        let dir = runner_core::test_support::TempDir::new("blob-short").unwrap();
        let body = vec![3u8; 256];
        let digest = sha256_hex(&body);
        // Chunked framing (no declared length): the end-of-stream
        // size check fires, not the upfront length gate.
        let blobs = spawn_mock_blobs(BlobScript {
            digest: digest.clone(),
            body,
            stall_after: None,
            require_auth: false,
            chunked: true,
            range: false,
            etag: None,
            last_modified: None,
            require_validator: None,
        })
        .await;
        let cache = test_cache(dir.path());
        // Manifest claims more than the server sends.
        let err = download_blob(
            &RegistryClient::new(),
            &blob_ref(&blobs.base),
            &digest,
            512,
            &cache,
        )
        .await
        .unwrap_err();
        assert!(err.contains("size mismatch"), "{err}");
        assert!(!cache.tmp_path(&digest).unwrap().exists());
    }

    #[tokio::test]
    async fn absurd_manifest_size_refuses_before_any_fetch() {
        let dir = runner_core::test_support::TempDir::new("blob-absurd").unwrap();
        let body = vec![7u8; 16];
        let digest = sha256_hex(&body);
        let blobs = spawn_mock_blobs(BlobScript {
            digest: digest.clone(),
            body,
            stall_after: None,
            require_auth: false,
            chunked: false,
            range: false,
            etag: None,
            last_modified: None,
            require_validator: None,
        })
        .await;
        let cache = test_cache(dir.path());
        let err = download_blob(
            &RegistryClient::new(),
            &blob_ref(&blobs.base),
            &digest,
            MAX_BLOB_BYTES + 1,
            &cache,
        )
        .await
        .unwrap_err();
        assert!(err.contains("exceeds cap"), "{err}");
        assert_eq!(blobs.hits.load(std::sync::atomic::Ordering::SeqCst), 0);
        assert!(!cache.tmp_path(&digest).unwrap().exists());
    }

    #[tokio::test]
    async fn declared_length_mismatch_aborts_upfront() {
        let dir = runner_core::test_support::TempDir::new("blob-declared").unwrap();
        let body = vec![9u8; 512];
        let digest = sha256_hex(&body);
        let blobs = spawn_mock_blobs(BlobScript {
            digest: digest.clone(),
            body,
            stall_after: None,
            require_auth: false,
            chunked: false,
            range: false,
            etag: None,
            last_modified: None,
            require_validator: None,
        })
        .await;
        let cache = test_cache(dir.path());
        // Server declares 512; manifest says 256.
        let err = download_blob(
            &RegistryClient::new(),
            &blob_ref(&blobs.base),
            &digest,
            256,
            &cache,
        )
        .await
        .unwrap_err();
        assert!(err.contains("content-length"), "{err}");
        assert!(!cache.tmp_path(&digest).unwrap().exists());
    }

    #[tokio::test]
    async fn chunked_overrun_aborts_mid_stream() {
        let dir = runner_core::test_support::TempDir::new("blob-overrun").unwrap();
        let body = vec![11u8; 512];
        let digest = sha256_hex(&body);
        let blobs = spawn_mock_blobs(BlobScript {
            digest: digest.clone(),
            body,
            stall_after: None,
            require_auth: false,
            chunked: true,
            range: false,
            etag: None,
            last_modified: None,
            require_validator: None,
        })
        .await;
        let cache = test_cache(dir.path());
        // No content-length on chunked framing: the loop bound
        // fires instead of streaming to completion.
        let err = download_blob(
            &RegistryClient::new(),
            &blob_ref(&blobs.base),
            &digest,
            256,
            &cache,
        )
        .await
        .unwrap_err();
        assert!(err.contains("overrun"), "{err}");
        assert!(!cache.tmp_path(&digest).unwrap().exists());
    }

    #[tokio::test]
    async fn watchdog_fires_on_mid_body_stall() {
        let dir = runner_core::test_support::TempDir::new("blob-stall").unwrap();
        let body = vec![5u8; 2048];
        let digest = sha256_hex(&body);
        let blobs = spawn_mock_blobs(BlobScript {
            digest: digest.clone(),
            body,
            stall_after: Some(128),
            require_auth: false,
            chunked: false,
            range: false,
            etag: None,
            last_modified: None,
            require_validator: None,
        })
        .await;
        let cache = test_cache(dir.path());
        cache.ensure_dir().unwrap();
        let tmp = cache.tmp_path(&digest).unwrap();
        let client = RegistryClient::new();
        let reference = blob_ref(&blobs.base);
        // Scaled watchdog (production uses 15s; the mechanism is identical).
        let start = std::time::Instant::now();
        let err = download_blob_inner(
            &client,
            &reference,
            &digest,
            2048,
            &cache,
            &tmp,
            std::time::Duration::from_millis(100),
        )
        .await
        .unwrap_err();
        let elapsed = start.elapsed();
        assert!(err.contains("stalled"), "{err}");
        // Waited the full budget mid-stream (never failed fast on the
        // valid prefix) and never hung on the silence after it.
        assert!(
            elapsed >= std::time::Duration::from_millis(90),
            "{elapsed:?}"
        );
        assert!(elapsed < std::time::Duration::from_secs(5), "{elapsed:?}");
    }

    #[tokio::test]
    async fn missing_blob_maps_404_cleanly() {
        let dir = runner_core::test_support::TempDir::new("blob-404").unwrap();
        let body = vec![6u8; 64];
        let served = sha256_hex(&body);
        let blobs = spawn_mock_blobs(BlobScript {
            digest: served,
            body,
            stall_after: None,
            require_auth: false,
            chunked: false,
            range: false,
            etag: None,
            last_modified: None,
            require_validator: None,
        })
        .await;
        let cache = test_cache(dir.path());
        let missing = sha256_hex(&[0u8; 64]);
        let err = download_blob(
            &RegistryClient::new(),
            &blob_ref(&blobs.base),
            &missing,
            64,
            &cache,
        )
        .await
        .unwrap_err();
        assert!(err.contains("not found"), "{err}");
        assert!(!cache.tmp_path(&missing).unwrap().exists());
    }

    fn seed_resume(
        cache: &LayerCache,
        digest: &str,
        expected_size: u64,
        prefix: &[u8],
        etag: Option<&str>,
        last_modified: Option<&str>,
    ) {
        cache.ensure_dir().unwrap();
        std::fs::write(cache.part_path(digest).unwrap(), prefix).unwrap();
        let sidecar = ResumeSidecar {
            digest: digest.to_string(),
            expected_size,
            staged: prefix.len() as u64,
            etag: etag.map(str::to_string),
            last_modified: last_modified.map(str::to_string),
        };
        std::fs::write(
            cache.resume_path(digest).unwrap(),
            serde_json::to_vec(&sidecar).unwrap(),
        )
        .unwrap();
    }

    #[tokio::test]
    async fn resume_completes_from_seeded_prefix() {
        let dir = runner_core::test_support::TempDir::new("blob-resume").unwrap();
        let body: Vec<u8> = (0..4096u32).map(|i| (i % 251) as u8).collect();
        let digest = sha256_hex(&body);
        let blobs = spawn_mock_blobs(BlobScript {
            digest: digest.clone(),
            body: body.clone(),
            stall_after: None,
            require_auth: false,
            chunked: false,
            range: true,
            etag: Some("\"v1\"".to_string()),
            last_modified: None,
            require_validator: Some("\"v1\"".to_string()),
        })
        .await;
        let cache = test_cache(dir.path());
        seed_resume(
            &cache,
            &digest,
            body.len() as u64,
            &body[..1024],
            Some("\"v1\""),
            None,
        );
        let path = download_blob_resumable(
            &RegistryClient::new(),
            &blob_ref(&blobs.base),
            &digest,
            body.len() as u64,
            &cache,
        )
        .await
        .unwrap();
        assert_eq!(std::fs::read(&path).unwrap(), body);
        // One conditional ranged request (no restart), and the
        // sidecar is gone.
        assert_eq!(blobs.hits.load(std::sync::atomic::Ordering::SeqCst), 1);
        assert!(blobs.saw_if_range.load(std::sync::atomic::Ordering::SeqCst));
        assert!(!cache.resume_path(&digest).unwrap().exists());
        assert!(!cache.part_path(&digest).unwrap().exists());
    }

    #[tokio::test]
    async fn server_ignoring_range_restarts_cleanly() {
        let dir = runner_core::test_support::TempDir::new("blob-norange").unwrap();
        let body = vec![13u8; 2048];
        let digest = sha256_hex(&body);
        let blobs = spawn_mock_blobs(BlobScript {
            digest: digest.clone(),
            body: body.clone(),
            stall_after: None,
            require_auth: false,
            chunked: false,
            range: false,
            etag: Some("\"v1\"".to_string()),
            last_modified: None,
            require_validator: None,
        })
        .await;
        let cache = test_cache(dir.path());
        // Garbage prefix with a valid validator: only a true
        // restart (truncate) commits the right bytes; appending
        // would fail the digest gate.
        seed_resume(
            &cache,
            &digest,
            body.len() as u64,
            &[99u8; 512],
            Some("\"v1\""),
            None,
        );
        let path = download_blob_resumable(
            &RegistryClient::new(),
            &blob_ref(&blobs.base),
            &digest,
            body.len() as u64,
            &cache,
        )
        .await
        .unwrap();
        assert_eq!(std::fs::read(&path).unwrap(), body);
        assert_eq!(blobs.hits.load(std::sync::atomic::Ordering::SeqCst), 2);
        assert!(blobs.saw_if_range.load(std::sync::atomic::Ordering::SeqCst));
        assert!(!cache.resume_path(&digest).unwrap().exists());
    }

    #[tokio::test]
    async fn stall_persists_state_and_next_attempt_resumes() {
        let dir = runner_core::test_support::TempDir::new("blob-restall").unwrap();
        let body: Vec<u8> = (0..2048u32).map(|i| (i % 251) as u8).collect();
        let digest = sha256_hex(&body);
        let staller = spawn_mock_blobs(BlobScript {
            digest: digest.clone(),
            body: body.clone(),
            stall_after: Some(128),
            require_auth: false,
            chunked: false,
            range: false,
            etag: Some("\"v1\"".to_string()),
            last_modified: None,
            require_validator: None,
        })
        .await;
        let cache = test_cache(dir.path());
        cache.ensure_dir().unwrap();
        let part = cache.part_path(&digest).unwrap();
        let err = download_blob_resumable_inner(
            &RegistryClient::new(),
            &blob_ref(&staller.base),
            &digest,
            body.len() as u64,
            &cache,
            &part,
            std::time::Duration::from_millis(100),
        )
        .await
        .unwrap_err();
        assert!(err.contains("stalled"), "{err}");
        assert!(err.contains("resume state kept"), "{err}");
        // Prefix + validator-armed sidecar survived the stall.
        assert_eq!(std::fs::read(&part).unwrap(), body[..128]);
        let sidecar: ResumeSidecar =
            serde_json::from_slice(&std::fs::read(cache.resume_path(&digest).unwrap()).unwrap())
                .unwrap();
        assert_eq!(sidecar.staged, 128);
        assert_eq!(sidecar.etag.as_deref(), Some("\"v1\""));
        // A second server (same digest, same validator) resumes
        // mid-body: resume carries no server affinity.
        let healthy = spawn_mock_blobs(BlobScript {
            digest: digest.clone(),
            body: body.clone(),
            stall_after: None,
            require_auth: false,
            chunked: false,
            range: true,
            etag: Some("\"v1\"".to_string()),
            last_modified: None,
            require_validator: Some("\"v1\"".to_string()),
        })
        .await;
        let path = download_blob_resumable(
            &RegistryClient::new(),
            &blob_ref(&healthy.base),
            &digest,
            body.len() as u64,
            &cache,
        )
        .await
        .unwrap();
        assert_eq!(std::fs::read(&path).unwrap(), body);
        assert_eq!(healthy.hits.load(std::sync::atomic::Ordering::SeqCst), 1);
        assert!(healthy
            .saw_if_range
            .load(std::sync::atomic::Ordering::SeqCst));
    }

    #[tokio::test]
    async fn complete_prefix_commits_without_network() {
        let dir = runner_core::test_support::TempDir::new("blob-whole").unwrap();
        let body = vec![17u8; 1024];
        let digest = sha256_hex(&body);
        // Serves nothing under our digest: any fetch would 404.
        let blobs = spawn_mock_blobs(BlobScript {
            digest: sha256_hex(&[0u8; 8]),
            body: vec![0u8; 8],
            stall_after: None,
            require_auth: false,
            chunked: false,
            range: true,
            etag: None,
            last_modified: None,
            require_validator: None,
        })
        .await;
        let cache = test_cache(dir.path());
        seed_resume(&cache, &digest, body.len() as u64, &body, None, None);
        let path = download_blob_resumable(
            &RegistryClient::new(),
            &blob_ref(&blobs.base),
            &digest,
            body.len() as u64,
            &cache,
        )
        .await
        .unwrap();
        assert_eq!(std::fs::read(&path).unwrap(), body);
        assert_eq!(blobs.hits.load(std::sync::atomic::Ordering::SeqCst), 0);
    }

    #[tokio::test]
    async fn corrupt_sidecar_restarts_fresh() {
        let dir = runner_core::test_support::TempDir::new("blob-torn").unwrap();
        let body = vec![19u8; 2048];
        let digest = sha256_hex(&body);
        let blobs = spawn_mock_blobs(BlobScript {
            digest: digest.clone(),
            body: body.clone(),
            stall_after: None,
            require_auth: false,
            chunked: false,
            range: true,
            etag: None,
            last_modified: None,
            require_validator: None,
        })
        .await;
        let cache = test_cache(dir.path());
        cache.ensure_dir().unwrap();
        // Garbage prefix beside a torn sidecar: the loader must
        // discard both (a resume would fail the digest gate).
        std::fs::write(cache.part_path(&digest).unwrap(), [99u8; 512]).unwrap();
        std::fs::write(cache.resume_path(&digest).unwrap(), b"{\"staged\":").unwrap();
        let path = download_blob_resumable(
            &RegistryClient::new(),
            &blob_ref(&blobs.base),
            &digest,
            body.len() as u64,
            &cache,
        )
        .await
        .unwrap();
        assert_eq!(std::fs::read(&path).unwrap(), body);
        assert_eq!(blobs.hits.load(std::sync::atomic::Ordering::SeqCst), 1);
    }

    #[tokio::test]
    async fn resumed_digest_failure_scrubs_part_and_sidecar() {
        let dir = runner_core::test_support::TempDir::new("blob-resumelie").unwrap();
        let body = vec![21u8; 1024];
        let declared = sha256_hex(&[22u8; 1024]);
        let blobs = spawn_mock_blobs(BlobScript {
            digest: declared.clone(),
            body: body.clone(),
            stall_after: None,
            require_auth: false,
            chunked: false,
            range: true,
            etag: Some("\"v1\"".to_string()),
            last_modified: None,
            require_validator: Some("\"v1\"".to_string()),
        })
        .await;
        let cache = test_cache(dir.path());
        seed_resume(
            &cache,
            &declared,
            body.len() as u64,
            &body[..256],
            Some("\"v1\""),
            None,
        );
        let err = download_blob_resumable(
            &RegistryClient::new(),
            &blob_ref(&blobs.base),
            &declared,
            body.len() as u64,
            &cache,
        )
        .await
        .unwrap_err();
        assert!(err.contains("digest mismatch"), "{err}");
        assert!(!cache.part_path(&declared).unwrap().exists());
        assert!(!cache.resume_path(&declared).unwrap().exists());
        assert!(!cache.path_for(&declared).unwrap().exists());
    }

    #[tokio::test]
    async fn empty_blob_commits_without_fetch() {
        let dir = runner_core::test_support::TempDir::new("blob-empty").unwrap();
        let digest = sha256_hex(&[]);
        let blobs = spawn_mock_blobs(BlobScript {
            digest,
            body: Vec::new(),
            stall_after: None,
            require_auth: false,
            chunked: false,
            range: false,
            etag: None,
            last_modified: None,
            require_validator: None,
        })
        .await;
        let cache = test_cache(dir.path());
        let digest = sha256_hex(&[]);
        let path = download_blob_resumable(
            &RegistryClient::new(),
            &blob_ref(&blobs.base),
            &digest,
            0,
            &cache,
        )
        .await
        .unwrap();
        assert_eq!(std::fs::read(&path).unwrap(), Vec::<u8>::new());
        assert_eq!(blobs.hits.load(std::sync::atomic::Ordering::SeqCst), 0);
    }

    #[tokio::test]
    async fn range_survives_bearer_dance() {
        let dir = runner_core::test_support::TempDir::new("blob-rangeauth").unwrap();
        let body: Vec<u8> = (0..2048u32).map(|i| (i % 251) as u8).collect();
        let digest = sha256_hex(&body);
        let blobs = spawn_mock_blobs(BlobScript {
            digest: digest.clone(),
            body: body.clone(),
            stall_after: None,
            require_auth: true,
            chunked: false,
            range: true,
            etag: Some("\"v1\"".to_string()),
            last_modified: None,
            require_validator: Some("\"v1\"".to_string()),
        })
        .await;
        let cache = test_cache(dir.path());
        seed_resume(
            &cache,
            &digest,
            body.len() as u64,
            &body[..512],
            Some("\"v1\""),
            None,
        );
        let path = download_blob_resumable(
            &RegistryClient::new(),
            &blob_ref(&blobs.base),
            &digest,
            body.len() as u64,
            &cache,
        )
        .await
        .unwrap();
        assert_eq!(std::fs::read(&path).unwrap(), body);
        // The 401 probe plus the authed conditional ranged fetch.
        assert_eq!(blobs.hits.load(std::sync::atomic::Ordering::SeqCst), 2);
        assert!(blobs.saw_if_range.load(std::sync::atomic::Ordering::SeqCst));
    }

    #[tokio::test]
    async fn unsatisfiable_range_scrubs_and_errors() {
        let dir = runner_core::test_support::TempDir::new("blob-416").unwrap();
        let body = vec![23u8; 256];
        let digest = sha256_hex(&body);
        // Serves a shorter body: the resume offset lands past it.
        let blobs = spawn_mock_blobs(BlobScript {
            digest: digest.clone(),
            body: vec![23u8; 64],
            stall_after: None,
            require_auth: false,
            chunked: false,
            range: true,
            etag: Some("\"v1\"".to_string()),
            last_modified: None,
            require_validator: Some("\"v1\"".to_string()),
        })
        .await;
        let cache = test_cache(dir.path());
        seed_resume(
            &cache,
            &digest,
            body.len() as u64,
            &body[..64],
            Some("\"v1\""),
            None,
        );
        let err = download_blob_resumable(
            &RegistryClient::new(),
            &blob_ref(&blobs.base),
            &digest,
            body.len() as u64,
            &cache,
        )
        .await
        .unwrap_err();
        assert!(err.contains("416"), "{err}");
        // Not a stall: the prefix and sidecar are scrubbed.
        assert!(!cache.part_path(&digest).unwrap().exists());
        assert!(!cache.resume_path(&digest).unwrap().exists());
    }

    #[tokio::test]
    async fn validator_drift_restarts_clean() {
        let dir = runner_core::test_support::TempDir::new("blob-412").unwrap();
        let body = vec![29u8; 2048];
        let digest = sha256_hex(&body);
        // The representation moved on: the seeded validator no
        // longer matches, so the first attempt `412`s.
        let blobs = spawn_mock_blobs(BlobScript {
            digest: digest.clone(),
            body: body.clone(),
            stall_after: None,
            require_auth: false,
            chunked: false,
            range: true,
            etag: Some("\"v2\"".to_string()),
            last_modified: None,
            require_validator: Some("\"v2\"".to_string()),
        })
        .await;
        let cache = test_cache(dir.path());
        seed_resume(
            &cache,
            &digest,
            body.len() as u64,
            &body[..512],
            Some("\"v1\""),
            None,
        );
        let path = download_blob_resumable(
            &RegistryClient::new(),
            &blob_ref(&blobs.base),
            &digest,
            body.len() as u64,
            &cache,
        )
        .await
        .unwrap();
        assert_eq!(std::fs::read(&path).unwrap(), body);
        // The drifted resume plus the clean full restart.
        assert_eq!(blobs.hits.load(std::sync::atomic::Ordering::SeqCst), 2);
        assert!(blobs.saw_if_range.load(std::sync::atomic::Ordering::SeqCst));
        assert!(!cache.resume_path(&digest).unwrap().exists());
    }

    #[tokio::test]
    async fn missing_validators_restart_without_range() {
        let dir = runner_core::test_support::TempDir::new("blob-noval").unwrap();
        let body = vec![31u8; 2048];
        let digest = sha256_hex(&body);
        // Ungated ranges: a wrongly-sent `Range` would `206` the
        // suffix onto garbage and fail the digest — so committing
        // here proves no range went out.
        let blobs = spawn_mock_blobs(BlobScript {
            digest: digest.clone(),
            body: body.clone(),
            stall_after: None,
            require_auth: false,
            chunked: false,
            range: true,
            etag: None,
            last_modified: None,
            require_validator: None,
        })
        .await;
        let cache = test_cache(dir.path());
        seed_resume(&cache, &digest, body.len() as u64, &[99u8; 512], None, None);
        let path = download_blob_resumable(
            &RegistryClient::new(),
            &blob_ref(&blobs.base),
            &digest,
            body.len() as u64,
            &cache,
        )
        .await
        .unwrap();
        assert_eq!(std::fs::read(&path).unwrap(), body);
        assert_eq!(blobs.hits.load(std::sync::atomic::Ordering::SeqCst), 1);
        assert!(!blobs.saw_if_range.load(std::sync::atomic::Ordering::SeqCst));
    }

    #[tokio::test]
    async fn weak_etag_reads_as_absent() {
        let dir = runner_core::test_support::TempDir::new("blob-weak").unwrap();
        let body = vec![37u8; 2048];
        let digest = sha256_hex(&body);
        let blobs = spawn_mock_blobs(BlobScript {
            digest: digest.clone(),
            body: body.clone(),
            stall_after: None,
            require_auth: false,
            chunked: false,
            range: true,
            etag: None,
            last_modified: None,
            require_validator: None,
        })
        .await;
        let cache = test_cache(dir.path());
        // A weak tag cannot arm `If-Range`: same clean restart as
        // no validator at all.
        seed_resume(
            &cache,
            &digest,
            body.len() as u64,
            &[99u8; 512],
            Some("W/\"v1\""),
            None,
        );
        let path = download_blob_resumable(
            &RegistryClient::new(),
            &blob_ref(&blobs.base),
            &digest,
            body.len() as u64,
            &cache,
        )
        .await
        .unwrap();
        assert_eq!(std::fs::read(&path).unwrap(), body);
        assert_eq!(blobs.hits.load(std::sync::atomic::Ordering::SeqCst), 1);
        assert!(!blobs.saw_if_range.load(std::sync::atomic::Ordering::SeqCst));
    }

    #[tokio::test]
    async fn last_modified_arms_resume() {
        let dir = runner_core::test_support::TempDir::new("blob-date").unwrap();
        let body: Vec<u8> = (0..2048u32).map(|i| (i % 251) as u8).collect();
        let digest = sha256_hex(&body);
        let date = "Wed, 21 Oct 2015 07:28:00 GMT";
        let blobs = spawn_mock_blobs(BlobScript {
            digest: digest.clone(),
            body: body.clone(),
            stall_after: None,
            require_auth: false,
            chunked: false,
            range: true,
            etag: None,
            last_modified: Some(date.to_string()),
            require_validator: Some(date.to_string()),
        })
        .await;
        let cache = test_cache(dir.path());
        seed_resume(
            &cache,
            &digest,
            body.len() as u64,
            &body[..256],
            None,
            Some(date),
        );
        let path = download_blob_resumable(
            &RegistryClient::new(),
            &blob_ref(&blobs.base),
            &digest,
            body.len() as u64,
            &cache,
        )
        .await
        .unwrap();
        assert_eq!(std::fs::read(&path).unwrap(), body);
        assert_eq!(blobs.hits.load(std::sync::atomic::Ordering::SeqCst), 1);
        assert!(blobs.saw_if_range.load(std::sync::atomic::Ordering::SeqCst));
    }

    #[test]
    fn content_range_parser_accepts_and_rejects() {
        assert_eq!(
            parse_content_range("bytes 0-99/200").unwrap(),
            (0, 99, Some(200))
        );
        assert_eq!(
            parse_content_range("bytes 128-2047/*").unwrap(),
            (128, 2047, None)
        );
        for bad in [
            "items 0-99/200",
            "bytes 0-99",
            "bytes 0/200",
            "bytes a-99/200",
            "bytes 0-b/200",
            "bytes 0-99/z",
            "bytes 100-99/200",
            "bytes 0-200/200",
            "bytes 0-99/50",
            "",
        ] {
            assert!(parse_content_range(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn resume_state_loader_rejects_mismatches() {
        let dir = runner_core::test_support::TempDir::new("blob-loader").unwrap();
        let cache = test_cache(dir.path());
        cache.ensure_dir().unwrap();
        let digest = sha256_hex(&[1u8; 64]);
        let other = sha256_hex(&[2u8; 64]);
        let write_sidecar = |sidecar: &ResumeSidecar| {
            std::fs::write(
                cache.resume_path(&digest).unwrap(),
                serde_json::to_vec(sidecar).unwrap(),
            )
            .unwrap();
        };
        // Wrong digest claimed: scrubbed, restart at 0.
        std::fs::write(cache.part_path(&digest).unwrap(), [1u8; 16]).unwrap();
        write_sidecar(&ResumeSidecar {
            digest: other,
            expected_size: 64,
            staged: 16,
            etag: None,
            last_modified: None,
        });
        assert_eq!(load_resume_state(&cache, &digest, 64).staged, 0);
        assert!(!cache.part_path(&digest).unwrap().exists());
        // Wrong size claimed: scrubbed.
        std::fs::write(cache.part_path(&digest).unwrap(), [1u8; 16]).unwrap();
        write_sidecar(&ResumeSidecar {
            digest: digest.clone(),
            expected_size: 128,
            staged: 16,
            etag: None,
            last_modified: None,
        });
        assert_eq!(load_resume_state(&cache, &digest, 64).staged, 0);
        // Zero staged: scrubbed.
        std::fs::write(cache.part_path(&digest).unwrap(), [1u8; 16]).unwrap();
        write_sidecar(&ResumeSidecar {
            digest: digest.clone(),
            expected_size: 64,
            staged: 0,
            etag: None,
            last_modified: None,
        });
        assert_eq!(load_resume_state(&cache, &digest, 64).staged, 0);
        // Prefix length disagrees with the claim: scrubbed.
        std::fs::write(cache.part_path(&digest).unwrap(), [1u8; 8]).unwrap();
        write_sidecar(&ResumeSidecar {
            digest: digest.clone(),
            expected_size: 64,
            staged: 16,
            etag: None,
            last_modified: None,
        });
        assert_eq!(load_resume_state(&cache, &digest, 64).staged, 0);
        assert!(!cache.resume_path(&digest).unwrap().exists());
        // Oversized sidecar: unclaimable, orphan prefix scrubbed.
        std::fs::write(cache.part_path(&digest).unwrap(), [1u8; 16]).unwrap();
        std::fs::write(
            cache.resume_path(&digest).unwrap(),
            vec![b'x'; MAX_SIDECAR_BYTES as usize + 1],
        )
        .unwrap();
        assert_eq!(load_resume_state(&cache, &digest, 64).staged, 0);
        assert!(!cache.part_path(&digest).unwrap().exists());
        // Exact agreement: the claimed offset resumes.
        std::fs::write(cache.part_path(&digest).unwrap(), [1u8; 16]).unwrap();
        let armed = ResumeSidecar {
            digest: digest.clone(),
            expected_size: 64,
            staged: 16,
            etag: Some("\"v1\"".to_string()),
            last_modified: None,
        };
        write_sidecar(&armed);
        assert_eq!(load_resume_state(&cache, &digest, 64), armed);
    }

    #[test]
    fn if_range_value_prefers_strong_etag() {
        assert_eq!(
            if_range_value(Some("\"a\""), Some("date")),
            Some("\"a\"".to_string())
        );
        assert_eq!(
            if_range_value(Some("W/\"a\""), Some("date")),
            Some("date".to_string())
        );
        assert_eq!(if_range_value(Some("W/\"a\""), None), None);
        assert_eq!(if_range_value(None, None), None);
    }

    #[cfg(unix)]
    fn refusal_script(digest: &str) -> BlobScript {
        BlobScript {
            digest: digest.to_string(),
            body: vec![],
            stall_after: None,
            require_auth: false,
            chunked: false,
            range: false,
            etag: None,
            last_modified: None,
            require_validator: None,
        }
    }

    #[tokio::test]
    #[cfg(unix)]
    async fn download_refuses_symlinked_tmp_without_dialing() {
        let dir = runner_core::test_support::TempDir::new("blob-tmplink").unwrap();
        let body = vec![9u8; 64];
        let digest = sha256_hex(&body);
        let blobs = spawn_mock_blobs(refusal_script(&digest)).await;
        let cache = test_cache(dir.path());
        cache.ensure_dir().unwrap();
        let target = dir.path().join("target");
        std::fs::write(&target, b"original").unwrap();
        let tmp = cache.tmp_path(&digest).unwrap();
        std::os::unix::fs::symlink(&target, &tmp).unwrap();
        let err = download_blob(
            &RegistryClient::new(),
            &blob_ref(&blobs.base),
            &digest,
            body.len() as u64,
            &cache,
        )
        .await
        .unwrap_err();
        assert!(err.contains("symlink"), "{err}");
        // Refused before the dial: zero hits, target untouched.
        assert_eq!(blobs.hits.load(std::sync::atomic::Ordering::SeqCst), 0);
        assert_eq!(std::fs::read(&target).unwrap(), b"original");
    }

    #[tokio::test]
    #[cfg(unix)]
    async fn resumable_refuses_symlinked_part_and_sidecar() {
        let dir = runner_core::test_support::TempDir::new("blob-partlink").unwrap();
        let body = vec![9u8; 64];
        let digest = sha256_hex(&body);
        let blobs = spawn_mock_blobs(refusal_script(&digest)).await;
        let cache = test_cache(dir.path());
        cache.ensure_dir().unwrap();
        // A linked prefix refuses before any resume probe ...
        let part_target = dir.path().join("part-target");
        std::fs::write(&part_target, b"original").unwrap();
        let part = cache.part_path(&digest).unwrap();
        std::os::unix::fs::symlink(&part_target, &part).unwrap();
        let err = download_blob_resumable(
            &RegistryClient::new(),
            &blob_ref(&blobs.base),
            &digest,
            body.len() as u64,
            &cache,
        )
        .await
        .unwrap_err();
        assert!(err.contains("symlink"), "{err}");
        assert_eq!(blobs.hits.load(std::sync::atomic::Ordering::SeqCst), 0);
        assert_eq!(std::fs::read(&part_target).unwrap(), b"original");
        std::fs::remove_file(&part).unwrap();
        // ... as does a linked sidecar, even with no prefix at all.
        let sidecar_target = dir.path().join("sidecar-target.json");
        std::fs::write(&sidecar_target, b"{}").unwrap();
        let sidecar = cache.resume_path(&digest).unwrap();
        std::os::unix::fs::symlink(&sidecar_target, &sidecar).unwrap();
        let err = download_blob_resumable(
            &RegistryClient::new(),
            &blob_ref(&blobs.base),
            &digest,
            body.len() as u64,
            &cache,
        )
        .await
        .unwrap_err();
        assert!(err.contains("symlink"), "{err}");
        assert_eq!(blobs.hits.load(std::sync::atomic::Ordering::SeqCst), 0);
        assert_eq!(std::fs::read(&sidecar_target).unwrap(), b"{}");
    }

    #[tokio::test]
    #[cfg(unix)]
    async fn stall_sidecar_persists_atomically_without_temp_leftovers() {
        let dir = runner_core::test_support::TempDir::new("blob-scarlink").unwrap();
        let body: Vec<u8> = (0..512u32).map(|i| (i % 251) as u8).collect();
        let digest = sha256_hex(&body);
        let staller = spawn_mock_blobs(BlobScript {
            digest: digest.clone(),
            body: body.clone(),
            stall_after: Some(128),
            require_auth: false,
            chunked: false,
            range: false,
            etag: Some("\"v1\"".to_string()),
            last_modified: None,
            require_validator: None,
        })
        .await;
        let cache = test_cache(dir.path());
        cache.ensure_dir().unwrap();
        let part = cache.part_path(&digest).unwrap();
        let err = download_blob_resumable_inner(
            &RegistryClient::new(),
            &blob_ref(&staller.base),
            &digest,
            body.len() as u64,
            &cache,
            &part,
            std::time::Duration::from_millis(100),
        )
        .await
        .unwrap_err();
        assert!(err.contains("resume state kept"), "{err}");
        // The exclusive-temp write landed whole, with no temp
        // sibling left behind.
        let sidecar: ResumeSidecar =
            serde_json::from_slice(&std::fs::read(cache.resume_path(&digest).unwrap()).unwrap())
                .unwrap();
        assert_eq!(sidecar.staged, 128);
        let leftovers: Vec<_> = std::fs::read_dir(cache.dir())
            .unwrap()
            .filter_map(|entry| entry.ok().map(|e| e.file_name()))
            .filter(|name| name.to_string_lossy().starts_with("sidecar-"))
            .collect();
        assert!(leftovers.is_empty(), "{leftovers:?}");
    }
}
