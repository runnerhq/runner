//! Seekable layer reads: fetch a seekable gzip layer's table of
//! contents through `Range` requests (footer first, then the TOC
//! stream it points at) and read individual files with per-chunk
//! digest verification. Layout follows the reference eStargz
//! reader: a 51-byte footer gzip member carrying the TOC offset in
//! an `SG` extra-field subfield, a TOC gzip stream holding a tar
//! with one `stargz.index.json` entry, and `chunkDigest` values
//! covering decompressed chunk bytes.

use super::download::{parse_content_range, BLOB_CHUNK_TIMEOUT};
use super::registry::{OciReference, RegistryClient};
use super::unpack::clean_entry_path;

/// Seekable footer length: the last 51 blob bytes are a gzip
/// member whose extra field points at the TOC stream.
pub const ESTARGZ_FOOTER_LEN: u64 = 51;

/// TOC tar entry name inside the TOC gzip stream.
pub const TOC_TAR_NAME: &str = "stargz.index.json";

/// Descriptor annotation carrying the TOC digest (`sha256:<hex>`
/// over the decompressed TOC JSON bytes).
pub const TOC_DIGEST_ANNOTATION: &str = "containerd.io/snapshot/stargz/toc.digest";

/// Ceiling for the table of contents itself: the TOC stream
/// fetch plus the decompressed JSON. A lying footer advertises
/// gigabyte TOCs; the cap fails those closed before any large
/// allocation.
pub const MAX_TOC_BYTES: u64 = 8 * 1024 * 1024;

/// Ceiling for one chunk span: the compressed fetch plus the
/// decompressed member stream it decodes to. Chunk spans stay
/// small (the reference writer defaults to 4 MiB chunks); the cap
/// bounds a lying TOC's worst case, not real layers.
pub const MAX_CHUNK_SPAN_BYTES: u64 = 64 * 1024 * 1024;

/// Parse the 51-byte seekable footer into the TOC stream's blob
/// offset: gzip magic, deflate method, an `FEXTRA` flag, and a
/// first extra-field subfield of `SG` + length 22 + 16 hex offset
/// characters + the `STARGZ` magic. Anything else fails closed.
pub fn parse_estargz_footer(footer: &[u8]) -> Result<u64, String> {
    if footer.len() != ESTARGZ_FOOTER_LEN as usize {
        return Err(format!(
            "seekable footer is {} bytes, want {ESTARGZ_FOOTER_LEN}",
            footer.len()
        ));
    }
    if footer[0] != 0x1f || footer[1] != 0x8b {
        return Err("seekable footer lacks the gzip magic".to_string());
    }
    if footer[2] != 8 {
        return Err("seekable footer is not deflate".to_string());
    }
    let flags = footer[3];
    if flags & 0x04 == 0 {
        return Err("seekable footer lacks the FEXTRA flag".to_string());
    }
    if flags & 0xe0 != 0 {
        return Err("seekable footer sets reserved gzip flags".to_string());
    }
    let xlen = u16::from_le_bytes([footer[10], footer[11]]) as usize;
    let extra = footer
        .get(12..12 + xlen)
        .ok_or_else(|| format!("seekable footer extra field ({xlen} bytes) overruns the footer"))?;
    if extra.len() < 4 + 22 {
        return Err("seekable footer extra field is too short for a TOC pointer".to_string());
    }
    if extra[0] != b'S' || extra[1] != b'G' {
        return Err("seekable footer extra field lacks the SG subfield".to_string());
    }
    if u16::from_le_bytes([extra[2], extra[3]]) != 22 {
        return Err("seekable footer SG subfield has the wrong length".to_string());
    }
    let pointer = &extra[4..4 + 22];
    if &pointer[16..22] != b"STARGZ" {
        return Err("seekable footer lacks the STARGZ magic".to_string());
    }
    let hex = std::str::from_utf8(&pointer[..16])
        .map_err(|_| "seekable footer TOC offset is not ASCII".to_string())?;
    u64::from_str_radix(hex, 16)
        .map_err(|_| format!("seekable footer TOC offset is not hex: '{hex}'"))
}

/// One table-of-contents entry: a file, a file chunk, or metadata
/// (directories, links) that carries no fetchable bytes.
#[derive(Debug, Clone, PartialEq, Eq, serde::Deserialize)]
pub struct TocEntry {
    pub name: String,
    #[serde(rename = "type")]
    pub entry_type: String,
    #[serde(default)]
    pub size: i64,
    #[serde(default)]
    pub offset: i64,
    #[serde(default, rename = "chunkSize")]
    pub chunk_size: i64,
    #[serde(default, rename = "chunkOffset")]
    pub chunk_offset: i64,
    #[serde(default, rename = "chunkDigest")]
    pub chunk_digest: Option<String>,
    #[serde(default)]
    pub digest: Option<String>,
    #[serde(default, rename = "innerOffset")]
    pub inner_offset: i64,
}

/// A parsed table of contents: every entry of the layer's file
/// index in blob order.
#[derive(Debug, Clone, PartialEq, Eq, serde::Deserialize)]
pub struct Toc {
    #[serde(default)]
    pub version: i64,
    pub entries: Vec<TocEntry>,
}

/// Parse TOC JSON: shape-check every entry up front so later reads
/// never re-validate. Names must be confinable (no absolute paths,
/// no `..` escapes) and every `reg`/`chunk` byte count non-negative.
/// The version rides along unverified, matching the reference
/// reader, which decodes entries without gating on it.
pub fn parse_toc_json(bytes: &[u8]) -> Result<Toc, String> {
    if bytes.len() as u64 > MAX_TOC_BYTES {
        return Err(format!(
            "TOC JSON ({} bytes) exceeds the {MAX_TOC_BYTES}-byte cap",
            bytes.len()
        ));
    }
    let toc: Toc = serde_json::from_slice(bytes).map_err(|e| format!("malformed TOC JSON: {e}"))?;
    for entry in &toc.entries {
        clean_entry_path(std::path::Path::new(&entry.name))
            .map_err(|e| format!("TOC entry '{}' is not confinable: {e}", entry.name))?;
        // Digests pin verification: malformed values fail the whole
        // TOC now (loudly, at parse) rather than one read later.
        for value in [&entry.digest, &entry.chunk_digest].into_iter().flatten() {
            expect_sha256_hex(value, "TOC entry")?;
        }
        if entry.entry_type == "reg" || entry.entry_type == "chunk" {
            for (role, value) in [
                ("size", entry.size),
                ("offset", entry.offset),
                ("chunkSize", entry.chunk_size),
                ("chunkOffset", entry.chunk_offset),
                ("innerOffset", entry.inner_offset),
            ] {
                if value < 0 {
                    return Err(format!("TOC entry '{}' has a negative {role}", entry.name));
                }
            }
        }
    }
    Ok(toc)
}

/// Require a `sha256:<64 hex>` digest value and return its hex half.
pub(crate) fn expect_sha256_hex(digest: &str, role: &str) -> Result<String, String> {
    digest
        .strip_prefix("sha256:")
        .filter(|hex| hex.len() == 64 && hex.bytes().all(|b| b.is_ascii_hexdigit()))
        .map(str::to_string)
        .ok_or_else(|| format!("invalid {role} digest '{digest}' (want sha256:<64 hex>)"))
}

/// A fetched table of contents plus the blob offset its chunk
/// spans end at. `authenticated` reports whether the descriptor
/// annotation pinned the TOC bytes: without an annotation the TOC
/// (and the digests inside it) only guards against transport
/// corruption, not a hostile registry.
#[derive(Debug, Clone)]
pub struct FetchedToc {
    pub toc: Toc,
    pub toc_offset: u64,
    pub authenticated: bool,
}

/// `Range`-based reader for one seekable layer blob: two bounded
/// fetches (footer, TOC stream) land the whole file index, and
/// each file read fetches only its own compressed spans.
pub struct SeekableTocFetcher<'c> {
    client: &'c RegistryClient,
    blob_url: String,
    blob_size: u64,
    toc_digest: Option<String>,
}

impl<'c> SeekableTocFetcher<'c> {
    /// Borrow the registry client for one blob: `digest` and
    /// `blob_size` come from the verified manifest descriptor, and
    /// `toc_digest` from its annotations when the publisher stamped
    /// one ([`TOC_DIGEST_ANNOTATION`]).
    pub fn new(
        client: &'c RegistryClient,
        reference: &OciReference,
        digest: &str,
        blob_size: u64,
        toc_digest: Option<String>,
    ) -> Self {
        Self {
            client,
            blob_url: format!(
                "{}://{}/v2/{}/blobs/{}",
                reference.scheme(),
                reference.registry,
                reference.repository,
                digest
            ),
            blob_size,
            toc_digest,
        }
    }

    /// Fetch `[start, end)` with an exact-length guarantee: the
    /// server must answer `206` with a matching `Content-Range`
    /// and exactly the requested bytes, else the read fails closed.
    async fn fetch_range_exact(&self, start: u64, end: u64, what: &str) -> Result<Vec<u8>, String> {
        if end <= start || end > self.blob_size || end - start > MAX_CHUNK_SPAN_BYTES {
            return Err(format!(
                "seekable {what} range [{start}, {end}) is outside the {blob}-byte blob or the read cap",
                blob = self.blob_size,
            ));
        }
        let range = format!("bytes={start}-{}", end - 1);
        let mut response = self
            .client
            .get_blob_range(&self.blob_url, Some(&range))
            .await
            .map_err(|e| format!("seekable {what} fetch failed: {e}"))?;
        if response.status() != reqwest::StatusCode::PARTIAL_CONTENT {
            return Err(format!(
                "seekable {what} fetch expected HTTP 206, got {}",
                response.status()
            ));
        }
        let content_range = response
            .headers()
            .get(reqwest::header::CONTENT_RANGE)
            .and_then(|value| value.to_str().ok())
            .unwrap_or("");
        let (range_start, range_end, total) = parse_content_range(content_range)
            .map_err(|e| format!("seekable {what} content-range invalid: {e}"))?;
        if range_start != start
            || range_end + 1 != end
            || total.is_some_and(|known| known != self.blob_size)
        {
            return Err(format!(
                "seekable {what} content-range {content_range} disagrees with [{start}, {end})"
            ));
        }
        let want = end - start;
        let mut bytes = Vec::with_capacity(want.min(1024 * 1024) as usize);
        loop {
            let chunk = match tokio::time::timeout(BLOB_CHUNK_TIMEOUT, response.chunk()).await {
                Ok(Ok(Some(bytes))) => bytes,
                Ok(Ok(None)) => break,
                Ok(Err(e)) => {
                    return Err(format!("seekable {what} stream failed: {e}"));
                }
                Err(_) => {
                    return Err(format!(
                        "seekable {what} stream stalled: no bytes for {timeout:?}",
                        timeout = BLOB_CHUNK_TIMEOUT,
                    ));
                }
            };
            // Never buffer past the declared span (a lying server
            // must not grow this read without bound).
            if bytes.len() as u64 + chunk.len() as u64 > want {
                return Err(format!(
                    "seekable {what} overrun: server sent past [{start}, {end})"
                ));
            }
            bytes.extend_from_slice(&chunk);
        }
        if bytes.len() as u64 != want {
            return Err(format!(
                "seekable {what} short read: got {} bytes, want {want}",
                bytes.len()
            ));
        }
        Ok(bytes)
    }

    /// Fetch and parse the TOC: footer first (bounds-checked
    /// against the manifest blob size), then the TOC gzip stream it
    /// points at, gunzipped and verified against the annotation
    /// digest when one was configured.
    pub async fn fetch_toc(&self) -> Result<FetchedToc, String> {
        if self.blob_size < ESTARGZ_FOOTER_LEN {
            return Err(format!(
                "blob ({} bytes) is smaller than the {ESTARGZ_FOOTER_LEN}-byte seekable footer",
                self.blob_size
            ));
        }
        let footer = self
            .fetch_range_exact(
                self.blob_size - ESTARGZ_FOOTER_LEN,
                self.blob_size,
                "footer",
            )
            .await?;
        let toc_offset = parse_estargz_footer(&footer)?;
        // The TOC stream runs from its offset to the footer; both
        // ends are pinned, so any inconsistency is corruption.
        if toc_offset + ESTARGZ_FOOTER_LEN >= self.blob_size {
            return Err(format!(
                "TOC offset {toc_offset} leaves no room for a TOC stream in a {}-byte blob",
                self.blob_size
            ));
        }
        let toc_size = self.blob_size - toc_offset - ESTARGZ_FOOTER_LEN;
        if toc_size > MAX_TOC_BYTES {
            return Err(format!(
                "TOC stream ({toc_size} bytes) exceeds the {MAX_TOC_BYTES}-byte cap"
            ));
        }
        let compressed = self
            .fetch_range_exact(toc_offset, toc_offset + toc_size, "TOC stream")
            .await?;
        let tar_bytes = gunzip_single(&compressed, "TOC stream")?;
        let toc_json = untar_single(&tar_bytes, "TOC stream")?;
        if toc_json.len() as u64 > MAX_TOC_BYTES {
            return Err(format!(
                "TOC JSON ({} bytes) exceeds the {MAX_TOC_BYTES}-byte cap",
                toc_json.len()
            ));
        }
        // The annotation pins the decompressed JSON bytes (the
        // reference reader hashes the bytes fed to its JSON
        // decoder, after gunzip and tar extraction).
        let authenticated = match &self.toc_digest {
            Some(annotation) => {
                use sha2::Digest;
                let mut hasher = sha2::Sha256::new();
                hasher.update(&toc_json);
                let actual = format!("{:x}", hasher.finalize());
                let want = expect_sha256_hex(annotation, "TOC annotation")?;
                if actual != want {
                    return Err(format!(
                        "TOC digest mismatch (JSON hashed to sha256:{actual})"
                    ));
                }
                true
            }
            None => false,
        };
        Ok(FetchedToc {
            toc: parse_toc_json(&toc_json)?,
            toc_offset,
            authenticated,
        })
    }

    /// Read one file's bytes through its TOC chunks, verifying each
    /// chunk's decompressed bytes against its `chunkDigest`. Chunks
    /// assemble in `chunkOffset` order and must tile contiguously
    /// from zero; any gap, overlap, or digest mismatch fails closed.
    pub async fn read_verified_file(
        &self,
        fetched: &FetchedToc,
        name: &str,
    ) -> Result<Vec<u8>, String> {
        let mut plans = plan_file_chunks(&fetched.toc, fetched.toc_offset, name)?;
        plans.sort_by_key(|plan| plan.chunk_offset);
        let mut assembled = Vec::new();
        for plan in &plans {
            if plan.chunk_offset != assembled.len() as u64 {
                return Err(format!(
                    "TOC chunks for '{name}' are not contiguous at offset {}",
                    plan.chunk_offset
                ));
            }
            let compressed = self
                .fetch_range_exact(plan.span_start, plan.span_end, "chunk span")
                .await
                .map_err(|e| format!("{e} (file '{name}')"))?;
            let chunk = decode_chunk_span(&compressed, plan, name)?;
            assembled.extend_from_slice(&chunk);
        }
        Ok(assembled)
    }
}

/// Gunzip one member (the TOC stream holds exactly one, matching
/// the reference reader's single-stream decode).
fn gunzip_single(compressed: &[u8], what: &str) -> Result<Vec<u8>, String> {
    use std::io::Read;
    let decoder = flate2::read::GzDecoder::new(compressed);
    let mut out = Vec::new();
    decoder
        .take(MAX_TOC_BYTES + 1)
        .read_to_end(&mut out)
        .map_err(|e| format!("{what} gunzip failed: {e}"))?;
    if out.len() as u64 > MAX_TOC_BYTES {
        return Err(format!(
            "{what} decompresses past the {MAX_TOC_BYTES}-byte cap"
        ));
    }
    Ok(out)
}

/// Extract the single `stargz.index.json` entry from TOC tar bytes.
fn untar_single(tar_bytes: &[u8], what: &str) -> Result<Vec<u8>, String> {
    use std::io::Read;
    let mut archive = tar::Archive::new(tar_bytes);
    let mut entries = archive
        .entries()
        .map_err(|e| format!("{what} is not a tar stream: {e}"))?;
    let first = entries
        .next()
        .ok_or_else(|| format!("{what} tar holds no entries"))?
        .map_err(|e| format!("{what} tar entry unreadable: {e}"))?;
    let path = first
        .path()
        .map_err(|e| format!("{what} tar entry has no path: {e}"))?;
    if path.as_ref() != std::path::Path::new(TOC_TAR_NAME) {
        return Err(format!(
            "{what} tar entry is '{}', want '{TOC_TAR_NAME}'",
            path.display()
        ));
    }
    let mut out = Vec::new();
    first
        .take(MAX_TOC_BYTES + 1)
        .read_to_end(&mut out)
        .map_err(|e| format!("{what} tar entry unreadable: {e}"))?;
    Ok(out)
}

/// One verified byte span to fetch for a file read.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ChunkPlan {
    /// Compressed blob span covering the chunk's gzip member(s).
    pub span_start: u64,
    pub span_end: u64,
    /// Assembly offset of this chunk inside the file.
    pub chunk_offset: u64,
    /// Slice of the decompressed span holding this chunk.
    pub inner_offset: u64,
    pub chunk_size: u64,
    /// Expected digest of the decompressed chunk bytes (`None`
    /// only for empty chunks, which need no verification).
    pub chunk_digest: Option<String>,
}

/// Map one file's TOC entries to fetch spans: every `reg`/`chunk`
/// entry names the gzip member at its `offset`, which runs to the
/// next greater entry offset (or the TOC stream for the last
/// member). A zero `chunkSize` means the entry runs to its file
/// size (whole small files have no explicit chunks).
pub fn plan_file_chunks(toc: &Toc, toc_offset: u64, name: &str) -> Result<Vec<ChunkPlan>, String> {
    let wanted = clean_entry_path(std::path::Path::new(name))
        .map_err(|e| format!("requested file '{name}' is not confinable: {e}"))?;
    let mut matched: Vec<&TocEntry> = toc
        .entries
        .iter()
        .filter(|entry| {
            (entry.entry_type == "reg" || entry.entry_type == "chunk")
                && clean_entry_path(std::path::Path::new(&entry.name))
                    .is_ok_and(|clean| clean == wanted)
        })
        .collect();
    if matched.is_empty() {
        return Err(format!("file '{name}' is not in the TOC"));
    }
    // Empty files carry no chunks: nothing to fetch.
    if matched.len() == 1 && matched[0].entry_type == "reg" && matched[0].size == 0 {
        return Ok(Vec::new());
    }
    // Member boundaries: every distinct greater data offset, with
    // the TOC stream ending the last member.
    let mut bounds: Vec<u64> = toc
        .entries
        .iter()
        .filter(|entry| entry.entry_type == "reg" || entry.entry_type == "chunk")
        .map(|entry| entry.offset as u64)
        .collect();
    bounds.sort_unstable();
    bounds.dedup();
    let mut plans = Vec::with_capacity(matched.len());
    matched.sort_by_key(|entry| (entry.offset, entry.chunk_offset));
    for entry in matched {
        let offset = entry.offset as u64;
        // Data members precede the TOC stream; anything at or past
        // it is a corrupt offset, and spans never cross into it.
        if offset >= toc_offset {
            return Err(format!(
                "TOC entry '{}' offsets into the TOC stream at {toc_offset}",
                entry.name
            ));
        }
        let span_end = bounds
            .iter()
            .copied()
            .find(|bound| *bound > offset)
            .unwrap_or(toc_offset)
            .min(toc_offset);
        if span_end <= offset || span_end - offset > MAX_CHUNK_SPAN_BYTES {
            return Err(format!(
                "TOC entry '{}' spans [{offset}, {span_end}), outside the blob or the read cap",
                entry.name
            ));
        }
        let chunk_size = if entry.chunk_size > 0 {
            entry.chunk_size as u64
        } else {
            // Whole-file entry: the file size past this chunk's start.
            let rest = entry.size as u64;
            let start = entry.chunk_offset as u64;
            if start > rest {
                return Err(format!(
                    "TOC entry '{}' starts its chunk past its size",
                    entry.name
                ));
            }
            rest - start
        };
        if chunk_size > 0 && entry.chunk_digest.is_none() {
            // The format requires digests on non-empty chunks; an
            // undigestable chunk is unverifiable by construction.
            return Err(format!(
                "TOC entry '{}' has no chunkDigest for a non-empty chunk",
                entry.name
            ));
        }
        plans.push(ChunkPlan {
            span_start: offset,
            span_end,
            chunk_offset: entry.chunk_offset as u64,
            inner_offset: entry.inner_offset as u64,
            chunk_size,
            chunk_digest: entry.chunk_digest.clone(),
        });
    }
    Ok(plans)
}

/// Decompress one chunk span, slice the chunk out of the stream,
/// and verify its decompressed bytes against `chunkDigest` (which
/// covers content bytes, per the format's verification contract).
fn decode_chunk_span(compressed: &[u8], plan: &ChunkPlan, name: &str) -> Result<Vec<u8>, String> {
    use std::io::Read;
    // Multi-member decode is the strict choice here: the span is
    // exactly one member, so any trailing bytes must decode as
    // members too or fail — nothing is silently ignored.
    let decoder = flate2::read::MultiGzDecoder::new(compressed);
    let need = plan
        .inner_offset
        .saturating_add(plan.chunk_size)
        .saturating_add(1);
    let mut stream = Vec::new();
    decoder
        .take(need.min(MAX_CHUNK_SPAN_BYTES + 1))
        .read_to_end(&mut stream)
        .map_err(|e| format!("file '{name}' chunk span gunzip failed: {e}"))?;
    // Members legitimately pack data past one chunk (small
    // chunks fold into shared members), so only a SHORT stream is
    // corruption; the `take` cap above already bounds memory, and
    // the digest below gates the sliced bytes.
    let have = stream.len() as u64;
    if have < plan.inner_offset + plan.chunk_size {
        return Err(format!(
            "file '{name}' chunk at inner offset {} needs {} bytes, span holds {have}",
            plan.inner_offset, plan.chunk_size
        ));
    }
    let chunk = stream
        .get(plan.inner_offset as usize..(plan.inner_offset + plan.chunk_size) as usize)
        .ok_or_else(|| format!("file '{name}' chunk slice is outside its span"))?;
    if let Some(expected) = &plan.chunk_digest {
        use sha2::Digest;
        let mut hasher = sha2::Sha256::new();
        hasher.update(chunk);
        let actual = format!("{:x}", hasher.finalize());
        let want = expect_sha256_hex(expected, "chunk")?;
        if actual != want {
            return Err(format!(
                "file '{name}' chunk digest mismatch (content hashed to sha256:{actual})"
            ));
        }
    }
    Ok(chunk.to_vec())
}

/// Test-only seekable-blob fixtures, shared with the pull tests
/// (which verify TOC-annotated layers end to end).
#[cfg(test)]
pub(crate) mod support {
    pub fn sha256_hex(bytes: &[u8]) -> String {
        use sha2::Digest;
        let mut hasher = sha2::Sha256::new();
        hasher.update(bytes);
        format!("sha256:{:x}", hasher.finalize())
    }

    pub fn gzip_member(payload: &[u8]) -> Vec<u8> {
        let mut encoder = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
        std::io::Write::write_all(&mut encoder, payload).unwrap();
        encoder.finish().unwrap()
    }

    /// Craft a 51-byte seekable footer pointing at `toc_offset`:
    /// gzip header (10) + XLEN (2) + SG subfield (4 + 22) = 38,
    /// then an empty stored deflate block (5) + CRC32 (4) + ISIZE
    /// (4): 38 + 5 + 8 = 51, matching the reference layout.
    pub fn craft_footer(toc_offset: u64) -> Vec<u8> {
        let mut footer = vec![
            0x1f, 0x8b, 0x08, 0x04, // magic, deflate, FEXTRA
            0x00, 0x00, 0x00, 0x00, // MTIME
            0x00, 0xff, // XFL, OS (unknown)
            0x1a, 0x00, // XLEN = 26
            b'S', b'G', 0x16, 0x00, // SG subfield, length 22
        ];
        footer.extend_from_slice(format!("{toc_offset:016x}").as_bytes());
        footer.extend_from_slice(b"STARGZ");
        footer.extend_from_slice(&[0x01, 0x00, 0x00, 0xff, 0xff]); // empty stored block
        footer.extend_from_slice(&[0x00, 0x00, 0x00, 0x00]); // CRC32(empty)
        footer.extend_from_slice(&[0x00, 0x00, 0x00, 0x00]); // ISIZE
        assert_eq!(footer.len(), super::ESTARGZ_FOOTER_LEN as usize);
        footer
    }

    /// One chunk of a fixture file: the member decompresses to
    /// `prefix + chunk`, so `prefix` exercises `innerOffset`
    /// without needing real member packing.
    pub struct ChunkSpec<'a> {
        pub name: &'a str,
        pub prefix: &'a [u8],
        pub chunk: &'a [u8],
    }

    pub struct SeekableFixture {
        pub members: Vec<u8>,
        pub blob: Vec<u8>,
        pub toc_offset: u64,
        pub toc_json: Vec<u8>,
        pub toc_digest: String,
    }

    /// Build a synthetic seekable blob: one gzip member per chunk
    /// spec (consecutive same-name specs form one file), then the
    /// TOC stream and footer. `tamper_member` flips a byte in one
    /// member's decompressed payload before compressing, so the
    /// gzip stays valid while the chunk digest breaks.
    pub fn build_layer(specs: &[ChunkSpec], tamper_member: Option<usize>) -> SeekableFixture {
        // Group consecutive same-name specs into files.
        let mut files: Vec<(&str, Vec<usize>)> = Vec::new();
        for (index, spec) in specs.iter().enumerate() {
            match files.last_mut() {
                Some(last) if last.0 == spec.name => last.1.push(index),
                _ => files.push((spec.name, vec![index])),
            }
        }
        let mut members = Vec::new();
        let mut offsets = Vec::with_capacity(specs.len());
        for (member, spec) in specs.iter().enumerate() {
            let mut payload = [spec.prefix, spec.chunk].concat();
            if tamper_member == Some(member) && !payload.is_empty() {
                payload[spec.prefix.len()] ^= 0x01;
            }
            offsets.push(members.len() as u64);
            members.extend_from_slice(&gzip_member(&payload));
        }
        let mut entries = Vec::new();
        for (name, chunks) in &files {
            let total: usize = chunks.iter().map(|&i| specs[i].chunk.len()).sum();
            let mut assembled = Vec::with_capacity(total);
            for &i in chunks {
                assembled.extend_from_slice(specs[i].chunk);
            }
            let file_digest = sha256_hex(&assembled);
            let mut at = 0usize;
            for (position, &i) in chunks.iter().enumerate() {
                let spec = &specs[i];
                let entry_type = if position == 0 { "reg" } else { "chunk" };
                entries.push(serde_json::json!({
                    "name": name,
                    "type": entry_type,
                    "size": if position == 0 { total } else { 0 },
                    "offset": offsets[i],
                    "chunkSize": spec.chunk.len(),
                    "chunkOffset": at,
                    "chunkDigest": sha256_hex(spec.chunk),
                    "digest": file_digest,
                    "innerOffset": spec.prefix.len(),
                }));
                at += spec.chunk.len();
            }
        }
        entries.push(serde_json::json!({"name": "etc/", "type": "dir"}));
        let toc_json =
            serde_json::to_vec(&serde_json::json!({"version": 1, "entries": entries})).unwrap();
        assemble_blob(&members, &toc_json)
    }

    /// Concatenate data members + TOC stream + footer, returning
    /// the blob with its TOC offset and JSON digest.
    pub fn assemble_blob(members: &[u8], toc_json: &[u8]) -> SeekableFixture {
        let mut tar_builder = tar::Builder::new(Vec::new());
        let mut header = tar::Header::new_gnu();
        header.set_size(toc_json.len() as u64);
        header.set_cksum();
        tar_builder
            .append_data(&mut header, super::TOC_TAR_NAME, toc_json)
            .unwrap();
        let toc_stream = gzip_member(&tar_builder.into_inner().unwrap());
        let toc_offset = members.len() as u64;
        let mut blob = members.to_vec();
        blob.extend_from_slice(&toc_stream);
        blob.extend_from_slice(&craft_footer(toc_offset));
        SeekableFixture {
            members: members.to_vec(),
            blob,
            toc_offset,
            toc_json: toc_json.to_vec(),
            toc_digest: sha256_hex(toc_json),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::support::*;
    use super::*;

    struct RangeServer {
        base: String,
        hits: std::sync::Arc<std::sync::atomic::AtomicUsize>,
    }

    /// Scripted range endpoint: honors closed `bytes=A-B` ranges
    /// with `206` unless `honor_range` is false (always `200`).
    async fn spawn_mock_ranges(body: Vec<u8>, honor_range: bool) -> RangeServer {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let base = format!("127.0.0.1:{port}");
        let hits = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let served = hits.clone();
        tokio::spawn(async move {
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
                served.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                let head = String::from_utf8_lossy(&head)
                    .to_string()
                    .to_ascii_lowercase();
                if honor_range {
                    if let Some(rest) = head.split("range: bytes=").nth(1) {
                        let span = rest.split_whitespace().next().unwrap_or("");
                        if let Some((first, last)) = span.split_once('-') {
                            if let (Ok(start), Ok(end)) =
                                (first.parse::<usize>(), last.parse::<usize>())
                            {
                                if start <= end && end < body.len() {
                                    let suffix = &body[start..=end];
                                    let head = format!(
                                        "HTTP/1.1 206 Partial Content\r\ncontent-range: bytes {start}-{}/{}\r\ncontent-length: {}\r\nconnection: close",
                                        end,
                                        body.len(),
                                        suffix.len()
                                    );
                                    let _ =
                                        sock.write_all(format!("{head}\r\n\r\n").as_bytes()).await;
                                    let _ = sock.write_all(suffix).await;
                                    continue;
                                }
                            }
                        }
                    }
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
            }
        });
        RangeServer { base, hits }
    }

    fn toc_ref(base: &str) -> OciReference {
        OciReference::parse(&format!("{base}/library/toc:latest")).unwrap()
    }

    #[test]
    fn footer_parser_reads_crafted_footer() {
        assert_eq!(parse_estargz_footer(&craft_footer(0x1234)).unwrap(), 0x1234);
        assert_eq!(parse_estargz_footer(&craft_footer(0)).unwrap(), 0);
        assert_eq!(
            parse_estargz_footer(&craft_footer(u64::MAX)).unwrap(),
            u64::MAX
        );
    }

    #[test]
    fn footer_parser_rejects_corruption() {
        let valid = craft_footer(7);
        let mut bad_magic = valid.clone();
        bad_magic[0] = 0x00;
        let mut bad_method = valid.clone();
        bad_method[2] = 9;
        let mut no_extra = valid.clone();
        no_extra[3] = 0x00;
        let mut reserved = valid.clone();
        reserved[3] = 0x04 | 0x20;
        let mut xlen_overrun = valid.clone();
        xlen_overrun[10] = 100;
        let mut bad_subfield = valid.clone();
        bad_subfield[12] = b'X';
        let mut bad_sublen = valid.clone();
        bad_sublen[14] = 21;
        let mut bad_magic_string = valid.clone();
        bad_magic_string[12 + 4 + 16] = b'X';
        let mut bad_hex = valid.clone();
        bad_hex[12 + 4] = b'z';
        for (role, footer) in [
            ("magic", bad_magic),
            ("method", bad_method),
            ("fextra", no_extra),
            ("reserved", reserved),
            ("xlen", xlen_overrun),
            ("subfield", bad_subfield),
            ("sublen", bad_sublen),
            ("stargz", bad_magic_string),
            ("hex", bad_hex),
            ("short", valid[..50].to_vec()),
            ("long", [valid.clone(), vec![0]].concat()),
        ] {
            assert!(parse_estargz_footer(&footer).is_err(), "{role}");
        }
    }

    #[test]
    fn toc_json_parses_and_validates() {
        let valid = serde_json::json!({
            "version": 1,
            "entries": [
                {"name": "bin/sh", "type": "reg", "size": 4, "offset": 0,
                 "chunkSize": 4, "chunkDigest": sha256_hex(b"data")},
                {"name": "bin/sh", "type": "chunk", "offset": 100,
                 "chunkSize": 2, "chunkOffset": 4,
                 "chunkDigest": sha256_hex(b"xy")},
                {"name": "etc/", "type": "dir"},
            ],
        });
        let bytes = serde_json::to_vec(&valid).unwrap();
        let toc = parse_toc_json(&bytes).unwrap();
        assert_eq!(toc.entries.len(), 3);
        // Negative byte counts fail closed.
        let mut bad = valid.clone();
        bad["entries"][0]["size"] = serde_json::json!(-1);
        assert!(parse_toc_json(&serde_json::to_vec(&bad).unwrap()).is_err());
        // Escaping names fail closed.
        for name in ["../evil", "/absolute", "a/../../evil"] {
            let mut bad = valid.clone();
            bad["entries"][0]["name"] = serde_json::json!(name);
            assert!(
                parse_toc_json(&serde_json::to_vec(&bad).unwrap()).is_err(),
                "{name}"
            );
        }
        assert!(parse_toc_json(b"not json").is_err());
        assert!(parse_toc_json(&vec![b'x'; MAX_TOC_BYTES as usize + 1]).is_err());
        // Malformed digests fail the whole TOC at parse.
        let mut bad = valid.clone();
        bad["entries"][0]["chunkDigest"] = serde_json::json!("bogus");
        assert!(parse_toc_json(&serde_json::to_vec(&bad).unwrap()).is_err());
    }

    #[test]
    fn chunk_planner_maps_spans_and_orders_chunks() {
        let entry = |name: &str, entry_type: &str, size: i64, offset: i64| TocEntry {
            name: name.to_string(),
            entry_type: entry_type.to_string(),
            size,
            offset,
            chunk_size: 0,
            chunk_offset: 0,
            chunk_digest: None,
            digest: None,
            inner_offset: 0,
        };
        let digest_a = sha256_hex(&[1u8; 100]);
        let digest_b0 = sha256_hex(&[2u8; 10]);
        let digest_b1 = sha256_hex(&[3u8; 20]);
        let toc = Toc {
            version: 1,
            entries: vec![
                TocEntry {
                    chunk_digest: Some(digest_a.clone()),
                    ..entry("a", "reg", 100, 0)
                },
                TocEntry {
                    chunk_size: 10,
                    chunk_digest: Some(digest_b0.clone()),
                    ..entry("b", "reg", 30, 500)
                },
                TocEntry {
                    chunk_size: 20,
                    chunk_offset: 10,
                    chunk_digest: Some(digest_b1.clone()),
                    ..entry("b", "chunk", 0, 700)
                },
            ],
        };
        // Whole-file entry: one span to the next member.
        assert_eq!(
            plan_file_chunks(&toc, 1000, "a").unwrap(),
            vec![ChunkPlan {
                span_start: 0,
                span_end: 500,
                chunk_offset: 0,
                inner_offset: 0,
                chunk_size: 100,
                chunk_digest: Some(digest_a),
            }]
        );
        // Two-chunk file: member boundaries from TOC offsets.
        assert_eq!(
            plan_file_chunks(&toc, 1000, "b").unwrap(),
            vec![
                ChunkPlan {
                    span_start: 500,
                    span_end: 700,
                    chunk_offset: 0,
                    inner_offset: 0,
                    chunk_size: 10,
                    chunk_digest: Some(digest_b0),
                },
                ChunkPlan {
                    span_start: 700,
                    span_end: 1000,
                    chunk_offset: 10,
                    inner_offset: 0,
                    chunk_size: 20,
                    chunk_digest: Some(digest_b1),
                },
            ]
        );
        assert!(plan_file_chunks(&toc, 1000, "missing").is_err());
        // Offsets at or past the TOC stream are corrupt.
        let past = Toc {
            version: 1,
            entries: vec![TocEntry {
                chunk_digest: Some(sha256_hex(b"x")),
                ..entry("c", "reg", 1, 1000)
            }],
        };
        assert!(plan_file_chunks(&past, 1000, "c").is_err());
    }

    #[test]
    fn planner_requires_digests_on_nonempty_chunks() {
        let entry = |chunk_size: i64, size: i64| TocEntry {
            name: "f".to_string(),
            entry_type: "reg".to_string(),
            size,
            offset: 0,
            chunk_size,
            chunk_offset: 0,
            chunk_digest: None,
            digest: None,
            inner_offset: 0,
        };
        // Empty files need no digest and fetch nothing.
        let empty = Toc {
            version: 1,
            entries: vec![entry(0, 0)],
        };
        assert_eq!(plan_file_chunks(&empty, 100, "f").unwrap(), vec![]);
        // Non-empty chunks without a digest are unverifiable.
        let bare = Toc {
            version: 1,
            entries: vec![entry(10, 10)],
        };
        assert!(plan_file_chunks(&bare, 100, "f").is_err());
    }

    #[tokio::test]
    async fn fetch_toc_authenticates_and_lists_files() {
        let big: Vec<u8> = (0..8000u32).map(|i| (i % 251) as u8).collect();
        let small = b"hello".to_vec();
        let specs = vec![
            ChunkSpec {
                name: "bin/big",
                prefix: b"",
                chunk: &big[..3000],
            },
            ChunkSpec {
                name: "bin/big",
                prefix: b"pad-prefix",
                chunk: &big[3000..],
            },
            ChunkSpec {
                name: "etc/small",
                prefix: b"",
                chunk: &small,
            },
        ];
        let fixture = build_layer(&specs, None);
        let server = spawn_mock_ranges(fixture.blob.clone(), true).await;
        let reference = toc_ref(&server.base);
        let client = RegistryClient::new();
        // Pinned annotation: authenticated.
        let fetcher = SeekableTocFetcher::new(
            &client,
            &reference,
            "sha256:unused",
            fixture.blob.len() as u64,
            Some(fixture.toc_digest.clone()),
        );
        let fetched = fetcher.fetch_toc().await.unwrap();
        assert!(fetched.authenticated);
        assert_eq!(fetched.toc_offset, fixture.toc_offset);
        assert_eq!(fetched.toc.entries.len(), 4); // 3 chunks + dir
        assert_eq!(server.hits.load(std::sync::atomic::Ordering::SeqCst), 2);
        // Wrong annotation: the TOC fails closed.
        let liar = SeekableTocFetcher::new(
            &client,
            &reference,
            "sha256:unused",
            fixture.blob.len() as u64,
            Some(sha256_hex(b"something else")),
        );
        let err = liar.fetch_toc().await.unwrap_err();
        assert!(err.contains("TOC digest mismatch"), "{err}");
        // No annotation: usable but flagged unauthenticated.
        let bare = SeekableTocFetcher::new(
            &client,
            &reference,
            "sha256:unused",
            fixture.blob.len() as u64,
            None,
        );
        let fetched = bare.fetch_toc().await.unwrap();
        assert!(!fetched.authenticated);
        assert_eq!(fetched.toc.entries.len(), 4);
    }

    #[tokio::test]
    async fn read_verified_file_assembles_chunks_in_order() {
        let big: Vec<u8> = (0..8000u32).map(|i| (i * 7 % 251) as u8).collect();
        let small = b"hello".to_vec();
        let specs = vec![
            ChunkSpec {
                name: "bin/big",
                prefix: b"",
                chunk: &big[..3000],
            },
            ChunkSpec {
                name: "bin/big",
                prefix: b"pad-prefix",
                chunk: &big[3000..],
            },
            ChunkSpec {
                name: "etc/small",
                prefix: b"",
                chunk: &small,
            },
        ];
        let fixture = build_layer(&specs, None);
        // Reverse the chunk entries: assembly must follow
        // `chunkOffset`, not TOC order. (Re-serialized JSON breaks
        // the annotation, so this read runs unauthenticated.)
        let mut toc_value: serde_json::Value = serde_json::from_slice(&fixture.toc_json).unwrap();
        let entries = toc_value["entries"].as_array_mut().unwrap();
        entries.swap(0, 1);
        let reordered = serde_json::to_vec(&toc_value).unwrap();
        let rebuilt = assemble_blob(&fixture.members, &reordered);
        let server = spawn_mock_ranges(rebuilt.blob.clone(), true).await;
        let reference = toc_ref(&server.base);
        let client = RegistryClient::new();
        let fetcher = SeekableTocFetcher::new(
            &client,
            &reference,
            "sha256:unused",
            rebuilt.blob.len() as u64,
            None,
        );
        let fetched = fetcher.fetch_toc().await.unwrap();
        assert_eq!(
            fetcher
                .read_verified_file(&fetched, "bin/big")
                .await
                .unwrap(),
            big
        );
        assert_eq!(
            fetcher
                .read_verified_file(&fetched, "etc/small")
                .await
                .unwrap(),
            small
        );
        assert!(fetcher
            .read_verified_file(&fetched, "no/such/file")
            .await
            .is_err());
    }

    #[tokio::test]
    async fn read_verified_file_rejects_tampered_span() {
        let big = vec![0xCCu8; 4000];
        let specs = vec![
            ChunkSpec {
                name: "bin/big",
                prefix: b"",
                chunk: &big[..1000],
            },
            ChunkSpec {
                name: "bin/big",
                prefix: b"",
                chunk: &big[1000..],
            },
        ];
        // The gzip stays valid (flipped before compressing) while
        // the decompressed bytes no longer match `chunkDigest`.
        let fixture = build_layer(&specs, Some(1));
        let server = spawn_mock_ranges(fixture.blob.clone(), true).await;
        let reference = toc_ref(&server.base);
        let client = RegistryClient::new();
        let fetcher = SeekableTocFetcher::new(
            &client,
            &reference,
            "sha256:unused",
            fixture.blob.len() as u64,
            Some(fixture.toc_digest.clone()),
        );
        let fetched = fetcher.fetch_toc().await.unwrap();
        assert!(fetched.authenticated);
        let err = fetcher
            .read_verified_file(&fetched, "bin/big")
            .await
            .unwrap_err();
        assert!(err.contains("chunk digest mismatch"), "{err}");
    }

    #[tokio::test]
    async fn fetch_toc_rejects_short_and_corrupt_blobs() {
        let client = RegistryClient::new();
        // Smaller than the footer: refused before any fetch.
        let tiny = spawn_mock_ranges(vec![0u8; 50], true).await;
        let fetcher =
            SeekableTocFetcher::new(&client, &toc_ref(&tiny.base), "sha256:unused", 50, None);
        assert!(fetcher.fetch_toc().await.is_err());
        assert_eq!(tiny.hits.load(std::sync::atomic::Ordering::SeqCst), 0);
        // Corrupt footer magic: the footer fetch succeeds, the
        // parse fails closed.
        let specs = vec![ChunkSpec {
            name: "f",
            prefix: b"",
            chunk: b"data",
        }];
        let mut fixture = build_layer(&specs, None);
        let last = fixture.blob.len() - 1;
        fixture.blob[last - 30] ^= 0xFF;
        let corrupt = spawn_mock_ranges(fixture.blob.clone(), true).await;
        let fetcher = SeekableTocFetcher::new(
            &client,
            &toc_ref(&corrupt.base),
            "sha256:unused",
            fixture.blob.len() as u64,
            None,
        );
        assert!(fetcher.fetch_toc().await.is_err());
        // TOC offset with no room for a stream: corrupt.
        let short = craft_footer(10);
        let server = spawn_mock_ranges(short.clone(), true).await;
        let fetcher = SeekableTocFetcher::new(
            &client,
            &toc_ref(&server.base),
            "sha256:unused",
            short.len() as u64,
            None,
        );
        let err = fetcher.fetch_toc().await.unwrap_err();
        assert!(err.contains("no room"), "{err}");
    }

    #[tokio::test]
    async fn range_refusal_fails_closed() {
        let specs = vec![ChunkSpec {
            name: "f",
            prefix: b"",
            chunk: b"data",
        }];
        let fixture = build_layer(&specs, None);
        let server = spawn_mock_ranges(fixture.blob.clone(), false).await;
        let client = RegistryClient::new();
        let fetcher = SeekableTocFetcher::new(
            &client,
            &toc_ref(&server.base),
            "sha256:unused",
            fixture.blob.len() as u64,
            None,
        );
        let err = fetcher.fetch_toc().await.unwrap_err();
        assert!(err.contains("206"), "{err}");
    }
}
