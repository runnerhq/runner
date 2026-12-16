//! FastCDC content-defined chunking (Gear hash, normalized cuts).
//!
//! No I/O. Chunk boundaries depend only on the bytes, so a one-byte
//! edit changes the chunks that cover it and leaves later chunks
//! reusable. The Gear table is a fixed nothing-up-my-sleeve sequence:
//! seed `0x243F_6A88_85A3_08D3`, then
//! `state = state * 0x9E37_79B9_7F4A_7C15 + 0xBF58_476D_1CE4_E5B9`,
//! then splitmix64. A raw LCG's low bits never satisfy `fp & mask == 0`
//! on structured input, which would freeze every chunk at [`CDC_MAX`].

use std::collections::HashSet;
use std::io::Read;

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

/// Smallest non-final chunk. The final tail may be shorter.
pub const CDC_MIN: usize = 16 * 1024;
/// Target average chunk size. Also the normalization center.
pub const CDC_AVG: usize = 64 * 1024;
/// Hard cap. A chunk never grows past this.
pub const CDC_MAX: usize = 256 * 1024;

/// SHA-256 of the empty byte string.
const EMPTY_SHA256: &str = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";

const fn splitmix(mut z: u64) -> u64 {
    z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
    z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
    z ^ (z >> 31)
}

const fn gear_table() -> [u64; 256] {
    let mut state = 0x243F_6A88_85A3_08D3u64;
    let mut table = [0u64; 256];
    let mut i = 0;
    while i < 256 {
        state = state
            .wrapping_mul(0x9E37_79B9_7F4A_7C15)
            .wrapping_add(0xBF58_476D_1CE4_E5B9);
        table[i] = splitmix(state);
        i += 1;
    }
    table
}

const GEAR: [u64; 256] = gear_table();

/// One content-defined piece of a larger object.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct ChunkRef {
    pub sha256: String,
    pub len: u64,
}

/// Ordered chunk list for one logical object.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct Recipe {
    pub object_sha256: String,
    pub total_len: u64,
    pub chunks: Vec<ChunkRef>,
}

/// Bytes of `window` that form the next chunk.
///
/// Windows of `CDC_MIN` or less are one chunk. Longer windows skip the
/// first `CDC_MIN` bytes, then cut when the Gear fingerprint matches
/// the strict mask before `CDC_AVG` and the loose mask after it.
/// The cut is `index + 1`, or the capped length when no mask hits.
pub fn cut(window: &[u8]) -> usize {
    if window.len() <= CDC_MIN {
        return window.len();
    }
    let limit = window.len().min(CDC_MAX);
    let bits = CDC_AVG.ilog2();
    let mask_s = (1u64 << (bits + 1)) - 1;
    let mask_l = (1u64 << (bits - 1)) - 1;
    let center = CDC_AVG.min(limit);
    let mut fp = 0u64;
    let mut i = CDC_MIN;
    while i < center {
        fp = (fp << 1).wrapping_add(GEAR[window[i] as usize]);
        if fp & mask_s == 0 {
            return i + 1;
        }
        i += 1;
    }
    while i < limit {
        fp = (fp << 1).wrapping_add(GEAR[window[i] as usize]);
        if fp & mask_l == 0 {
            return i + 1;
        }
        i += 1;
    }
    limit
}

/// Chunk `reader`, invoking `emit` once per piece.
///
/// `emit`'s slice is only valid for that call. The full object is never
/// retained: the pending buffer stays at most [`CDC_MAX`] bytes.
pub fn chunk_reader<R: Read>(
    mut reader: R,
    mut emit: impl FnMut(&[u8]) -> std::io::Result<()>,
) -> std::io::Result<Recipe> {
    let mut object = Sha256::new();
    let mut pending: Vec<u8> = Vec::new();
    let mut chunks = Vec::new();
    let mut total_len = 0u64;
    let mut eof = false;

    loop {
        if !eof && pending.len() < CDC_MAX {
            eof = fill_pending(&mut reader, &mut pending, CDC_MAX)?;
        }
        if pending.is_empty() {
            break;
        }
        let end = cut(&pending).min(pending.len());
        if end == 0 {
            break;
        }
        let piece = &pending[..end];
        object.update(piece);
        let mut hasher = Sha256::new();
        hasher.update(piece);
        let sha256 = format!("{:x}", hasher.finalize());
        let len = piece.len() as u64;
        emit(piece)?;
        chunks.push(ChunkRef { sha256, len });
        total_len = total_len.saturating_add(len);
        pending.drain(..end);
    }

    let object_sha256 = if chunks.is_empty() {
        EMPTY_SHA256.to_string()
    } else {
        format!("{:x}", object.finalize())
    };
    Ok(Recipe {
        object_sha256,
        total_len,
        chunks,
    })
}

/// Chunk an in-memory buffer. The buffer is not copied into the recipe.
pub fn chunk_bytes(bytes: &[u8]) -> std::io::Result<Recipe> {
    chunk_reader(bytes, |_| Ok(()))
}

/// Chunk digests in `recipe` that `have_chunks` does not already hold,
/// in recipe order.
pub fn recipe_diff(have_chunks: &HashSet<String>, recipe: &Recipe) -> Vec<String> {
    recipe
        .chunks
        .iter()
        .filter(|chunk| !have_chunks.contains(&chunk.sha256))
        .map(|chunk| chunk.sha256.clone())
        .collect()
}

/// Read until `pending` holds `target` bytes or the reader ends.
/// Returns whether EOF was reached.
fn fill_pending<R: Read>(
    reader: &mut R,
    pending: &mut Vec<u8>,
    target: usize,
) -> std::io::Result<bool> {
    while pending.len() < target {
        let start = pending.len();
        pending.resize(target, 0);
        match reader.read(&mut pending[start..]) {
            Ok(0) => {
                pending.truncate(start);
                return Ok(true);
            }
            Ok(n) => pending.truncate(start + n),
            Err(err) if err.kind() == std::io::ErrorKind::Interrupted => pending.truncate(start),
            Err(err) => {
                pending.truncate(start);
                return Err(err);
            }
        }
    }
    Ok(false)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sha_hex(bytes: &[u8]) -> String {
        format!("{:x}", Sha256::digest(bytes))
    }

    fn pattern(len: usize) -> Vec<u8> {
        (0..len).map(|i| ((i * 17) ^ (i >> 8)) as u8).collect()
    }

    #[test]
    fn empty_input_has_the_empty_digest_and_no_chunks() {
        let mut calls = 0;
        let recipe = chunk_reader(std::io::empty(), |_| {
            calls += 1;
            Ok(())
        })
        .unwrap();
        assert_eq!(calls, 0);
        assert!(recipe.chunks.is_empty());
        assert_eq!(recipe.total_len, 0);
        assert_eq!(recipe.object_sha256, EMPTY_SHA256);
        assert_eq!(chunk_bytes(b"").unwrap(), recipe);
    }

    #[test]
    fn one_byte_is_a_single_chunk() {
        let byte = [0xABu8];
        let recipe = chunk_bytes(&byte).unwrap();
        assert_eq!(recipe.chunks.len(), 1);
        assert_eq!(recipe.chunks[0].len, 1);
        assert_eq!(recipe.chunks[0].sha256, sha_hex(&byte));
        assert_eq!(recipe.total_len, 1);
        assert_eq!(recipe.object_sha256, sha_hex(&byte));
    }

    #[test]
    fn non_final_chunks_stay_inside_min_and_max() {
        let bytes = pattern(CDC_MAX * 2 + CDC_MIN);
        let recipe = chunk_bytes(&bytes).unwrap();
        assert!(recipe.chunks.len() >= 2, "{}", recipe.chunks.len());
        let sum: u64 = recipe.chunks.iter().map(|chunk| chunk.len).sum();
        assert_eq!(sum, bytes.len() as u64);
        assert_eq!(recipe.total_len, bytes.len() as u64);
        assert_eq!(recipe.object_sha256, sha_hex(&bytes));
        for chunk in &recipe.chunks[..recipe.chunks.len() - 1] {
            let len = chunk.len as usize;
            assert!(
                (CDC_MIN..=CDC_MAX).contains(&len),
                "non-final chunk length {len}"
            );
        }
        let last = recipe.chunks.last().unwrap().len as usize;
        assert!((1..=CDC_MAX).contains(&last));
    }

    #[test]
    fn digest_vector_is_stable_and_recipe_diff_lists_misses_in_order() {
        let bytes = pattern(CDC_MAX + CDC_AVG);
        let first = chunk_bytes(&bytes).unwrap();
        let second = chunk_bytes(&bytes).unwrap();
        assert_eq!(first, second);
        assert_eq!(first.object_sha256, sha_hex(&bytes));
        assert!(!first.chunks.is_empty());
        let have = HashSet::from([first.chunks[0].sha256.clone()]);
        let missing = recipe_diff(&have, &first);
        assert_eq!(missing.len(), first.chunks.len() - 1);
        assert_eq!(missing[0], first.chunks[1].sha256);
        assert!(recipe_diff(&HashSet::new(), &chunk_bytes(b"").unwrap()).is_empty());
    }

    #[test]
    fn one_byte_insertion_reuses_suffix_chunks() {
        let base = pattern(600 * 1024);
        let left = chunk_bytes(&base).unwrap();
        let at = 100 * 1024;
        let mut inserted = Vec::with_capacity(base.len() + 1);
        inserted.extend_from_slice(&base[..at]);
        inserted.push(0x5A);
        inserted.extend_from_slice(&base[at..]);
        let right = chunk_bytes(&inserted).unwrap();
        assert_ne!(left.object_sha256, right.object_sha256);
        let left_set: HashSet<&str> = left
            .chunks
            .iter()
            .map(|chunk| chunk.sha256.as_str())
            .collect();
        let mut offset = 0u64;
        let mut later = 0usize;
        for chunk in &right.chunks {
            if offset > at as u64 && left_set.contains(chunk.sha256.as_str()) {
                later += 1;
            }
            offset = offset.saturating_add(chunk.len);
        }
        assert!(
            later >= 1,
            "no chunk after the insert was reused\nleft={:?}\nright={:?}",
            left.chunks.iter().map(|c| c.len).collect::<Vec<_>>(),
            right.chunks.iter().map(|c| c.len).collect::<Vec<_>>()
        );
        assert_ne!(left.chunks, right.chunks);
    }
}
