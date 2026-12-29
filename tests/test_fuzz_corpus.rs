//! Stable stand-in for the libFuzzer campaign. Replays the curated
//! seeds and a fixed SplitMix64 mutation stream through the same
//! six drivers the `fuzz/` targets call. No extra crates.

use std::fs;
use std::path::Path;

const MUTATIONS: u64 = 2_000;
const SEED: u64 = 0xC0FFEE;

struct SplitMix64(u64);

impl SplitMix64 {
    fn next_u64(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    }

    fn index(&mut self, len: usize) -> usize {
        if len == 0 {
            0
        } else {
            (self.next_u64() as usize) % len
        }
    }
}

fn drive(which: u64, data: &[u8]) {
    match which % 6 {
        0 => runner_sandbox::fuzzing::oci_unpack_and_zip(data),
        1 => runner_cli::fuzzing::git_credential(data),
        2 => runner_core::mcp::fuzzing::mcp_jsonrpc(data),
        3 => runner_sandbox::fuzzing::registry_and_http_framing(data),
        4 => runner_sandbox::fuzzing::mesh_stun_cdi_wire(data),
        _ => runner_sandbox::fuzzing::secret_proxy_and_tls_sni(data),
    }
}

fn mutate(rng: &mut SplitMix64, base: &[u8]) -> Vec<u8> {
    let mut out = base.to_vec();
    out.truncate(4096);
    match rng.next_u64() % 6 {
        0 => {
            if !out.is_empty() {
                let at = rng.index(out.len());
                out[at] ^= 0xff;
            }
        }
        1 => {
            let at = rng.index(out.len().saturating_add(1));
            let byte = (rng.next_u64() & 0xff) as u8;
            if at >= out.len() {
                out.push(byte);
            } else {
                out.insert(at, byte);
            }
        }
        2 => {
            if !out.is_empty() {
                out.truncate(rng.index(out.len()));
            }
        }
        3 => {
            let prefix = br#"{"jsonrpc":"2.0","id":1,"method":"ping","params":"#;
            out.splice(0..0, prefix.iter().copied());
        }
        4 => out.extend_from_slice(b"protocol=https\nhost=github.com\n\n"),
        _ => {
            out.splice(0..0, [0x50, 0x4b, 0x05, 0x06].iter().copied());
            out.extend_from_slice(b"ustar\0");
        }
    }
    out.truncate(4096);
    out
}

#[test]
fn corpus_and_mutations_hold_invariants() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("fuzz/corpus");
    let mut seeds = Vec::new();
    let targets = [
        "oci_unpack_and_zip",
        "git_credential",
        "mcp_jsonrpc",
        "registry_and_http_framing",
        "mesh_stun_cdi_wire",
        "secret_proxy_and_tls_sni",
    ];
    for (index, name) in targets.iter().enumerate() {
        let dir = root.join(name);
        let entries = fs::read_dir(&dir).unwrap_or_else(|err| panic!("corpus {name}: {err}"));
        let mut found = 0u32;
        for entry in entries.flatten() {
            let path = entry.path();
            if !path.is_file() {
                continue;
            }
            let bytes = fs::read(&path).unwrap_or_else(|err| panic!("{}: {err}", path.display()));
            drive(index as u64, &bytes);
            seeds.push(bytes);
            found += 1;
        }
        assert!(
            found >= 2,
            "corpus {name} needs a valid and an adversarial seed"
        );
    }
    assert!(!seeds.is_empty());
    let mut rng = SplitMix64(SEED);
    for step in 0..MUTATIONS {
        let base = &seeds[rng.index(seeds.len())];
        let data = mutate(&mut rng, base);
        drive(step, &data);
    }
}
