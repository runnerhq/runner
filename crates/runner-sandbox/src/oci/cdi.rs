//! OCI CDI (Container Device Interface) discovery, selection,
//! and verification for GPU isolation: zero-dependency JSON
//! parsing, vendor matching (NVIDIA CUDA/MIG, AMD ROCm),
//! device-node verification that never follows symlinks, and
//! fail-closed hook/mount policy. Selected devices feed
//! [`OciBundleSpec::with_devices`](super::OciBundleSpec::with_devices).

use std::path::{Path, PathBuf};

use serde::Deserialize;

use super::{OciLinuxDevice, OciMount};

/// Default CDI spec search roots (overridable per launch via
/// [`CDI search dirs`](super::ContainerLaunch::cdi_dirs)).
pub const DEFAULT_CDI_DIRS: [&str; 2] = ["/etc/cdi", "/var/run/cdi"];

/// Accepted CDI `kind` values: NVIDIA CUDA + MIG, AMD ROCm.
/// Anything else fails closed (unknown vendors never map to
/// device rules).
const ACCEPTED_KINDS: [&str; 3] = ["nvidia.com/gpu", "nvidia.com/mig", "amd.com/gpu"];

/// CDI spec file subset (`cdiVersion`, `kind`, `devices`, plus
/// optional top-level `containerEdits` applied once per spec that
/// contributes a selected device).
#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
struct CdiSpecFile {
    /// Schema version (parsed, informational: unknown versions
    /// still parse since only the stable subset below is read).
    #[allow(dead_code)]
    cdi_version: String,
    kind: String,
    #[serde(default)]
    devices: Vec<CdiDevice>,
    #[serde(default)]
    container_edits: CdiEdits,
}

/// One CDI device entry: a name plus its container edits.
#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CdiDevice {
    pub name: String,
    pub container_edits: CdiEdits,
}

/// Container edits attached to a device (or spec-wide): device
/// nodes, bind mounts, and env. Hooks are parsed only to be
/// refused — any hook fails the selection closed.
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CdiEdits {
    #[serde(default)]
    pub device_nodes: Vec<CdiDeviceNode>,
    #[serde(default)]
    pub mounts: Vec<CdiMount>,
    #[serde(default)]
    pub env: Vec<String>,
    #[serde(default)]
    pub hooks: Vec<serde_json::Value>,
}

/// One CDI device node: container `path`, optional host override
/// and expected node identity (absent identity is read live from
/// the verified node and pinned into the emitted OCI rule).
#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CdiDeviceNode {
    pub path: String,
    #[serde(default)]
    pub host_path: Option<String>,
    #[serde(rename = "type", default)]
    pub node_type: Option<String>,
    #[serde(default)]
    pub major: Option<i64>,
    #[serde(default)]
    pub minor: Option<i64>,
}

/// One CDI bind mount: host source plus container destination.
/// Options pass through verbatim (defaulting to `rbind` when the
/// spec states none — an optionless bind is not a bind).
#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CdiMount {
    pub host_path: String,
    pub path: String,
    #[serde(default)]
    pub options: Vec<String>,
}

/// Verified selection: OCI device entries plus the bind mounts
/// and env the CDI specs contributed for exactly these devices.
#[derive(Debug, Clone, Default)]
pub struct CdiSelection {
    pub devices: Vec<OciLinuxDevice>,
    pub mounts: Vec<OciMount>,
    pub env: Vec<String>,
}

/// Load every `*.json` CDI spec under `dirs` (sorted for
/// determinism). Missing directories skip silently (stock hosts
/// have no `/etc/cdi`); unreadable or malformed files fail
/// closed — a corrupt spec must never be silently ignored.
pub fn discover_cdi_specs(dirs: &[PathBuf]) -> Result<Vec<CdiSpec>, String> {
    let mut specs = Vec::new();
    for dir in dirs {
        let entries = match std::fs::read_dir(dir) {
            Ok(entries) => entries,
            Err(_) => continue,
        };
        let mut files: Vec<PathBuf> = entries
            .filter_map(|entry| entry.ok().map(|entry| entry.path()))
            .filter(|path| path.extension().is_some_and(|ext| ext == "json"))
            .collect();
        files.sort();
        for file in files {
            let bytes = std::fs::read(&file)
                .map_err(|e| format!("CDI spec '{}' unreadable: {e}", file.display()))?;
            specs.push(parse_cdi_spec_bytes(&file, &bytes)?);
        }
    }
    Ok(specs)
}

/// A parsed CDI spec file plus its origin path (for diagnostics).
#[derive(Debug, Clone)]
pub struct CdiSpec {
    /// Source file (naming the offender in every error below).
    pub path: PathBuf,
    /// CDI `kind` (`<vendor>/<class>`).
    pub kind: String,
    /// Named devices in file order.
    pub devices: Vec<CdiDevice>,
    /// Spec-wide edits applied once when any device in this spec
    /// is selected (not once per device).
    pub base_edits: CdiEdits,
}

/// Parse one CDI spec from memory. `path` is only the diagnostic
/// name attached to a malformed file; nothing is read from disk.
pub fn parse_cdi_spec_bytes(path: &Path, bytes: &[u8]) -> Result<CdiSpec, String> {
    let parsed: CdiSpecFile = serde_json::from_slice(bytes)
        .map_err(|e| format!("CDI spec '{}' malformed: {e}", path.display()))?;
    Ok(CdiSpec {
        path: path.to_path_buf(),
        kind: parsed.kind,
        devices: parsed.devices,
        base_edits: parsed.container_edits,
    })
}

/// Select `device_ids` from `specs` for one `vendor` (`nvidia.com`
/// or `amd.com`, derived from Phase 1 placement picks) and verify
/// every device node against the live host. `"all"` selects every
/// device in every matching-kind spec; anything else must name an
/// existing device exactly. Unknown/other-vendor kinds skip;
/// missing devices, hooks, symlinked nodes, identity mismatches,
/// and sensitive bind mounts all fail closed with the offending
/// spec path attached.
pub fn select_cdi_devices(
    specs: &[CdiSpec],
    vendor: &str,
    device_ids: &[String],
) -> Result<CdiSelection, String> {
    select_cdi_devices_filtered(specs, vendor, device_ids, None)
}

fn select_cdi_devices_filtered(
    specs: &[CdiSpec],
    vendor: &str,
    device_ids: &[String],
    exact_kind: Option<&str>,
) -> Result<CdiSelection, String> {
    let mut selection = CdiSelection::default();
    let select_all = device_ids.iter().any(|id| id == "all");
    let mut wanted: Vec<&str> = device_ids
        .iter()
        .filter(|id| id.as_str() != "all")
        .map(String::as_str)
        .collect();
    for spec in specs {
        // Unknown or other-vendor kinds skip: third-party specs
        // sharing the directories must never break this
        // selection (a typo'd kind surfaces as a missing-device
        // error below — still fail-closed).
        if !ACCEPTED_KINDS.contains(&spec.kind.as_str()) || !spec.kind.starts_with(vendor) {
            continue;
        }
        if exact_kind.is_some_and(|kind| spec.kind != kind) {
            continue;
        }
        let mut taken: Vec<&CdiDevice> = Vec::new();
        for device in &spec.devices {
            let take = select_all || {
                if let Some(at) = wanted.iter().position(|id| **id == device.name) {
                    wanted.swap_remove(at);
                    true
                } else {
                    false
                }
            };
            if !take {
                continue;
            }
            reject_hooks(&spec.path, &device.container_edits)?;
            taken.push(device);
        }
        if taken.is_empty() {
            continue;
        }
        // Base edits once per contributing spec. Per-device
        // application duplicated shared mounts and env for every
        // GPU in the file.
        reject_hooks(&spec.path, &spec.base_edits)?;
        apply_edits(&spec.path, &spec.base_edits, &mut selection)?;
        for device in taken {
            apply_edits(&spec.path, &device.container_edits, &mut selection)?;
        }
    }
    if !wanted.is_empty() {
        return Err(format!(
            "CDI devices not found for vendor '{vendor}': {}",
            wanted.join(", ")
        ));
    }
    dedup_selection(&mut selection);
    Ok(selection)
}

/// Select requested GPU devices across vendors: `"all"` takes
/// every device in every accepted-kind spec; `kind=name`
/// (CDI-CLI syntax, e.g. `nvidia.com/gpu=0`) selects exactly that
/// `kind` (a MIG id does not match a GPU named the same); a
/// bare name resolves against the first vendor whose specs
/// contain it (`nvidia.com` before `amd.com`, deterministic —
/// and slash-bearing MIG names stay bare since only `=` splits).
/// Unknown names fail closed; verification failures propagate
/// (never fall through to another vendor — a selected device
/// that fails to verify is an error, not a miss).
pub fn select_requested(specs: &[CdiSpec], requests: &[String]) -> Result<CdiSelection, String> {
    let mut merged = CdiSelection::default();
    for request in requests {
        if request == "all" {
            for vendor in ["nvidia.com", "amd.com"] {
                let one = select_cdi_devices(specs, vendor, std::slice::from_ref(request))?;
                merged.devices.extend(one.devices);
                merged.mounts.extend(one.mounts);
                merged.env.extend(one.env);
            }
            continue;
        }
        let (vendor, name, exact_kind) = match request.split_once('=') {
            Some((kind, name)) => {
                if !ACCEPTED_KINDS.contains(&kind) {
                    return Err(format!("CDI kind '{kind}' is not accepted"));
                }
                let vendor = kind.split_once('/').map(|(v, _)| v).unwrap_or(kind);
                (vendor.to_string(), name.to_string(), Some(kind))
            }
            None => match find_device_vendor(specs, request) {
                Some(vendor) => (vendor.to_string(), request.clone(), None),
                None => {
                    return Err(format!(
                        "CDI device '{request}' not found in any accepted spec"
                    ))
                }
            },
        };
        let one =
            select_cdi_devices_filtered(specs, &vendor, std::slice::from_ref(&name), exact_kind)?;
        merged.devices.extend(one.devices);
        merged.mounts.extend(one.mounts);
        merged.env.extend(one.env);
    }
    // A repeated request (`0` and `nvidia.com/gpu=0`) must not
    // emit the device twice. Env stays as selected; `merge_env_once`
    // is the key-replacement authority.
    dedup_selection(&mut merged);
    Ok(merged)
}

/// Vendor owning `name` in accepted-kind specs (`nvidia.com`
/// before `amd.com` when both claim it — deterministic).
fn find_device_vendor(specs: &[CdiSpec], name: &str) -> Option<&'static str> {
    for vendor in ["nvidia.com", "amd.com"] {
        let owned = specs.iter().any(|spec| {
            ACCEPTED_KINDS.contains(&spec.kind.as_str())
                && spec.kind.starts_with(vendor)
                && spec.devices.iter().any(|device| device.name == name)
        });
        if owned {
            return Some(vendor);
        }
    }
    None
}

/// Refuse any CDI hook: hooks execute host binaries at container
/// lifecycle points, and unexpected hooks are a privilege
/// escalation vector. Fail closed, naming the spec.
fn reject_hooks(spec_path: &Path, edits: &CdiEdits) -> Result<(), String> {
    if edits.hooks.is_empty() {
        return Ok(());
    }
    Err(format!(
        "CDI spec '{}' declares hooks, refusing unsafe CDI edits",
        spec_path.display()
    ))
}

/// Drop device nodes and mounts already present. Identity is
/// path + type + major + minor for nodes, and destination +
/// source + options for mounts. First occurrence wins. Env is
/// left intact.
fn dedup_selection(selection: &mut CdiSelection) {
    let mut devices = Vec::with_capacity(selection.devices.len());
    for device in selection.devices.drain(..) {
        let seen = devices.iter().any(|existing: &OciLinuxDevice| {
            existing.path == device.path
                && existing.device_type == device.device_type
                && existing.major == device.major
                && existing.minor == device.minor
        });
        if !seen {
            devices.push(device);
        }
    }
    selection.devices = devices;
    let mut mounts = Vec::with_capacity(selection.mounts.len());
    for mount in selection.mounts.drain(..) {
        let seen = mounts.iter().any(|existing: &OciMount| {
            existing.destination == mount.destination
                && existing.source == mount.source
                && existing.options == mount.options
        });
        if !seen {
            mounts.push(mount);
        }
    }
    selection.mounts = mounts;
}

/// Fold one edit set into the selection: verified device nodes,
/// policy-checked bind mounts, and env passthrough.
fn apply_edits(
    spec_path: &Path,
    edits: &CdiEdits,
    selection: &mut CdiSelection,
) -> Result<(), String> {
    for node in &edits.device_nodes {
        let host = node.host_path.as_deref().unwrap_or(&node.path);
        let expect_type = match node.node_type.as_deref() {
            None => None,
            Some("c") => Some('c'),
            Some("b") => Some('b'),
            Some(other) => {
                return Err(format!(
                    "CDI spec '{}' declares unknown device type '{other}'",
                    spec_path.display()
                ))
            }
        };
        let (device_type, major, minor) =
            verify_device_node(Path::new(host), expect_type, node.major, node.minor)
                .map_err(|e| format!("CDI spec '{}': {e}", spec_path.display()))?;
        if !node.path.starts_with('/') {
            return Err(format!(
                "CDI spec '{}' declares non-absolute container path '{}'",
                spec_path.display(),
                node.path
            ));
        }
        selection.devices.push(OciLinuxDevice {
            path: node.path.clone(),
            device_type: device_type.to_string(),
            major,
            minor,
            file_mode: None,
            uid: None,
            gid: None,
        });
    }
    for mount in &edits.mounts {
        let host = Path::new(&mount.host_path);
        // Profile and UNC gates are zero-I/O and run before the
        // shared check, which canonicalizes. A hostile CDI host
        // path must not dial.
        crate::mounts::validate_user_volume_source_lexical(host)?;
        crate::mounts::validate_no_sensitive_mount(std::slice::from_ref(&host))?;
        if !mount.path.starts_with('/') {
            return Err(format!(
                "CDI spec '{}' declares non-absolute mount destination '{}'",
                spec_path.display(),
                mount.path
            ));
        }
        let mut options = mount.options.clone();
        if options.is_empty() {
            options.push("rbind".to_string());
        }
        selection.mounts.push(OciMount {
            destination: mount.path.clone(),
            mount_type: Some("bind".to_string()),
            source: Some(mount.host_path.clone()),
            options,
        });
    }
    selection.env.extend(edits.env.iter().cloned());
    Ok(())
}

/// Verify one host device node without following symlinks:
/// symlink → refuse; non-device → refuse; stated type/major/minor
/// must match the live node exactly, unstated identity is read
/// live and returned for pinning into the OCI rule. Unix-only:
/// other platforms fail closed (device isolation needs rdev).
pub fn verify_device_node(
    path: &Path,
    expect_type: Option<char>,
    expect_major: Option<i64>,
    expect_minor: Option<i64>,
) -> Result<(char, i64, i64), String> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::{FileTypeExt, MetadataExt};
        let meta = std::fs::symlink_metadata(path)
            .map_err(|e| format!("device '{}' unreadable: {e}", path.display()))?;
        if meta.file_type().is_symlink() {
            return Err(format!(
                "device '{}' is a symlink, refusing",
                path.display()
            ));
        }
        let file_type = meta.file_type();
        let live_type = if file_type.is_char_device() {
            'c'
        } else if file_type.is_block_device() {
            'b'
        } else {
            return Err(format!(
                "device '{}' is not a char or block node",
                path.display()
            ));
        };
        if let Some(expect) = expect_type {
            if live_type != expect {
                return Err(format!(
                    "device '{}' type mismatch: expected '{expect}', found '{live_type}'",
                    path.display()
                ));
            }
        }
        let rdev = meta.rdev() as libc::dev_t;
        let (live_major, live_minor) = (libc::major(rdev) as i64, libc::minor(rdev) as i64);
        if let Some(expect) = expect_major {
            if live_major != expect {
                return Err(format!(
                    "device '{}' major mismatch: expected {expect}, found {live_major}",
                    path.display()
                ));
            }
        }
        if let Some(expect) = expect_minor {
            if live_minor != expect {
                return Err(format!(
                    "device '{}' minor mismatch: expected {expect}, found {live_minor}",
                    path.display()
                ));
            }
        }
        Ok((live_type, live_major, live_minor))
    }
    #[cfg(not(unix))]
    {
        let _ = (path, expect_type, expect_major, expect_minor);
        Err("device verification requires unix (rdev)".to_string())
    }
}

/// Expected `/dev/kvm` identity: char device 10:232.
pub const KVM_MAJOR: i64 = 10;
/// Expected `/dev/kvm` identity: char device 10:232.
pub const KVM_MINOR: i64 = 232;

/// Verify `/dev/kvm` as char device 10:232 (never following
/// symlinks, no `--privileged` flag or extra capabilities) and
/// build its OCI device entry. Fails closed when unavailable.
pub fn verify_kvm_node() -> Result<OciLinuxDevice, String> {
    verify_kvm_node_at(Path::new("/dev/kvm"))
}

/// [`verify_kvm_node`] over an injectable path (unit tests pin
/// symlink/regular-file/missing rejections against a `TempDir`;
/// only production passes `/dev/kvm`).
pub fn verify_kvm_node_at(path: &Path) -> Result<OciLinuxDevice, String> {
    let (device_type, major, minor) =
        verify_device_node(path, Some('c'), Some(KVM_MAJOR), Some(KVM_MINOR))?;
    Ok(OciLinuxDevice {
        path: "/dev/kvm".to_string(),
        device_type: device_type.to_string(),
        major,
        minor,
        file_mode: None,
        uid: None,
        gid: None,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    /// NVIDIA fixture: two GPUs (env-only for cross-platform
    /// selection tests) plus a MIG kind variant.
    const NVIDIA_JSON: &str = r#"{
        "cdiVersion": "0.5.0",
        "kind": "nvidia.com/gpu",
        "devices": [
            {"name": "0", "containerEdits": {"env": ["NVIDIA_VISIBLE_DEVICES=0"]}},
            {"name": "1", "containerEdits": {"env": ["NVIDIA_VISIBLE_DEVICES=1"]}}
        ],
        "containerEdits": {"env": ["NVIDIA_DRIVER_CAPABILITIES=all"]}
    }"#;

    const MIG_JSON: &str = r#"{
        "cdiVersion": "0.5.0",
        "kind": "nvidia.com/mig",
        "devices": [
            {"name": "MIG-GPU-0/0/0", "containerEdits": {"env": ["NVIDIA_VISIBLE_DEVICES=MIG-GPU-0/0/0"]}}
        ]
    }"#;

    /// AMD fixture: one card (env-only).
    const AMD_JSON: &str = r#"{
        "cdiVersion": "0.5.0",
        "kind": "amd.com/gpu",
        "devices": [
            {"name": "card0", "containerEdits": {"env": ["ROCR_VISIBLE_DEVICES=0"]}}
        ]
    }"#;

    /// Unknown-vendor fixture: skipped, never an error.
    const OTHER_JSON: &str = r#"{
        "cdiVersion": "0.5.0",
        "kind": "example.com/gpu",
        "devices": [
            {"name": "0", "containerEdits": {"env": ["OTHER=1"]}}
        ]
    }"#;

    fn fixture_dir() -> runner_core::test_support::TempDir {
        let dir = runner_core::test_support::TempDir::new("cdi").unwrap();
        std::fs::write(dir.path().join("nvidia.json"), NVIDIA_JSON).unwrap();
        std::fs::write(dir.path().join("mig.json"), MIG_JSON).unwrap();
        std::fs::write(dir.path().join("amd.json"), AMD_JSON).unwrap();
        std::fs::write(dir.path().join("other.json"), OTHER_JSON).unwrap();
        std::fs::write(dir.path().join("notes.txt"), "not a spec").unwrap();
        dir
    }

    #[test]
    fn discover_loads_json_skips_missing_and_rejects_malformed() {
        let dir = fixture_dir();
        let missing = dir.path().join("absent-dir");
        let specs = discover_cdi_specs(&[missing, dir.path().to_path_buf()]).unwrap();
        // Four JSON specs (notes.txt ignored), sorted by path.
        assert_eq!(specs.len(), 4);
        assert!(specs.windows(2).all(|pair| pair[0].path <= pair[1].path));
        // Malformed JSON fails closed, naming the file.
        std::fs::write(dir.path().join("bad.json"), "{oops").unwrap();
        let err = discover_cdi_specs(&[dir.path().to_path_buf()]).unwrap_err();
        assert!(err.contains("bad.json"), "{err}");
        assert!(err.contains("malformed"), "{err}");
    }

    #[test]
    fn select_matches_names_all_and_vendors() {
        let dir = fixture_dir();
        let specs = discover_cdi_specs(&[dir.path().to_path_buf()]).unwrap();
        // Qualified + bare names (nvidia first on collision).
        let one = select_requested(&specs, &["nvidia.com/gpu=0".to_string()]).unwrap();
        assert_eq!(
            one.env,
            vec![
                "NVIDIA_DRIVER_CAPABILITIES=all".to_string(),
                "NVIDIA_VISIBLE_DEVICES=0".to_string()
            ]
        );
        let bare = select_requested(&specs, &["1".to_string()]).unwrap();
        assert!(bare.env.iter().any(|e| e == "NVIDIA_VISIBLE_DEVICES=1"));
        // Unknown names fail closed; unknown kinds never match.
        assert!(select_requested(&specs, &["nvidia.com/gpu=9".to_string()]).is_err());
        assert!(select_requested(&specs, &["ghost".to_string()]).is_err());
        // "all" takes every device in every accepted-kind spec.
        // Base edits apply once per contributing spec (1 nvidia
        // base + 2 device + 1 mig + 1 amd; unknown kind skips).
        let all = select_requested(&specs, &["all".to_string()]).unwrap();
        assert_eq!(all.env.len(), 1 + 2 + 1 + 1);
        assert!(!all.env.iter().any(|e| e == "OTHER=1"));
        // Vendor isolation: amd selection sees only amd devices.
        let amd = select_cdi_devices(&specs, "amd.com", &["card0".to_string()]).unwrap();
        assert_eq!(amd.env, vec!["ROCR_VISIBLE_DEVICES=0".to_string()]);
        assert!(select_cdi_devices(&specs, "amd.com", &["0".to_string()]).is_err());
        // MIG kind accepted under the nvidia vendor.
        let mig = select_requested(&specs, &["MIG-GPU-0/0/0".to_string()]).unwrap();
        assert!(mig.env.iter().any(|e| e.contains("MIG-GPU-0/0/0")));
    }

    #[test]
    fn qualified_kind_does_not_cross_classes() {
        let dir = runner_core::test_support::TempDir::new("cdi-kind").unwrap();
        std::fs::write(
            dir.path().join("gpu.json"),
            r#"{"cdiVersion": "0.5.0", "kind": "nvidia.com/gpu",
                "devices": [{"name": "0", "containerEdits": {"env": ["NVIDIA_VISIBLE_DEVICES=gpu0"]}}]}"#,
        )
        .unwrap();
        std::fs::write(
            dir.path().join("mig.json"),
            r#"{"cdiVersion": "0.5.0", "kind": "nvidia.com/mig",
                "devices": [{"name": "0", "containerEdits": {"env": ["NVIDIA_VISIBLE_DEVICES=mig0"]}}]}"#,
        )
        .unwrap();
        let specs = discover_cdi_specs(&[dir.path().to_path_buf()]).unwrap();
        let mig = select_requested(&specs, &["nvidia.com/mig=0".to_string()]).unwrap();
        assert_eq!(mig.env, vec!["NVIDIA_VISIBLE_DEVICES=mig0".to_string()]);
        let gpu = select_requested(&specs, &["nvidia.com/gpu=0".to_string()]).unwrap();
        assert_eq!(gpu.env, vec!["NVIDIA_VISIBLE_DEVICES=gpu0".to_string()]);
        // Bare name still prefers nvidia.com/gpu (vendor scan order).
        let bare = select_requested(&specs, &["0".to_string()]).unwrap();
        assert_eq!(bare.env, vec!["NVIDIA_VISIBLE_DEVICES=gpu0".to_string()]);
        let err = select_requested(&specs, &["nvidia.com/bogus=0".to_string()]).unwrap_err();
        assert!(err.contains("not accepted"), "{err}");
    }

    #[test]
    fn select_refuses_hooks_at_device_and_spec_level() {
        let dir = runner_core::test_support::TempDir::new("cdi-hooks").unwrap();
        std::fs::write(
            dir.path().join("device-hooks.json"),
            r#"{"cdiVersion": "0.5.0", "kind": "nvidia.com/gpu",
                "devices": [{"name": "0", "containerEdits": {
                    "hooks": [{"hook": "/bin/true", "args": ["x"]}]}}]}"#,
        )
        .unwrap();
        std::fs::write(
            dir.path().join("spec-hooks.json"),
            r#"{"cdiVersion": "0.5.0", "kind": "amd.com/gpu",
                "containerEdits": {"hooks": [{"hook": "/bin/true"}]},
                "devices": [{"name": "card0", "containerEdits": {}}]}"#,
        )
        .unwrap();
        let specs = discover_cdi_specs(&[dir.path().to_path_buf()]).unwrap();
        let err = select_requested(&specs, &["nvidia.com/gpu=0".to_string()]).unwrap_err();
        assert!(err.contains("hooks"), "{err}");
        assert!(err.contains("device-hooks.json"), "{err}");
        let err = select_requested(&specs, &["amd.com/gpu=card0".to_string()]).unwrap_err();
        assert!(err.contains("hooks"), "{err}");
        assert!(err.contains("spec-hooks.json"), "{err}");
    }

    #[test]
    fn select_enforces_sensitive_mount_policy() {
        let dir = runner_core::test_support::TempDir::new("cdi-mounts").unwrap();
        std::fs::write(
            dir.path().join("evil.json"),
            r#"{"cdiVersion": "0.5.0", "kind": "nvidia.com/gpu",
                "devices": [{"name": "0", "containerEdits": {
                    "mounts": [{"hostPath": "/etc/ssl", "path": "/certs"}]}}]}"#,
        )
        .unwrap();
        std::fs::write(
            dir.path().join("kind.json"),
            r#"{"cdiVersion": "0.5.0", "kind": "nvidia.com/gpu",
                "devices": [{"name": "1", "containerEdits": {
                    "mounts": [{"hostPath": "/workspace/cdi-libs", "path": "/libs",
                                "options": ["ro", "nosuid", "nodev", "bind"]}]}}]}"#,
        )
        .unwrap();
        let specs = discover_cdi_specs(&[dir.path().to_path_buf()]).unwrap();
        let err = select_requested(&specs, &["nvidia.com/gpu=0".to_string()]).unwrap_err();
        assert!(err.contains("/etc/ssl"), "{err}");
        let ok = select_requested(&specs, &["nvidia.com/gpu=1".to_string()]).unwrap();
        assert_eq!(ok.mounts.len(), 1);
        assert_eq!(ok.mounts[0].destination, "/libs");
        assert_eq!(ok.mounts[0].mount_type.as_deref(), Some("bind"));
        assert_eq!(
            ok.mounts[0].options,
            vec!["ro", "nosuid", "nodev", "bind"]
                .into_iter()
                .map(str::to_string)
                .collect::<Vec<_>>()
        );
    }

    #[test]
    fn base_edits_apply_once_and_duplicates_collapse() {
        let dir = runner_core::test_support::TempDir::new("cdi-dedup").unwrap();
        std::fs::write(
            dir.path().join("shared.json"),
            r#"{"cdiVersion": "0.5.0", "kind": "nvidia.com/gpu",
                "containerEdits": {
                    "env": ["NVIDIA_DRIVER_CAPABILITIES=all"],
                    "mounts": [{"hostPath": "/workspace/cdi-libs", "path": "/libs"}]
                },
                "devices": [
                    {"name": "0", "containerEdits": {"env": ["NVIDIA_VISIBLE_DEVICES=0"]}},
                    {"name": "1", "containerEdits": {"env": ["NVIDIA_VISIBLE_DEVICES=1"]}}
                ]}"#,
        )
        .unwrap();
        let specs = discover_cdi_specs(&[dir.path().to_path_buf()]).unwrap();
        let all = select_requested(&specs, &["all".to_string()]).unwrap();
        assert_eq!(
            all.env,
            vec![
                "NVIDIA_DRIVER_CAPABILITIES=all".to_string(),
                "NVIDIA_VISIBLE_DEVICES=0".to_string(),
                "NVIDIA_VISIBLE_DEVICES=1".to_string(),
            ]
        );
        assert_eq!(all.mounts.len(), 1);
        // The same device named twice contributes one mount.
        let twice =
            select_requested(&specs, &["nvidia.com/gpu=0".to_string(), "0".to_string()]).unwrap();
        assert_eq!(twice.mounts.len(), 1);
        assert_eq!(
            twice.env,
            vec![
                "NVIDIA_DRIVER_CAPABILITIES=all".to_string(),
                "NVIDIA_VISIBLE_DEVICES=0".to_string(),
                "NVIDIA_DRIVER_CAPABILITIES=all".to_string(),
                "NVIDIA_VISIBLE_DEVICES=0".to_string(),
            ]
        );
        let mut synthetic = CdiSelection {
            devices: vec![
                OciLinuxDevice {
                    path: "/dev/nvidia0".to_string(),
                    device_type: "c".to_string(),
                    major: 195,
                    minor: 0,
                    file_mode: None,
                    uid: None,
                    gid: None,
                },
                OciLinuxDevice {
                    path: "/dev/nvidia0".to_string(),
                    device_type: "c".to_string(),
                    major: 195,
                    minor: 0,
                    file_mode: None,
                    uid: None,
                    gid: None,
                },
                OciLinuxDevice {
                    path: "/dev/nvidia1".to_string(),
                    device_type: "c".to_string(),
                    major: 195,
                    minor: 1,
                    file_mode: None,
                    uid: None,
                    gid: None,
                },
            ],
            mounts: vec![
                OciMount {
                    destination: "/libs".to_string(),
                    mount_type: Some("bind".to_string()),
                    source: Some("/workspace/cdi-libs".to_string()),
                    options: vec!["rbind".to_string()],
                },
                OciMount {
                    destination: "/libs".to_string(),
                    mount_type: Some("bind".to_string()),
                    source: Some("/workspace/cdi-libs".to_string()),
                    options: vec!["rbind".to_string()],
                },
            ],
            env: vec!["KEEP=1".to_string(), "KEEP=1".to_string()],
        };
        dedup_selection(&mut synthetic);
        assert_eq!(synthetic.devices.len(), 2);
        assert_eq!(synthetic.mounts.len(), 1);
        assert_eq!(synthetic.env.len(), 2);
    }

    #[test]
    fn select_rejects_profile_and_unc_mounts_with_zero_io() {
        let dir = runner_core::test_support::TempDir::new("cdi-profile").unwrap();
        std::fs::write(
            dir.path().join("profile.json"),
            r#"{"cdiVersion": "0.5.0", "kind": "nvidia.com/gpu",
                "devices": [{"name": "0", "containerEdits": {
                    "mounts": [{"hostPath": "C:\\Users\\Alice\\secrets", "path": "/secrets"}]}}]}"#,
        )
        .unwrap();
        std::fs::write(
            dir.path().join("unc.json"),
            r#"{"cdiVersion": "0.5.0", "kind": "nvidia.com/gpu",
                "devices": [{"name": "1", "containerEdits": {
                    "mounts": [{"hostPath": "\\\\server\\share\\data", "path": "/data"}]}}]}"#,
        )
        .unwrap();
        let specs = discover_cdi_specs(&[dir.path().to_path_buf()]).unwrap();
        let err = select_requested(&specs, &["nvidia.com/gpu=0".to_string()]).unwrap_err();
        assert!(
            err.contains("user profiles") || err.contains("Users"),
            "{err}"
        );
        let err = select_requested(&specs, &["nvidia.com/gpu=1".to_string()]).unwrap_err();
        assert!(
            err.contains("UNC") || err.contains("user profiles"),
            "{err}"
        );
    }

    #[test]
    #[cfg(unix)]
    fn verify_device_node_checks_type_and_identity() {
        // /dev/null: char 1:3 on every unix CI host.
        assert_eq!(
            verify_device_node(Path::new("/dev/null"), Some('c'), Some(1), Some(3)).unwrap(),
            ('c', 1, 3)
        );
        // Unstated identity reads live.
        assert_eq!(
            verify_device_node(Path::new("/dev/null"), None, None, None).unwrap(),
            ('c', 1, 3)
        );
        // Mismatches fail closed.
        assert!(verify_device_node(Path::new("/dev/null"), Some('b'), None, None).is_err());
        assert!(verify_device_node(Path::new("/dev/null"), None, Some(9), None).is_err());
        assert!(verify_device_node(Path::new("/dev/null"), None, None, Some(9)).is_err());
        let dir = runner_core::test_support::TempDir::new("cdi-nodes").unwrap();
        // Regular files are not device nodes.
        let plain = dir.path().join("plain");
        std::fs::write(&plain, b"x").unwrap();
        assert!(verify_device_node(&plain, None, None, None).is_err());
        // Symlinks never followed, even to real nodes.
        let link = dir.path().join("link");
        std::os::unix::fs::symlink("/dev/null", &link).unwrap();
        let err = verify_device_node(&link, None, None, None).unwrap_err();
        assert!(err.contains("symlink"), "{err}");
        // Missing paths fail closed.
        assert!(verify_device_node(&dir.path().join("absent"), None, None, None).is_err());
    }

    #[test]
    #[cfg(unix)]
    fn select_verifies_nodes_against_live_host() {
        let dir = runner_core::test_support::TempDir::new("cdi-nodes-sel").unwrap();
        std::fs::write(
            dir.path().join("null.json"),
            r#"{"cdiVersion": "0.5.0", "kind": "nvidia.com/gpu",
                "devices": [
                    {"name": "good", "containerEdits": {"deviceNodes": [
                        {"path": "/dev/nvidia0", "hostPath": "/dev/null",
                         "type": "c", "major": 1, "minor": 3}]}},
                    {"name": "live", "containerEdits": {"deviceNodes": [
                        {"path": "/dev/nvidia1", "hostPath": "/dev/null"}]}},
                    {"name": "bad", "containerEdits": {"deviceNodes": [
                        {"path": "/dev/nvidia9", "hostPath": "/dev/null",
                         "type": "c", "major": 1, "minor": 9}]}}
                ]}"#,
        )
        .unwrap();
        let specs = discover_cdi_specs(&[dir.path().to_path_buf()]).unwrap();
        let good = select_requested(&specs, &["nvidia.com/gpu=good".to_string()]).unwrap();
        assert_eq!(good.devices.len(), 1);
        assert_eq!(good.devices[0].path, "/dev/nvidia0");
        assert_eq!(good.devices[0].device_type, "c");
        assert_eq!((good.devices[0].major, good.devices[0].minor), (1, 3));
        // Path-only entries pin the live identity.
        let live = select_requested(&specs, &["nvidia.com/gpu=live".to_string()]).unwrap();
        assert_eq!((live.devices[0].major, live.devices[0].minor), (1, 3));
        // Identity mismatch fails closed.
        assert!(select_requested(&specs, &["nvidia.com/gpu=bad".to_string()]).is_err());
    }

    #[test]
    #[cfg(unix)]
    fn kvm_node_rejects_non_kvm_paths() {
        // /dev/null is char but not 10:232.
        assert!(verify_kvm_node_at(Path::new("/dev/null")).is_err());
        let dir = runner_core::test_support::TempDir::new("cdi-kvm").unwrap();
        assert!(verify_kvm_node_at(&dir.path().join("absent")).is_err());
        let plain = dir.path().join("plain");
        std::fs::write(&plain, b"x").unwrap();
        assert!(verify_kvm_node_at(&plain).is_err());
        let link = dir.path().join("link");
        std::os::unix::fs::symlink("/dev/null", &link).unwrap();
        assert!(verify_kvm_node_at(&link).is_err());
        // Positive path only where the host actually has KVM
        // (documents intent; passes on KVM-less CI).
        if Path::new("/dev/kvm").exists() {
            let node = verify_kvm_node().unwrap();
            assert_eq!(node.path, "/dev/kvm");
            assert_eq!(node.device_type, "c");
            assert_eq!((node.major, node.minor), (10, 232));
        }
    }
}
