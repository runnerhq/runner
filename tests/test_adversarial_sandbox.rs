//! Candidate L Phase 1: sandbox escape & filesystem containment
//! exploit suite. Every test attacks an isolation barrier with
//! hostile inputs and asserts the defense holds. Hermetic temp
//! dirs only — no test touches real host paths, and every test
//! nests its rootfs so even a regressed barrier stays in temp.

use runner_core::fs::cow::cow_clone_tree;
use runner_core::test_support::TempDir;
use runner_sandbox::mounts::{validate_no_sensitive_mount, validate_user_volume_source};
use runner_sandbox::oci::unpack::unpack_layers;
use runner_sandbox::oci::{OciBundleSpec, OciVolume};
use std::path::{Path, PathBuf};

/// Hand-rolled USTAR entry: the tar builder refuses hostile paths
/// itself, but real attackers write raw bytes.
fn raw_entry(name: &[u8], entry_type: u8, linkname: &[u8], body: &[u8]) -> Vec<u8> {
    let mut header = [0u8; 512];
    header[..name.len()].copy_from_slice(name);
    header[100..108].copy_from_slice(b"0000644\0");
    header[108..116].copy_from_slice(b"0000000\0");
    header[116..124].copy_from_slice(b"0000000\0");
    let size = format!("{:011o}\0", body.len());
    header[124..136].copy_from_slice(size.as_bytes());
    header[136..148].copy_from_slice(b"00000000000\0");
    header[148..156].copy_from_slice(b"        ");
    header[156] = entry_type;
    header[157..157 + linkname.len()].copy_from_slice(linkname);
    header[257..263].copy_from_slice(b"ustar\0");
    header[263..265].copy_from_slice(b"00");
    let sum: u32 = header.iter().map(|b| *b as u32).sum();
    header[148..156].copy_from_slice(format!("{sum:06o}\0 ").as_bytes());
    let mut out = header.to_vec();
    out.extend_from_slice(body);
    while out.len() % 512 != 0 {
        out.push(0);
    }
    out
}

fn raw_file(name: &[u8], body: &[u8]) -> Vec<u8> {
    raw_entry(name, b'0', b"", body)
}

fn raw_dir(name: &[u8]) -> Vec<u8> {
    raw_entry(name, b'5', b"", b"")
}

fn raw_symlink(name: &[u8], target: &[u8]) -> Vec<u8> {
    raw_entry(name, b'2', target, b"")
}

fn raw_hardlink(name: &[u8], target: &[u8]) -> Vec<u8> {
    raw_entry(name, b'1', target, b"")
}

fn raw_tar(parts: &[Vec<u8>]) -> Vec<u8> {
    let mut tar = Vec::new();
    for part in parts {
        tar.extend_from_slice(part);
    }
    tar.extend_from_slice(&[0u8; 1024]);
    tar
}

/// Exploit box: a nested unpack root plus an outside victim dir
/// holding a sentinel. Returns (temp guard, rootfs, outside).
fn exploit_box(tag: &str) -> (TempDir, PathBuf, PathBuf) {
    let tmp = TempDir::new(tag).unwrap();
    let rootfs = tmp.path().join("nest").join("rootfs");
    let outside = tmp.path().join("nest").join("outside");
    std::fs::create_dir_all(&rootfs).unwrap();
    std::fs::create_dir_all(&outside).unwrap();
    std::fs::write(outside.join("sentinel.txt"), b"untouched").unwrap();
    (tmp, rootfs, outside)
}

/// Nothing escaped: the sentinel is intact and no smuggled entry
/// landed beside it.
fn assert_outside_clean(outside: &Path) {
    assert_eq!(
        std::fs::read(outside.join("sentinel.txt")).unwrap(),
        b"untouched"
    );
    let mut names: Vec<String> = std::fs::read_dir(outside)
        .unwrap()
        .map(|entry| entry.unwrap().file_name().to_string_lossy().into_owned())
        .collect();
    names.sort();
    assert_eq!(names, vec!["sentinel.txt".to_string()]);
}

fn write_layer(dir: &Path, name: &str, bytes: &[u8]) -> PathBuf {
    let path = dir.join(name);
    std::fs::write(&path, bytes).unwrap();
    path
}

/// Symlink creation needs privilege on Windows; skip loudly
/// without it rather than failing the suite.
fn require_symlink_privilege(box_dir: &Path) -> bool {
    let target = box_dir.join(".probe-target");
    let link = box_dir.join(".probe-link");
    if std::fs::write(&target, b"p").is_err() {
        return false;
    }
    #[cfg(unix)]
    let made = std::os::unix::fs::symlink(&target, &link).is_ok();
    #[cfg(windows)]
    let made = std::os::windows::fs::symlink_file(&target, &link).is_ok();
    let _ = std::fs::remove_file(&link);
    let _ = std::fs::remove_file(&target);
    if !made {
        eprintln!("no symlink privilege; skipping symlink escape test");
    }
    made
}

/// Directory-link variant for tests that traverse directory links:
/// proves a directory link lands AND reads back through listing
/// (a file-typed link onto a directory fails traversal on
/// Windows). Supersedes the file probe where used: directory
/// creation implies the same process privilege file links need.
fn require_dir_symlink_privilege(box_dir: &Path) -> bool {
    let target = box_dir.join(".probe-dir-target");
    let link = box_dir.join(".probe-dir-link");
    if std::fs::create_dir_all(&target).is_err() {
        return false;
    }
    #[cfg(unix)]
    let made = std::os::unix::fs::symlink(&target, &link).is_ok();
    #[cfg(windows)]
    let made = std::os::windows::fs::symlink_dir(&target, &link).is_ok();
    let made = made && std::fs::read_dir(&link).is_ok();
    // Directory links unlink as directories on Windows (a file
    // unlink refuses the reparse point); unix makes no distinction.
    #[cfg(unix)]
    let _ = std::fs::remove_file(&link);
    #[cfg(windows)]
    let _ = std::fs::remove_dir(&link);
    let _ = std::fs::remove_dir_all(&target);
    if !made {
        eprintln!("no traversable dir-link support; skipping dir-link test");
    }
    made
}

/// Relative traversals and absolute paths fail closed, and
/// nothing lands outside the rootfs.
#[test]
fn tar_slip_relative_and_absolute_entries_fail_closed() {
    let (_tmp, rootfs, outside) = exploit_box("adv-slip");
    let anchor = rootfs.parent().unwrap().to_path_buf();
    let absolute = anchor
        .join("outside")
        .join("slipped-abs")
        .to_string_lossy()
        .into_owned();
    for (tag, name, fragment) in [
        ("dotdot", b"../evil".as_slice(), "escapes"),
        ("nested", b"a/../../evil".as_slice(), "escapes"),
        ("absolute", absolute.as_bytes(), "absolute"),
    ] {
        let layer = write_layer(
            &anchor,
            &format!("{tag}.tar"),
            &raw_tar(&[raw_file(name, b"x")]),
        );
        let err = unpack_layers(std::slice::from_ref(&layer), &rootfs).unwrap_err();
        assert!(err.contains(fragment), "{tag}: {err}");
    }
    assert_outside_clean(&outside);
    assert!(!anchor.join("evil").exists());
    assert!(!rootfs.join("evil").exists());
}

/// Windows drive paths are absolute on Windows (refused) and
/// opaque filenames elsewhere (contained, never escaped).
#[test]
fn windows_drive_paths_contained_or_refused_per_platform() {
    let (_tmp, rootfs, outside) = exploit_box("adv-drive");
    let anchor = rootfs.parent().unwrap().to_path_buf();
    let layer = write_layer(
        &anchor,
        "drive.tar",
        &raw_tar(&[raw_file(b"C:\\Windows\\Temp\\evil", b"x")]),
    );
    #[cfg(windows)]
    {
        let err = unpack_layers(std::slice::from_ref(&layer), &rootfs).unwrap_err();
        assert!(err.contains("absolute"), "{err}");
    }
    #[cfg(not(windows))]
    {
        unpack_layers(std::slice::from_ref(&layer), &rootfs).unwrap();
        let landed = rootfs.join("C:\\Windows\\Temp\\evil");
        assert_eq!(std::fs::read(&landed).unwrap(), b"x");
    }
    assert_outside_clean(&outside);
}

/// NUL bytes in entry names either fail at decode time or
/// truncate to a contained name — either way nothing escapes
/// and nothing lands outside the rootfs.
#[test]
fn null_byte_entry_names_fail_closed() {
    let (_tmp, rootfs, outside) = exploit_box("adv-nul");
    let anchor = rootfs.parent().unwrap().to_path_buf();
    let layer = write_layer(
        &anchor,
        "nul.tar",
        &raw_tar(&[raw_file(b"evil\0name", b"x")]),
    );
    match unpack_layers(std::slice::from_ref(&layer), &rootfs) {
        Err(err) => assert!(
            err.contains("cannot decode") || err.contains("cannot read layer"),
            "{err}"
        ),
        Ok(_) => {
            assert_eq!(std::fs::read(rootfs.join("evil")).unwrap(), b"x");
            assert_eq!(std::fs::read_dir(&rootfs).unwrap().count(), 1);
        }
    }
    assert_outside_clean(&outside);
}

/// Container-absolute link targets rewrite rootfs-relative, so a
/// second layer writing through the link lands inside anyway.
#[test]
fn symlink_absolute_targets_rewrite_inside() {
    let (_tmp, rootfs, outside) = exploit_box("adv-abslink");
    if !require_dir_symlink_privilege(&rootfs) {
        return;
    }
    let anchor = rootfs.parent().unwrap().to_path_buf();
    let plant = write_layer(
        &anchor,
        "plant.tar",
        &raw_tar(&[
            raw_dir(b"portal-target/"),
            raw_symlink(b"portal", b"/portal-target"),
        ]),
    );
    let attack = write_layer(
        &anchor,
        "attack.tar",
        &raw_tar(&[raw_file(b"portal/smuggled", b"x")]),
    );
    let stats = unpack_layers(std::slice::from_ref(&plant), &rootfs).unwrap();
    assert_eq!(stats.symlinks, 1);
    let body = std::fs::read_link(rootfs.join("portal")).unwrap();
    assert!(!body.is_absolute(), "{}", body.display());
    assert_eq!(body, PathBuf::from("portal-target"));
    unpack_layers(std::slice::from_ref(&attack), &rootfs).unwrap();
    assert_eq!(
        std::fs::read(rootfs.join("portal-target").join("smuggled")).unwrap(),
        b"x"
    );
    assert_outside_clean(&outside);
}

/// Relative link targets that climb above the rootfs are refused
/// at creation; drive-letter targets are garbage on Windows.
#[test]
fn symlink_escape_targets_refused() {
    let (_tmp, rootfs, outside) = exploit_box("adv-rellink");
    let anchor = rootfs.parent().unwrap().to_path_buf();
    let evil = write_layer(
        &anchor,
        "escape.tar",
        &raw_tar(&[raw_dir(b"sub/"), raw_symlink(b"sub/evil", b"../../escape")]),
    );
    let err = unpack_layers(std::slice::from_ref(&evil), &rootfs).unwrap_err();
    assert!(err.contains("link target escapes"), "{err}");
    assert_outside_clean(&outside);
    // A drive-letter target is an escape attempt on Windows and
    // an opaque relative name everywhere else.
    let drive = write_layer(
        &anchor,
        "drive.tar",
        &raw_tar(&[raw_symlink(b"w", b"C:\\Windows\\Temp\\x")]),
    );
    #[cfg(windows)]
    {
        let err = unpack_layers(std::slice::from_ref(&drive), &rootfs).unwrap_err();
        assert!(err.contains("link target escapes"), "{err}");
    }
    #[cfg(not(windows))]
    {
        unpack_layers(std::slice::from_ref(&drive), &rootfs).unwrap();
        assert!(std::fs::symlink_metadata(rootfs.join("w"))
            .unwrap()
            .file_type()
            .is_symlink());
    }
    assert_outside_clean(&outside);
}

/// Writes through dangling links fail closed instead of
/// resolving someplace unexpected.
#[test]
fn symlink_dangling_write_refused() {
    let (_tmp, rootfs, outside) = exploit_box("adv-dangling");
    if !require_symlink_privilege(&rootfs) {
        return;
    }
    let anchor = rootfs.parent().unwrap().to_path_buf();
    let layer = write_layer(
        &anchor,
        "dangling.tar",
        &raw_tar(&[
            raw_symlink(b"dangling", b"nowhere/missing"),
            raw_file(b"dangling/smuggled", b"x"),
        ]),
    );
    let err = unpack_layers(std::slice::from_ref(&layer), &rootfs).unwrap_err();
    assert!(err.contains("cannot resolve"), "{err}");
    assert_outside_clean(&outside);
}

/// A root opaque marker clears only inherited rootfs children:
/// nothing outside moves, and no marker file is emitted.
#[test]
fn whiteout_opaque_clears_only_rootfs() {
    let (_tmp, rootfs, outside) = exploit_box("adv-opaque");
    let anchor = rootfs.parent().unwrap().to_path_buf();
    let lower = write_layer(
        &anchor,
        "lower.tar",
        &raw_tar(&[
            raw_file(b"keep.txt", b"v1"),
            raw_dir(b"sub/"),
            raw_file(b"sub/deep.txt", b"v1"),
        ]),
    );
    let poison = write_layer(
        &anchor,
        "opaque.tar",
        &raw_tar(&[raw_file(b".wh..wh..opq", b"")]),
    );
    unpack_layers(std::slice::from_ref(&lower), &rootfs).unwrap();
    let stats = unpack_layers(std::slice::from_ref(&poison), &rootfs).unwrap();
    assert_eq!(stats.whiteouts, 1);
    assert_eq!(std::fs::read_dir(&rootfs).unwrap().count(), 0);
    let mut leaked = Vec::new();
    collect_names(&rootfs, &mut leaked);
    assert!(
        !leaked.iter().any(|name| name.contains(".wh.")),
        "{leaked:?}"
    );
    assert_outside_clean(&outside);
}

fn collect_names(dir: &Path, out: &mut Vec<String>) {
    let entries = match std::fs::read_dir(dir) {
        Ok(entries) => entries,
        Err(_) => return,
    };
    for entry in entries.flatten() {
        let path = entry.path();
        out.push(path.display().to_string());
        if path.is_dir() && !path.is_symlink() {
            collect_names(&path, out);
        }
    }
}

/// Dot victims (`.wh...`, `.wh..`) are rejected instead of
/// deleting the parent directory — including at depth zero,
// where the parent sits outside the rootfs.
#[test]
fn whiteout_dotdot_victims_refused() {
    for (tag, name) in [
        ("root", ".wh..."),
        ("rootdot", ".wh.."),
        ("nested", "sub/.wh..."),
    ] {
        let (_tmp, rootfs, outside) = exploit_box("adv-whdot");
        let anchor = rootfs.parent().unwrap().to_path_buf();
        let seed = write_layer(
            &anchor,
            "seed.tar",
            &raw_tar(&[
                raw_dir(b"sub/"),
                raw_file(b"sub/victim.txt", b"keep"),
                raw_file(b"top.txt", b"keep"),
            ]),
        );
        unpack_layers(std::slice::from_ref(&seed), &rootfs).unwrap();
        let evil = write_layer(
            &anchor,
            "evil.tar",
            &raw_tar(&[raw_file(name.as_bytes(), b"")]),
        );
        let err = unpack_layers(std::slice::from_ref(&evil), &rootfs).unwrap_err();
        assert!(err.contains("invalid whiteout victim"), "{tag}: {err}");
        assert_eq!(
            std::fs::read(rootfs.join("sub").join("victim.txt")).unwrap(),
            b"keep"
        );
        assert_outside_clean(&outside);
    }
}

/// Cloned links mirror verbatim: absolute and escaping targets
/// are never resolved, so no outside bytes are copied in.
#[test]
fn cow_clone_mirrors_links_without_traversal() {
    let tmp = TempDir::new("adv-cowlink").unwrap();
    let src = tmp.path().join("src");
    let sibling = tmp.path().join("sibling");
    std::fs::create_dir_all(&src).unwrap();
    std::fs::create_dir_all(&sibling).unwrap();
    std::fs::write(src.join("file.txt"), b"in-tree").unwrap();
    std::fs::write(sibling.join("marker.txt"), b"outside-bytes").unwrap();
    if !require_symlink_privilege(tmp.path()) {
        return;
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::symlink;
        symlink(sibling.join("marker.txt"), src.join("abs")).unwrap();
        symlink("../sibling/marker.txt", src.join("rel")).unwrap();
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::symlink_file;
        symlink_file(sibling.join("marker.txt"), src.join("abs")).unwrap();
        symlink_file("../sibling/marker.txt", src.join("rel")).unwrap();
    }
    let dst = tmp.path().join("dst");
    let stats = cow_clone_tree(&src, &dst).unwrap();
    assert_eq!(stats.symlinks, 2);
    assert_eq!(stats.files, 1);
    for name in ["abs", "rel"] {
        let meta = std::fs::symlink_metadata(dst.join(name)).unwrap();
        assert!(meta.file_type().is_symlink(), "{name}");
        assert_eq!(
            std::fs::read_link(dst.join(name)).unwrap(),
            std::fs::read_link(src.join(name)).unwrap()
        );
    }
    assert_eq!(std::fs::read(dst.join("file.txt")).unwrap(), b"in-tree");
}

/// A clone destination nested inside its source is refused
/// instead of recursing forever.
#[test]
fn cow_clone_nested_destination_refused() {
    let tmp = TempDir::new("adv-cownest").unwrap();
    let src = tmp.path().join("src");
    std::fs::create_dir_all(&src).unwrap();
    std::fs::write(src.join("file.txt"), b"data").unwrap();
    let err = cow_clone_tree(&src, &src.join("nested").join("dst")).unwrap_err();
    assert_eq!(err.kind(), std::io::ErrorKind::InvalidInput);
    assert!(err.to_string().contains("resides inside"), "{err}");
}

/// Host `/home` roots are refused as container volume sources.
#[test]
fn home_volumes_refused_at_build() {
    let spec = OciBundleSpec::new(vec!["x".to_string()], vec![]);
    let err = spec
        .with_volumes(&[OciVolume {
            source: PathBuf::from("/home/dev/data"),
            destination: "/data".to_string(),
            readonly: true,
        }])
        .unwrap_err();
    assert!(err.contains("never mounted"), "{err}");
}

/// Host `/etc` roots are refused as container volume sources;
/// ordinary host paths still bind.
#[test]
fn etc_volumes_refused_at_build() {
    let spec = OciBundleSpec::new(vec!["x".to_string()], vec![]);
    let err = spec
        .clone()
        .with_volumes(&[OciVolume {
            source: PathBuf::from("/etc/ssl"),
            destination: "/certs".to_string(),
            readonly: true,
        }])
        .unwrap_err();
    assert!(err.contains("never mounted"), "{err}");
    let ok = spec
        .with_volumes(&[OciVolume {
            source: PathBuf::from("/opt/data"),
            destination: "/data".to_string(),
            readonly: true,
        }])
        .unwrap();
    assert!(ok.mounts.iter().any(|m| m.destination == "/data"));
}

/// Lexical `..` games collapse into sensitive roots (or refuse
/// outright for relative escapes) instead of slipping past.
#[test]
fn mount_lexical_dotdot_collapses_into_refusal() {
    for blocked in [
        "/tmp/../etc",
        "/home/../etc/ssl",
        "/../etc",
        "/opt/../../home/x",
        "a/../../etc",
    ] {
        assert!(
            validate_no_sensitive_mount(&[Path::new(blocked)]).is_err(),
            "{blocked}"
        );
    }
    // Relative sources resolve against the process cwd, so their
    // verdict is cwd-dependent by design (pinned hermetically in
    // the mounts unit tests); only absolute paths pin here.
    for allowed in ["/opt/data", "/tmp/runner-jobs/job-1"] {
        assert!(
            validate_no_sensitive_mount(&[Path::new(allowed)]).is_ok(),
            "{allowed}"
        );
    }
}

/// The filesystem root itself is never a mount source; ordinary
/// absolute paths still bind.
#[test]
fn mount_filesystem_root_refused() {
    assert!(validate_no_sensitive_mount(&[Path::new("/")]).is_err());
    assert!(validate_no_sensitive_mount(&[Path::new("/home/x")]).is_err());
    assert!(validate_no_sensitive_mount(&[Path::new("/etc/passwd")]).is_err());
    assert!(validate_no_sensitive_mount(&[Path::new("/var/lib/runner")]).is_ok());
}

/// Symlink aliases resolve before the root check: a link to a
/// sensitive root is refused, a link to scratch is allowed.
/// (Unix aliases `/`, which canonicalizes identically on Linux
/// and macOS; `/etc` would resolve to `/private/etc` on macOS,
/// refused exactly like the original, while TempDir scratch under
/// `/private/var` stays allowed.)
#[test]
fn mount_symlink_aliases_resolve_before_checking() {
    let tmp = TempDir::new("adv-alias").unwrap();
    #[cfg(unix)]
    let sensitive = Path::new("/");
    #[cfg(windows)]
    let sensitive = Path::new("C:\\Windows");
    if !sensitive.exists() {
        eprintln!("sensitive root absent on this host; skipping alias test");
        return;
    }
    let alias = tmp.path().join("alias");
    #[cfg(unix)]
    let made = std::os::unix::fs::symlink(sensitive, &alias).is_ok();
    #[cfg(windows)]
    let made = std::os::windows::fs::symlink_dir(sensitive, &alias).is_ok();
    if !made {
        eprintln!("no symlink privilege; skipping alias test");
        return;
    }
    assert!(
        validate_no_sensitive_mount(&[&alias]).is_err(),
        "alias to sensitive root allowed"
    );
    let benign = tmp.path().join("scratch");
    std::fs::create_dir_all(&benign).unwrap();
    assert!(validate_no_sensitive_mount(&[&benign]).is_ok());
}

/// Windows sensitive roots refuse uniformly on every host:
/// drive roots, system, UNC/device namespaces (any case).
#[test]
fn windows_sensitive_roots_refused() {
    for blocked in [
        "C:\\",
        "c:\\",
        "D:\\",
        "C:\\Windows",
        "c:\\windows\\system32",
        "C:\\Windows\\..\\Windows",
        "D:\\Windows",
        "d:\\windows\\system32",
        "D:\\Windows\\..\\Windows",
        "\\\\srv\\share",
        "\\\\srv\\share\\dir",
        "\\\\attacker\\share",
        "\\\\attacker\\share\\loot",
        "//attacker/share/loot",
        "/\\attacker/share",
        "\\/attacker/share",
        "//?/UNC/srv/share",
        "//./pipe/runner",
        "\\\\?\\C:\\Windows",
        "\\\\?\\UNC\\srv\\share",
        "\\\\.\\pipe\\runner",
    ] {
        assert!(
            validate_no_sensitive_mount(&[Path::new(blocked)]).is_err(),
            "{blocked}"
        );
    }
    // Non-sensitive Windows trees bind — Windows-only assertion:
    // elsewhere the drive spelling is a relative path whose
    // verdict follows the process cwd by design.
    #[cfg(windows)]
    for allowed in ["C:\\opt\\data", "D:\\opt\\data"] {
        assert!(
            validate_no_sensitive_mount(&[Path::new(allowed)]).is_ok(),
            "{allowed}"
        );
    }
    assert!(validate_no_sensitive_mount(&[Path::new("/opt/data")]).is_ok());
    // Triple-slash POSIX paths collapse to the root and stay allowed.
    assert!(validate_no_sensitive_mount(&[Path::new("///opt/data")]).is_ok());
}

/// User volume specs additionally refuse the Windows profile
/// tree (exact or descendant, any case).
#[test]
fn user_volume_sources_reject_windows_profiles() {
    for blocked in [
        "C:\\Users",
        "C:\\Users\\dev",
        "c:\\users\\dev\\.ssh",
        "\\\\?\\C:\\Users\\dev",
        "D:\\Users\\dev",
        "d:\\users",
    ] {
        assert!(
            validate_user_volume_source(Path::new(blocked)).is_err(),
            "{blocked}"
        );
        assert!(
            OciBundleSpec::new(vec!["x".to_string()], vec![])
                .with_mount(Path::new(blocked), "/data", true)
                .is_err(),
            "{blocked}"
        );
    }
    OciBundleSpec::new(vec!["x".to_string()], vec![])
        .with_mount(Path::new("/opt/data"), "/data", true)
        .unwrap();
}

/// Same-dir symlink hardlinks succeed: real Linux layers hardlink
/// `copy` beside `alias -> real`, and the confined body resolves
/// identically from the shared parent. (Unix-gated: hardlinking
/// through a symlink is a Linux-layer shape with
/// platform-defined Windows behavior.)
#[cfg(unix)]
#[test]
fn hardlink_to_confined_symlink_succeeds() {
    let (_tmp, rootfs, outside) = exploit_box("adv-hardlink-ok");
    if !require_symlink_privilege(&rootfs) {
        return;
    }
    let anchor = rootfs.parent().unwrap().to_path_buf();
    let layer = write_layer(
        &anchor,
        "hardlink-ok.tar",
        &raw_tar(&[
            raw_file(b"real.txt", b"data"),
            raw_symlink(b"alias", b"real.txt"),
            raw_hardlink(b"copy", b"alias"),
        ]),
    );
    let stats = unpack_layers(std::slice::from_ref(&layer), &rootfs).unwrap();
    assert_eq!(stats.hardlinks, 1);
    assert_eq!(std::fs::read(rootfs.join("copy")).unwrap(), b"data");
    assert_outside_clean(&outside);
}

/// Cross-depth symlink hardlinks are refused: `deep/alias` carries
/// body `../real.txt` (confined from its own parent), but that
/// body climbs out from the root-level hardlink's parent.
#[test]
fn hardlink_through_escaping_symlink_refused() {
    let (_tmp, rootfs, outside) = exploit_box("adv-hardlink-esc");
    if !require_symlink_privilege(&rootfs) {
        return;
    }
    let anchor = rootfs.parent().unwrap().to_path_buf();
    let layer = write_layer(
        &anchor,
        "hardlink-esc.tar",
        &raw_tar(&[
            raw_dir(b"deep/"),
            raw_file(b"real.txt", b"data"),
            raw_symlink(b"deep/alias", b"../real.txt"),
            raw_hardlink(b"copy", b"deep/alias"),
        ]),
    );
    let err = unpack_layers(std::slice::from_ref(&layer), &rootfs).unwrap_err();
    assert!(err.contains("hardlink through escaping symlink"), "{err}");
    assert_outside_clean(&outside);
}

/// Symlinked-parent hardlinks resolve the body from the RESOLVED
/// parent: through `bin -> usr/bin` the body `../../real.txt`
/// lands at the root (confined), while the lexical parent `bin`
/// would wrongly refuse it. Conversely `portal -> .` collapses
/// depth, so a climbing body refused from the true root stays
/// refused even though the lexical depth would allow it.
#[test]
fn hardlink_through_symlinked_parent_resolves() {
    let (_tmp, rootfs, outside) = exploit_box("adv-hardlink-symparent");
    if !require_dir_symlink_privilege(&rootfs) {
        return;
    }
    let anchor = rootfs.parent().unwrap().to_path_buf();
    // Confined: dest `bin/copy` really lives in `usr/bin`.
    let ok = write_layer(
        &anchor,
        "hardlink-symparent-ok.tar",
        &raw_tar(&[
            raw_file(b"real.txt", b"data"),
            raw_dir(b"usr/"),
            raw_dir(b"usr/bin/"),
            raw_symlink(b"usr/bin/alias", b"../../real.txt"),
            raw_symlink(b"bin", b"usr/bin"),
            raw_hardlink(b"bin/copy", b"usr/bin/alias"),
        ]),
    );
    let stats = unpack_layers(std::slice::from_ref(&ok), &rootfs).unwrap();
    assert_eq!(stats.hardlinks, 1);
    assert_eq!(
        std::fs::read(rootfs.join("usr").join("bin").join("copy")).unwrap(),
        b"data"
    );
    // Escape: dest `portal/copy` really lives at the root, where
    // `../victim.txt` climbs out.
    let evil = write_layer(
        &anchor,
        "hardlink-symparent-evil.tar",
        &raw_tar(&[
            raw_file(b"victim.txt", b"data"),
            raw_dir(b"deep/"),
            raw_symlink(b"deep/alias", b"../victim.txt"),
            raw_symlink(b"portal", b"."),
            raw_hardlink(b"portal/copy", b"deep/alias"),
        ]),
    );
    let err = unpack_layers(std::slice::from_ref(&evil), &rootfs).unwrap_err();
    assert!(err.contains("hardlink through escaping symlink"), "{err}");
    assert_outside_clean(&outside);
}

/// Upper layers remove and replace directory symlinks:
/// `.wh.alias` unlinks the `alias -> real` link itself (a file
/// unlink refuses the reparse point on Windows) while `real/`
/// keeps its files, and a later entry recreates `alias` as a real
/// directory.
#[test]
fn whiteout_removes_and_replaces_directory_symlink() {
    let (_tmp, rootfs, outside) = exploit_box("adv-whdirlink");
    if !require_dir_symlink_privilege(&rootfs) {
        return;
    }
    let anchor = rootfs.parent().unwrap().to_path_buf();
    let lower = write_layer(
        &anchor,
        "lower.tar",
        &raw_tar(&[
            raw_dir(b"real/"),
            raw_file(b"real/keep.txt", b"keep"),
            raw_symlink(b"alias", b"real"),
        ]),
    );
    unpack_layers(std::slice::from_ref(&lower), &rootfs).unwrap();
    // Whiteout removes the link; the target tree is untouched.
    let wipe = write_layer(
        &anchor,
        "wipe.tar",
        &raw_tar(&[raw_file(b".wh.alias", b"")]),
    );
    let stats = unpack_layers(std::slice::from_ref(&wipe), &rootfs).unwrap();
    assert_eq!(stats.whiteouts, 1);
    assert!(std::fs::symlink_metadata(rootfs.join("alias")).is_err());
    assert_eq!(
        std::fs::read(rootfs.join("real").join("keep.txt")).unwrap(),
        b"keep"
    );
    // A later layer recreates the name as a real directory.
    let replace = write_layer(
        &anchor,
        "replace.tar",
        &raw_tar(&[raw_dir(b"alias/"), raw_file(b"alias/new.txt", b"new")]),
    );
    unpack_layers(std::slice::from_ref(&replace), &rootfs).unwrap();
    assert!(!std::fs::symlink_metadata(rootfs.join("alias"))
        .unwrap()
        .file_type()
        .is_symlink());
    assert_eq!(
        std::fs::read(rootfs.join("alias").join("new.txt")).unwrap(),
        b"new"
    );
    assert_outside_clean(&outside);
}

/// Symlink creation resolves the parent through live links:
/// `portal -> .` plus `portal/out -> ../victim.txt` must fail
/// closed — the lexical depth 1 would plant `out -> ../victim.txt`
/// at the root, pointing outside the rootfs.
#[test]
fn symlink_through_collapsed_parent_refused() {
    let (_tmp, rootfs, outside) = exploit_box("adv-symparent");
    if !require_dir_symlink_privilege(&rootfs) {
        return;
    }
    let anchor = rootfs.parent().unwrap().to_path_buf();
    // Direct: `portal/out` really lives at the root, where `..`
    // climbs out.
    let evil = write_layer(
        &anchor,
        "evil.tar",
        &raw_tar(&[
            raw_symlink(b"portal", b"."),
            raw_symlink(b"portal/out", b"../victim.txt"),
        ]),
    );
    let err = unpack_layers(std::slice::from_ref(&evil), &rootfs).unwrap_err();
    assert!(err.contains("escapes"), "{err}");
    // Nothing planted: the refused link never lands.
    assert!(std::fs::symlink_metadata(rootfs.join("out")).is_err());
    assert_outside_clean(&outside);
    // Deep/missing tail: `portal2/sub/out` resolves `portal2` to the
    // root first, leaving depth 1 (`sub`) — never the lexical 2.
    let deep = write_layer(
        &anchor,
        "deep.tar",
        &raw_tar(&[
            raw_symlink(b"portal2", b"."),
            raw_symlink(b"portal2/sub/out", b"../../victim.txt"),
        ]),
    );
    let err = unpack_layers(std::slice::from_ref(&deep), &rootfs).unwrap_err();
    assert!(err.contains("escapes"), "{err}");
    assert_outside_clean(&outside);
}

/// Hardlinks through absolute-bodied symlinks fail closed: the
/// resolver would rewrite a leading `/` as container-relative, but
/// `hard_link` preserves the raw host body — so only relative
/// bodies may proceed. (Layer creation always relativizes, so the
/// hostile shape is pre-planted, as a compromised lower layer or a
/// concurrent planter would leave it.)
#[test]
fn hardlink_through_absolute_symlink_refused() {
    let (_tmp, rootfs, outside) = exploit_box("adv-hardlink-abs");
    if !require_symlink_privilege(&rootfs) {
        return;
    }
    let victim = outside.join("sentinel.txt");
    #[cfg(unix)]
    let made = std::os::unix::fs::symlink(&victim, rootfs.join("alias")).is_ok();
    #[cfg(windows)]
    let made = std::os::windows::fs::symlink_file(&victim, rootfs.join("alias")).is_ok();
    if !made {
        eprintln!("no symlink privilege; skipping absolute-hardlink test");
        return;
    }
    let anchor = rootfs.parent().unwrap().to_path_buf();
    let layer = write_layer(
        &anchor,
        "hardlink-abs.tar",
        &raw_tar(&[raw_hardlink(b"copy", b"alias")]),
    );
    let err = unpack_layers(std::slice::from_ref(&layer), &rootfs).unwrap_err();
    assert!(err.contains("hardlink through escaping symlink"), "{err}");
    assert!(std::fs::symlink_metadata(rootfs.join("copy")).is_err());
    assert_outside_clean(&outside);
}

/// Hardlink bodies resolve for real, not just lexically: `alias ->
/// hop/../real.txt` looks confined on paper, but `hop -> .` beside
/// the hardlink redirects the `..` outside the rootfs (where the
/// platform links the symlink itself, the literal body escapes).
#[test]
fn hardlink_through_redirected_parent_refused() {
    let (_tmp, rootfs, outside) = exploit_box("adv-hardlink-hop");
    if !require_dir_symlink_privilege(&rootfs) {
        return;
    }
    // Pre-planted host-side: layer creation rewrites dotted
    // bodies away, so only a planter leaves this shape behind.
    std::fs::create_dir_all(rootfs.join("deep").join("hop")).unwrap();
    std::fs::write(rootfs.join("deep").join("real.txt"), b"data").unwrap();
    #[cfg(unix)]
    {
        std::os::unix::fs::symlink(".", rootfs.join("hop")).unwrap();
        std::os::unix::fs::symlink("hop/../real.txt", rootfs.join("deep").join("alias")).unwrap();
    }
    #[cfg(windows)]
    {
        std::os::windows::fs::symlink_dir(".", rootfs.join("hop")).unwrap();
        std::os::windows::fs::symlink_file("hop\\..\\real.txt", rootfs.join("deep").join("alias"))
            .unwrap();
    }
    let anchor = rootfs.parent().unwrap().to_path_buf();
    let attack = write_layer(
        &anchor,
        "attack.tar",
        &raw_tar(&[raw_hardlink(b"copy", b"deep/alias")]),
    );
    let err = unpack_layers(std::slice::from_ref(&attack), &rootfs).unwrap_err();
    assert!(err.contains("hardlink through escaping symlink"), "{err}");
    assert!(std::fs::symlink_metadata(rootfs.join("copy")).is_err());
    assert_outside_clean(&outside);
}

/// Ordered-later hardlink bodies verify component-wise: `a/alias
/// -> h/f` cannot fully canonicalize from `b/` (no `b/h` yet),
/// but resolving what exists proves no climb — so the confined
/// hardlink is created instead of failing on absence, and reads
/// correctly once a later layer fills in its target. (Unix-gated:
/// hardlinking through a symlink is a Linux-layer shape with
/// platform-defined Windows behavior.)
#[cfg(unix)]
#[test]
fn hardlink_ordered_later_body_succeeds_when_confined() {
    let (_tmp, rootfs, outside) = exploit_box("adv-hardlink-late");
    if !require_symlink_privilege(&rootfs) {
        return;
    }
    let anchor = rootfs.parent().unwrap().to_path_buf();
    let layer = write_layer(
        &anchor,
        "hardlink-late.tar",
        &raw_tar(&[
            raw_dir(b"a/"),
            raw_dir(b"a/h/"),
            raw_file(b"a/h/f", b"data1"),
            raw_dir(b"b/"),
            raw_symlink(b"a/alias", b"h/f"),
            raw_hardlink(b"b/copy", b"a/alias"),
        ]),
    );
    let stats = unpack_layers(std::slice::from_ref(&layer), &rootfs).unwrap();
    assert_eq!(stats.hardlinks, 1);
    // The entry lands (as a link preserving the literal body);
    // a later layer completes its target and it reads through.
    assert!(std::fs::symlink_metadata(rootfs.join("b").join("copy")).is_ok());
    let later = write_layer(
        &anchor,
        "later.tar",
        &raw_tar(&[raw_dir(b"b/h/"), raw_file(b"b/h/f", b"data2")]),
    );
    unpack_layers(std::slice::from_ref(&later), &rootfs).unwrap();
    assert_eq!(
        std::fs::read(rootfs.join("b").join("copy")).unwrap(),
        b"data2"
    );
    assert_eq!(
        std::fs::read(rootfs.join("a").join("h").join("f")).unwrap(),
        b"data1"
    );
    assert_outside_clean(&outside);
}

/// Whiteouts verify containment first: a pre-planted link parent
/// pointing outside aborts the wipe, while a legitimate
/// inside link still clears through.
#[test]
fn whiteout_ensure_blocks_planted_link_parents() {
    let (_tmp, rootfs, outside) = exploit_box("adv-whlink");
    if !require_dir_symlink_privilege(&rootfs) {
        return;
    }
    let anchor = rootfs.parent().unwrap().to_path_buf();
    // Hostile: pre-planted link aiming outside, then an opaque
    // marker routed through it.
    #[cfg(unix)]
    std::os::unix::fs::symlink(&outside, rootfs.join("evil")).unwrap();
    #[cfg(windows)]
    std::os::windows::fs::symlink_dir(&outside, rootfs.join("evil")).unwrap();
    let evil = write_layer(
        &anchor,
        "evil.tar",
        &raw_tar(&[raw_file(b"evil/.wh..wh..opq", b"")]),
    );
    let err = unpack_layers(std::slice::from_ref(&evil), &rootfs).unwrap_err();
    assert!(err.contains("escapes"), "{err}");
    assert_outside_clean(&outside);
    // Legitimate: an inside link still clears through.
    let legit = write_layer(
        &anchor,
        "legit.tar",
        &raw_tar(&[
            raw_dir(b"real/"),
            raw_file(b"real/inner.txt", b"v1"),
            raw_symlink(b"alias", b"real"),
            raw_file(b"alias/.wh..wh..opq", b""),
        ]),
    );
    let stats = unpack_layers(std::slice::from_ref(&legit), &rootfs).unwrap();
    assert_eq!(stats.whiteouts, 1);
    assert!(!rootfs.join("real").join("inner.txt").exists());
    assert_outside_clean(&outside);
}

/// A pre-planted `evil -> /` link parent aborts whiteouts instead
/// of reaching the host root: the resolved `/` must fail the
/// prefix check (a parent-walk has nowhere to go from `/` and must
/// never pass it). The victim name is asserted absent from `/` so
/// even regressed code deletes nothing — the test proves refusal,
/// never destruction.
#[cfg(unix)]
#[test]
fn whiteout_through_root_symlink_refused() {
    let (_tmp, rootfs, outside) = exploit_box("adv-whroot");
    if !require_symlink_privilege(&rootfs) {
        return;
    }
    let anchor = rootfs.parent().unwrap().to_path_buf();
    std::os::unix::fs::symlink("/", rootfs.join("evil")).unwrap();
    let victim = "no-such-victim-adv-whroot";
    assert!(!Path::new("/").join(victim).exists());
    let entry = format!("evil/.wh.{victim}");
    let evil = write_layer(
        &anchor,
        "evil.tar",
        &raw_tar(&[raw_file(entry.as_bytes(), b"")]),
    );
    let err = unpack_layers(std::slice::from_ref(&evil), &rootfs).unwrap_err();
    assert!(err.contains("escapes"), "{err}");
    assert_outside_clean(&outside);
}

/// Symlink-then-`..` sources resolve through the OS before any
/// lexical collapse: `wrap/lnk/../etc` with `lnk -> /` opens host
/// `/etc` even though collapsing first sees innocent `wrap/etc`.
#[cfg(unix)]
#[test]
fn mount_symlink_dotdot_traversal_refused() {
    let tmp = TempDir::new("adv-mountrav").unwrap();
    let wrap = tmp.path().join("wrap");
    std::fs::create_dir_all(&wrap).unwrap();
    if std::os::unix::fs::symlink("/", wrap.join("lnk")).is_err() {
        eprintln!("no symlink privilege; skipping traversal test");
        return;
    }
    // Lexical collapse alone sees `<tmp>/wrap/etc` (benign); the
    // OS opens `/etc` (refused).
    assert!(validate_no_sensitive_mount(&[&wrap.join("lnk/../etc")]).is_err());
    assert!(validate_no_sensitive_mount(&[&wrap.join("lnk/../home/x")]).is_err());
    // Sanity: the un-redirected spelling stays allowed.
    assert!(validate_no_sensitive_mount(&[&wrap.join("etc")]).is_ok());
}

/// The real-world `/var/run/../etc` shape: where the host links
/// `/var/run` elsewhere, the `..` must not launder `/etc` clean.
#[test]
fn mount_var_run_dotdot_shape_refused() {
    if !Path::new("/var/run").is_symlink() {
        eprintln!("no /var/run symlink on this host; skipping shape test");
        return;
    }
    assert!(validate_no_sensitive_mount(&[Path::new("/var/run/../etc")]).is_err());
}

/// macOS `/etc` canonicalizes to `/private/etc`, so the alias
/// refuses exactly like the original — while TempDir-shaped
/// `/private/var/...` scratch stays allowed.
#[test]
fn macos_private_etc_refused_but_tmp_allowed() {
    for blocked in ["/private/etc", "/private/etc/passwd"] {
        assert!(
            validate_no_sensitive_mount(&[Path::new(blocked)]).is_err(),
            "{blocked}"
        );
    }
    for allowed in [
        "/private/tmp",
        "/private/var/tmp",
        "/private/var/folders/xy/abc/T/scratch",
    ] {
        assert!(
            validate_no_sensitive_mount(&[Path::new(allowed)]).is_ok(),
            "{allowed}"
        );
    }
}

/// Ancestors of sensitive roots refuse too: mounting `/private`
/// would expose `/private/etc`. Near-misses (`/priv`) and disjoint
/// subtrees (`/private/var/tmp`, `/var/lib/runner`) stay allowed.
#[test]
fn private_ancestor_mounts_refused() {
    for blocked in ["/private", "/private/", "/private/etc/.."] {
        assert!(
            validate_no_sensitive_mount(&[Path::new(blocked)]).is_err(),
            "{blocked}"
        );
    }
    for allowed in ["/priv", "/private/var/tmp", "/var/lib/runner"] {
        assert!(
            validate_no_sensitive_mount(&[Path::new(allowed)]).is_ok(),
            "{allowed}"
        );
    }
}

/// A symlink alias to a Windows profile trips the volume check
/// through its verbatim canonical form (`\\?\C:\Users\...`),
/// exactly like the literal path. The alias lives under
/// %ProgramData% (writable, never under Users/Windows) so only
/// the canonical form can trip — a TempDir alias would refuse
/// lexically and prove nothing.
#[test]
fn user_volume_canonical_profile_alias_refused() {
    #[cfg(windows)]
    {
        if !Path::new("C:\\Users").exists() {
            eprintln!("no C:\\Users on this host; skipping alias test");
            return;
        }
        let Some(base) = std::env::var_os("ProgramData").map(PathBuf::from) else {
            eprintln!("no ProgramData; skipping alias test");
            return;
        };
        let home = base.join(format!("runner-adv-alias-{}", std::process::id()));
        if std::fs::create_dir_all(&home).is_err() {
            eprintln!("ProgramData not writable; skipping alias test");
            return;
        }
        let made = std::os::windows::fs::symlink_dir("C:\\Users", home.join("alias")).is_ok();
        // Verdict first, cleanup second: an assert panic must never
        // leave litter behind.
        let verdict = made.then(|| validate_user_volume_source(&home.join("alias")));
        let _ = std::fs::remove_dir_all(&home);
        if !made {
            eprintln!("no symlink privilege; skipping alias test");
            return;
        }
        assert!(verdict.unwrap().is_err(), "canonical profile alias allowed");
    }
    #[cfg(not(windows))]
    {
        eprintln!("verbatim profile aliases are Windows-only; skipping");
    }
}
