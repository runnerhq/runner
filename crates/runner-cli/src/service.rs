//! First-class systemd user service management (`runner service ...`).
//!
//! User-mode only: the unit lives at `~/.config/systemd/user/runner.service`
//! and mirrors the `install.sh` user template. System-wide installs remain
//! owned by `install.sh` run as root.

use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::AtomicU64;

use anyhow::{Context, Result};

/// Systemd user unit path (`~/.config/systemd/user/runner.service`).
pub fn user_unit_path() -> Option<PathBuf> {
    std::env::var_os("HOME").map(|home| {
        PathBuf::from(home)
            .join(".config")
            .join("systemd")
            .join("user")
            .join("runner.service")
    })
}

/// Render the user service unit. Must stay in sync with the `install.sh`
/// user-mode template (same directives, same ordering).
pub fn unit_file_contents(exec_start: &str) -> String {
    format!(
        "[Unit]\n\
         Description=runner - Zero-Freeze Local & Federated GitHub Actions Runner\n\
         After=network.target\n\
         \n\
         [Service]\n\
         Type=simple\n\
         ExecStart={exec_start}\n\
         Restart=on-failure\n\
         RestartSec=5s\n\
         EnvironmentFile=-%h/.config/runner/env\n\
         Environment=\"PATH=%h/.cargo/bin:%h/.local/bin:/usr/local/bin:/usr/bin:/bin\"\n\
         Slice=runner.slice\n\
         KillMode=mixed\n\
         TimeoutStopSec=15s\n\
         \n\
         [Install]\n\
         WantedBy=default.target\n"
    )
}

/// Reject an `ExecStart` value that could inject extra systemd
/// directives: empty/whitespace-only values and embedded `\n`,
/// `\r`, or NUL bytes fail closed before the unit is rendered.
pub fn validate_exec_start_path(exec: &str) -> Result<()> {
    if exec.trim().is_empty() {
        anyhow::bail!("ExecStart must not be empty");
    }
    if exec.chars().any(|c| c == '\n' || c == '\r' || c == '\0') {
        anyhow::bail!("ExecStart must not contain newline or NUL bytes");
    }
    Ok(())
}

static UNIT_WRITE_SEQ: AtomicU64 = AtomicU64::new(0);

/// Write the rendered unit to `unit_path` atomically: the parent
/// dir is symlink-checked (when it already exists) and created,
/// an existing leaf must be a regular non-symlink file, and the
/// bytes land via an exclusive synced sibling temp plus rename.
/// Hermetic in `unit_path`, so tests never touch `~/.config`.
fn write_unit_file_at(unit_path: &Path, exec: &str) -> Result<()> {
    use std::io::Write;
    validate_exec_start_path(exec)?;
    if let Some(parent) = unit_path.parent() {
        if let Ok(meta) = std::fs::symlink_metadata(parent) {
            if meta.file_type().is_symlink() {
                anyhow::bail!("refusing symlinked service unit dir: {}", parent.display());
            }
        }
        std::fs::create_dir_all(parent)?;
    }
    match std::fs::symlink_metadata(unit_path) {
        Ok(meta) if meta.file_type().is_symlink() => {
            anyhow::bail!("refusing symlinked service unit: {}", unit_path.display());
        }
        Ok(meta) if !meta.file_type().is_file() => {
            anyhow::bail!("refusing non-regular service unit: {}", unit_path.display());
        }
        Ok(_) => {}
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(e) => return Err(e).context("inspect service unit"),
    }
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let seq = UNIT_WRITE_SEQ.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let tmp = unit_path.with_extension(format!("tmp.{}-{nanos}.{seq}", std::process::id()));
    let mut options = std::fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.custom_flags(libc::O_NOFOLLOW);
    }
    let result = (|| -> std::io::Result<()> {
        let mut file = options.open(&tmp)?;
        file.write_all(unit_file_contents(exec).as_bytes())?;
        file.sync_all()?;
        drop(file);
        #[cfg(windows)]
        {
            // Windows cannot rename over an existing target: verify
            // it is still a regular non-symlink file, then remove it.
            match std::fs::symlink_metadata(unit_path) {
                Ok(meta) if meta.file_type().is_symlink() || !meta.file_type().is_file() => {
                    return Err(std::io::Error::new(
                        std::io::ErrorKind::InvalidInput,
                        format!(
                            "service unit target changed under write: {}",
                            unit_path.display()
                        ),
                    ));
                }
                Ok(_) => std::fs::remove_file(unit_path)?,
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
                Err(e) => return Err(e),
            }
        }
        std::fs::rename(&tmp, unit_path)?;
        Ok(())
    })();
    if let Err(e) = result {
        let _ = std::fs::remove_file(&tmp);
        return Err(e).context("write service unit");
    }
    Ok(())
}

/// Remove the unit file, refusing symlinks and non-regular files.
/// `Ok(false)` means the unit was already absent.
fn remove_unit_file_at(unit_path: &Path) -> Result<bool> {
    match std::fs::symlink_metadata(unit_path) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(false),
        Err(e) => Err(e).context("inspect service unit"),
        Ok(meta) if meta.file_type().is_symlink() => {
            anyhow::bail!("refusing symlinked service unit: {}", unit_path.display())
        }
        Ok(meta) if !meta.file_type().is_file() => {
            anyhow::bail!("refusing non-regular service unit: {}", unit_path.display())
        }
        Ok(_) => {
            std::fs::remove_file(unit_path)?;
            Ok(true)
        }
    }
}

/// Resolve the current binary path for `ExecStart`.
pub fn current_binary_path() -> Result<String> {
    let exe = std::env::current_exe().context("resolve current binary path")?;
    let exe = std::fs::canonicalize(&exe).unwrap_or(exe);
    exe.into_os_string()
        .into_string()
        .map_err(|_| anyhow::anyhow!("binary path is not valid UTF-8"))
}

fn systemctl(args: &[&str]) -> Result<std::process::ExitStatus> {
    Command::new("systemctl")
        .arg("--user")
        .args(args)
        .status()
        .with_context(|| format!("run systemctl --user {}", args.join(" ")))
}

fn systemctl_checked(args: &[&str]) -> Result<()> {
    let status = systemctl(args)?;
    if status.success() {
        Ok(())
    } else {
        anyhow::bail!("systemctl --user {} failed with {status}", args.join(" "))
    }
}

/// Write the user unit, reload systemd, then enable and start the service.
pub fn install() -> Result<()> {
    let unit_path = user_unit_path().context("no HOME for service unit path")?;
    let exec = current_binary_path()?;
    write_unit_file_at(&unit_path, &format!("{exec} start --foreground"))?;
    println!("wrote {}", unit_path.display());
    systemctl_checked(&["daemon-reload"])?;
    systemctl_checked(&["enable", "runner"])?;
    systemctl_checked(&["start", "runner"])?;
    println!("runner service installed, enabled, and started");
    Ok(())
}

/// Show `systemctl --user status runner`, streaming output to the terminal.
/// Never fails on nonzero exit: systemd encodes service state in it.
pub fn status() -> Result<()> {
    Command::new("systemctl")
        .arg("--user")
        .args(["status", "runner"])
        .status()
        .context("run systemctl --user status runner")?;
    Ok(())
}

/// Stop the user service.
pub fn stop() -> Result<()> {
    systemctl_checked(&["stop", "runner"])?;
    println!("runner service stopped");
    Ok(())
}

/// Start the user service.
pub fn start() -> Result<()> {
    systemctl_checked(&["start", "runner"])?;
    println!("runner service started");
    Ok(())
}

/// Stop, disable, delete the unit file, and reload systemd.
/// Stop/disable are best-effort so uninstall works on a half-removed service.
pub fn uninstall() -> Result<()> {
    let unit_path = user_unit_path().context("no HOME for service unit path")?;
    let _ = systemctl(&["stop", "runner"]);
    let _ = systemctl(&["disable", "runner"]);
    match remove_unit_file_at(&unit_path) {
        Ok(true) => println!("removed {}", unit_path.display()),
        Ok(false) => println!("unit file already absent"),
        Err(e) => return Err(e).context("remove service unit"),
    }
    systemctl_checked(&["daemon-reload"])?;
    println!("runner service uninstalled");
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn unit_contents_mirror_installer_template() {
        let text = unit_file_contents("/home/u/.local/bin/runner start");
        for directive in [
            "Description=runner - Zero-Freeze Local & Federated GitHub Actions Runner",
            "After=network.target",
            "Type=simple",
            "ExecStart=/home/u/.local/bin/runner start",
            "Restart=on-failure",
            "RestartSec=5s",
            "EnvironmentFile=-%h/.config/runner/env",
            "Environment=\"PATH=%h/.cargo/bin:%h/.local/bin:/usr/local/bin:/usr/bin:/bin\"",
            "Slice=runner.slice",
            "KillMode=mixed",
            "TimeoutStopSec=15s",
            "WantedBy=default.target",
        ] {
            assert!(text.contains(directive), "missing {directive}");
        }
    }

    #[test]
    fn unit_path_lands_in_user_systemd_dir() {
        // HOME is set under Unix cargo test; Windows CI leaves it
        // unset, and the path must be absent exactly then.
        match user_unit_path() {
            Some(path) => assert!(path.ends_with(".config/systemd/user/runner.service")),
            None => assert!(
                std::env::var_os("HOME").is_none(),
                "unit path missing while HOME is set"
            ),
        }
    }

    #[test]
    fn binary_path_resolves_to_test_binary() {
        let exe = current_binary_path().unwrap();
        assert!(!exe.is_empty());
        assert!(std::path::Path::new(&exe).exists());
    }

    use runner_core::test_support::TempDir;

    /// No atomic-write temp (`.tmp.<pid>-…`) may survive in `dir`.
    fn assert_no_staging_temps(dir: &Path) {
        let leftovers: Vec<_> = std::fs::read_dir(dir)
            .unwrap()
            .filter_map(|entry| entry.ok())
            .map(|entry| entry.file_name())
            .filter(|name| name.to_string_lossy().contains(".tmp."))
            .collect();
        assert!(leftovers.is_empty(), "{leftovers:?}");
    }

    #[test]
    fn hostile_exec_start_is_rejected_before_touching_disk() {
        assert!(validate_exec_start_path("/usr/bin/runner start").is_ok());
        for hostile in [
            "",
            "   ",
            "/bin/runner\n[Unit]",
            "/bin/runner\rstart",
            "a\0b",
        ] {
            assert!(
                validate_exec_start_path(hostile).is_err(),
                "{hostile:?} must be rejected"
            );
        }
        // Rejected before any directory or file is created.
        let dir = TempDir::new("service-exec").unwrap();
        let unit_path = dir.path().join("user").join("runner.service");
        for hostile in ["", "/bin/runner\nEvil=yes"] {
            assert!(write_unit_file_at(&unit_path, hostile).is_err());
        }
        assert!(!unit_path.exists());
        assert!(!dir.path().join("user").exists());
    }

    #[test]
    fn install_overwrite_uninstall_leaves_zero_temps() {
        let dir = TempDir::new("service-cycle").unwrap();
        let unit_path = dir.path().join("user").join("runner.service");
        write_unit_file_at(&unit_path, "/usr/bin/runner start").unwrap();
        let text = std::fs::read_to_string(&unit_path).unwrap();
        assert!(text.contains("ExecStart=/usr/bin/runner start"), "{text}");
        // Overwrite lands atomically with no temp left behind.
        write_unit_file_at(&unit_path, "/opt/runner start").unwrap();
        let text = std::fs::read_to_string(&unit_path).unwrap();
        assert!(text.contains("ExecStart=/opt/runner start"), "{text}");
        assert_no_staging_temps(dir.path().join("user").as_path());
        assert!(remove_unit_file_at(&unit_path).unwrap());
        assert!(!unit_path.exists());
        // Second removal reports absence instead of failing.
        assert!(!remove_unit_file_at(&unit_path).unwrap());
        assert_no_staging_temps(dir.path().join("user").as_path());
    }

    #[cfg(unix)]
    #[test]
    fn symlinked_unit_is_refused_by_install_and_uninstall() {
        let dir = TempDir::new("service-symlink-leaf").unwrap();
        let user = dir.path().join("user");
        std::fs::create_dir_all(&user).unwrap();
        let target = dir.path().join("victim.txt");
        std::fs::write(&target, "precious").unwrap();
        let unit_path = user.join("runner.service");
        std::os::unix::fs::symlink(&target, &unit_path).unwrap();
        // Install refuses without following the link.
        let err = write_unit_file_at(&unit_path, "/usr/bin/runner start").unwrap_err();
        assert!(format!("{err:?}").contains("symlink"), "{err:?}");
        assert_eq!(std::fs::read_to_string(&target).unwrap(), "precious");
        // Uninstall refuses without removing link or target.
        let err = remove_unit_file_at(&unit_path).unwrap_err();
        assert!(format!("{err:?}").contains("symlink"), "{err:?}");
        assert!(std::fs::symlink_metadata(&unit_path)
            .unwrap()
            .file_type()
            .is_symlink());
        assert_eq!(std::fs::read_to_string(&target).unwrap(), "precious");
        assert_no_staging_temps(&user);
    }

    #[cfg(unix)]
    #[test]
    fn symlinked_unit_parent_dir_is_refused() {
        let dir = TempDir::new("service-symlink-dir").unwrap();
        let real = dir.path().join("real");
        std::fs::create_dir_all(&real).unwrap();
        let user = dir.path().join("user");
        std::os::unix::fs::symlink(&real, &user).unwrap();
        let err =
            write_unit_file_at(&user.join("runner.service"), "/usr/bin/runner start").unwrap_err();
        assert!(format!("{err:?}").contains("symlink"), "{err:?}");
        assert!(std::fs::read_dir(&real).unwrap().next().is_none());
    }
}
