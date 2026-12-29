//! `runner-guest-agent`: Tier-1 in-guest exec agent (vsock client).
//!
//! Baked into the guest rootfs: dials the host, serves one exec session
//! per connection, and exits. See `docs/microvm-tier.md`.

use std::process::ExitCode;

fn main() -> ExitCode {
    let result = run();
    // PID 1 must never return after a served session: exiting init
    // panics the guest kernel, halting virtio queues possibly before
    // the host drains the final result frame. Power off cleanly
    // instead. Errors keep the old behavior (exit, panic, reboot) so
    // boot-time dial failures still retry.
    #[cfg(target_os = "linux")]
    if std::process::id() == 1 && result.is_ok() {
        unsafe {
            libc::sync();
            libc::reboot(libc::LINUX_REBOOT_CMD_POWER_OFF);
        }
    }
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("runner-guest-agent: {e}");
            ExitCode::FAILURE
        }
    }
}

#[cfg(unix)]
fn run() -> Result<(), String> {
    run_inner()
}

/// Windows stub: a `main` must exist (a missing `main` is E0601), so
/// this errors loudly and the process exits non-zero via `main`.
#[cfg(windows)]
fn run() -> Result<(), String> {
    eprintln!("[runner] unsupported on Windows: guest-agent (vsock)");
    Err("unsupported on Windows: guest-agent (vsock)".to_string())
}

/// Parsed guest-agent invocation (pure: argv + env flag in,
/// transport + mode out).
#[cfg(unix)]
#[derive(Debug, Clone, PartialEq, Eq)]
struct GuestArgs {
    uds_path: Option<String>,
    persistent: bool,
}

#[cfg(unix)]
fn parse_guest_args(
    argv: impl IntoIterator<Item = String>,
    env_persistent: bool,
) -> Result<GuestArgs, String> {
    let mut uds_path: Option<String> = None;
    let mut persistent = env_persistent;
    let mut args = argv.into_iter();
    while let Some(flag) = args.next() {
        match flag.as_str() {
            "--uds" => {
                if uds_path.is_some() {
                    return Err("duplicate --uds flag".to_string());
                }
                uds_path = Some(args.next().ok_or("--uds needs a socket path")?);
            }
            "--persistent" => persistent = true,
            other => {
                return Err(format!(
                    "unknown argument {other:?} (want [--uds <PATH>] [--persistent])"
                ));
            }
        }
    }
    Ok(GuestArgs {
        uds_path,
        persistent,
    })
}

#[cfg(unix)]
fn run_inner() -> Result<(), String> {
    // Manual arg parsing keeps clap out of the guest binary.
    let env_persistent = std::env::var("RUNNER_GUEST_PERSISTENT").as_deref() == Ok("1");
    let parsed = parse_guest_args(std::env::args().skip(1), env_persistent)?;
    runner_guest_agent::proxy_bridge::set_uds_base_path(parsed.uds_path.clone());
    if !parsed.persistent {
        // Single-shot behavior, unchanged when the flag is absent.
        if let Some(path) = parsed.uds_path {
            return runner_guest_agent::run_until_executed(move || {
                std::os::unix::net::UnixStream::connect(&path)
            });
        }
        return runner_guest_agent::run_until_executed(|| {
            runner_guest_agent::connect_host(
                runner_guest_agent::HOST_CID,
                runner_guest_agent::GUEST_VSOCK_PORT,
            )
        });
    }
    // Persistent mode: connect once, then serve sequential
    // keep-alive sessions on the one stream.
    match parsed.uds_path {
        Some(path) => {
            let stream = std::os::unix::net::UnixStream::connect(&path)
                .map_err(|e| format!("dial {path}: {e}"))?;
            runner_guest_agent::run_persistent_agent_loop(stream)
        }
        None => {
            let stream = runner_guest_agent::connect_host(
                runner_guest_agent::HOST_CID,
                runner_guest_agent::GUEST_VSOCK_PORT,
            )
            .map_err(|e| format!("dial vsock host: {e}"))?;
            runner_guest_agent::run_persistent_agent_loop(stream)
        }
    }
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;

    fn argv(words: &[&str]) -> Vec<String> {
        words.iter().map(|w| w.to_string()).collect()
    }

    #[test]
    fn guest_args_default_to_single_shot_vsock() {
        assert_eq!(
            parse_guest_args(argv(&[]), false),
            Ok(GuestArgs {
                uds_path: None,
                persistent: false,
            })
        );
    }

    #[test]
    fn guest_args_accept_uds_and_persistent_in_any_order() {
        let both = GuestArgs {
            uds_path: Some("/tmp/guest.sock".to_string()),
            persistent: true,
        };
        assert_eq!(
            parse_guest_args(argv(&["--uds", "/tmp/guest.sock", "--persistent"]), false),
            Ok(both.clone())
        );
        assert_eq!(
            parse_guest_args(argv(&["--persistent", "--uds", "/tmp/guest.sock"]), false),
            Ok(both)
        );
        assert!(
            !parse_guest_args(argv(&["--uds", "/tmp/guest.sock"]), false)
                .unwrap()
                .persistent
        );
    }

    #[test]
    fn guest_persistent_env_flag_enables_persistent_mode() {
        assert!(parse_guest_args(argv(&[]), true).unwrap().persistent);
        assert!(
            parse_guest_args(argv(&["--uds", "/tmp/g.sock"]), true)
                .unwrap()
                .persistent
        );
    }

    #[test]
    fn guest_args_reject_unknown_and_duplicate_flags() {
        assert!(parse_guest_args(argv(&["--nope"]), false).is_err());
        assert!(parse_guest_args(argv(&["--uds"]), false).is_err());
        assert!(parse_guest_args(argv(&["--uds", "/a", "--uds", "/b"]), false).is_err());
    }
}
