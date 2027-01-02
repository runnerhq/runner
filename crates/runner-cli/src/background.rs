use anyhow::{bail, Result};
use runner_core::pidfile::{read_pid, resolve_pid_path};
use std::{path::PathBuf, process::Stdio, time::Duration};

pub fn directory() -> Result<PathBuf> {
    let home = std::env::var_os("HOME")
        .or_else(|| std::env::var_os("USERPROFILE"))
        .ok_or_else(|| anyhow::anyhow!("home directory unavailable"))?;
    let dir = PathBuf::from(home).join(".runner");
    std::fs::create_dir_all(&dir)?;
    Ok(dir)
}

pub fn dashboard_url(bound: std::net::SocketAddr, token: &str) -> String {
    let mut url = format!("http://{bound}/#token=");
    for byte in token.bytes() {
        if byte.is_ascii_alphanumeric() || b"-_.~".contains(&byte) {
            url.push(byte as char);
        } else {
            use std::fmt::Write;
            write!(url, "%{byte:02X}").unwrap();
        }
    }
    url
}

pub struct Dashboard<'a> {
    pub token: &'a str,
    pub no_open: bool,
    pub addr: std::net::SocketAddr,
}

pub async fn launch(dashboard: Option<Dashboard<'_>>) -> Result<()> {
    let dir = directory()?;
    let name = if dashboard.is_some() {
        "dashboard"
    } else {
        "runner"
    };
    let log = dir.join(format!("{name}.log"));
    let mut options = std::fs::OpenOptions::new();
    options.create(true).append(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600).custom_flags(libc::O_NOFOLLOW);
    }
    let file = options.open(&log)?;
    let mut command = tokio::process::Command::new(std::env::current_exe()?);
    command
        .stdin(Stdio::null())
        .stdout(file.try_clone()?)
        .stderr(file);
    if let Some(Dashboard {
        token,
        no_open,
        addr,
    }) = &dashboard
    {
        command.arg("dashboard");
        if !addr.ip().is_loopback() {
            command.arg("--allow-insecure-remote");
        }
        command
            .arg("--listen")
            .arg(addr.to_string())
            .stdout(Stdio::piped())
            .env("RUNNER_DASHBOARD_TOKEN", token)
            .env("RUNNER_BACKGROUND_DASHBOARD", "1");
        if *no_open {
            command.arg("--no-open");
        }
    } else {
        command
            .args(std::env::args_os().skip(1))
            .env("RUNNER_BACKGROUND_START", "1");
    }
    command.arg("--foreground");
    #[cfg(unix)]
    {
        // SAFETY: setsid is async-signal-safe and touches only the child.
        unsafe {
            command.pre_exec(|| {
                if libc::setsid() < 0 {
                    Err(std::io::Error::last_os_error())
                } else {
                    Ok(())
                }
            });
        }
    }
    #[cfg(windows)]
    {
        command.creation_flags(0x00000008 | 0x00000200);
    }
    let mut child = command.spawn()?;
    let pid = child.id().expect("new child");
    let deadline = tokio::time::Instant::now() + Duration::from_secs(10);
    if let Some(console) = dashboard {
        // Only the address travels over the private readiness pipe.
        use tokio::io::AsyncBufReadExt;
        let mut lines = tokio::io::BufReader::new(child.stdout.take().unwrap()).lines();
        if let Ok(Ok(Some(line))) = tokio::time::timeout_at(deadline, lines.next_line()).await {
            if let Ok(bound) = line.parse() {
                let url = dashboard_url(bound, console.token);
                println!("Dashboard PID {pid}\nLog: {}\n{url}", log.display());
                #[cfg(unix)]
                println!("Stop: kill {pid}");
                #[cfg(windows)]
                println!("Stop: taskkill /PID {pid} /F");
                return Ok(());
            }
        }
        let _ = child.kill().await;
        bail!("dashboard did not bind, see {}", log.display());
    }
    let pid_path = resolve_pid_path();
    let socket = super::resolve_sock_path();
    loop {
        if let Some(status) = child.try_wait()? {
            bail!("{name} exited ({status}), see {}", log.display());
        }
        if read_pid(&pid_path).ok() == Some(pid)
            && matches!(
                tokio::time::timeout_at(
                    deadline,
                    super::ipc_call(&socket, "ping")
                )
                .await,
                Ok(Ok(reply)) if reply["result"] == "pong"
            )
        {
            println!(
                "Runner PID {pid}\nLog: {}\nNext: runner status · runner dashboard · runner stop",
                log.display()
            );
            return Ok(());
        }
        if tokio::time::Instant::now() >= deadline {
            let _ = child.kill().await;
            bail!("{name} startup timed out, see {}", log.display());
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
}
