//! Live terminal monitor (`runner top`): PSI gauges, governor weight,
//! slots, in-flight jobs, and fleet summary. Rendering is pure (and
//! unit-tested); only [`run`] touches the terminal.

use std::io::Write;
use std::path::Path;
use std::time::Duration;

use runner_core::governor::psi::PressureLevel;
use runner_core::governor::psi::{cpu_level_with, CPU_CRIT, CPU_WARN};
use runner_core::ipc::ipc_call;
use runner_core::status::{status_report_cached, StatusProbeCache, StatusReport};

const RED: &str = "\x1b[31m";
const GREEN: &str = "\x1b[32m";
const YELLOW: &str = "\x1b[33m";
const DIM: &str = "\x1b[2m";
const RESET: &str = "\x1b[0m";

fn paint(text: &str, code: &str, color: bool) -> String {
    if color {
        format!("{code}{text}{RESET}")
    } else {
        text.to_string()
    }
}

/// One in-flight job row.
#[derive(Debug, Clone, Default)]
pub struct JobRow {
    pub id: String,
    pub provider: String,
    pub name: String,
    pub started_unix_ms: u64,
}

/// Everything one frame renders.
#[derive(Debug, Clone)]
pub struct TopData {
    pub cpu_some: f64,
    pub mem_some: f64,
    pub io_full: f64,
    pub warn: f64,
    pub crit: f64,
    pub weight: Option<u32>,
    pub slots: u32,
    pub jobs: Vec<JobRow>,
    pub queue_depth: u32,
    pub local_cores: u32,
    pub peers: usize,
    pub cloud_nodes: usize,
    pub drained: usize,
    pub afk_boosted: bool,
    pub daemon_online: bool,
    pub now_unix_ms: u64,
}

fn now_unix_ms() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

/// `45s`, `1m23s`, `2h05m`.
pub fn format_duration(started_unix_ms: u64, now_unix_ms: u64) -> String {
    let secs = now_unix_ms.saturating_sub(started_unix_ms) / 1000;
    if secs < 60 {
        format!("{secs}s")
    } else if secs < 3600 {
        format!("{}m{:02}s", secs / 60, secs % 60)
    } else {
        format!("{}h{:02}m", secs / 3600, (secs % 3600) / 60)
    }
}

/// `[####------]` bar, colored by warn/crit bands.
pub fn pressure_bar(value: f64, warn: f64, crit: f64, color: bool) -> String {
    const WIDTH: usize = 24;
    let frac = (value / 100.0).clamp(0.0, 1.0);
    let filled = (frac * WIDTH as f64).round() as usize;
    let bar: String = "#".repeat(filled) + &"-".repeat(WIDTH - filled);
    let level = cpu_level_with(value, warn, crit);
    let code = match level {
        PressureLevel::Normal => GREEN,
        PressureLevel::Warning => YELLOW,
        PressureLevel::Critical => RED,
    };
    paint(&format!("[{bar}]"), code, color)
}

fn weight_label(weight: Option<u32>, color: bool) -> String {
    match weight {
        Some(100) => paint("100 (normal)", GREEN, color),
        Some(25) => paint("25 (warning)", YELLOW, color),
        Some(1) => paint("1 (critical trickle)", RED, color),
        Some(w) => format!("{w}"),
        None => paint("n/a (offline)", DIM, color),
    }
}

/// Render one full frame (pure: no I/O, deterministic).
pub fn render(data: &TopData, color: bool) -> String {
    let mut out = String::new();
    out.push_str(&format!(
        "runner top v{}  (q quit, {} cadence)\n",
        env!("CARGO_PKG_VERSION"),
        if data.daemon_online {
            "live"
        } else {
            "LOCAL ONLY"
        },
    ));
    if !data.daemon_online {
        out.push_str(&paint(
            "daemon offline — local view only (start with `runner start`)\n",
            YELLOW,
            color,
        ));
    }
    out.push_str(&format!(
        "CPU  {} {:5.1}% some avg10\n",
        pressure_bar(data.cpu_some, data.warn, data.crit, color),
        data.cpu_some
    ));
    out.push_str(&format!(
        "MEM  {} {:5.1}% some avg10\n",
        pressure_bar(data.mem_some, 5.0, 15.0, color),
        data.mem_some
    ));
    out.push_str(&format!(
        "IO   {} {:5.1}% full avg10\n",
        pressure_bar(data.io_full, 3.0, 10.0, color),
        data.io_full
    ));
    out.push_str(&format!(
        "governor weight {} | slots {}{}\n",
        weight_label(data.weight, color),
        data.slots,
        if data.afk_boosted { " | AFK BOOST" } else { "" }
    ));
    out.push_str(&format!(
        "jobs: {} in-flight, {} queued\n",
        data.jobs.len(),
        data.queue_depth
    ));
    for job in data.jobs.iter().take(10) {
        out.push_str(&format!(
            "  #{} [{}] {}  {}\n",
            sanitize_terminal_text(&job.id),
            sanitize_terminal_text(&job.provider),
            truncate_display_width(&job.name, 40),
            format_duration(job.started_unix_ms, data.now_unix_ms)
        ));
    }
    if data.jobs.len() > 10 {
        out.push_str(&format!("  …and {} more\n", data.jobs.len() - 10));
    }
    out.push_str(&format!(
        "fleet: {} local cores | {} WAN peers | {} cloud nodes | {} drained\n",
        data.local_cores, data.peers, data.cloud_nodes, data.drained
    ));
    out
}

/// Strip terminal-hostile content from untrusted text (job ids,
/// provider names, banner strings) before rendering. C0 controls
/// (`0x00-0x1F`, including `\r` and `\n`), `DEL`, and 8-bit C1
/// controls (`0x80-0x9F`, including `0x9B`/`0x9D`) become U+FFFD;
/// `ESC` plus its whole CSI/OSC/DCS/APC/SOS sequence is dropped;
/// Unicode bidi controls (`U+202A..U+202E`, `U+2066..U+2069`) are
/// dropped; line/paragraph separators (which would break the
/// single-line frame layout) become U+FFFD. Pure Rust, no allocation
/// beyond the output string.
pub fn sanitize_terminal_text(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    let mut chars = text.chars().peekable();
    while let Some(ch) = chars.next() {
        let cp = ch as u32;
        if cp == 0x1B {
            skip_escape_sequence(&mut chars);
            continue;
        }
        if cp < 0x20 || cp == 0x7F || (0x80..=0x9F).contains(&cp) {
            out.push('\u{FFFD}');
            continue;
        }
        if matches!(cp, 0x202A..=0x202E | 0x2066..=0x2069) {
            continue;
        }
        if cp == 0x2028 || cp == 0x2029 {
            out.push('\u{FFFD}');
            continue;
        }
        out.push(ch);
    }
    out
}

/// Swallow one escape sequence after `ESC`: CSI (`ESC [` … final
/// byte), OSC (`ESC ]` … `BEL` or `ESC \`, covering OSC 52 clipboard
/// writes and OSC 0/2/8 title/hyperlink writes), DCS/APC/SOS
/// (`ESC P/_/^` … `ESC \`), charset designations (one more char), or
/// a lone `ESC` plus one char.
fn skip_escape_sequence(chars: &mut std::iter::Peekable<std::str::Chars>) {
    let Some(&next) = chars.peek() else {
        return;
    };
    match next {
        '[' => {
            chars.next();
            for ch in chars.by_ref() {
                if (0x40..=0x7E).contains(&(ch as u32)) {
                    break;
                }
            }
        }
        ']' => {
            chars.next();
            let mut prev_esc = false;
            for ch in chars.by_ref() {
                if ch == '\u{7}' {
                    break;
                }
                if prev_esc && ch == '\\' {
                    break;
                }
                prev_esc = ch == '\u{1B}';
            }
        }
        'P' | '_' | '^' => {
            chars.next();
            let mut prev_esc = false;
            for ch in chars.by_ref() {
                if prev_esc && ch == '\\' {
                    break;
                }
                prev_esc = ch == '\u{1B}';
            }
        }
        '(' | ')' | '#' | '%' => {
            chars.next();
            chars.next();
        }
        _ => {
            chars.next();
        }
    }
}

/// Terminal cell width of one char: 0 for combining/zero-width
/// marks, 2 for double-width CJK/emoji, 1 otherwise. Pure-Rust
/// East-Asian-Width subset (no `unicode-width` dependency).
fn char_display_width(ch: char) -> usize {
    let cp = ch as u32;
    if is_zero_width(cp) {
        0
    } else if is_wide(cp) {
        2
    } else {
        1
    }
}

fn is_zero_width(cp: u32) -> bool {
    matches!(
        cp,
        0x0300..=0x036F
            | 0x0483..=0x0489
            | 0x0591..=0x05BD
            | 0x05BF
            | 0x05C1..=0x05C2
            | 0x05C4..=0x05C5
            | 0x05C7
            | 0x0610..=0x061A
            | 0x061C
            | 0x064B..=0x065F
            | 0x0670
            | 0x06D6..=0x06DC
            | 0x1AB0..=0x1AFF
            | 0x1DC0..=0x1DFF
            | 0x200B..=0x200D
            | 0x2060
            | 0x20D0..=0x20FF
            | 0xFE00..=0xFE0F
            | 0xFEFF
    )
}

fn is_wide(cp: u32) -> bool {
    matches!(
        cp,
        0x1100..=0x115F
            | 0x231A..=0x231B
            | 0x2329..=0x232A
            | 0x23E9..=0x23EC
            | 0x23F0
            | 0x23F3
            | 0x25FD..=0x25FE
            | 0x2614..=0x2615
            | 0x2648..=0x2653
            | 0x267F
            | 0x2693
            | 0x26A1
            | 0x26AA..=0x26AB
            | 0x26BD..=0x26BE
            | 0x26C4..=0x26C5
            | 0x26CE
            | 0x26D4
            | 0x26EA
            | 0x26F2..=0x26F3
            | 0x26F5
            | 0x26FA
            | 0x26FD
            | 0x2E80..=0x2FDF
            | 0x3000..=0x303E
            | 0x3041..=0x33FF
            | 0x3400..=0x4DBF
            | 0x4E00..=0x9FFF
            | 0xA000..=0xA4CF
            | 0xAC00..=0xD7A3
            | 0xF900..=0xFAFF
            | 0xFE10..=0xFE19
            | 0xFE30..=0xFE4F
            | 0xFF00..=0xFF60
            | 0xFFE0..=0xFFE6
            | 0x1F300..=0x1FAFF
            | 0x20000..=0x3FFFD
    )
}

/// Display width of sanitized text in terminal cells.
fn display_width(text: &str) -> usize {
    text.chars().map(char_display_width).sum()
}

/// Sanitize then truncate to `max` terminal cells, appending `…`
/// (one cell) when truncation occurs. Respects UTF-8 char
/// boundaries, never splits a double-width cell, and returns `""`
/// cleanly for `max == 0`.
pub fn truncate_display_width(text: &str, max: usize) -> String {
    if max == 0 {
        return String::new();
    }
    let clean = sanitize_terminal_text(text);
    if display_width(&clean) <= max {
        return clean;
    }
    let mut out = String::new();
    let mut width = 0usize;
    for ch in clean.chars() {
        let w = char_display_width(ch);
        if width + w + 1 > max {
            break;
        }
        out.push(ch);
        width += w;
    }
    out.push('…');
    out
}

/// Whether to emit color: stdout must be a TTY, `NO_COLOR` must be
/// unset or empty (per `no-color.org`), and `TERM` must not be
/// `dumb`. Pure over its inputs so tests avoid env races.
fn color_enabled(stdout_tty: bool, no_color: Option<&std::ffi::OsStr>, term: Option<&str>) -> bool {
    if !stdout_tty {
        return false;
    }
    if no_color.is_some_and(|value| !value.is_empty()) {
        return false;
    }
    if term == Some("dumb") {
        return false;
    }
    true
}

/// [`color_enabled`] over the live process environment.
fn color_enabled_from_env(stdout_tty: bool) -> bool {
    color_enabled(
        stdout_tty,
        std::env::var_os("NO_COLOR").as_deref(),
        std::env::var("TERM").ok().as_deref(),
    )
}

fn json_str(value: &serde_json::Value, key: &str) -> String {
    value
        .get(key)
        .and_then(|v| v.as_str())
        .unwrap_or("?")
        .to_string()
}

fn json_u64(value: &serde_json::Value, key: &str) -> u64 {
    value.get(key).and_then(|v| v.as_u64()).unwrap_or(0)
}

/// Local CPU/MEM/IO gauges: PSI averages on unix.
#[cfg(not(windows))]
fn local_gauges(report: &StatusReport) -> (f64, f64, f64) {
    (
        report.host.psi_pressure.cpu_some_avg10,
        report.host.psi_pressure.memory_some_avg10,
        report.host.psi_pressure.io_full_avg10,
    )
}

/// Local gauges on Windows: no PSI exists, so CPU comes from the
/// kernel/idle tick delta and memory from the OS load percentage
/// (see `win_metrics`). No honest IO source exists without PDH/ETW,
/// so IO reads 0 rather than a fabricated number.
#[cfg(windows)]
fn local_gauges(_report: &StatusReport) -> (f64, f64, f64) {
    (
        win_metrics::sample_cpu_pct().unwrap_or(0.0),
        win_metrics::sample_mem_pct(),
        0.0,
    )
}

/// Windows-local gauges: system CPU via kernel/idle tick deltas,
/// memory via the OS load percentage. Unprivileged kernel32 calls.
#[cfg(windows)]
mod win_metrics {
    use std::sync::Mutex;
    use windows_sys::Win32::Foundation::FILETIME;
    use windows_sys::Win32::System::SystemInformation::{GlobalMemoryStatusEx, MEMORYSTATUSEX};
    use windows_sys::Win32::System::Threading::GetSystemTimes;

    static PREV_TICKS: Mutex<Option<(u64, u64)>> = Mutex::new(None);

    fn filetime_to_u64(ft: &FILETIME) -> u64 {
        (ft.dwLowDateTime as u64) | ((ft.dwHighDateTime as u64) << 32)
    }

    /// System CPU busy % since the previous call; `None` on the
    /// first call (seeds the baseline) or when the query fails.
    pub fn sample_cpu_pct() -> Option<f64> {
        // SAFETY: FILETIMEs are plain out-structs.
        let (mut idle, mut kernel, mut user): (FILETIME, FILETIME, FILETIME) =
            unsafe { std::mem::zeroed() };
        // SAFETY: three valid out-pointers for the call duration.
        if unsafe { GetSystemTimes(&mut idle, &mut kernel, &mut user) } == 0 {
            return None;
        }
        let idle = filetime_to_u64(&idle);
        // NOTE: kernel time already includes idle on Windows.
        let total = filetime_to_u64(&kernel) + filetime_to_u64(&user);
        let mut prev = PREV_TICKS.lock().unwrap_or_else(|e| e.into_inner());
        let pct = prev.map(|(p_idle, p_total)| {
            let idle_d = idle.saturating_sub(p_idle);
            let total_d = total.saturating_sub(p_total);
            if total_d == 0 {
                0.0
            } else {
                100.0 * (1.0 - idle_d as f64 / total_d as f64)
            }
        });
        *prev = Some((idle, total));
        pct.map(|p| p.clamp(0.0, 100.0))
    }

    /// System memory load % (always live, no delta needed).
    pub fn sample_mem_pct() -> f64 {
        // SAFETY: plain out-struct; dwLength set before the call.
        let mut mem: MEMORYSTATUSEX = unsafe { std::mem::zeroed() };
        mem.dwLength = std::mem::size_of::<MEMORYSTATUSEX>() as u32;
        // SAFETY: valid struct pointer with dwLength set.
        if unsafe { GlobalMemoryStatusEx(&mut mem) } == 0 {
            return 0.0;
        }
        mem.dwMemoryLoad as f64
    }
}

/// Process-wide probe cache so 10 Hz `top` reuses slow/static
/// inventory instead of re-reading sysfs/GPU IOCTLs every frame.
fn probe_cache() -> &'static StatusProbeCache {
    static CACHE: std::sync::OnceLock<StatusProbeCache> = std::sync::OnceLock::new();
    CACHE.get_or_init(StatusProbeCache::new)
}

/// Gather one frame: live local gauges plus best-effort daemon snapshot.
pub async fn fetch(sock_path: &Path) -> TopData {
    fetch_with_cache(sock_path, probe_cache()).await
}

/// [`fetch`] over an explicit cache (tests pin a fresh cache so they
/// never observe another test's TTL window).
pub async fn fetch_with_cache(sock_path: &Path, cache: &StatusProbeCache) -> TopData {
    let report = status_report_cached(cache).await;
    let (cpu_some, mem_some, io_full) = local_gauges(&report);
    let mut data = TopData {
        cpu_some,
        mem_some,
        io_full,
        warn: CPU_WARN,
        crit: CPU_CRIT,
        weight: report.host.cgroup_weight,
        slots: 1,
        jobs: Vec::new(),
        queue_depth: 0,
        local_cores: report.host.total_cores,
        peers: 0,
        cloud_nodes: 0,
        drained: 0,
        afk_boosted: false,
        daemon_online: false,
        now_unix_ms: now_unix_ms(),
    };
    let snapshot = match ipc_call(sock_path, "snapshot").await {
        Ok(reply) => reply
            .get("result")
            .cloned()
            .unwrap_or(serde_json::Value::Null),
        Err(_) => return data,
    };
    if snapshot.is_null() {
        return data;
    }
    data.daemon_online = true;
    data.weight = snapshot
        .get("weight")
        .and_then(|v| v.as_u64())
        .map(|w| w as u32)
        .or(data.weight);
    data.slots = snapshot.get("slots").and_then(|v| v.as_u64()).unwrap_or(1) as u32;
    data.queue_depth = json_u64(&snapshot, "queue_depth") as u32;
    data.warn = snapshot
        .get("psi_warn")
        .and_then(|v| v.as_f64())
        .unwrap_or(CPU_WARN);
    data.crit = snapshot
        .get("psi_crit")
        .and_then(|v| v.as_f64())
        .unwrap_or(CPU_CRIT);
    data.afk_boosted = snapshot
        .get("afk_boosted")
        .and_then(|v| v.as_bool())
        .unwrap_or(false);
    data.peers = snapshot
        .get("wan_peers")
        .and_then(|v| v.as_array())
        .map(|a| a.len())
        .unwrap_or(0);
    data.cloud_nodes = snapshot
        .get("cloud_nodes")
        .and_then(|v| v.as_array())
        .map(|a| a.len())
        .unwrap_or(0);
    data.drained = snapshot
        .get("drained_nodes")
        .and_then(|v| v.as_object())
        .map(|o| o.len())
        .unwrap_or(0);
    if let Some(jobs) = snapshot.get("jobs").and_then(|v| v.as_array()) {
        data.jobs = jobs
            .iter()
            .map(|j| JobRow {
                id: json_str(j, "id"),
                provider: json_str(j, "provider"),
                name: json_str(j, "name"),
                started_unix_ms: json_u64(j, "started_unix_ms"),
            })
            .collect();
    }
    data
}

/// Wrap one rendered frame for a live-TTY redraw: synchronized
/// output (`?2026h` … `?2026l`) so the compositor never shows a
/// half-drawn frame, cursor home, per-line clear (`ESC [ K`), and a
/// clear-below (`ESC [ J`) for frames that shrink. Pure: the caller
/// emits the bytes with a single `write_all` plus `flush`.
fn frame_bytes(frame: &str) -> String {
    let mut out = String::with_capacity(frame.len() + 32);
    out.push_str("\x1b[?2026h\x1b[H");
    for segment in frame.split_inclusive('\n') {
        let line = segment.strip_suffix('\n').unwrap_or(segment);
        out.push_str(line);
        out.push_str("\x1b[K");
        if segment.ends_with('\n') {
            out.push('\n');
        }
    }
    out.push_str("\x1b[J\x1b[?2026l");
    out
}

/// Alternate-screen owner: enters `?1049h` plus cursor-hide on
/// creation (live-TTY loops only), and unconditionally restores
/// cursor-show, wrap-on, and `?1049l` with one `write_all` on drop —
/// including drops unwound from the SIGINT/SIGTERM break path.
struct AltScreenGuard;

impl AltScreenGuard {
    fn enter(stdout: &mut std::io::Stdout) -> std::io::Result<Self> {
        use std::io::Write;
        stdout.write_all(b"\x1b[?1049h\x1b[?25l")?;
        stdout.flush()?;
        Ok(Self)
    }
}

impl Drop for AltScreenGuard {
    fn drop(&mut self) {
        use std::io::Write;
        let mut stdout = std::io::stdout();
        let _ = stdout.write_all(b"\x1b[?25h\x1b[?7h\x1b[?1049l");
        let _ = stdout.flush();
    }
}

/// Terminal raw-mode guard (libc termios): restores on drop.
#[cfg(unix)]
struct RawGuard {
    fd: i32,
    orig: libc::termios,
}

#[cfg(unix)]
impl RawGuard {
    /// Enter raw mode; `None` when stdin is not a TTY (piped use).
    fn enter() -> Option<Self> {
        use std::os::unix::io::AsRawFd;
        let fd = std::io::stdin().as_raw_fd();
        // SAFETY: isatty takes any fd (invalid ones return 0 with errno).
        if unsafe { libc::isatty(fd) } != 1 {
            return None;
        }
        // SAFETY: termios is a plain-old-data struct; all-zero is a valid
        // (if meaningless) value, immediately overwritten by tcgetattr.
        let mut orig: libc::termios = unsafe { std::mem::zeroed() };
        // SAFETY: fd is a live stdin descriptor and orig is a valid,
        // correctly aligned out-pointer for this call's duration.
        if unsafe { libc::tcgetattr(fd, &mut orig) } != 0 {
            return None;
        }
        let mut raw = orig;
        // No line buffering or echo; no signal/flow/extended chars so
        // Ctrl-C arrives as a readable 0x03 byte (polled below) and
        // Ctrl-S can never freeze the monitor. Output processing
        // stays on: ONLCR turns our `\n` into CR+LF for the frame.
        raw.c_lflag &= !(libc::ICANON | libc::ECHO | libc::ISIG | libc::IEXTEN);
        raw.c_iflag &= !libc::IXON;
        raw.c_cc[libc::VMIN] = 0;
        raw.c_cc[libc::VTIME] = 0;
        // SAFETY: same live fd; raw is a valid termios read (tcgetattr
        // output with flag/byte tweaks, still well-formed).
        if unsafe { libc::tcsetattr(fd, libc::TCSANOW, &raw) } != 0 {
            return None;
        }
        // Discard bytes typed before launch so a stale `q` cannot
        // quit the monitor instantly (best-effort).
        // SAFETY: same live stdin fd; TCIFLUSH only discards input.
        unsafe {
            libc::tcflush(fd, libc::TCIFLUSH);
        }
        Some(Self { fd, orig })
    }

    /// Non-blocking key poll; true on `q`/`Q`/Ctrl-C byte.
    fn quit_pressed(&self) -> bool {
        use std::io::Read;
        let mut buf = [0u8; 1];
        match std::io::stdin().read(&mut buf) {
            Ok(1) => matches!(buf[0], b'q' | b'Q' | 0x03),
            _ => false,
        }
    }
}

#[cfg(unix)]
impl Drop for RawGuard {
    fn drop(&mut self) {
        // SAFETY: restores the termios captured at enter() on the same
        // live stdin fd; best-effort (a failing restore must not panic
        // in Drop, so the return value is ignored).
        unsafe {
            libc::tcsetattr(self.fd, libc::TCSANOW, &self.orig);
        }
    }
}

/// Key-poll sink for the redraw loop: raw-mode stdin bytes on unix,
/// console input records on Windows.
trait QuitPoll {
    fn quit_requested(&self) -> bool;
}

#[cfg(unix)]
impl QuitPoll for RawGuard {
    fn quit_requested(&self) -> bool {
        self.quit_pressed()
    }
}

/// Windows key poll: drains pending console input records, true on
/// a `q`/`Q`/Ctrl-C key-down. `None` when stdin is not a console
/// (piped use): signals remain the exit path there.
#[cfg(windows)]
struct KeyPoll {
    stdin: windows_sys::Win32::Foundation::HANDLE,
}

#[cfg(windows)]
impl KeyPoll {
    fn enter() -> Option<Self> {
        use windows_sys::Win32::Foundation::INVALID_HANDLE_VALUE;
        use windows_sys::Win32::System::Console::{GetConsoleMode, GetStdHandle, STD_INPUT_HANDLE};
        // SAFETY: GetStdHandle takes a standard-handle id.
        let stdin = unsafe { GetStdHandle(STD_INPUT_HANDLE) };
        if stdin.is_null() || stdin == INVALID_HANDLE_VALUE {
            return None;
        }
        let mut mode = 0u32;
        // SAFETY: live handle plus a valid out-word; fails when
        // stdin is piped rather than a console.
        if unsafe { GetConsoleMode(stdin, &mut mode) } == 0 {
            return None;
        }
        Some(Self { stdin })
    }

    fn quit_pressed(&self) -> bool {
        use windows_sys::Win32::System::Console::{
            GetNumberOfConsoleInputEvents, ReadConsoleInputW, INPUT_RECORD, KEY_EVENT,
        };
        let mut pending = 0u32;
        // SAFETY: live console handle plus a valid out-word.
        if unsafe { GetNumberOfConsoleInputEvents(self.stdin, &mut pending) } == 0 || pending == 0 {
            return false;
        }
        // Capped drain: key-downs are honored while mouse/focus
        // floods can never stall the poll past this budget. Leftovers
        // stay queued for the next 50 ms wake.
        for _ in 0..pending.min(MAX_DRAIN_PER_POLL) {
            // SAFETY: INPUT_RECORD is a plain record; zeroed first,
            // then filled by the read below.
            let mut rec: INPUT_RECORD = unsafe { std::mem::zeroed() };
            let mut read = 0u32;
            // SAFETY: live console handle with a valid record plus a
            // valid count out-word.
            if unsafe { ReadConsoleInputW(self.stdin, &mut rec, 1, &mut read) } == 0 || read == 0 {
                return false;
            }
            if rec.EventType as u32 != KEY_EVENT {
                continue;
            }
            // SAFETY: the KeyEvent union arm is read only for records
            // whose EventType says key event (checked above).
            let down = unsafe { rec.Event.KeyEvent.bKeyDown } != 0;
            if !down {
                continue;
            }
            let ch = unsafe { rec.Event.KeyEvent.uChar.UnicodeChar };
            if ch == b'q' as u16 || ch == b'Q' as u16 || ch == 0x03 {
                return true;
            }
        }
        false
    }
}

#[cfg(windows)]
impl QuitPoll for KeyPoll {
    fn quit_requested(&self) -> bool {
        self.quit_pressed()
    }
}

/// Cap on console input records drained per 50 ms poll so
/// mouse/focus floods never stall the redraw loop.
#[cfg(windows)]
const MAX_DRAIN_PER_POLL: u32 = 256;

/// Windows console-mode guard: saves the original stdin+stdout
/// `GetConsoleMode` flags, enables virtual-terminal processing on
/// stdout so ANSI redraw works on legacy conhost too (Windows
/// Terminal already enables it), and restores both modes on drop.
#[cfg(windows)]
struct ConsoleModeGuard {
    stdin: windows_sys::Win32::Foundation::HANDLE,
    stdout: windows_sys::Win32::Foundation::HANDLE,
    stdin_mode: u32,
    stdout_mode: u32,
    stdin_live: bool,
}

#[cfg(windows)]
impl ConsoleModeGuard {
    fn enter() -> Option<Self> {
        use windows_sys::Win32::Foundation::INVALID_HANDLE_VALUE;
        use windows_sys::Win32::System::Console::{
            GetConsoleMode, GetStdHandle, SetConsoleMode, ENABLE_VIRTUAL_TERMINAL_PROCESSING,
            STD_INPUT_HANDLE, STD_OUTPUT_HANDLE,
        };
        // SAFETY: GetStdHandle takes a standard-handle id.
        let stdin = unsafe { GetStdHandle(STD_INPUT_HANDLE) };
        // SAFETY: GetStdHandle takes a standard-handle id.
        let stdout = unsafe { GetStdHandle(STD_OUTPUT_HANDLE) };
        if stdout.is_null() || stdout == INVALID_HANDLE_VALUE {
            return None;
        }
        let mut stdout_mode = 0u32;
        // SAFETY: live handle plus a valid out-word; fails when
        // stdout is piped rather than a console.
        if unsafe { GetConsoleMode(stdout, &mut stdout_mode) } == 0 {
            return None;
        }
        let mut stdin_mode = 0u32;
        let stdin_live = !stdin.is_null()
            && stdin != INVALID_HANDLE_VALUE
            // SAFETY: live handle plus a valid out-word.
            && unsafe { GetConsoleMode(stdin, &mut stdin_mode) } != 0;
        // SAFETY: live console handle; OR-ing one documented flag.
        let _ = unsafe { SetConsoleMode(stdout, stdout_mode | ENABLE_VIRTUAL_TERMINAL_PROCESSING) };
        Some(Self {
            stdin,
            stdout,
            stdin_mode,
            stdout_mode,
            stdin_live,
        })
    }
}

#[cfg(windows)]
impl Drop for ConsoleModeGuard {
    fn drop(&mut self) {
        use windows_sys::Win32::Foundation::INVALID_HANDLE_VALUE;
        use windows_sys::Win32::System::Console::SetConsoleMode;
        // SAFETY: handles captured live at enter(); restore is
        // best-effort (must not panic in Drop).
        if !self.stdout.is_null() && self.stdout != INVALID_HANDLE_VALUE {
            let _ = unsafe { SetConsoleMode(self.stdout, self.stdout_mode) };
        }
        if self.stdin_live && !self.stdin.is_null() && self.stdin != INVALID_HANDLE_VALUE {
            let _ = unsafe { SetConsoleMode(self.stdin, self.stdin_mode) };
        }
    }
}

#[cfg(unix)]
fn stdout_is_tty() -> bool {
    use std::os::unix::io::AsRawFd;
    // SAFETY: isatty takes any fd (invalid ones return 0 with errno).
    unsafe { libc::isatty(std::io::stdout().as_raw_fd()) == 1 }
}

#[cfg(unix)]
async fn shutdown_signal() {
    use tokio::signal::unix::{signal, SignalKind};
    // Registration can fail in restricted containers; degrade to
    // "no signal handling" (the monitor keeps redrawing; SIGKILL
    // still works) instead of aborting.
    let sigint = signal(SignalKind::interrupt()).ok();
    let sigterm = signal(SignalKind::terminate()).ok();
    if sigint.is_none() || sigterm.is_none() {
        eprintln!("runner: signal registration failed; signals ignored (SIGKILL still works)");
    }
    tokio::select! {
        _ = runner_core::governor::supervisor::wait_for_signal(sigint) => {},
        _ = runner_core::governor::supervisor::wait_for_signal(sigterm) => {},
    }
}

/// Ctrl-C on Windows (no SIGTERM there); on registration failure
/// degrade to "no signal handling" like the unix path below.
#[cfg(windows)]
async fn shutdown_signal() {
    if tokio::signal::ctrl_c().await.is_err() {
        eprintln!("runner: signal registration failed; signals ignored");
        std::future::pending::<()>().await;
    }
}

/// Run the monitor: redraw every `interval_ms` until `q`/signal.
/// `--once` prints a single frame (scripts/CI).
#[cfg(unix)]
pub async fn run(sock_path: &Path, interval_ms: u64, once: bool) -> anyhow::Result<()> {
    let live_tty = stdout_is_tty();
    let color = color_enabled_from_env(live_tty);
    let data = fetch(sock_path).await;
    if once {
        print!("{}", render(&data, color));
        std::io::stdout().flush()?;
        return Ok(());
    }
    let interval = Duration::from_millis(interval_ms.clamp(100, 60_000));
    // Single raw-mode owner: restores termios on drop (all exit paths).
    // None on non-TTY stdin: signals remain the exit path there.
    let raw = RawGuard::enter();
    // Alternate screen only on live-TTY loops; the guard restores
    // cursor, wrap, and the main screen on drop. Declared after the
    // raw guard so it drops (restores) first.
    let mut stdout = std::io::stdout();
    let _alt = if live_tty {
        Some(AltScreenGuard::enter(&mut stdout)?)
    } else {
        None
    };
    top_loop(sock_path, interval, color, raw.as_ref(), live_tty).await
}

/// Windows monitor: same frames and loop as unix, with console
/// input polling for `q` and Ctrl-C for signals.
#[cfg(windows)]
pub async fn run(sock_path: &Path, interval_ms: u64, once: bool) -> anyhow::Result<()> {
    use std::io::IsTerminal;
    let live_tty = std::io::stdout().is_terminal();
    let color = color_enabled_from_env(live_tty);
    // Console-mode owner: restores stdin+stdout modes on drop.
    let _modes = ConsoleModeGuard::enter();
    if once {
        // Seed the CPU delta so the single frame carries a live
        // reading over a 120ms window (memory needs no delta).
        let _ = win_metrics::sample_cpu_pct();
        tokio::time::sleep(Duration::from_millis(120)).await;
        let data = fetch(sock_path).await;
        print!("{}", render(&data, color));
        std::io::stdout().flush()?;
        return Ok(());
    }
    let interval = Duration::from_millis(interval_ms.clamp(100, 60_000));
    let keys = KeyPoll::enter();
    let mut stdout = std::io::stdout();
    let _alt = if live_tty {
        Some(AltScreenGuard::enter(&mut stdout)?)
    } else {
        None
    };
    top_loop(sock_path, interval, color, keys.as_ref(), live_tty).await
}

/// Input-check quantum: quit/signal latency never exceeds this even
/// when the redraw interval is 60 s.
const INPUT_POLL: Duration = Duration::from_millis(50);
/// Hung-IPC ceiling per frame: the loop keeps the old frame and stays
/// responsive instead of freezing on a dead daemon socket.
const FETCH_TIMEOUT: Duration = Duration::from_secs(5);

async fn top_loop(
    sock_path: &Path,
    interval: Duration,
    color: bool,
    guard: Option<&impl QuitPoll>,
    live_tty: bool,
) -> anyhow::Result<()> {
    // One signal registration for the whole loop (not one per frame).
    let mut shutdown = Box::pin(shutdown_signal());
    let mut next_frame = tokio::time::Instant::now();
    loop {
        tokio::select! {
            _ = tokio::time::sleep(INPUT_POLL) => {},
            _ = &mut shutdown => break,
        }
        if guard.as_ref().is_some_and(|g| g.quit_requested()) {
            break;
        }
        if tokio::time::Instant::now() < next_frame {
            continue;
        }
        next_frame = tokio::time::Instant::now() + interval;
        let data = match tokio::time::timeout(FETCH_TIMEOUT, fetch(sock_path)).await {
            Ok(data) => data,
            // Hung fetch: keep the old frame on screen and stay
            // responsive to input instead of freezing the loop.
            Err(_) => continue,
        };
        let frame = render(&data, color);
        let mut stdout = std::io::stdout();
        if live_tty {
            stdout.write_all(frame_bytes(&frame).as_bytes())?;
        } else {
            stdout.write_all(frame.as_bytes())?;
        }
        stdout.flush()?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample() -> TopData {
        TopData {
            cpu_some: 12.5,
            mem_some: 1.0,
            io_full: 0.5,
            warn: 20.0,
            crit: 40.0,
            weight: Some(100),
            slots: 4,
            jobs: vec![JobRow {
                id: "42".to_string(),
                provider: "github".to_string(),
                name: "ci / test".to_string(),
                started_unix_ms: 1_000_000,
            }],
            queue_depth: 2,
            local_cores: 8,
            peers: 1,
            cloud_nodes: 0,
            drained: 0,
            afk_boosted: false,
            daemon_online: true,
            now_unix_ms: 1_000_000 + 95_000,
        }
    }

    #[test]
    fn frame_contains_all_sections() {
        let frame = render(&sample(), false);
        for needle in [
            "runner top v",
            "CPU",
            "MEM",
            "IO",
            "12.5%",
            "governor weight 100 (normal)",
            "slots 4",
            "1 in-flight, 2 queued",
            "#42 [github] ci / test",
            "1m35s",
            "8 local cores",
            "1 WAN peers",
            "0 cloud nodes",
            "0 drained",
        ] {
            assert!(frame.contains(needle), "missing {needle}:\n{frame}");
        }
        assert!(!frame.contains("\x1b["), "plain mode must not emit ANSI");
    }

    #[test]
    fn offline_banner_and_color_codes() {
        let mut data = sample();
        data.daemon_online = false;
        data.weight = None;
        let frame = render(&data, true);
        assert!(frame.contains("daemon offline"));
        assert!(frame.contains("n/a (offline)"));
        assert!(frame.contains("\x1b[32m"), "expected green codes");
    }

    #[test]
    fn critical_pressure_paints_red() {
        let bar = pressure_bar(90.0, 20.0, 40.0, true);
        assert!(bar.starts_with("\x1b[31m"));
        assert!(bar.contains('#'));
        let plain = pressure_bar(90.0, 20.0, 40.0, false);
        assert!(!plain.contains('\x1b'));
    }

    #[test]
    fn durations_format_across_scales() {
        assert_eq!(format_duration(1000, 46_000), "45s");
        assert_eq!(format_duration(0, 3_600_000), "1h00m");
        assert_eq!(format_duration(5000, 1000), "0s");
    }

    #[test]
    fn job_list_truncates_at_ten_rows() {
        let mut data = sample();
        data.jobs = (0..12)
            .map(|i| JobRow {
                id: i.to_string(),
                provider: "github".to_string(),
                name: format!("job-{i}"),
                started_unix_ms: 0,
            })
            .collect();
        let frame = render(&data, false);
        assert!(frame.contains("…and 2 more"));
        assert!(!frame.contains("job-11"));
    }

    #[test]
    fn sanitize_neutralizes_controls_escapes_and_bidi() {
        // C0 (incl. \r \n \t \0), DEL, and C1 (incl. 0x9B/0x9D).
        assert_eq!(
            sanitize_terminal_text("a\x00b\x1Fc\x7Fd\u{80}e\u{9B}f\u{9D}g\r\nh\ti"),
            "a�b�c�d�e�f�g��h�i"
        );
        // CSI color, OSC 52 clipboard, OSC 0/2 title, OSC 8 hyperlink.
        assert_eq!(sanitize_terminal_text("x\x1b[31mred\x1b[0m✓"), "xred✓");
        assert_eq!(sanitize_terminal_text("a\x1b]52;c;c2VjcmV0\x07b"), "ab");
        assert_eq!(sanitize_terminal_text("a\x1b]0;title\x07b"), "ab");
        assert_eq!(
            sanitize_terminal_text("a\x1b]8;;https://x\x1b\\link\x1b]8;;\x1b\\b"),
            "alinkb"
        );
        // Lone ESC at end of input is dropped, never emitted.
        assert_eq!(sanitize_terminal_text("ab\x1b"), "ab");
        // Bidi overrides/isolates are dropped.
        assert_eq!(
            sanitize_terminal_text("a\u{202A}b\u{202E}c\u{2066}d\u{2069}e"),
            "abcde"
        );
        // Line/paragraph separators would break frame layout.
        assert_eq!(sanitize_terminal_text("a\u{2028}b\u{2029}c"), "a�b�c");
        // Clean text (incl. CJK/emoji) passes through untouched.
        assert_eq!(
            sanitize_terminal_text("ci / test 日本 🚀"),
            "ci / test 日本 🚀"
        );
    }

    #[test]
    fn truncate_respects_cells_boundaries_and_zero_max() {
        assert_eq!(truncate_display_width("anything", 0), "");
        assert_eq!(truncate_display_width("", 0), "");
        assert_eq!(truncate_display_width("abc", 3), "abc");
        assert_eq!(truncate_display_width("abcdef", 5), "abcd…");
        // Multi-byte boundary: never panics, never splits a scalar.
        assert_eq!(truncate_display_width("日本語テスト", 5), "日本…");
        assert_eq!(truncate_display_width("日本語テスト", 7), "日本語…");
        // Double-width emoji cells count 2; combining marks count 0.
        assert_eq!(truncate_display_width("🚀🚀🚀x", 5), "🚀🚀…");
        assert_eq!(
            truncate_display_width("e\u{301}e\u{301}e\u{301}e", 4),
            "e\u{301}e\u{301}e\u{301}e"
        );
        assert_eq!(
            truncate_display_width("e\u{301}e\u{301}e\u{301}e", 3),
            "e\u{301}e\u{301}…"
        );
        // A wide char that cannot fit beside the ellipsis is skipped.
        assert_eq!(truncate_display_width("ab日本", 3), "ab…");
        assert_eq!(truncate_display_width("日本", 1), "…");
        // Sanitization applies before measuring.
        assert_eq!(truncate_display_width("ab\x1b[31mcd", 4), "abcd");
        assert_eq!(truncate_display_width("a\nb", 3), "a�b");
    }

    #[test]
    fn color_gating_honors_no_color_term_and_tty() {
        use std::ffi::OsStr;
        assert!(color_enabled(true, None, Some("xterm-256color")));
        assert!(color_enabled(true, None, None));
        // Empty NO_COLOR still allows color (per no-color.org).
        assert!(color_enabled(true, Some(OsStr::new("")), None));
        assert!(!color_enabled(true, Some(OsStr::new("1")), None));
        assert!(!color_enabled(true, None, Some("dumb")));
        assert!(!color_enabled(false, None, None));
        assert!(!color_enabled(false, Some(OsStr::new("")), Some("xterm")));
    }

    #[test]
    fn frame_bytes_wrap_synchronized_output_with_clears() {
        let wrapped = frame_bytes("a\nbb\n");
        assert!(wrapped.starts_with("\x1b[?2026h\x1b[H"), "{wrapped:?}");
        assert!(wrapped.ends_with("\x1b[J\x1b[?2026l"), "{wrapped:?}");
        assert!(wrapped.contains("a\x1b[K\n"), "{wrapped:?}");
        assert!(wrapped.contains("bb\x1b[K\n"), "{wrapped:?}");
        // No trailing newline: final line still cleared, no extra blank.
        let wrapped = frame_bytes("solo");
        assert_eq!(wrapped, "\x1b[?2026h\x1b[Hsolo\x1b[K\x1b[J\x1b[?2026l");
    }

    #[test]
    fn hostile_job_fields_cannot_break_the_frame() {
        let mut data = sample();
        data.jobs = vec![JobRow {
            id: "1\x1b[2J".to_string(),
            provider: "evil\x1b]0;pwned\x07".to_string(),
            name: "x\u{202E}y\nz".to_string(),
            started_unix_ms: 0,
        }];
        let frame = render(&data, false);
        assert!(!frame.contains('\x1b'), "{frame:?}");
        assert!(!frame.contains('\u{202E}'), "{frame:?}");
        // One job row stays one line: no injected newlines.
        let rows: Vec<&str> = frame.lines().filter(|l| l.contains("#1")).collect();
        assert_eq!(rows.len(), 1, "{frame:?}");
    }

    #[tokio::test]
    async fn fetch_with_fresh_cache_reports_offline_daemon() {
        let dir = runner_core::test_support::TempDir::new("top-fetch").unwrap();
        let sock = dir.path().join("absent.sock");
        let cache = StatusProbeCache::new();
        let data = fetch_with_cache(&sock, &cache).await;
        assert!(!data.daemon_online);
        assert!(data.jobs.is_empty());
        assert!(data.local_cores > 0);
    }

    // Windows `--once` renders a frame (offline daemon, live local
    // gauges) without error; the samplers stay within 0-100.
    #[cfg(windows)]
    #[tokio::test]
    async fn windows_once_renders_with_live_gauges() {
        let dir = runner_core::test_support::TempDir::new("top-once").unwrap();
        let sock = dir.path().join("absent.sock");
        run(&sock, 1000, true).await.expect("once renders");
        assert!((0.0..=100.0).contains(&win_metrics::sample_mem_pct()));
        let _ = win_metrics::sample_cpu_pct();
        tokio::time::sleep(std::time::Duration::from_millis(120)).await;
        let pct = win_metrics::sample_cpu_pct().expect("second sample live");
        assert!((0.0..=100.0).contains(&pct), "cpu {pct}");
    }
}
