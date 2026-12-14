//! `mux/v1` sleep-proof PTY multiplexing: many panes over one
//! binary stream, many clients over one broker, with replay-based
//! rejoin. PTY output journals through each pane's [`VtStream`]
//! (see [`super::vt`]); late or returning clients catch up by Delta
//! or atomic snapshot, and disconnecting a client never touches its
//! panes' PTY masters.
//!
//! Pure-`std` state machine ([`SessionBroker`]) plus a thin
//! `#[cfg(unix)]` PTY driver. The broker takes an explicit
//! millisecond clock so every timeout is a deterministic unit test.
//!
//! Wire protocol: the session opens with one NDJSON hello line,
//! `{"type":"hello","mux_protocol":"mux/v1",...}\n` (dispatched
//! before [`super::ExecRequest`] decoding so legacy callers stay
//! byte-identical), then binary frames both directions:
//! `[len:u32BE | pane:u16BE | seq:u64BE | kind:u8 | payload]`.

use std::collections::{HashMap, VecDeque};
#[cfg(unix)]
use std::os::unix::process::CommandExt;
use std::sync::atomic::{AtomicU64, Ordering};

use serde::{Deserialize, Serialize};

use super::vt::{ReplayPlan, VtQueryReply, VtSnapshot, VtStream};

// ---------------------------------------------------------------------------
// Constants
// ---------------------------------------------------------------------------

/// Multiplex protocol version (hello `mux_protocol` value).
pub const MUX_PROTOCOL: &str = "mux/v1";
/// Maximum total frame bytes (header plus payload).
pub const MUX_FRAME_MAX: usize = 256 * 1024;
/// Frame header bytes (`len:u32BE | pane:u16BE | seq:u64BE | kind:u8`).
pub const MUX_HEADER_LEN: usize = 15;
/// Per-client unacked server-to-client bytes before the slow path.
pub const OUT_CREDIT_BYTES: usize = 64 * 1024;
/// Per-pane unprocessed client-to-server bytes before input drops.
pub const IN_CREDIT_BYTES: usize = 4 * 1024;
/// Per-client queued frames before slow-subscriber resync.
pub const SLOW_SUBSCRIBER_FRAMES: usize = 256;
/// Panes per broker (oldest exited evicts past this).
pub const MAX_PANES: usize = 64;
/// Writer-lease heartbeat cadence (any input or Ping refreshes).
pub const LEASE_BEAT_MS: u64 = 5_000;
/// Writer-lease expiry without a beat.
pub const LEASE_EXPIRY_MS: u64 = 15_000;
/// Terminal-resize debounce window.
pub const RESIZE_DEBOUNCE_MS: u64 = 50;
/// Sustained output before `Working`.
pub const ACTIVITY_WORKING_MS: u64 = 500;
/// Quiet output before `Blocked`.
pub const ACTIVITY_BLOCKED_MS: u64 = 3_000;
/// Quiet output before `Idle`.
pub const ACTIVITY_IDLE_MS: u64 = 10_000;
/// Activity liveness heartbeat.
pub const ACTIVITY_HEARTBEAT_MS: u64 = 30_000;
/// Largest hello line accepted (DoS bound on pre-decode buffering).
pub const MUX_HELLO_MAX: usize = 64 * 1024;
/// Largest `client_id` accepted.
pub const CLIENT_ID_MAX: usize = 128;

// ---------------------------------------------------------------------------
// Frame codec
// ---------------------------------------------------------------------------

/// Frame payload kind (wire `u8`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum FrameKind {
    /// PTY bytes (either direction).
    Data = 0,
    /// Terminal resize (`cols:u16BE | rows:u16BE` payload).
    Resize = 1,
    /// JSON [`ControlMsg`] payload.
    Control = 2,
    /// Acknowledge (`seq:u64BE` payload: highest contiguous received).
    Ack = 3,
}

impl FrameKind {
    fn decode(kind: u8) -> Option<FrameKind> {
        match kind {
            0 => Some(FrameKind::Data),
            1 => Some(FrameKind::Resize),
            2 => Some(FrameKind::Control),
            3 => Some(FrameKind::Ack),
            _ => None,
        }
    }
}

/// One multiplexed frame. `seq` is the pane's ring sequence for
/// `Data` (replay position), a per-pane monotonic for `Control`,
/// and 0 for `Resize`/`Ack` (whose payloads carry their meaning).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MuxFrame {
    pub pane: u16,
    pub seq: u64,
    pub kind: FrameKind,
    pub payload: Vec<u8>,
}

impl MuxFrame {
    /// Encode one frame (`len` covers the header too).
    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(MUX_HEADER_LEN + self.payload.len());
        let len = (MUX_HEADER_LEN + self.payload.len()) as u32;
        out.extend_from_slice(&len.to_be_bytes());
        out.extend_from_slice(&self.pane.to_be_bytes());
        out.extend_from_slice(&self.seq.to_be_bytes());
        out.push(self.kind as u8);
        out.extend_from_slice(&self.payload);
        out
    }

    /// Decode one frame from the head of `bytes`, returning the
    /// frame plus consumed length. Fails closed on short buffers,
    /// bad lengths, and unknown kinds.
    pub fn decode(bytes: &[u8]) -> Result<(MuxFrame, usize), String> {
        if bytes.len() < MUX_HEADER_LEN {
            return Err(format!(
                "mux frame needs {MUX_HEADER_LEN} header bytes, got {}",
                bytes.len()
            ));
        }
        let len = u32::from_be_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]) as usize;
        if len < MUX_HEADER_LEN {
            return Err(format!("mux frame length {len} undercuts its header"));
        }
        if len > MUX_FRAME_MAX {
            return Err(format!(
                "mux frame length {len} exceeds {MUX_FRAME_MAX} bytes"
            ));
        }
        if bytes.len() < len {
            return Err(format!("mux frame needs {len} bytes, got {}", bytes.len()));
        }
        let pane = u16::from_be_bytes([bytes[4], bytes[5]]);
        let seq = u64::from_be_bytes([
            bytes[6], bytes[7], bytes[8], bytes[9], bytes[10], bytes[11], bytes[12], bytes[13],
        ]);
        let kind =
            FrameKind::decode(bytes[14]).ok_or_else(|| format!("mux frame kind {}", bytes[14]))?;
        Ok((
            MuxFrame {
                pane,
                seq,
                kind,
                payload: bytes[MUX_HEADER_LEN..len].to_vec(),
            },
            len,
        ))
    }
}

/// Incremental frame decoder: push arbitrary byte runs (even
/// 1-byte splits), pop complete frames. Malformed lengths or kinds
/// fail the decoder closed (the connection must drop).
#[derive(Debug, Default)]
pub struct FrameDecoder {
    buf: Vec<u8>,
}

impl FrameDecoder {
    /// Empty decoder.
    pub fn new() -> Self {
        FrameDecoder::default()
    }

    /// Buffered (undecoded) bytes.
    pub fn buffered(&self) -> usize {
        self.buf.len()
    }

    /// Push received bytes, returning every newly complete frame.
    pub fn push(&mut self, bytes: &[u8]) -> Result<Vec<MuxFrame>, String> {
        // Bound the buffer before growing: a peer dribbling bytes
        // forever without a valid length prefix must not OOM us.
        if self.buf.len() + bytes.len() > MUX_FRAME_MAX + MUX_HEADER_LEN {
            return Err("mux decoder buffer exceeds one maximum frame".to_string());
        }
        self.buf.extend_from_slice(bytes);
        let mut frames = Vec::new();
        loop {
            if self.buf.len() < MUX_HEADER_LEN {
                return Ok(frames);
            }
            let len =
                u32::from_be_bytes([self.buf[0], self.buf[1], self.buf[2], self.buf[3]]) as usize;
            if !(MUX_HEADER_LEN..=MUX_FRAME_MAX).contains(&len) {
                return Err(format!("mux frame length {len} out of bounds"));
            }
            if self.buf.len() < len {
                return Ok(frames);
            }
            let (frame, _) = MuxFrame::decode(&self.buf)?;
            self.buf.drain(..len);
            frames.push(frame);
        }
    }
}

/// Encode a resize payload (`cols:u16BE | rows:u16BE`).
pub fn encode_resize(cols: u16, rows: u16) -> Vec<u8> {
    let mut out = Vec::with_capacity(4);
    out.extend_from_slice(&cols.to_be_bytes());
    out.extend_from_slice(&rows.to_be_bytes());
    out
}

/// Decode a resize payload (exactly 4 bytes).
pub fn decode_resize(payload: &[u8]) -> Result<(u16, u16), String> {
    if payload.len() != 4 {
        return Err(format!(
            "mux resize needs 4 payload bytes, got {}",
            payload.len()
        ));
    }
    Ok((
        u16::from_be_bytes([payload[0], payload[1]]),
        u16::from_be_bytes([payload[2], payload[3]]),
    ))
}

/// Encode an ack payload (`seq:u64BE`).
pub fn encode_ack(seq: u64) -> Vec<u8> {
    seq.to_be_bytes().to_vec()
}

/// Decode an ack payload (exactly 8 bytes).
pub fn decode_ack(payload: &[u8]) -> Result<u64, String> {
    if payload.len() != 8 {
        return Err(format!(
            "mux ack needs 8 payload bytes, got {}",
            payload.len()
        ));
    }
    Ok(u64::from_be_bytes([
        payload[0], payload[1], payload[2], payload[3], payload[4], payload[5], payload[6],
        payload[7],
    ]))
}

// ---------------------------------------------------------------------------
// Control messages
// ---------------------------------------------------------------------------

/// Pane activity state (agent-supervision view of a terminal).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ActivityState {
    /// No output yet, or quiet past the idle horizon.
    Idle,
    /// Sustained output (or CPU) within the working window.
    Working,
    /// Ran quiet mid-work (possibly awaiting input).
    Blocked,
    /// Verified exit (status 0) with output EOF.
    Done,
    /// Verified exit (nonzero) with output EOF.
    Errored,
}

/// Control-plane message (JSON in [`FrameKind::Control`] payloads,
/// and the NDJSON hello opening the session). Unknown fields are
/// ignored (forward-tolerant); unknown variants fail closed.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum ControlMsg {
    /// Open (or rejoin) a client slot. The session's first line.
    Hello {
        /// Must be [`MUX_PROTOCOL`].
        mux_protocol: String,
        /// Client identity (reconnects reuse it to resume).
        client_id: String,
        /// Observers receive output but never write, resize, kill,
        /// create, or take over.
        read_only: bool,
        /// Client screen width (replay sizing).
        cols: u16,
        /// Client screen height (replay sizing).
        rows: u16,
        /// Pane to attach (lobby when absent).
        pane: Option<u16>,
        /// Client's replay cursor (generation: next expected).
        #[serde(default)]
        last_gen: u64,
        /// Client's replay cursor (sequence: next expected).
        #[serde(default)]
        last_seq: u64,
    },
    /// Answer to [`ControlMsg::Hello`].
    Welcome {
        /// Broker slot token (hex, 128-bit identity).
        slot_token: String,
        /// Pane-membership epoch.
        membership_gen: u64,
        /// Existing pane ids.
        panes: Vec<u16>,
        /// Activity heartbeat cadence hint (ms).
        heartbeat_ms: u64,
    },
    /// Spawn a pane (writer-only; auto-attaches and claims).
    CreatePane {
        /// PTY width.
        cols: u16,
        /// PTY height.
        rows: u16,
        /// Command and arguments (non-empty).
        argv: Vec<String>,
        /// Working directory.
        cwd: String,
        /// Extra environment.
        env: Vec<(String, String)>,
    },
    /// Tree-kill a live pane, or reap an exited one.
    KillPane {
        /// Pane id.
        pane: u16,
    },
    /// Leave (the server drops the client; panes survive).
    Detach {},
    /// Voluntarily release a held writer lease.
    Handoff {
        /// Pane id.
        pane: u16,
    },
    /// Claim a writer lease (`epoch + 1`, revoking any holder).
    Takeover {
        /// Pane id.
        pane: u16,
    },
    /// Liveness probe (doubles as a lease beat).
    Ping {
        /// Opaque nonce echoed in the pong.
        nonce: u64,
    },
    /// Answer to [`ControlMsg::Ping`].
    Pong {
        /// Echoed nonce.
        nonce: u64,
    },
    /// Pane state change or heartbeat.
    ActivityUpdate {
        /// Pane id.
        pane: u16,
        /// Pane-membership epoch.
        membership_gen: u64,
        /// Current activity state.
        state: ActivityState,
        /// Human detail (markers, transitions).
        detail: String,
    },
    /// Atomic catch-up (slow subscriber, rejoin, resize, takeover).
    Resync {
        /// Pane id.
        pane: u16,
        /// Full screen state to render.
        snapshot: VtSnapshot,
    },
    /// Request failure (bad pane, rejected write, ...).
    ErrMsg {
        /// Machine code (`no-such-pane`, `read-only`, ...).
        code: String,
        /// Human message.
        message: String,
    },
}

impl ControlMsg {
    /// Wrap this message in a control frame for `pane`.
    pub fn frame(&self, pane: u16, seq: u64) -> Result<MuxFrame, String> {
        let payload = serde_json::to_vec(self).map_err(|e| format!("encode control: {e}"))?;
        if payload.len() + MUX_HEADER_LEN > MUX_FRAME_MAX {
            return Err(format!(
                "control payload carries {} bytes (max {})",
                payload.len(),
                MUX_FRAME_MAX - MUX_HEADER_LEN
            ));
        }
        Ok(MuxFrame {
            pane,
            seq,
            kind: FrameKind::Control,
            payload,
        })
    }

    /// Decode a control payload (any control frame body).
    pub fn decode(payload: &[u8]) -> Result<ControlMsg, String> {
        serde_json::from_slice(payload).map_err(|e| format!("decode control: {e}"))
    }
}

/// Validated hello parameters (the session opener).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MuxHello {
    /// Client identity.
    pub client_id: String,
    /// Observer flag.
    pub read_only: bool,
    /// Client screen width.
    pub cols: u16,
    /// Client screen height.
    pub rows: u16,
    /// Pane to attach (lobby when absent).
    pub pane: Option<u16>,
    /// Client's replay cursor (next expected generation).
    pub last_gen: u64,
    /// Client's replay cursor (next expected sequence).
    pub last_seq: u64,
}

/// Whether a session line opens a mux client (checked BEFORE
/// [`super::ExecRequest`] decoding): valid JSON carrying
/// `"mux_protocol":"mux/v1"`. Legacy request lines never match, so
/// they flow to the historical decoder byte-identically.
pub fn is_mux_hello(line: &str) -> bool {
    if line.len() > MUX_HELLO_MAX || !line.contains("mux_protocol") {
        return false;
    }
    match serde_json::from_str::<serde_json::Value>(line) {
        Ok(serde_json::Value::Object(map)) => {
            matches!(map.get("mux_protocol"), Some(serde_json::Value::String(protocol)) if protocol == MUX_PROTOCOL)
        }
        _ => false,
    }
}

/// Decode and validate a mux hello line (see [`is_mux_hello`]).
pub fn decode_mux_hello(line: &str) -> Result<MuxHello, String> {
    if line.len() > MUX_HELLO_MAX {
        return Err(format!(
            "mux hello carries {} bytes (max {MUX_HELLO_MAX})",
            line.len()
        ));
    }
    let msg: ControlMsg =
        serde_json::from_str(line).map_err(|e| format!("decode mux hello: {e}"))?;
    let ControlMsg::Hello {
        mux_protocol,
        client_id,
        read_only,
        cols,
        rows,
        pane,
        last_gen,
        last_seq,
    } = msg
    else {
        return Err("mux session must open with a hello".to_string());
    };
    if mux_protocol != MUX_PROTOCOL {
        return Err(format!("unsupported mux protocol {mux_protocol:?}"));
    }
    if client_id.is_empty() || client_id.len() > CLIENT_ID_MAX {
        return Err(format!("mux client_id must be 1..={CLIENT_ID_MAX} bytes"));
    }
    super::validate_pty_spec(&super::PtySpec { cols, rows })
        .map_err(|e| format!("mux hello: {e}"))?;
    Ok(MuxHello {
        client_id,
        read_only,
        cols,
        rows,
        pane,
        last_gen,
        last_seq,
    })
}

// ---------------------------------------------------------------------------
// Activity tracking
// ---------------------------------------------------------------------------

/// PTY output markers an agent supervisor acts on.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PtyMarker {
    /// A password prompt (input is likely a secret).
    PasswordPrompt,
    /// A yes/no confirmation prompt.
    ConfirmPrompt,
}

impl PtyMarker {
    /// Human detail for [`ControlMsg::ActivityUpdate`].
    pub fn detail(&self) -> &'static str {
        match self {
            PtyMarker::PasswordPrompt => "password prompt",
            PtyMarker::ConfirmPrompt => "confirmation prompt",
        }
    }
}

/// Scan output bytes for [`PtyMarker`]s (ASCII case-insensitive;
/// each marker reported at most once per call, in scan order).
pub fn detect_pty_markers(data: &[u8]) -> Vec<PtyMarker> {
    // Lowercase a bounded tail (prompts sit at the output edge).
    let tail = if data.len() > 512 {
        &data[data.len() - 512..]
    } else {
        data
    };
    let lower: Vec<u8> = tail.iter().map(|byte| byte.to_ascii_lowercase()).collect();
    let mut markers = Vec::new();
    if lower
        .windows(b"password:".len())
        .any(|window| window == b"password:")
    {
        markers.push(PtyMarker::PasswordPrompt);
    }
    if [b"[y/n]".as_slice(), b"(y/n)".as_slice(), b"y/n?".as_slice()]
        .iter()
        .any(|needle| lower.windows(needle.len()).any(|window| window == *needle))
    {
        markers.push(PtyMarker::ConfirmPrompt);
    }
    markers
}

/// One process sample (CPU ticks, wait channel, foreground group).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProcSample {
    /// The pid exists and is still the same process (starttime
    /// reuse guard passed).
    pub alive: bool,
    /// User ticks (`/proc` stat field 14).
    pub utime_ticks: u64,
    /// System ticks (`/proc` stat field 15).
    pub stime_ticks: u64,
    /// Start time ticks (`/proc` stat field 22; reuse guard).
    pub starttime_ticks: u64,
    /// Wait channel (`/proc/<pid>/wchan`, empty when unreadable).
    pub wchan: String,
    /// Foreground process group of the pane's PTY, if known.
    pub fg_pgid: Option<i32>,
}

/// Process sampler (platform observers implement this; tests use
/// scripted fakes).
pub trait ProcSampler {
    /// Sample `pid` at `now_ms`.
    fn sample(&mut self, pid: u32, now_ms: u64) -> ProcSample;
}

/// Linux `/proc` sampler: stat ticks plus the `starttime` reuse
/// guard, `wchan`, and the PTY foreground group. The master fd is
/// borrowed (it must outlive the sampler — both die with the pane).
#[cfg(target_os = "linux")]
#[derive(Debug)]
pub struct LinuxProcSampler {
    starttime: Option<u64>,
    master_fd: std::os::fd::RawFd,
}

#[cfg(target_os = "linux")]
impl LinuxProcSampler {
    /// Sampler for `pid` on PTY `master_fd` (`-1` skips `tcgetpgrp`).
    pub fn new(master_fd: std::os::fd::RawFd) -> Self {
        LinuxProcSampler {
            starttime: None,
            master_fd,
        }
    }

    fn fg_pgid(&self) -> Option<i32> {
        if self.master_fd < 0 {
            return None;
        }
        // SAFETY: tcgetpgrp on a borrowed live fd; errors map to None.
        let pgid = unsafe { libc::tcgetpgrp(self.master_fd) };
        if pgid < 0 {
            None
        } else {
            Some(pgid)
        }
    }
}

#[cfg(target_os = "linux")]
impl ProcSampler for LinuxProcSampler {
    fn sample(&mut self, pid: u32, _now_ms: u64) -> ProcSample {
        let dead = ProcSample {
            alive: false,
            utime_ticks: 0,
            stime_ticks: 0,
            starttime_ticks: self.starttime.unwrap_or(0),
            wchan: String::new(),
            fg_pgid: self.fg_pgid(),
        };
        let stat = match std::fs::read_to_string(format!("/proc/{pid}/stat")) {
            Ok(stat) => stat,
            Err(_) => return dead,
        };
        // Fields split after the last `)` (comm may hold spaces).
        let after_comm = match stat.rfind(')') {
            Some(index) => stat[index + 1..].split_whitespace().collect::<Vec<_>>(),
            None => return dead,
        };
        // Post-comm fields: state=0, ppid=1, pgrp=2, ... utime=11,
        // stime=12, ..., starttime=19 (0-based from state).
        if after_comm.len() < 20 {
            return dead;
        }
        let parse = |index: usize| {
            after_comm
                .get(index)
                .and_then(|field| field.parse::<u64>().ok())
        };
        let (Some(utime), Some(stime), Some(starttime)) = (parse(11), parse(12), parse(19)) else {
            return dead;
        };
        match self.starttime {
            Some(known) if known != starttime => return dead,
            Some(_) => {}
            None => self.starttime = Some(starttime),
        }
        let wchan = std::fs::read_to_string(format!("/proc/{pid}/wchan"))
            .map(|wchan| wchan.trim().to_string())
            .unwrap_or_default();
        ProcSample {
            alive: true,
            utime_ticks: utime,
            stime_ticks: stime,
            starttime_ticks: starttime,
            wchan,
            fg_pgid: self.fg_pgid(),
        }
    }
}

/// Pure pane-activity state machine over an explicit millisecond
/// clock: sustained output latches `Working`, quiet mid-work decays
/// to `Blocked` then `Idle`, and `Done`/`Errored` latch only on a
/// verified exit with output EOF. Heartbeats fire every 30 s for
/// liveness updates.
#[derive(Debug, Clone)]
pub struct ActivityTracker {
    state: ActivityState,
    start_ms: u64,
    last_output_ms: Option<u64>,
    burst_start_ms: Option<u64>,
    last_ticks: u64,
    last_heartbeat_ms: u64,
    exited: bool,
}

impl ActivityTracker {
    /// Fresh tracker at `now_ms` (state `Idle`).
    pub fn new(now_ms: u64) -> Self {
        ActivityTracker {
            state: ActivityState::Idle,
            start_ms: now_ms,
            last_output_ms: None,
            burst_start_ms: None,
            last_ticks: 0,
            last_heartbeat_ms: now_ms,
            exited: false,
        }
    }

    /// Current state.
    pub fn state(&self) -> ActivityState {
        self.state
    }

    /// Whether a terminal state latched.
    pub fn is_terminal(&self) -> bool {
        matches!(self.state, ActivityState::Done | ActivityState::Errored)
    }

    /// Observe pane output at `now_ms` (bytes already journaled).
    pub fn observe_output(&mut self, now_ms: u64) {
        if self.is_terminal() {
            return;
        }
        // Bursts reset across long quiet (stale bursts never latch).
        let quiet = now_ms.saturating_sub(self.last_output_ms.unwrap_or(self.start_ms));
        if self.last_output_ms.is_none() || quiet >= ACTIVITY_IDLE_MS {
            self.burst_start_ms = Some(now_ms);
        }
        self.last_output_ms = Some(now_ms);
        match self.state {
            ActivityState::Blocked => self.state = ActivityState::Working,
            ActivityState::Idle => {
                let sustained = now_ms.saturating_sub(self.burst_start_ms.unwrap_or(now_ms));
                if sustained >= ACTIVITY_WORKING_MS {
                    self.state = ActivityState::Working;
                }
            }
            _ => {}
        }
    }

    /// Observe a process sample: advancing CPU ticks count as
    /// progress (a computing pane is working, not blocked). Dead
    /// samples are ignored — exits latch via [`ActivityTracker::observe_exit`].
    pub fn observe_sample(&mut self, now_ms: u64, sample: &ProcSample) {
        if !sample.alive {
            return;
        }
        let ticks = sample.utime_ticks.saturating_add(sample.stime_ticks);
        if ticks > self.last_ticks {
            self.last_ticks = ticks;
            self.observe_output(now_ms);
        }
    }

    /// Observe a verified child exit: latches `Done` (status 0) or
    /// `Errored` only when `output_eof` confirms the reader drained
    /// the PTY (`EIO`/`POLLHUP`/EOF). Unverified exits never latch.
    pub fn observe_exit(&mut self, code: i32, output_eof: bool) {
        if self.exited || !output_eof {
            return;
        }
        self.exited = true;
        self.state = if code == 0 {
            ActivityState::Done
        } else {
            ActivityState::Errored
        };
    }

    /// Advance the clock: decay `Working`/`Blocked` on quiet, and
    /// report heartbeats. Returns `(state_changed, heartbeat_due)`.
    pub fn poll(&mut self, now_ms: u64) -> (bool, bool) {
        let heartbeat_due = now_ms.saturating_sub(self.last_heartbeat_ms) >= ACTIVITY_HEARTBEAT_MS;
        if heartbeat_due {
            self.last_heartbeat_ms = now_ms;
        }
        if self.is_terminal() {
            return (false, heartbeat_due);
        }
        let quiet = now_ms.saturating_sub(self.last_output_ms.unwrap_or(self.start_ms));
        let changed = match self.state {
            ActivityState::Working if quiet >= ACTIVITY_BLOCKED_MS => {
                self.state = ActivityState::Blocked;
                true
            }
            ActivityState::Blocked if quiet >= ACTIVITY_IDLE_MS => {
                self.state = ActivityState::Idle;
                self.burst_start_ms = None;
                true
            }
            ActivityState::Idle if self.burst_start_ms.is_some() && quiet >= ACTIVITY_IDLE_MS => {
                self.burst_start_ms = None;
                false
            }
            _ => false,
        };
        (changed, heartbeat_due)
    }
}

/// Pure resize debouncer: the first resize applies immediately, then
/// at most one per [`RESIZE_DEBOUNCE_MS`] window (trailing edge via
/// [`ResizeDebouncer::poll`]).
#[derive(Debug, Clone, Default)]
pub struct ResizeDebouncer {
    last_fire_ms: Option<u64>,
    pending: Option<(u16, u16)>,
}

impl ResizeDebouncer {
    /// Empty debouncer.
    pub fn new() -> Self {
        ResizeDebouncer::default()
    }

    /// Offer a resize at `now_ms`: returns the size to apply now, or
    /// `None` when debounced (the latest size applies on [`ResizeDebouncer::poll`]).
    pub fn offer(&mut self, now_ms: u64, cols: u16, rows: u16) -> Option<(u16, u16)> {
        let due = match self.last_fire_ms {
            None => true,
            Some(last) => now_ms.saturating_sub(last) >= RESIZE_DEBOUNCE_MS,
        };
        if due {
            self.last_fire_ms = Some(now_ms);
            self.pending = None;
            Some((cols, rows))
        } else {
            self.pending = Some((cols, rows));
            None
        }
    }

    /// Fire a debounced resize whose window elapsed.
    pub fn poll(&mut self, now_ms: u64) -> Option<(u16, u16)> {
        let pending = self.pending?;
        let due = match self.last_fire_ms {
            None => true,
            Some(last) => now_ms.saturating_sub(last) >= RESIZE_DEBOUNCE_MS,
        };
        if due {
            self.last_fire_ms = Some(now_ms);
            self.pending = None;
            Some(pending)
        } else {
            None
        }
    }
}

// ---------------------------------------------------------------------------
// Session broker
// ---------------------------------------------------------------------------

/// Machine error codes for [`ControlMsg::ErrMsg`].
pub mod codes {
    /// No such pane id.
    pub const NO_SUCH_PANE: &str = "no-such-pane";
    /// Observer attempted a write-class operation.
    pub const READ_ONLY: &str = "read-only";
    /// Write-class operation by a client that does not hold the lease.
    pub const NOT_WRITER: &str = "not-writer";
    /// Pane table full (no exited pane to evict).
    pub const PANE_FULL: &str = "pane-full";
    /// Input staging full (bytes dropped).
    pub const INPUT_FULL: &str = "input-full";
    /// Snapshot exceeds one frame (dense maximum geometry).
    pub const SNAPSHOT_TOO_LARGE: &str = "snapshot-too-large";
    /// Malformed request parameters.
    pub const BAD_REQUEST: &str = "bad-request";
}

/// A rejected broker operation (the driver reports it as `ErrMsg`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MuxError {
    /// Machine code (see [`codes`]).
    pub code: &'static str,
    /// Human message.
    pub message: String,
}

impl MuxError {
    fn new(code: &'static str, message: impl Into<String>) -> Self {
        MuxError {
            code,
            message: message.into(),
        }
    }
}

/// Impure work the driver performs after a broker call (the broker
/// itself never touches fds, processes, or the clock).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BrokerAction {
    /// Spawn a PTY for a logically-created pane.
    SpawnPane {
        /// Pane id.
        pane: u16,
        /// PTY width.
        cols: u16,
        /// PTY height.
        rows: u16,
        /// Command and arguments.
        argv: Vec<String>,
        /// Working directory.
        cwd: String,
        /// Extra environment.
        env: Vec<(String, String)>,
    },
    /// Apply a debounced terminal size (`TIOCSWINSZ` + `SIGWINCH`).
    ApplyWinsize {
        /// Pane id.
        pane: u16,
        /// PTY width.
        cols: u16,
        /// PTY height.
        rows: u16,
    },
    /// Tree-kill a pane's process group (KillPane on a live pane).
    KillTree {
        /// Pane id.
        pane: u16,
        /// Child pid.
        pid: u32,
        /// Process group id.
        pgid: i32,
    },
    /// Drop process handles for a removed pane.
    ReapPane {
        /// Pane id.
        pane: u16,
    },
}

/// One writer-lease holder.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LeaseHolder {
    /// Holding client.
    pub client_id: String,
    /// Lease epoch (`Takeover` always bumps it).
    pub epoch: u64,
    /// Last beat (ms on the broker clock).
    pub last_beat_ms: u64,
}

/// Writer lease for one pane: at most one writer, heartbeated every
/// 5 s, expired after 15 s of silence.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WriterLease {
    holder: Option<LeaseHolder>,
    epoch: u64,
}

impl WriterLease {
    /// Current holder, if any (callers sweep expiry first).
    pub fn holder(&self) -> Option<&LeaseHolder> {
        self.holder.as_ref()
    }

    /// Current epoch (survives release; `Takeover` bumps it).
    pub fn epoch(&self) -> u64 {
        self.epoch
    }
}

/// One broker client (one connection's viewer).
#[derive(Debug)]
pub struct MuxClient {
    /// Client identity.
    pub id: String,
    /// 128-bit slot identity.
    pub slot: u128,
    /// Observer flag.
    pub read_only: bool,
    /// Client screen width (replay sizing).
    pub cols: u16,
    /// Client screen height (replay sizing).
    pub rows: u16,
    /// Attached pane, if any.
    pub attached: Option<u16>,
    /// Replay cursor (next expected generation) for the pane.
    cursor_gen: u64,
    /// Replay cursor (next expected sequence) for the pane.
    cursor_seq: u64,
    /// Queued outbound frames.
    outbox: VecDeque<MuxFrame>,
    /// Queued payload bytes (out-credit accounting).
    queued_bytes: usize,
    /// `(seq, cumulative sent bytes)` log for ack accounting.
    sent_log: VecDeque<(u64, usize)>,
    /// Total payload bytes sent.
    sent_total: usize,
    /// Payload bytes acked by the client.
    acked_total: usize,
}

impl MuxClient {
    /// Unacked outbound bytes.
    pub fn inflight(&self) -> usize {
        self.sent_total.saturating_sub(self.acked_total)
    }

    /// Queued outbound frames.
    pub fn outbox_len(&self) -> usize {
        self.outbox.len()
    }

    /// Replay cursor (next expected) for the attached pane.
    pub fn cursor(&self) -> (u64, u64) {
        (self.cursor_gen, self.cursor_seq)
    }
}

/// One pane: a PTY journal plus its lease, activity, and staging.
/// Process handles live in the driver registry — the broker only
/// remembers pids, so client disconnects structurally cannot close
/// a master or signal a group.
#[derive(Debug)]
pub struct Pane {
    /// Pane id.
    pub id: u16,
    /// Replay ring plus headless emulator.
    pub stream: VtStream,
    /// Writer lease.
    pub lease: WriterLease,
    /// Activity state machine.
    pub tracker: ActivityTracker,
    /// Latest output markers (for activity detail).
    pub markers: Vec<PtyMarker>,
    /// Staged stdin (driver drains to the master).
    pub input_staging: VecDeque<u8>,
    /// Staged bytes dropped past [`IN_CREDIT_BYTES`].
    pub input_dropped: u64,
    /// Per-pane control frame sequence.
    ctl_seq: u64,
    /// Child pid, once spawned.
    pub child_pid: Option<u32>,
    /// Process group id, once spawned.
    pub pgid: Option<i32>,
    /// Current PTY size.
    pub cols: u16,
    /// Current PTY size.
    pub rows: u16,
    /// Resize debouncer.
    resizer: ResizeDebouncer,
    /// Exit code, once a verified exit latches.
    pub exited: Option<i32>,
    /// PTY output EOF observed (`EIO`/`POLLHUP`/read-zero).
    pub output_eof: bool,
}

/// Pane-creation parameters (logical; the driver spawns).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PaneSpec {
    /// PTY width.
    pub cols: u16,
    /// PTY height.
    pub rows: u16,
    /// Command and arguments (non-empty).
    pub argv: Vec<String>,
    /// Working directory.
    pub cwd: String,
    /// Extra environment.
    pub env: Vec<(String, String)>,
}

/// Token minting counter (mixed with time and pid below).
static TOKEN_COUNTER: AtomicU64 = AtomicU64::new(0);

/// Mix one 64-bit value (splitmix64 finalizer; identity, not
/// secrecy — the guest trusts its host).
fn mix_token(value: u64) -> u64 {
    let mut x = value.wrapping_add(0x9E37_79B9_7F4A_7C15);
    x = (x ^ (x >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
    x = (x ^ (x >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
    x ^ (x >> 31)
}

/// Mint a 128-bit slot identity from time, pid, and a counter.
fn mint_slot() -> u128 {
    let counter = TOKEN_COUNTER.fetch_add(1, Ordering::Relaxed);
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|elapsed| elapsed.as_nanos() as u64)
        .unwrap_or(counter);
    let pid = std::process::id() as u64;
    ((mix_token(nanos ^ counter) as u128) << 64) | (mix_token(pid.wrapping_add(counter)) as u128)
}

/// Format a slot identity as 32 hex digits.
fn hex_slot(slot: u128) -> String {
    format!("{slot:032x}")
}

/// The multiplex session: panes, clients, leases, and credits.
/// All methods take the clock explicitly and queue outbound frames
/// into per-client outboxes; the driver drains them.
#[derive(Debug)]
pub struct SessionBroker {
    panes: HashMap<u16, Pane>,
    clients: HashMap<String, MuxClient>,
    next_pane: u16,
    membership_gen: u64,
    slot_token: u128,
    /// Control sequence for connection-level (pane 0) frames.
    ctl_seq: u64,
}

impl SessionBroker {
    /// Empty broker (membership generation 0). Pane id 0 is
    /// reserved for connection-level frames; panes allocate from 1.
    pub fn new() -> Self {
        SessionBroker {
            panes: HashMap::new(),
            clients: HashMap::new(),
            next_pane: 1,
            membership_gen: 0,
            slot_token: mint_slot(),
            ctl_seq: 0,
        }
    }

    /// Broker slot identity.
    pub fn slot_token(&self) -> u128 {
        self.slot_token
    }

    /// Pane-membership epoch (bumped on create/remove).
    pub fn membership_gen(&self) -> u64 {
        self.membership_gen
    }

    /// Borrow a pane.
    pub fn pane(&self, id: u16) -> Option<&Pane> {
        self.panes.get(&id)
    }

    /// Borrow a client.
    pub fn client(&self, id: &str) -> Option<&MuxClient> {
        self.clients.get(id)
    }

    /// Pane count.
    pub fn pane_count(&self) -> usize {
        self.panes.len()
    }

    /// Client count.
    pub fn client_count(&self) -> usize {
        self.clients.len()
    }

    /// Drain a client's queued outbox (driver sends these).
    pub fn drain_outbox(&mut self, client_id: &str) -> Vec<MuxFrame> {
        let Some(client) = self.clients.get_mut(client_id) else {
            return Vec::new();
        };
        client.queued_bytes = 0;
        client.outbox.drain(..).collect()
    }

    /// Take a pane's staged stdin (driver writes it to the master).
    pub fn drain_input(&mut self, pane: u16) -> Vec<u8> {
        let Some(pane) = self.panes.get_mut(&pane) else {
            return Vec::new();
        };
        pane.input_staging.drain(..).collect()
    }

    /// Pane ids (driver tick iteration).
    pub fn pane_ids(&self) -> Vec<u16> {
        self.panes.keys().copied().collect()
    }

    /// Drain a pane's queued synthetic query replies, encoded.
    pub fn drain_replies(&mut self, pane: u16) -> Vec<u8> {
        let Some(pane) = self.panes.get_mut(&pane) else {
            return Vec::new();
        };
        pane.stream
            .take_replies()
            .iter()
            .flat_map(VtQueryReply::encode)
            .collect()
    }

    /// Feed a process sample to a pane's tracker.
    pub fn observe_sample(&mut self, pane: u16, sample: &ProcSample, now_ms: u64) {
        if let Some(pane) = self.panes.get_mut(&pane) {
            pane.tracker.observe_sample(now_ms, sample);
        }
    }

    /// Abort a logically-created pane whose spawn failed: attached
    /// clients learn why, then the pane reaps.
    pub fn abort_pane(
        &mut self,
        pane_id: u16,
        code: &'static str,
        message: String,
    ) -> Vec<BrokerAction> {
        let error = MuxError::new(code, message);
        let attached: Vec<String> = self
            .clients
            .values()
            .filter(|client| client.attached == Some(pane_id))
            .map(|client| client.id.clone())
            .collect();
        for client_id in attached {
            self.queue_error(&client_id, pane_id, &error);
        }
        self.remove_pane(pane_id);
        vec![BrokerAction::ReapPane { pane: pane_id }]
    }

    /// Allocate the next pane id (linear probe past `u16::MAX`
    /// wrap; id 0 stays reserved for connection-level frames).
    fn alloc_pane_id(&mut self) -> Option<u16> {
        for _ in 0..=u16::MAX as u32 {
            let id = self.next_pane;
            self.next_pane = self.next_pane.wrapping_add(1);
            if self.next_pane == 0 {
                self.next_pane = 1;
            }
            if id != 0 && !self.panes.contains_key(&id) {
                return Some(id);
            }
        }
        None
    }

    /// Next control sequence (per-pane, or the broker sequence
    /// for connection-level pane 0).
    fn next_ctl_seq(&mut self, pane: u16) -> u64 {
        if pane == 0 {
            let seq = self.ctl_seq;
            self.ctl_seq = self.ctl_seq.wrapping_add(1);
            return seq;
        }
        let Some(pane) = self.panes.get_mut(&pane) else {
            return 0;
        };
        let seq = pane.ctl_seq;
        pane.ctl_seq = pane.ctl_seq.wrapping_add(1);
        seq
    }

    /// Queue one frame to a client, enforcing the slow-subscriber
    /// and out-credit caps. Returns the queued frame count (0 when
    /// the client is gone).
    fn queue_frame(&mut self, client_id: &str, frame: MuxFrame) -> usize {
        let Some(client) = self.clients.get_mut(client_id) else {
            return 0;
        };
        client.outbox.push_back(frame);
        if let Some(back) = client.outbox.back() {
            client.queued_bytes += back.payload.len();
            if back.kind == FrameKind::Data {
                client.sent_total += back.payload.len();
                client.sent_log.push_back((back.seq, client.sent_total));
                while client.sent_log.len() > 1024 {
                    client.sent_log.pop_front();
                }
            }
        }
        client.outbox.len()
    }

    /// Queue a control message to a client (pane 0 carries
    /// connection-level replies like `Welcome` and `Pong`).
    fn queue_control(&mut self, client_id: &str, pane: u16, msg: &ControlMsg) {
        let seq = self.next_ctl_seq(pane);
        match msg.frame(pane, seq) {
            Ok(frame) => {
                self.queue_frame(client_id, frame);
            }
            Err(e) => {
                // Only oversized snapshots fail here (a dense
                // maximum-geometry screen); fail loud with the
                // machine code so the client knows resync is
                // unavailable rather than silently stale.
                let fallback = ControlMsg::ErrMsg {
                    code: codes::SNAPSHOT_TOO_LARGE.to_string(),
                    message: e,
                };
                if let Ok(frame) = fallback.frame(pane, seq) {
                    self.queue_frame(client_id, frame);
                }
            }
        }
    }

    /// Queue an `ErrMsg` reply to a client.
    fn queue_error(&mut self, client_id: &str, pane: u16, error: &MuxError) {
        self.queue_control(
            client_id,
            pane,
            &ControlMsg::ErrMsg {
                code: error.code.to_string(),
                message: error.message.clone(),
            },
        );
    }

    /// Catch a client up on its attached pane: Delta records as
    /// `Data` frames, or an atomic `Resync` (also used for the
    /// slow-subscriber reset, which clears the outbox first).
    fn catch_up(&mut self, client_id: &str, pane_id: u16, clear_first: bool) {
        let Some(client) = self.clients.get(client_id) else {
            return;
        };
        let (cols, rows) = (client.cols, client.rows);
        let (cursor_gen, cursor_seq) = client.cursor();
        let Some(pane) = self.panes.get_mut(&pane_id) else {
            return;
        };
        if clear_first {
            if let Some(client) = self.clients.get_mut(client_id) {
                client.outbox.clear();
                client.queued_bytes = 0;
                client.sent_log.clear();
                client.sent_total = 0;
                client.acked_total = 0;
            }
        }
        match pane.stream.replay_for(cursor_gen, cursor_seq, cols, rows) {
            ReplayPlan::Delta(delta) => {
                for (seq, record) in (delta.base_seq..).zip(delta.records.iter()) {
                    let frame = MuxFrame {
                        pane: pane_id,
                        seq,
                        kind: FrameKind::Data,
                        payload: record.clone(),
                    };
                    self.queue_frame(client_id, frame);
                }
                if !delta.records.is_empty() {
                    if let Some(client) = self.clients.get_mut(client_id) {
                        client.cursor_gen = delta.gen;
                        client.cursor_seq = delta.end_seq;
                    }
                }
            }
            ReplayPlan::Snapshot(snapshot) => {
                let (gen, seq) = (snapshot.gen, snapshot.seq);
                self.queue_control(
                    client_id,
                    pane_id,
                    &ControlMsg::Resync {
                        pane: pane_id,
                        snapshot,
                    },
                );
                if let Some(client) = self.clients.get_mut(client_id) {
                    client.cursor_gen = gen;
                    client.cursor_seq = seq;
                }
            }
        }
    }

    /// Sweep one pane's lease at `now_ms` (expiry frees the holder).
    fn sweep_lease(&mut self, pane_id: u16, now_ms: u64) {
        let Some(pane) = self.panes.get_mut(&pane_id) else {
            return;
        };
        if let Some(holder) = pane.lease.holder.as_ref() {
            if now_ms.saturating_sub(holder.last_beat_ms) > LEASE_EXPIRY_MS {
                pane.lease.holder = None;
            }
        }
    }

    /// Register a hello (new or rejoining client): answers `Welcome`
    /// plus an immediate catch-up when attaching to a live pane.
    /// Re-hello on an existing id replaces the slot (reconnect).
    pub fn hello(&mut self, hello: &MuxHello, now_ms: u64) -> Result<Vec<BrokerAction>, MuxError> {
        let slot = mint_slot();
        let panes: Vec<u16> = {
            let mut panes: Vec<u16> = self.panes.keys().copied().collect();
            panes.sort_unstable();
            panes
        };
        self.clients.insert(
            hello.client_id.clone(),
            MuxClient {
                id: hello.client_id.clone(),
                slot,
                read_only: hello.read_only,
                cols: hello.cols,
                rows: hello.rows,
                attached: None,
                cursor_gen: hello.last_gen,
                cursor_seq: hello.last_seq,
                outbox: VecDeque::new(),
                queued_bytes: 0,
                sent_log: VecDeque::new(),
                sent_total: 0,
                acked_total: 0,
            },
        );
        self.queue_control(
            &hello.client_id,
            0,
            &ControlMsg::Welcome {
                slot_token: hex_slot(slot),
                membership_gen: self.membership_gen,
                panes,
                heartbeat_ms: ACTIVITY_HEARTBEAT_MS,
            },
        );
        if let Some(pane_id) = hello.pane {
            if self.panes.contains_key(&pane_id) {
                if let Some(client) = self.clients.get_mut(&hello.client_id) {
                    client.attached = Some(pane_id);
                }
                self.catch_up(&hello.client_id, pane_id, false);
            } else {
                self.queue_error(
                    &hello.client_id,
                    0,
                    &MuxError::new(codes::NO_SUCH_PANE, format!("no pane {pane_id}")),
                );
            }
        }
        let _ = now_ms;
        Ok(Vec::new())
    }

    /// Drop a client: leases it held free, its outbox drops, and its
    /// panes survive untouched (masters never close here).
    pub fn remove_client(&mut self, client_id: &str) {
        self.clients.remove(client_id);
        for pane in self.panes.values_mut() {
            if pane
                .lease
                .holder
                .as_ref()
                .is_some_and(|holder| holder.client_id == client_id)
            {
                pane.lease.holder = None;
            }
        }
    }

    /// Process one inbound frame from a connected client. Returns
    /// driver actions; replies queue into the client's outbox
    /// (drained via [`SessionBroker::drain_outbox`]). Failures also
    /// queue an `ErrMsg` reply before returning `Err` (the driver
    /// just drains; only unknown clients skip the queue).
    pub fn apply_frame(
        &mut self,
        client_id: &str,
        frame: &MuxFrame,
        now_ms: u64,
    ) -> Result<Vec<BrokerAction>, MuxError> {
        if !self.clients.contains_key(client_id) {
            return Err(MuxError::new(codes::BAD_REQUEST, "unknown client"));
        }
        let outcome = match frame.kind {
            FrameKind::Data => self.apply_input(client_id, frame.pane, &frame.payload, now_ms),
            FrameKind::Resize => {
                let (cols, rows) = decode_resize(&frame.payload)
                    .map_err(|e| MuxError::new(codes::BAD_REQUEST, e))?;
                self.apply_resize(client_id, frame.pane, cols, rows, now_ms)
            }
            FrameKind::Ack => {
                let seq =
                    decode_ack(&frame.payload).map_err(|e| MuxError::new(codes::BAD_REQUEST, e))?;
                self.apply_ack(client_id, seq);
                Ok(Vec::new())
            }
            FrameKind::Control => {
                let msg = ControlMsg::decode(&frame.payload)
                    .map_err(|e| MuxError::new(codes::BAD_REQUEST, e))?;
                self.apply_control(client_id, frame.pane, &msg, now_ms)
            }
        };
        if let Err(error) = outcome.as_ref() {
            self.queue_error(client_id, frame.pane, error);
        }
        outcome
    }

    /// Apply an ack: prune the sent log and recompute inflight.
    /// Stale acks (past resync resets) are harmless no-ops.
    fn apply_ack(&mut self, client_id: &str, seq: u64) {
        let Some(client) = self.clients.get_mut(client_id) else {
            return;
        };
        while let Some((front_seq, _)) = client.sent_log.front() {
            if *front_seq > seq {
                break;
            }
            let (_, cum) = client.sent_log.pop_front().unwrap_or((0, 0));
            client.acked_total = client.acked_total.max(cum);
        }
    }

    /// Check write access for `client_id` on `pane_id` at `now_ms`:
    /// observers are always rejected; a free lease auto-claims to
    /// the writer (`epoch + 1`); otherwise the holder must match.
    /// Returns the pane id on success (leases swept first).
    fn check_writer(
        &mut self,
        client_id: &str,
        pane_id: u16,
        now_ms: u64,
    ) -> Result<u16, MuxError> {
        let Some(client) = self.clients.get(client_id) else {
            return Err(MuxError::new(codes::BAD_REQUEST, "unknown client"));
        };
        if client.read_only {
            return Err(MuxError::new(codes::READ_ONLY, "observers cannot write"));
        }
        if !self.panes.contains_key(&pane_id) {
            return Err(MuxError::new(
                codes::NO_SUCH_PANE,
                format!("no pane {pane_id}"),
            ));
        }
        self.sweep_lease(pane_id, now_ms);
        let pane = self
            .panes
            .get_mut(&pane_id)
            .unwrap_or_else(|| unreachable!());
        match pane.lease.holder.as_ref() {
            Some(holder) if holder.client_id == client_id => Ok(pane_id),
            Some(_) => Err(MuxError::new(
                codes::NOT_WRITER,
                format!("pane {pane_id} is held by another writer"),
            )),
            None => {
                // First write claims the free lease.
                pane.lease.epoch += 1;
                let epoch = pane.lease.epoch;
                pane.lease.holder = Some(LeaseHolder {
                    client_id: client_id.to_string(),
                    epoch,
                    last_beat_ms: now_ms,
                });
                Ok(pane_id)
            }
        }
    }

    /// Refresh a holder's beat (input, Ping, resize).
    fn beat_lease(&mut self, pane_id: u16, client_id: &str, now_ms: u64) {
        let Some(pane) = self.panes.get_mut(&pane_id) else {
            return;
        };
        if let Some(holder) = pane.lease.holder.as_mut() {
            if holder.client_id == client_id {
                holder.last_beat_ms = now_ms;
            }
        }
    }

    /// Apply stdin bytes: lease-gated, staged for the driver (past
    /// the in-credit cap bytes drop and count).
    fn apply_input(
        &mut self,
        client_id: &str,
        pane_id: u16,
        bytes: &[u8],
        now_ms: u64,
    ) -> Result<Vec<BrokerAction>, MuxError> {
        self.check_writer(client_id, pane_id, now_ms)?;
        if self
            .panes
            .get(&pane_id)
            .is_some_and(|pane| pane.exited.is_some())
        {
            return Err(MuxError::new(
                codes::NO_SUCH_PANE,
                format!("pane {pane_id} exited"),
            ));
        }
        let pane = self
            .panes
            .get_mut(&pane_id)
            .unwrap_or_else(|| unreachable!());
        let room = IN_CREDIT_BYTES.saturating_sub(pane.input_staging.len());
        let take = room.min(bytes.len());
        pane.input_staging.extend(bytes[..take].iter().copied());
        let dropped = bytes.len() - take;
        if dropped > 0 {
            pane.input_dropped += dropped as u64;
            return Err(MuxError::new(
                codes::INPUT_FULL,
                format!("pane {pane_id} staging full ({dropped} bytes dropped)"),
            ));
        }
        self.beat_lease(pane_id, client_id, now_ms);
        Ok(Vec::new())
    }

    /// Apply a resize: lease-gated like input, debounced, then the
    /// emulator resizes (generation bump) and every attached client
    /// resyncs immediately. Returns the driver winsize action when
    /// a size applies now (trailing edges surface via [`SessionBroker::poll`]).
    fn apply_resize(
        &mut self,
        client_id: &str,
        pane_id: u16,
        cols: u16,
        rows: u16,
        now_ms: u64,
    ) -> Result<Vec<BrokerAction>, MuxError> {
        self.check_writer(client_id, pane_id, now_ms)?;
        super::validate_pty_spec(&super::PtySpec { cols, rows })
            .map_err(|e| MuxError::new(codes::BAD_REQUEST, e))?;
        if self
            .panes
            .get(&pane_id)
            .is_some_and(|pane| pane.exited.is_some())
        {
            return Err(MuxError::new(
                codes::NO_SUCH_PANE,
                format!("pane {pane_id} exited"),
            ));
        }
        self.beat_lease(pane_id, client_id, now_ms);
        let mut actions = Vec::new();
        let applied = self.panes.get_mut(&pane_id).and_then(|pane| {
            if pane.cols == cols && pane.rows == rows {
                return None;
            }
            pane.resizer.offer(now_ms, cols, rows)
        });
        if let Some((cols, rows)) = applied {
            self.apply_pane_size(pane_id, cols, rows, &mut actions);
        }
        Ok(actions)
    }

    /// Apply a debounced size: emulator resize (generation bump),
    /// driver winsize action, and immediate resyncs to attached.
    fn apply_pane_size(
        &mut self,
        pane_id: u16,
        cols: u16,
        rows: u16,
        actions: &mut Vec<BrokerAction>,
    ) {
        let Some(pane) = self.panes.get_mut(&pane_id) else {
            return;
        };
        pane.cols = cols;
        pane.rows = rows;
        pane.stream.resize(cols, rows);
        actions.push(BrokerAction::ApplyWinsize {
            pane: pane_id,
            cols,
            rows,
        });
        let attached: Vec<String> = self
            .clients
            .values()
            .filter(|client| client.attached == Some(pane_id))
            .map(|client| client.id.clone())
            .collect();
        for client_id in attached {
            self.catch_up(&client_id, pane_id, true);
        }
    }

    /// Dispatch one control message from a connected client.
    fn apply_control(
        &mut self,
        client_id: &str,
        frame_pane: u16,
        msg: &ControlMsg,
        now_ms: u64,
    ) -> Result<Vec<BrokerAction>, MuxError> {
        match msg {
            ControlMsg::Hello { .. } => Err(MuxError::new(
                codes::BAD_REQUEST,
                "hello opens the session; it is not a control frame",
            )),
            ControlMsg::Welcome { .. }
            | ControlMsg::Pong { .. }
            | ControlMsg::ActivityUpdate { .. }
            | ControlMsg::Resync { .. }
            | ControlMsg::ErrMsg { .. } => Err(MuxError::new(
                codes::BAD_REQUEST,
                "server-to-client message sent by a client",
            )),
            ControlMsg::CreatePane {
                cols,
                rows,
                argv,
                cwd,
                env,
            } => self.create_pane(
                client_id,
                PaneSpec {
                    cols: *cols,
                    rows: *rows,
                    argv: argv.clone(),
                    cwd: cwd.clone(),
                    env: env.clone(),
                },
                now_ms,
            ),
            ControlMsg::KillPane { pane } => self.kill_pane(client_id, *pane, now_ms),
            ControlMsg::Detach {} => {
                self.remove_client(client_id);
                Ok(Vec::new())
            }
            ControlMsg::Handoff { pane } => self.handoff(client_id, *pane, now_ms),
            ControlMsg::Takeover { pane } => self.takeover(client_id, *pane, now_ms),
            ControlMsg::Ping { nonce } => {
                let nonce = *nonce;
                // Ping doubles as a lease beat on every held pane.
                for pane in self.panes.values_mut() {
                    if let Some(holder) = pane.lease.holder.as_mut() {
                        if holder.client_id == client_id {
                            holder.last_beat_ms = now_ms;
                        }
                    }
                }
                self.queue_control(client_id, frame_pane, &ControlMsg::Pong { nonce });
                Ok(Vec::new())
            }
        }
    }

    /// Create a pane: validates, evicts the oldest exited pane past
    /// [`MAX_PANES`], auto-attaches and auto-claims the creator, and
    /// answers with a `Resync` of the fresh screen. Observers are
    /// rejected. Returns the driver spawn action.
    fn create_pane(
        &mut self,
        client_id: &str,
        spec: PaneSpec,
        now_ms: u64,
    ) -> Result<Vec<BrokerAction>, MuxError> {
        let Some(client) = self.clients.get(client_id) else {
            return Err(MuxError::new(codes::BAD_REQUEST, "unknown client"));
        };
        if client.read_only {
            return Err(MuxError::new(
                codes::READ_ONLY,
                "observers cannot create panes",
            ));
        }
        super::validate_pty_spec(&super::PtySpec {
            cols: spec.cols,
            rows: spec.rows,
        })
        .map_err(|e| MuxError::new(codes::BAD_REQUEST, e))?;
        if spec.argv.is_empty() {
            return Err(MuxError::new(
                codes::BAD_REQUEST,
                "pane argv must not be empty",
            ));
        }
        let mut actions = Vec::new();
        if self.panes.len() >= MAX_PANES {
            let evict = self
                .panes
                .iter()
                .find(|(_, pane)| pane.exited.is_some())
                .map(|(id, _)| *id);
            match evict {
                Some(id) => {
                    self.remove_pane(id);
                    actions.push(BrokerAction::ReapPane { pane: id });
                }
                None => {
                    return Err(MuxError::new(
                        codes::PANE_FULL,
                        format!("pane table holds {MAX_PANES} live panes"),
                    ));
                }
            }
        }
        let Some(id) = self.alloc_pane_id() else {
            return Err(MuxError::new(codes::PANE_FULL, "pane ids exhausted"));
        };
        self.panes.insert(
            id,
            Pane {
                id,
                stream: VtStream::new(spec.cols, spec.rows),
                lease: WriterLease {
                    holder: Some(LeaseHolder {
                        client_id: client_id.to_string(),
                        epoch: 1,
                        last_beat_ms: now_ms,
                    }),
                    epoch: 1,
                },
                tracker: ActivityTracker::new(now_ms),
                markers: Vec::new(),
                input_staging: VecDeque::new(),
                input_dropped: 0,
                ctl_seq: 0,
                child_pid: None,
                pgid: None,
                cols: spec.cols,
                rows: spec.rows,
                resizer: ResizeDebouncer::new(),
                exited: None,
                output_eof: false,
            },
        );
        self.membership_gen += 1;
        if let Some(client) = self.clients.get_mut(client_id) {
            client.attached = Some(id);
            client.cursor_gen = 0;
            client.cursor_seq = 0;
        }
        // Fresh screens resync (empty but atomic, like every join).
        self.catch_up(client_id, id, true);
        actions.push(BrokerAction::SpawnPane {
            pane: id,
            cols: spec.cols,
            rows: spec.rows,
            argv: spec.argv,
            cwd: spec.cwd,
            env: spec.env,
        });
        Ok(actions)
    }

    /// Remove a pane from the table (membership bumped; the driver
    /// drops handles via [`BrokerAction::ReapPane`]).
    fn remove_pane(&mut self, pane_id: u16) {
        if self.panes.remove(&pane_id).is_some() {
            self.membership_gen += 1;
        }
        for client in self.clients.values_mut() {
            if client.attached == Some(pane_id) {
                client.attached = None;
            }
        }
    }

    /// Kill a pane: live panes tree-kill (the verified exit lands
    /// later through [`SessionBroker::pane_exited`]); exited panes
    /// reap immediately. Observers are rejected.
    fn kill_pane(
        &mut self,
        client_id: &str,
        pane_id: u16,
        now_ms: u64,
    ) -> Result<Vec<BrokerAction>, MuxError> {
        let Some(client) = self.clients.get(client_id) else {
            return Err(MuxError::new(codes::BAD_REQUEST, "unknown client"));
        };
        if client.read_only {
            return Err(MuxError::new(
                codes::READ_ONLY,
                "observers cannot kill panes",
            ));
        }
        let Some(pane) = self.panes.get(&pane_id) else {
            return Err(MuxError::new(
                codes::NO_SUCH_PANE,
                format!("no pane {pane_id}"),
            ));
        };
        if pane.exited.is_some() {
            self.remove_pane(pane_id);
            return Ok(vec![BrokerAction::ReapPane { pane: pane_id }]);
        }
        match (pane.child_pid, pane.pgid) {
            (Some(pid), Some(pgid)) => Ok(vec![BrokerAction::KillTree {
                pane: pane_id,
                pid,
                pgid,
            }]),
            // Unspawned (logical) panes have no process: EOF is
            // vacuous, so latch Done, broadcast, and reap directly.
            _ => {
                self.pane_eof(pane_id);
                self.pane_exited(pane_id, 0, now_ms);
                self.remove_pane(pane_id);
                Ok(vec![BrokerAction::ReapPane { pane: pane_id }])
            }
        }
    }

    /// Voluntarily release a held lease (silent success).
    fn handoff(
        &mut self,
        client_id: &str,
        pane_id: u16,
        now_ms: u64,
    ) -> Result<Vec<BrokerAction>, MuxError> {
        if !self.panes.contains_key(&pane_id) {
            return Err(MuxError::new(
                codes::NO_SUCH_PANE,
                format!("no pane {pane_id}"),
            ));
        }
        self.sweep_lease(pane_id, now_ms);
        let pane = self
            .panes
            .get_mut(&pane_id)
            .unwrap_or_else(|| unreachable!());
        match pane.lease.holder.as_ref() {
            Some(holder) if holder.client_id == client_id => {
                pane.lease.holder = None;
                Ok(Vec::new())
            }
            _ => Err(MuxError::new(
                codes::NOT_WRITER,
                format!("pane {pane_id} is not held by this client"),
            )),
        }
    }

    /// Claim a lease (`epoch + 1`), revoking any holder: the new
    /// writer resyncs immediately, and the revoked holder (when
    /// still connected) learns via an activity note. Observers are
    /// rejected. Also attaches the claimant from the lobby.
    fn takeover(
        &mut self,
        client_id: &str,
        pane_id: u16,
        now_ms: u64,
    ) -> Result<Vec<BrokerAction>, MuxError> {
        let Some(client) = self.clients.get(client_id) else {
            return Err(MuxError::new(codes::BAD_REQUEST, "unknown client"));
        };
        if client.read_only {
            return Err(MuxError::new(
                codes::READ_ONLY,
                "observers cannot take over",
            ));
        }
        if !self.panes.contains_key(&pane_id) {
            return Err(MuxError::new(
                codes::NO_SUCH_PANE,
                format!("no pane {pane_id}"),
            ));
        }
        self.sweep_lease(pane_id, now_ms);
        let revoked = self.panes.get_mut(&pane_id).and_then(|pane| {
            pane.lease.epoch += 1;
            let epoch = pane.lease.epoch;
            let revoked = pane.lease.holder.replace(LeaseHolder {
                client_id: client_id.to_string(),
                epoch,
                last_beat_ms: now_ms,
            });
            revoked.filter(|holder| holder.client_id != client_id)
        });
        if let Some(client) = self.clients.get_mut(client_id) {
            client.attached = Some(pane_id);
        }
        self.catch_up(client_id, pane_id, true);
        if let Some(revoked) = revoked {
            let detail = format!("writer-takeover:{}", revoked.client_id);
            let gen = self.membership_gen;
            let state = self
                .panes
                .get(&pane_id)
                .map(|pane| pane.tracker.state())
                .unwrap_or(ActivityState::Idle);
            self.queue_control(
                &revoked.client_id,
                pane_id,
                &ControlMsg::ActivityUpdate {
                    pane: pane_id,
                    membership_gen: gen,
                    state,
                    detail,
                },
            );
        }
        Ok(Vec::new())
    }

    /// Record a spawned pane's process identity (driver callback).
    pub fn attach_process(&mut self, pane_id: u16, pid: u32, pgid: i32) {
        if let Some(pane) = self.panes.get_mut(&pane_id) {
            pane.child_pid = Some(pid);
            pane.pgid = Some(pgid);
        }
    }

    /// Journal pane output: ring + emulator ingest, activity and
    /// markers update, then broadcast to every attached client
    /// (Delta records, or `Resync` past slow-subscriber, credit, or
    /// window gaps).
    pub fn pane_output(&mut self, pane_id: u16, bytes: &[u8], now_ms: u64) {
        let Some(pane) = self.panes.get_mut(&pane_id) else {
            return;
        };
        if pane.exited.is_some() {
            return;
        }
        pane.stream.ingest(bytes);
        pane.stream.flush();
        pane.tracker.observe_output(now_ms);
        pane.markers = detect_pty_markers(bytes);
        let attached: Vec<String> = self
            .clients
            .values()
            .filter(|client| client.attached == Some(pane_id))
            .map(|client| client.id.clone())
            .collect();
        for client_id in attached {
            let slow = self.clients.get(&client_id).is_some_and(|client| {
                client.outbox_len() >= SLOW_SUBSCRIBER_FRAMES
                    || client.inflight() + client.queued_bytes >= OUT_CREDIT_BYTES
            });
            self.catch_up(&client_id, pane_id, slow);
        }
    }

    /// Record PTY output EOF (`EIO`/`POLLHUP`/read-zero).
    pub fn pane_eof(&mut self, pane_id: u16) {
        if let Some(pane) = self.panes.get_mut(&pane_id) {
            pane.output_eof = true;
        }
    }

    /// Record a verified child exit: latches the tracker (only with
    /// output EOF), frees the lease, and broadcasts the terminal
    /// activity state. The pane lingers (ring retained) until
    /// reaped by `KillPane` or table pressure.
    pub fn pane_exited(&mut self, pane_id: u16, code: i32, _now_ms: u64) {
        let Some(pane) = self.panes.get_mut(&pane_id) else {
            return;
        };
        if pane.exited.is_some() {
            return;
        }
        pane.tracker.observe_exit(code, pane.output_eof);
        if !pane.tracker.is_terminal() {
            // Unverified (EOF still missing): the reader keeps
            // draining until both sides confirm.
            return;
        }
        pane.exited = Some(code);
        pane.lease.holder = None;
        let state = pane.tracker.state();
        let detail = format!("exit {code}");
        let gen = self.membership_gen;
        let attached: Vec<String> = self
            .clients
            .values()
            .filter(|client| client.attached == Some(pane_id))
            .map(|client| client.id.clone())
            .collect();
        for client_id in attached {
            self.queue_control(
                &client_id,
                pane_id,
                &ControlMsg::ActivityUpdate {
                    pane: pane_id,
                    membership_gen: gen,
                    state,
                    detail: detail.clone(),
                },
            );
        }
    }

    /// Advance the clock: sweep expired leases, fire debounced
    /// resizes, and poll activity (transitions and heartbeats
    /// broadcast to attached clients). Returns driver actions.
    pub fn poll(&mut self, now_ms: u64) -> Vec<BrokerAction> {
        let mut actions = Vec::new();
        let panes: Vec<u16> = self.panes.keys().copied().collect();
        for pane_id in panes {
            self.sweep_lease(pane_id, now_ms);
            let trailing = self
                .panes
                .get_mut(&pane_id)
                .and_then(|pane| pane.resizer.poll(now_ms));
            if let Some((cols, rows)) = trailing {
                self.apply_pane_size(pane_id, cols, rows, &mut actions);
            }
            let Some(pane) = self.panes.get_mut(&pane_id) else {
                continue;
            };
            let (changed, heartbeat) = pane.tracker.poll(now_ms);
            if !changed && !heartbeat {
                continue;
            }
            let state = pane.tracker.state();
            let mut detail = if changed {
                format!("state {state:?}").to_lowercase()
            } else {
                "heartbeat".to_string()
            };
            if let Some(marker) = pane.markers.first() {
                detail = format!("{detail}; {}", marker.detail());
            }
            let gen = self.membership_gen;
            let attached: Vec<String> = self
                .clients
                .values()
                .filter(|client| client.attached == Some(pane_id))
                .map(|client| client.id.clone())
                .collect();
            for client_id in attached {
                self.queue_control(
                    &client_id,
                    pane_id,
                    &ControlMsg::ActivityUpdate {
                        pane: pane_id,
                        membership_gen: gen,
                        state,
                        detail: detail.clone(),
                    },
                );
            }
        }
        actions
    }
}

// ---------------------------------------------------------------------------
// Unix PTY driver
// ---------------------------------------------------------------------------

/// Ignore `SIGPIPE` process-wide (mux and PTY writes hit closed
/// sockets; every write path already handles `EPIPE` as disconnect).
#[cfg(unix)]
pub fn ignore_sigpipe() {
    // SAFETY: setting SIGPIPE to SIG_IGN is async-signal-safe and
    // process-global by design here.
    unsafe {
        libc::signal(libc::SIGPIPE, libc::SIG_IGN);
    }
}

/// No-op on non-unix targets (kept for a uniform driver).
#[cfg(not(unix))]
pub fn ignore_sigpipe() {}

/// Shut a bidirectional stream down hard (unblocks peer readers).
pub trait ShutdownBoth {
    /// Shut down both directions.
    fn shutdown_both(&self) -> std::io::Result<()>;
}

#[cfg(unix)]
impl ShutdownBoth for std::os::unix::net::UnixStream {
    fn shutdown_both(&self) -> std::io::Result<()> {
        self.shutdown(std::net::Shutdown::Both)
    }
}

#[cfg(unix)]
impl ShutdownBoth for std::fs::File {
    fn shutdown_both(&self) -> std::io::Result<()> {
        use std::os::fd::AsRawFd;
        // SAFETY: shutdown(2) on a live socket fd; integers only.
        let result = unsafe { libc::shutdown(self.as_raw_fd(), libc::SHUT_RDWR) };
        if result == 0 {
            Ok(())
        } else {
            Err(std::io::Error::last_os_error())
        }
    }
}

#[cfg(not(unix))]
impl ShutdownBoth for std::fs::File {
    fn shutdown_both(&self) -> std::io::Result<()> {
        Err(std::io::Error::new(
            std::io::ErrorKind::Unsupported,
            "mux shutdown is unix-only",
        ))
    }
}

/// A spawned mux PTY: master side plus the session-leading child.
#[cfg(unix)]
#[derive(Debug)]
pub struct MuxPty {
    /// PTY master (driver reads/writes here).
    pub master: std::fs::File,
    /// Session-leading child (`pgid == pid` via `setsid`).
    pub child: std::process::Child,
    /// Child pid.
    pub pid: u32,
    /// Process group id (equals `pid`).
    pub pgid: i32,
}

/// Serializes pane spawns: the cloexec sweep and the fork must be
/// atomic against each other (an fd opened between them would leak
/// into the child).
#[cfg(unix)]
static SPAWN_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

/// Mark every fd past stdio close-on-exec (Linux reads
/// `/proc/self/fd`; other unix targets sweep a bounded range).
/// Pane children then inherit nothing but 0/1/2 across `exec` —
/// the inherited-fd cleanup, done parent-side where it cannot race
/// std's spawn error pipe (a `pre_exec` sweep would close it).
#[cfg(unix)]
fn cloexec_sweep() {
    #[cfg(target_os = "linux")]
    {
        if cloexec_proc_self_fd() {
            return;
        }
    }
    cloexec_bounded_range();
}

/// Mark one fd close-on-exec (best-effort; EBADF ignored).
#[cfg(unix)]
fn cloexec_one(fd: libc::c_int) {
    // SAFETY: fcntl F_SETFD on a possibly-live fd; EBADF and
    // errors ignored.
    unsafe {
        libc::fcntl(fd, libc::F_SETFD, libc::FD_CLOEXEC);
    }
}

/// Sweep `/proc/self/fd` (Linux fast path; false when unavailable).
#[cfg(target_os = "linux")]
fn cloexec_proc_self_fd() -> bool {
    let Ok(entries) = std::fs::read_dir("/proc/self/fd") else {
        return false;
    };
    for entry in entries.flatten() {
        if let Some(name) = entry.file_name().to_str() {
            if let Ok(fd) = name.parse::<libc::c_int>() {
                if fd > 2 {
                    cloexec_one(fd);
                }
            }
        }
    }
    true
}

/// Sweep a bounded fd range (portable fallback).
#[cfg(unix)]
fn cloexec_bounded_range() {
    // SAFETY: getrlimit with a live out-pointer; integers only.
    let mut rlimit = libc::rlimit {
        rlim_cur: 0,
        rlim_max: 0,
    };
    let cap = if unsafe { libc::getrlimit(libc::RLIMIT_NOFILE, &mut rlimit) } == 0 {
        rlimit.rlim_cur.min(65_536) as libc::c_int
    } else {
        8192
    };
    let mut fd = 3;
    while fd < cap {
        cloexec_one(fd);
        fd += 1;
    }
}

/// Spawn a PTY child for a mux pane: `setsid`, best-effort
/// `TIOCNOTTY` (macOS-hardened detach), inherited-fd cleanup,
/// `TIOCSCTTY`, initial size, then stdio from the slave side.
/// Mirrors the battle-tested single-shot spawn shape, extended with
/// the hardening the long-lived multiplexer needs.
#[cfg(unix)]
pub fn spawn_mux_pty(
    argv: &[String],
    cwd: &str,
    env: &[(String, String)],
    cols: u16,
    rows: u16,
) -> Result<MuxPty, String> {
    use std::os::fd::FromRawFd;

    if argv.is_empty() {
        return Err("mux pane argv must not be empty".to_string());
    }
    // SAFETY: posix_openpt with O_RDWR|O_NOCTTY; the fd is owned
    // below and closed on every error path.
    let master_fd = unsafe { libc::posix_openpt(libc::O_RDWR | libc::O_NOCTTY) };
    if master_fd < 0 {
        return Err(format!(
            "posix_openpt failed: {}",
            std::io::Error::last_os_error()
        ));
    }
    // SAFETY: grantpt/unlockpt on our fresh fd; integers only.
    if unsafe { libc::grantpt(master_fd) } != 0 || unsafe { libc::unlockpt(master_fd) } != 0 {
        unsafe { libc::close(master_fd) };
        return Err(format!(
            "grantpt/unlockpt failed: {}",
            std::io::Error::last_os_error()
        ));
    }
    // SAFETY: ptsname on our fresh fd returns a static buffer we
    // copy out immediately.
    let slave_name = unsafe {
        let name = libc::ptsname(master_fd);
        if name.is_null() {
            libc::close(master_fd);
            return Err(format!(
                "ptsname failed: {}",
                std::io::Error::last_os_error()
            ));
        }
        std::ffi::CStr::from_ptr(name)
            .to_string_lossy()
            .into_owned()
    };
    // The slave opens in the parent (like the single-shot spawn);
    // the child inherits it as 0/1/2 and closes everything else.
    let slave = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open(&slave_name)
        .map_err(|e| {
            unsafe { libc::close(master_fd) };
            format!("open slave {slave_name}: {e}")
        })?;
    let mut command = std::process::Command::new(&argv[0]);
    command.args(&argv[1..]);
    if !cwd.is_empty() {
        command.current_dir(cwd);
    }
    for (key, value) in env {
        command.env(key, value);
    }
    let stdout = slave.try_clone().map_err(|e| {
        unsafe { libc::close(master_fd) };
        format!("clone slave stdout: {e}")
    })?;
    let stderr = slave.try_clone().map_err(|e| {
        unsafe { libc::close(master_fd) };
        format!("clone slave stderr: {e}")
    })?;
    command.stdin(std::process::Stdio::from(slave));
    command.stdout(std::process::Stdio::from(stdout));
    command.stderr(std::process::Stdio::from(stderr));
    let winsize = libc::winsize {
        ws_row: rows,
        ws_col: cols,
        ws_xpixel: 0,
        ws_ypixel: 0,
    };
    // SAFETY: pre_exec runs between fork and exec: only
    // async-signal-safe syscalls below (no allocation, no locks).
    // (No fd sweep here: it would close std's spawn error pipe.
    // Inherited-fd cleanup happens parent-side via cloexec.)
    unsafe {
        command.pre_exec(move || {
            if libc::setsid() < 0 {
                return Err(std::io::Error::last_os_error());
            }
            // Best-effort detach from any inherited controlling
            // terminal (matters on macOS; harmless elsewhere).
            let tty = libc::open(c"/dev/tty".as_ptr(), libc::O_RDWR);
            if tty >= 0 {
                libc::ioctl(tty, libc::TIOCNOTTY as libc::c_ulong);
                libc::close(tty);
            }
            if libc::ioctl(0, libc::TIOCSCTTY as libc::c_ulong, 0) != 0 {
                return Err(std::io::Error::last_os_error());
            }
            if libc::ioctl(
                0,
                libc::TIOCSWINSZ as libc::c_ulong,
                &winsize as *const libc::winsize,
            ) != 0
            {
                return Err(std::io::Error::last_os_error());
            }
            Ok(())
        });
    }
    // Sweep-then-fork under the spawn lock (see SPAWN_LOCK).
    let _spawn_guard = SPAWN_LOCK
        .lock()
        .unwrap_or_else(|poison| poison.into_inner());
    cloexec_sweep();
    let child = command.spawn().map_err(|e| {
        unsafe { libc::close(master_fd) };
        format!("mux pane spawn failed: {e}")
    })?;
    drop(_spawn_guard);
    // SAFETY: master_fd came from posix_openpt and is ours now.
    let master = unsafe { std::fs::File::from_raw_fd(master_fd) };
    // Best-effort initial size on the master side too (the child
    // set it on the slave; belt and suspenders for stray races).
    set_winsize(&master, cols, rows);
    let pid = child.id();
    Ok(MuxPty {
        master,
        child,
        pid,
        pgid: pid as i32,
    })
}

/// Set a PTY master size (best-effort; failures log to stderr).
#[cfg(unix)]
pub fn set_winsize(master: &std::fs::File, cols: u16, rows: u16) {
    use std::os::fd::AsRawFd;
    let winsize = libc::winsize {
        ws_row: rows,
        ws_col: cols,
        ws_xpixel: 0,
        ws_ypixel: 0,
    };
    // SAFETY: TIOCSWINSZ on a live PTY fd; integers only.
    let result = unsafe {
        libc::ioctl(
            master.as_raw_fd(),
            libc::TIOCSWINSZ as libc::c_ulong,
            &winsize as *const libc::winsize,
        )
    };
    if result != 0 {
        eprintln!(
            "[mux] TIOCSWINSZ failed: {}",
            std::io::Error::last_os_error()
        );
    }
}

/// Signal the PTY foreground group with `SIGWINCH` (best-effort).
#[cfg(unix)]
pub fn signal_winch(master: &std::fs::File) {
    use std::os::fd::AsRawFd;
    // SAFETY: tcgetpgrp/kill with integers; ESRCH/EPERM tolerated.
    unsafe {
        let pgid = libc::tcgetpgrp(master.as_raw_fd());
        if pgid > 1 {
            libc::kill(-pgid, libc::SIGWINCH);
        }
    }
}

/// Read one `/proc/<pid>/task/*/children` file (Linux).
#[cfg(target_os = "linux")]
fn read_children_file(path: &std::path::Path) -> Vec<u32> {
    std::fs::read_to_string(path)
        .map(|body| {
            body.split_whitespace()
                .filter_map(|field| field.parse::<u32>().ok())
                .collect()
        })
        .unwrap_or_default()
}

/// Collect a process tree (Linux): breadth-first over
/// `/proc/<pid>/task/*/children`, bounded to 32 levels and 4096
/// pids (cycle- and explosion-proof).
#[cfg(target_os = "linux")]
fn collect_tree(root: u32) -> Vec<u32> {
    use std::collections::HashSet;
    let mut seen = HashSet::from([root]);
    let mut order = vec![root];
    let mut frontier = vec![root];
    for _ in 0..32 {
        let mut next = Vec::new();
        for pid in frontier.drain(..) {
            let tasks = format!("/proc/{pid}/task");
            let Ok(entries) = std::fs::read_dir(&tasks) else {
                continue;
            };
            for entry in entries.flatten() {
                for child in read_children_file(&entry.path().join("children")) {
                    if order.len() >= 4096 {
                        return order;
                    }
                    if seen.insert(child) {
                        order.push(child);
                        next.push(child);
                    }
                }
            }
        }
        if next.is_empty() {
            break;
        }
        frontier = next;
    }
    order
}

/// `SIGKILL` one pid, tolerating gone/denied targets.
#[cfg(unix)]
fn kill_one(pid: u32) {
    // SAFETY: kill(2) with integers; ESRCH/EPERM are fine here.
    unsafe {
        libc::kill(pid as libc::pid_t, libc::SIGKILL);
    }
}

/// Tree-kill a pane's process group (`KillPane` only, never on
/// client disconnect): Linux walks `/proc` children plus the group
/// kill; other unix targets kill the group and the leader. Returns
/// the pids signaled (best-effort; gone targets tolerated).
#[cfg(unix)]
pub fn kill_tree(pid: u32, pgid: i32) -> Vec<u32> {
    #[cfg(target_os = "linux")]
    {
        let tree = collect_tree(pid);
        // Children first (reverse breadth order), then the root.
        for member in tree.iter().rev() {
            kill_one(*member);
        }
        // The group kill catches reparented strays.
        if pgid > 1 {
            // SAFETY: kill(2) with integers; errors tolerated.
            unsafe {
                libc::kill(-pgid, libc::SIGKILL);
            }
        }
        tree
    }
    #[cfg(not(target_os = "linux"))]
    {
        if pgid > 1 {
            // SAFETY: kill(2) with integers; errors tolerated.
            unsafe {
                libc::kill(-pgid, libc::SIGKILL);
            }
        }
        kill_one(pid);
        vec![pid]
    }
}

// ---------------------------------------------------------------------------
// Serve layer (one connection against the process broker)
// ---------------------------------------------------------------------------

/// Process boot instant (all broker clocks are ms since this).
static BOOT: std::sync::OnceLock<std::time::Instant> = std::sync::OnceLock::new();

/// Milliseconds since process boot (the broker clock).
fn boot_ms() -> u64 {
    BOOT.get_or_init(std::time::Instant::now)
        .elapsed()
        .as_millis()
        .min(u128::from(u64::MAX)) as u64
}

/// The process-wide broker: panes and leases outlive any one
/// connection, so rejoining clients resume where they left off.
static BROKER: std::sync::OnceLock<std::sync::Mutex<SessionBroker>> = std::sync::OnceLock::new();

/// Lock the process broker (poison-tolerant: a panicked holder
/// never wedges the multiplexer).
fn lock_broker() -> std::sync::MutexGuard<'static, SessionBroker> {
    BROKER
        .get_or_init(|| std::sync::Mutex::new(SessionBroker::new()))
        .lock()
        .unwrap_or_else(|poison| poison.into_inner())
}

/// One pane's process handles (driver-owned; the broker only
/// remembers pids, which is what makes client disconnects unable
/// to close a master or signal a group).
#[cfg(unix)]
struct PaneProc {
    master: Option<std::fs::File>,
    child: Option<std::process::Child>,
}

/// Process-handle registry (parallel to the broker's pane table).
#[cfg(unix)]
static PROCS: std::sync::OnceLock<std::sync::Mutex<HashMap<u16, PaneProc>>> =
    std::sync::OnceLock::new();

#[cfg(unix)]
fn lock_procs() -> std::sync::MutexGuard<'static, HashMap<u16, PaneProc>> {
    PROCS
        .get_or_init(|| std::sync::Mutex::new(HashMap::new()))
        .lock()
        .unwrap_or_else(|poison| poison.into_inner())
}

/// Registry epoch: pane reader threads capture it at spawn and
/// exit when it changes (test resets only; production never bumps).
#[cfg(unix)]
static MUX_EPOCH: AtomicU64 = AtomicU64::new(0);

/// Serve-loop tick (broker poll, staging drain, reply drain).
const SERVE_TICK: std::time::Duration = std::time::Duration::from_millis(100);
/// PTY poll timeout inside pane reader threads.
#[cfg(unix)]
const PTY_POLL_MS: libc::c_int = 100;
/// Output EOF without a child exit latches an unknown exit past this.
#[cfg(unix)]
const EOF_GRACE_MS: u64 = 5_000;

/// Events from a connection's reader thread.
enum ConnEvent {
    /// One inbound frame.
    Frame(MuxFrame),
    /// Clean EOF (client went away).
    Closed,
    /// Protocol violation (fail-closed: drop the connection).
    Broken(String),
}

/// Read one pane's master until EOF and exit (unix reader thread).
/// `EIO`, `POLLHUP`, and read-zero all mean the same clean thing:
/// the slave side is gone. The child exit plus EOF together verify
/// the latch; an EOF lingering past [`EOF_GRACE_MS`] without an
/// exit records an unknown (`-1`) code so panes never hang in
/// limbo when grandchildren outlive the leader.
#[cfg(unix)]
fn pane_reader_thread(pane_id: u16, mut master: std::fs::File, epoch: u64) {
    use std::io::Read;
    use std::os::fd::AsRawFd;

    let fd = master.as_raw_fd();
    #[cfg(target_os = "linux")]
    let mut sampler = LinuxProcSampler::new(fd);
    let mut eof_at: Option<std::time::Instant> = None;
    // Sampling cadence (Linux `/proc` sampler only).
    #[cfg(target_os = "linux")]
    let mut ticks: u64 = 0;
    loop {
        if MUX_EPOCH.load(Ordering::Relaxed) != epoch {
            return;
        }
        // SAFETY: poll(2) on a live PTY fd with a live out-pointer.
        let mut poll_fd = libc::pollfd {
            fd,
            events: libc::POLLIN | libc::POLLHUP | libc::POLLERR,
            revents: 0,
        };
        let ready = unsafe { libc::poll(&mut poll_fd, 1, PTY_POLL_MS) };
        if ready < 0 {
            continue;
        }
        if poll_fd.revents & (libc::POLLHUP | libc::POLLERR) != 0 {
            lock_broker().pane_eof(pane_id);
            if eof_at.is_none() {
                eof_at = Some(std::time::Instant::now());
            }
        }
        if ready > 0 && poll_fd.revents & libc::POLLIN != 0 {
            let mut buf = [0u8; 8192];
            match master.read(&mut buf) {
                Ok(0) => {
                    lock_broker().pane_eof(pane_id);
                    if eof_at.is_none() {
                        eof_at = Some(std::time::Instant::now());
                    }
                }
                Ok(n) => {
                    eof_at = None;
                    lock_broker().pane_output(pane_id, &buf[..n], boot_ms());
                }
                Err(e) if e.kind() == std::io::ErrorKind::Interrupted => {}
                Err(_) => {
                    // EIO and friends: the slave is gone.
                    lock_broker().pane_eof(pane_id);
                    if eof_at.is_none() {
                        eof_at = Some(std::time::Instant::now());
                    }
                }
            }
        }
        // Exit observation plus periodic sampling.
        #[cfg(target_os = "linux")]
        {
            ticks += 1;
        }
        let mut procs = lock_procs();
        let mut exited_code: Option<i32> = None;
        if let Some(proc) = procs.get_mut(&pane_id) {
            if let Some(child) = proc.child.as_mut() {
                match child.try_wait() {
                    Ok(Some(status)) => {
                        exited_code = Some(status.code().unwrap_or(-1));
                    }
                    Ok(None) => {}
                    Err(_) => {
                        exited_code = Some(-1);
                    }
                }
                #[cfg(target_os = "linux")]
                if ticks.is_multiple_of(5) {
                    let pid = child.id();
                    let sample = sampler.sample(pid, boot_ms());
                    lock_broker().observe_sample(pane_id, &sample, boot_ms());
                }
            }
        }
        drop(procs);
        if let Some(code) = exited_code {
            // Reap promptly (no zombies), then verify the latch.
            let mut procs = lock_procs();
            if let Some(proc) = procs.get_mut(&pane_id) {
                if let Some(mut child) = proc.child.take() {
                    let _ = child.wait();
                }
            }
            lock_broker().pane_exited(pane_id, code, boot_ms());
            // EOF races the exit: one last drain settles it.
            let mut buf = [0u8; 8192];
            loop {
                match master.read(&mut buf) {
                    Ok(0) => break,
                    Ok(n) => lock_broker().pane_output(pane_id, &buf[..n], boot_ms()),
                    Err(_) => break,
                }
            }
            lock_broker().pane_eof(pane_id);
            lock_broker().pane_exited(pane_id, code, boot_ms());
            return;
        }
        if let Some(since) = eof_at {
            if since.elapsed().as_millis() as u64 >= EOF_GRACE_MS {
                lock_broker().pane_exited(pane_id, -1, boot_ms());
                return;
            }
        }
    }
}

/// Execute driver actions after a broker call.
fn execute_actions(actions: Vec<BrokerAction>) {
    for action in actions {
        match action {
            BrokerAction::SpawnPane {
                pane,
                cols,
                rows,
                argv,
                cwd,
                env,
            } => {
                execute_spawn(pane, cols, rows, &argv, &cwd, &env);
            }
            BrokerAction::ApplyWinsize { pane, cols, rows } => {
                #[cfg(unix)]
                {
                    let procs = lock_procs();
                    if let Some(proc) = procs.get(&pane) {
                        if let Some(master) = proc.master.as_ref() {
                            set_winsize(master, cols, rows);
                            signal_winch(master);
                        }
                    }
                }
                #[cfg(not(unix))]
                {
                    let _ = (pane, cols, rows);
                }
            }
            BrokerAction::KillTree { pane, pid, pgid } => {
                #[cfg(unix)]
                {
                    let _ = pane;
                    kill_tree(pid, pgid);
                }
                #[cfg(not(unix))]
                {
                    let _ = (pane, pid, pgid);
                }
            }
            BrokerAction::ReapPane { pane } => {
                #[cfg(unix)]
                {
                    if let Some(mut proc) = lock_procs().remove(&pane) {
                        proc.master.take();
                        if let Some(mut child) = proc.child.take() {
                            let _ = child.wait();
                        }
                    }
                }
                #[cfg(not(unix))]
                {
                    let _ = pane;
                }
            }
        }
    }
}

/// Spawn a pane's PTY and start its reader thread (unix). Anywhere
/// else the logical pane aborts with a machine-coded `ErrMsg`.
fn execute_spawn(
    pane: u16,
    cols: u16,
    rows: u16,
    argv: &[String],
    cwd: &str,
    env: &[(String, String)],
) {
    #[cfg(unix)]
    {
        match spawn_mux_pty(argv, cwd, env, cols, rows) {
            Ok(pty) => {
                let reader = match pty.master.try_clone() {
                    Ok(reader) => reader,
                    Err(e) => {
                        let actions = lock_broker().abort_pane(
                            pane,
                            codes::BAD_REQUEST,
                            format!("clone pane master: {e}"),
                        );
                        execute_actions(actions);
                        return;
                    }
                };
                lock_broker().attach_process(pane, pty.pid, pty.pgid);
                lock_procs().insert(
                    pane,
                    PaneProc {
                        master: Some(pty.master),
                        child: Some(pty.child),
                    },
                );
                let epoch = MUX_EPOCH.load(Ordering::Relaxed);
                if let Err(e) = std::thread::Builder::new()
                    .name(format!("mux-pty-{pane}"))
                    .spawn(move || pane_reader_thread(pane, reader, epoch))
                {
                    eprintln!("[mux] pane reader spawn failed: {e}");
                    // The pane survives without its pump (output
                    // simply never arrives); the spawn action is
                    // still complete. Reader-less panes exit via
                    // KillPane only.
                }
            }
            Err(e) => {
                let actions = lock_broker().abort_pane(pane, codes::BAD_REQUEST, e);
                execute_actions(actions);
            }
        }
    }
    #[cfg(not(unix))]
    {
        let _ = (cols, rows, argv, cwd, env);
        let actions = lock_broker().abort_pane(
            pane,
            codes::BAD_REQUEST,
            "pane PTYs are unix-only".to_string(),
        );
        execute_actions(actions);
    }
}

/// Serve one mux client on `stream` (binary frames after the
/// already-decoded `hello`; `pending` carries bytes the hello
/// read over-buffered). Returns when the client detaches,
/// disconnects, or violates the protocol — panes and leases
/// survive in the process broker for rejoiners.
pub fn serve_mux_session<S>(stream: S, hello: &MuxHello, pending: Vec<u8>) -> Result<(), String>
where
    S: std::io::Read + std::io::Write + super::CloneStream + ShutdownBoth + Send + 'static,
{
    ignore_sigpipe();
    let client_id = hello.client_id.clone();
    {
        let mut broker = lock_broker();
        // Re-hello replaces the slot (reconnect under one id).
        broker.remove_client(&client_id);
        broker
            .hello(hello, boot_ms())
            .map_err(|e| format!("mux hello: {}: {}", e.code, e.message))?;
    }
    let reader_stream = stream
        .clone_stream()
        .map_err(|e| format!("clone mux stream: {e}"))?;
    let (events, events_rx) = std::sync::mpsc::channel::<ConnEvent>();
    let reader = std::thread::Builder::new()
        .name(format!("mux-conn-{client_id}"))
        .spawn(move || {
            conn_reader_thread(reader_stream, pending, events);
        })
        .map_err(|e| format!("spawn mux reader: {e}"))?;
    let outcome = serve_mux_loop(stream, &client_id, events_rx);
    // The client is gone either way: free its slot (panes survive).
    lock_broker().remove_client(&client_id);
    let _ = reader.join();
    outcome
}

/// Blocking frame pump: connection reader thread.
fn conn_reader_thread<S>(
    mut stream: S,
    pending: Vec<u8>,
    events: std::sync::mpsc::Sender<ConnEvent>,
) where
    S: std::io::Read + Send + 'static,
{
    let mut decoder = FrameDecoder::new();
    if !pending.is_empty() {
        match decoder.push(&pending) {
            Ok(frames) => {
                for frame in frames {
                    if events.send(ConnEvent::Frame(frame)).is_err() {
                        return;
                    }
                }
            }
            Err(e) => {
                let _ = events.send(ConnEvent::Broken(e));
                return;
            }
        }
    }
    let mut buf = [0u8; 8192];
    loop {
        match stream.read(&mut buf) {
            Ok(0) => {
                let _ = events.send(ConnEvent::Closed);
                return;
            }
            Ok(n) => match decoder.push(&buf[..n]) {
                Ok(frames) => {
                    for frame in frames {
                        if events.send(ConnEvent::Frame(frame)).is_err() {
                            return;
                        }
                    }
                }
                Err(e) => {
                    let _ = events.send(ConnEvent::Broken(e));
                    return;
                }
            },
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => {}
            Err(_) => {
                let _ = events.send(ConnEvent::Closed);
                return;
            }
        }
    }
}

/// Write one client's outbox to its stream (false on disconnect).
fn flush_outbox<S: std::io::Write>(stream: &mut S, client_id: &str) -> bool {
    let frames = lock_broker().drain_outbox(client_id);
    for frame in frames {
        if stream.write_all(&frame.encode()).is_err() || stream.flush().is_err() {
            return false;
        }
    }
    true
}

/// One serve tick: broker poll plus staging/reply/winsize drains.
#[cfg(unix)]
fn serve_tick() {
    for action in lock_broker().poll(boot_ms()) {
        execute_actions(vec![action]);
    }
    // Staged stdin plus synthetic query replies flow to masters
    // (write errors mean the pane is dying; the reader observes).
    let panes = lock_broker().pane_ids();
    for pane in panes {
        let mut bytes = lock_broker().drain_replies(pane);
        bytes.extend_from_slice(&lock_broker().drain_input(pane));
        if bytes.is_empty() {
            continue;
        }
        let procs = lock_procs();
        if let Some(proc) = procs.get(&pane) {
            if let Some(master) = proc.master.as_ref() {
                use std::io::Write;
                // `Write` is implemented for `&File`: reborrow
                // mutably and write through the shared handle.
                let mut writer = master;
                let _ = writer.write_all(&bytes);
                let _ = writer.flush();
            }
        }
    }
}

/// One serve tick (non-unix: broker poll only; panes abort at spawn).
#[cfg(not(unix))]
fn serve_tick() {
    for action in lock_broker().poll(boot_ms()) {
        execute_actions(vec![action]);
    }
}

/// The per-connection serve loop (this thread owns the stream):
/// apply inbound frames, execute driver actions, flush the
/// outbox, and tick the broker. Ends on Detach (the client
/// vanishes from the broker), EOF, protocol breakage, or write
/// failure.
fn serve_mux_loop<S>(
    mut stream: S,
    client_id: &str,
    events: std::sync::mpsc::Receiver<ConnEvent>,
) -> Result<(), String>
where
    S: std::io::Read + std::io::Write + super::CloneStream + ShutdownBoth + Send + 'static,
{
    // The hello reply (plus any join catch-up) goes out first.
    if !flush_outbox(&mut stream, client_id) {
        return Ok(());
    }
    loop {
        match events.recv_timeout(SERVE_TICK) {
            Ok(ConnEvent::Frame(frame)) => {
                let actions = lock_broker().apply_frame(client_id, &frame, boot_ms());
                match actions {
                    Ok(actions) => execute_actions(actions),
                    Err(_) => {
                        // The `ErrMsg` reply already queued; keep
                        // serving (one bad frame never kills the
                        // connection — only undecodable ones do).
                    }
                }
                if lock_broker().client(client_id).is_none() {
                    // Detach removed the client: close quietly.
                    break;
                }
                if !flush_outbox(&mut stream, client_id) {
                    break;
                }
            }
            Ok(ConnEvent::Closed) => break,
            Ok(ConnEvent::Broken(e)) => {
                eprintln!("[mux] client {client_id} broke protocol: {e}");
                break;
            }
            Err(std::sync::mpsc::RecvTimeoutError::Timeout) => {
                serve_tick();
                if lock_broker().client(client_id).is_none() {
                    break;
                }
                if !flush_outbox(&mut stream, client_id) {
                    break;
                }
            }
            Err(std::sync::mpsc::RecvTimeoutError::Disconnected) => break,
        }
    }
    // Unblock the reader thread, then let the join reap it.
    let _ = stream.shutdown_both();
    Ok(())
}

/// Reset process mux state (tests only): SIGKILL every registry
/// child, reap them, drop every master, replace the broker, and
/// bump the epoch so stray reader threads exit instead of writing
/// into the fresh broker. Callers serialize end-to-end tests.
#[cfg(test)]
pub fn test_reset_mux_state() {
    #[cfg(unix)]
    {
        MUX_EPOCH.fetch_add(1, Ordering::Relaxed);
        let mut procs = lock_procs();
        for (_, mut proc) in procs.drain() {
            proc.master.take();
            if let Some(child) = proc.child.as_mut() {
                let _ = child.kill();
            }
            if let Some(mut child) = proc.child.take() {
                let _ = child.wait();
            }
        }
        drop(procs);
    }
    *lock_broker() = SessionBroker::new();
}

impl Default for SessionBroker {
    fn default() -> Self {
        SessionBroker::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hello(id: &str) -> MuxHello {
        MuxHello {
            client_id: id.to_string(),
            read_only: false,
            cols: 80,
            rows: 24,
            pane: None,
            last_gen: 0,
            last_seq: 0,
        }
    }

    fn hello_line(id: &str) -> String {
        format!(
            "{{\"type\":\"hello\",\"mux_protocol\":\"mux/v1\",\"client_id\":\"{id}\",\
             \"read_only\":false,\"cols\":80,\"rows\":24}}\n"
        )
    }

    fn control_frame(pane: u16, msg: &ControlMsg) -> MuxFrame {
        msg.frame(pane, 0).unwrap()
    }

    fn data_frame(pane: u16, payload: &[u8]) -> MuxFrame {
        MuxFrame {
            pane,
            seq: 0,
            kind: FrameKind::Data,
            payload: payload.to_vec(),
        }
    }

    fn decode_control(frame: &MuxFrame) -> ControlMsg {
        assert_eq!(frame.kind, FrameKind::Control);
        ControlMsg::decode(&frame.payload).unwrap()
    }

    fn create_pane(
        broker: &mut SessionBroker,
        client: &str,
        now_ms: u64,
    ) -> (u16, Vec<BrokerAction>) {
        // Pane ids come from a map: diff for the new one instead of
        // assuming any order.
        let before: std::collections::HashSet<u16> = broker.pane_ids().into_iter().collect();
        let frame = control_frame(
            0,
            &ControlMsg::CreatePane {
                cols: 80,
                rows: 24,
                argv: vec!["sh".to_string()],
                cwd: "/".to_string(),
                env: Vec::new(),
            },
        );
        let actions = broker.apply_frame(client, &frame, now_ms).unwrap();
        let pane = broker
            .pane_ids()
            .into_iter()
            .find(|id| !before.contains(id))
            .unwrap();
        (pane, actions)
    }

    fn register(broker: &mut SessionBroker, id: &str, now_ms: u64) {
        let hello = hello(id);
        broker.hello(&hello, now_ms).unwrap();
        broker.drain_outbox(id);
    }

    // -- frame codec --------------------------------------------------------

    #[test]
    fn frame_codec_roundtrips_all_kinds() {
        for kind in [
            FrameKind::Data,
            FrameKind::Resize,
            FrameKind::Control,
            FrameKind::Ack,
        ] {
            let frame = MuxFrame {
                pane: 0x1234,
                seq: 0x0102_0304_0506_0708,
                kind,
                payload: vec![9, 8, 7],
            };
            let bytes = frame.encode();
            assert_eq!(bytes.len(), MUX_HEADER_LEN + 3);
            assert_eq!(
                u32::from_be_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]),
                18
            );
            let (back, used) = MuxFrame::decode(&bytes).unwrap();
            assert_eq!(used, bytes.len());
            assert_eq!(back, frame);
        }
    }

    #[test]
    fn frame_decode_rejects_short_bad_oversized_unknown() {
        assert!(MuxFrame::decode(&[0u8; MUX_HEADER_LEN - 1]).is_err());
        let mut short_len = vec![0u8; MUX_HEADER_LEN];
        short_len[3] = (MUX_HEADER_LEN as u8) - 1;
        assert!(MuxFrame::decode(&short_len).is_err());
        let mut huge = vec![0u8; MUX_HEADER_LEN];
        huge[0..4].copy_from_slice(&((MUX_FRAME_MAX + 1) as u32).to_be_bytes());
        let err = MuxFrame::decode(&huge).unwrap_err();
        assert!(err.contains("exceeds"), "{err}");
        let mut truncated = MuxFrame {
            pane: 1,
            seq: 2,
            kind: FrameKind::Data,
            payload: vec![1, 2, 3, 4],
        }
        .encode();
        truncated.pop();
        assert!(MuxFrame::decode(&truncated).is_err());
        let mut bad_kind = MuxFrame {
            pane: 1,
            seq: 2,
            kind: FrameKind::Data,
            payload: Vec::new(),
        }
        .encode();
        bad_kind[14] = 9;
        assert!(MuxFrame::decode(&bad_kind).is_err());
    }

    #[test]
    fn frame_decoder_splits_batches_and_fails_closed() {
        let first = MuxFrame {
            pane: 1,
            seq: 7,
            kind: FrameKind::Data,
            payload: vec![1, 2, 3],
        };
        let second = MuxFrame {
            pane: 2,
            seq: 8,
            kind: FrameKind::Ack,
            payload: encode_ack(41),
        };
        // One-byte splits reassemble.
        let mut decoder = FrameDecoder::new();
        let mut frames = Vec::new();
        for byte in first.encode() {
            frames.extend(decoder.push(&[byte]).unwrap());
        }
        assert_eq!(frames, vec![first.clone()]);
        // One push can carry two frames.
        let mut both = first.encode();
        both.extend_from_slice(&second.encode());
        let mut decoder = FrameDecoder::new();
        assert_eq!(decoder.push(&both).unwrap(), vec![first, second]);
        // A bad kind fails the decoder closed.
        let mut bad = MuxFrame {
            pane: 0,
            seq: 0,
            kind: FrameKind::Data,
            payload: Vec::new(),
        }
        .encode();
        bad[14] = 0xff;
        assert!(decoder.push(&bad).is_err());
    }

    #[test]
    fn resize_ack_codec_roundtrip_and_rejects_short() {
        assert_eq!(decode_resize(&encode_resize(100, 31)).unwrap(), (100, 31));
        assert!(decode_resize(&[0, 1, 2]).is_err());
        assert_eq!(decode_ack(&encode_ack(u64::MAX)).unwrap(), u64::MAX);
        assert!(decode_ack(&[1, 2]).is_err());
    }

    #[test]
    fn control_frame_wraps_decodes_and_caps_payload() {
        let msg = ControlMsg::Ping { nonce: 1234 };
        let frame = msg.frame(9, 55).unwrap();
        assert_eq!(frame.pane, 9);
        assert_eq!(frame.seq, 55);
        assert_eq!(ControlMsg::decode(&frame.payload).unwrap(), msg);
        let huge = ControlMsg::ErrMsg {
            code: codes::BAD_REQUEST.to_string(),
            message: "x".repeat(MUX_FRAME_MAX),
        };
        assert!(huge.frame(0, 0).is_err());
    }

    // -- hello --------------------------------------------------------------

    #[test]
    fn hello_line_detected_before_exec_decode() {
        assert!(is_mux_hello(&hello_line("a")));
        assert!(is_mux_hello(
            "{\"type\":\"hello\",\"mux_protocol\":\"mux/v1\"}\n"
        ));
        // Legacy exec lines never match.
        assert!(!is_mux_hello(
            "{\"argv\":[],\"cwd\":\"/\",\"env\":[],\"timeout_secs\":1}\n"
        ));
        assert!(!is_mux_hello("not json\n"));
        assert!(!is_mux_hello("{\"type\":\"hello\"}\n"));
        assert!(!is_mux_hello(&format!(
            "{{\"type\":\"hello\",\"mux_protocol\":\"mux/v1\",\"pad\":\"{}\"}}\n",
            "x".repeat(MUX_HELLO_MAX)
        )));
    }

    #[test]
    fn decode_mux_hello_validates_fields() {
        let hello = decode_mux_hello(&hello_line("cli-1")).unwrap();
        assert_eq!(hello.client_id, "cli-1");
        assert!(!hello.read_only);
        assert_eq!((hello.cols, hello.rows), (80, 24));
        let bad_protocol = hello_line("a").replace("mux/v1", "mux/v9");
        assert!(decode_mux_hello(&bad_protocol).is_err());
        let empty_id = hello_line("a").replace("\"client_id\":\"a\"", "\"client_id\":\"\"");
        assert!(decode_mux_hello(&empty_id).is_err());
        let long_id = hello_line("a").replace(
            "\"client_id\":\"a\"",
            &format!("\"client_id\":\"{}\"", "c".repeat(CLIENT_ID_MAX + 1)),
        );
        assert!(decode_mux_hello(&long_id).is_err());
        let bad_dims = hello_line("a").replace("\"cols\":80", "\"cols\":0");
        assert!(decode_mux_hello(&bad_dims).is_err());
        // A non-hello control line is not a session opener.
        assert!(decode_mux_hello("{\"type\":\"detach\"}\n").is_err());
        assert!(decode_mux_hello("{\"type\":\"hello\"}\n").is_err());
    }

    // -- broker: hello --------------------------------------------------------

    #[test]
    fn broker_hello_welcomes_rehello_replaces_slot() {
        let mut broker = SessionBroker::new();
        broker.hello(&hello("a"), 1000).unwrap();
        let frames = broker.drain_outbox("a");
        assert_eq!(frames.len(), 1);
        let ControlMsg::Welcome {
            slot_token,
            membership_gen,
            panes,
            heartbeat_ms,
        } = decode_control(&frames[0])
        else {
            panic!("want Welcome");
        };
        assert_eq!(slot_token.len(), 32);
        assert!(slot_token.chars().all(|ch| ch.is_ascii_hexdigit()));
        assert_eq!(membership_gen, 0);
        assert!(panes.is_empty());
        assert_eq!(heartbeat_ms, ACTIVITY_HEARTBEAT_MS);
        let first_slot = broker.client("a").unwrap().slot;
        // Re-hello replaces the slot (reconnect under one id).
        broker.hello(&hello("a"), 2000).unwrap();
        assert_ne!(broker.client("a").unwrap().slot, first_slot);
        assert_eq!(broker.client_count(), 1);
    }

    #[test]
    fn broker_hello_join_catchup_and_no_such_pane() {
        let mut broker = SessionBroker::new();
        register(&mut broker, "a", 1000);
        let (pane, _) = create_pane(&mut broker, "a", 1000);
        broker.drain_outbox("a");
        // Joining an existing pane attaches (empty delta, no frames).
        let mut join = hello("b");
        join.pane = Some(pane);
        broker.hello(&join, 2000).unwrap();
        assert_eq!(broker.client("b").unwrap().attached, Some(pane));
        let frames = broker.drain_outbox("b");
        assert!(matches!(
            decode_control(&frames[0]),
            ControlMsg::Welcome { .. }
        ));
        // Joining a missing pane errors but stays connected.
        let mut missing = hello("c");
        missing.pane = Some(999);
        broker.hello(&missing, 2000).unwrap();
        assert_eq!(broker.client("c").unwrap().attached, None);
        let frames = broker.drain_outbox("c");
        assert_eq!(frames.len(), 2);
        let ControlMsg::ErrMsg { code, .. } = decode_control(&frames[1]) else {
            panic!("want ErrMsg");
        };
        assert_eq!(code, codes::NO_SUCH_PANE);
    }

    #[test]
    fn slot_tokens_unique_across_hellos() {
        let mut broker = SessionBroker::new();
        broker.hello(&hello("a"), 1000).unwrap();
        broker.hello(&hello("b"), 1000).unwrap();
        assert_ne!(
            broker.client("a").unwrap().slot,
            broker.client("b").unwrap().slot
        );
    }

    // -- broker: panes --------------------------------------------------------

    #[test]
    fn create_pane_claims_spawns_and_attaches() {
        let mut broker = SessionBroker::new();
        register(&mut broker, "a", 1000);
        let gen_before = broker.membership_gen();
        let (pane, actions) = create_pane(&mut broker, "a", 1000);
        assert_eq!(actions.len(), 1);
        let BrokerAction::SpawnPane {
            pane: spawn,
            cols,
            rows,
            argv,
            cwd,
            env,
        } = &actions[0]
        else {
            panic!("want SpawnPane");
        };
        assert_eq!(*spawn, pane);
        assert_eq!((*cols, *rows), (80, 24));
        assert_eq!(argv, &vec!["sh".to_string()]);
        assert_eq!(cwd, "/");
        assert!(env.is_empty());
        // Creator holds the lease at epoch 1 and attaches.
        let held = broker.pane(pane).unwrap().lease.holder().unwrap();
        assert_eq!(held.client_id, "a");
        assert_eq!(held.epoch, 1);
        assert_eq!(held.last_beat_ms, 1000);
        assert_eq!(broker.pane(pane).unwrap().lease.epoch(), 1);
        assert_eq!(broker.client("a").unwrap().attached, Some(pane));
        assert_eq!(broker.membership_gen(), gen_before + 1);
        // Fresh screens resync (empty ring snapshots, atomically).
        let frames = broker.drain_outbox("a");
        assert_eq!(frames.len(), 1);
        assert!(matches!(
            decode_control(&frames[0]),
            ControlMsg::Resync { .. }
        ));
    }

    #[test]
    fn create_pane_resyncs_on_dim_mismatch() {
        let mut broker = SessionBroker::new();
        register(&mut broker, "a", 1000);
        let frame = control_frame(
            0,
            &ControlMsg::CreatePane {
                cols: 100,
                rows: 30,
                argv: vec!["sh".to_string()],
                cwd: "/".to_string(),
                env: Vec::new(),
            },
        );
        broker.apply_frame("a", &frame, 1000).unwrap();
        let frames = broker.drain_outbox("a");
        assert_eq!(frames.len(), 1);
        let ControlMsg::Resync { pane, snapshot } = decode_control(&frames[0]) else {
            panic!("want Resync");
        };
        assert_eq!(pane, broker.pane_ids()[0]);
        assert_eq!((snapshot.cols, snapshot.rows), (100, 30));
    }

    #[test]
    fn create_pane_rejects_observer_empty_argv_bad_dims() {
        let mut broker = SessionBroker::new();
        register(&mut broker, "a", 1000);
        let mut ro = hello("ro");
        ro.read_only = true;
        broker.hello(&ro, 1000).unwrap();
        broker.drain_outbox("ro");
        let spec = |cols, rows, argv: Vec<String>| {
            control_frame(
                0,
                &ControlMsg::CreatePane {
                    cols,
                    rows,
                    argv,
                    cwd: "/".to_string(),
                    env: Vec::new(),
                },
            )
        };
        let err = broker
            .apply_frame("ro", &spec(80, 24, vec!["sh".to_string()]), 1000)
            .unwrap_err();
        assert_eq!(err.code, codes::READ_ONLY);
        let err = broker
            .apply_frame("a", &spec(80, 24, Vec::new()), 1000)
            .unwrap_err();
        assert_eq!(err.code, codes::BAD_REQUEST);
        let err = broker
            .apply_frame("a", &spec(0, 24, vec!["sh".to_string()]), 1000)
            .unwrap_err();
        assert_eq!(err.code, codes::BAD_REQUEST);
        assert_eq!(broker.pane_count(), 0);
        // Every rejection also queued an ErrMsg reply.
        for frame in broker.drain_outbox("a") {
            assert!(matches!(decode_control(&frame), ControlMsg::ErrMsg { .. }));
        }
    }

    #[test]
    fn pane_table_evicts_exited_then_full() {
        let mut broker = SessionBroker::new();
        register(&mut broker, "a", 1000);
        for _ in 0..MAX_PANES {
            create_pane(&mut broker, "a", 1000);
        }
        assert_eq!(broker.pane_count(), MAX_PANES);
        let full = control_frame(
            0,
            &ControlMsg::CreatePane {
                cols: 80,
                rows: 24,
                argv: vec!["sh".to_string()],
                cwd: "/".to_string(),
                env: Vec::new(),
            },
        );
        let err = broker.apply_frame("a", &full, 1000).unwrap_err();
        assert_eq!(err.code, codes::PANE_FULL);
        // Exit one pane: the next create evicts it (ReapPane) first.
        let victim = broker.pane_ids()[0];
        broker.pane_eof(victim);
        broker.pane_exited(victim, 0, 1000);
        let actions = broker.apply_frame("a", &full, 2000).unwrap();
        assert_eq!(actions.len(), 2);
        assert!(matches!(
            actions[0],
            BrokerAction::ReapPane { pane } if pane == victim
        ));
        assert!(matches!(actions[1], BrokerAction::SpawnPane { .. }));
        assert_eq!(broker.pane_count(), MAX_PANES);
    }

    #[test]
    fn kill_pane_tree_reap_and_reject() {
        let mut broker = SessionBroker::new();
        register(&mut broker, "a", 1000);
        let (pane, _) = create_pane(&mut broker, "a", 1000);
        let kill = control_frame(0, &ControlMsg::KillPane { pane });
        // Live with a process identity: tree-kill action.
        broker.attach_process(pane, 4242, 4242);
        let actions = broker.apply_frame("a", &kill, 1000).unwrap();
        assert_eq!(
            actions,
            vec![BrokerAction::KillTree {
                pane,
                pid: 4242,
                pgid: 4242,
            }]
        );
        assert!(broker.pane(pane).is_some());
        // Logical (unspawned) pane: direct reap.
        let (logical, _) = create_pane(&mut broker, "a", 1000);
        let kill = control_frame(0, &ControlMsg::KillPane { pane: logical });
        let actions = broker.apply_frame("a", &kill, 1000).unwrap();
        assert_eq!(actions, vec![BrokerAction::ReapPane { pane: logical }]);
        assert!(broker.pane(logical).is_none());
        // Exited pane: reap as well.
        broker.pane_eof(pane);
        broker.pane_exited(pane, 0, 1000);
        let kill = control_frame(0, &ControlMsg::KillPane { pane });
        let actions = broker.apply_frame("a", &kill, 1000).unwrap();
        assert_eq!(actions, vec![BrokerAction::ReapPane { pane }]);
        // Missing pane + observer rejection.
        let kill = control_frame(0, &ControlMsg::KillPane { pane: 777 });
        let err = broker.apply_frame("a", &kill, 1000).unwrap_err();
        assert_eq!(err.code, codes::NO_SUCH_PANE);
        let mut ro = hello("ro");
        ro.read_only = true;
        broker.hello(&ro, 1000).unwrap();
        let (pane, _) = create_pane(&mut broker, "a", 1000);
        let kill = control_frame(0, &ControlMsg::KillPane { pane });
        let err = broker.apply_frame("ro", &kill, 1000).unwrap_err();
        assert_eq!(err.code, codes::READ_ONLY);
    }

    // -- broker: input, leases -------------------------------------------------

    #[test]
    fn input_stages_and_credit_cap_drops() {
        let mut broker = SessionBroker::new();
        register(&mut broker, "a", 1000);
        let (pane, _) = create_pane(&mut broker, "a", 1000);
        broker
            .apply_frame("a", &data_frame(pane, b"echo hi\n"), 1000)
            .unwrap();
        assert_eq!(broker.drain_input(pane), b"echo hi\n");
        assert!(broker.drain_input(pane).is_empty());
        // Past the in-credit cap bytes drop and count.
        let flood = vec![b'x'; IN_CREDIT_BYTES + 7];
        let err = broker
            .apply_frame("a", &data_frame(pane, &flood), 1000)
            .unwrap_err();
        assert_eq!(err.code, codes::INPUT_FULL);
        assert_eq!(broker.pane(pane).unwrap().input_dropped, 7);
        assert_eq!(broker.drain_input(pane).len(), IN_CREDIT_BYTES);
    }

    #[test]
    fn writes_reject_observer_and_non_holder() {
        let mut broker = SessionBroker::new();
        register(&mut broker, "a", 1000);
        register(&mut broker, "b", 1000);
        let mut ro = hello("ro");
        ro.read_only = true;
        broker.hello(&ro, 1000).unwrap();
        broker.drain_outbox("ro");
        let (pane, _) = create_pane(&mut broker, "a", 1000);
        let err = broker
            .apply_frame("ro", &data_frame(pane, b"x"), 1000)
            .unwrap_err();
        assert_eq!(err.code, codes::READ_ONLY);
        let err = broker
            .apply_frame("b", &data_frame(pane, b"x"), 1000)
            .unwrap_err();
        assert_eq!(err.code, codes::NOT_WRITER);
        // Missing panes fail before the lease check.
        let err = broker
            .apply_frame("a", &data_frame(777, b"x"), 1000)
            .unwrap_err();
        assert_eq!(err.code, codes::NO_SUCH_PANE);
    }

    #[test]
    fn lease_auto_claim_takeover_handoff_expiry() {
        let mut broker = SessionBroker::new();
        register(&mut broker, "a", 1000);
        register(&mut broker, "b", 1000);
        let (pane, _) = create_pane(&mut broker, "a", 1000);
        // Handoff frees; the next writer auto-claims at epoch + 1.
        let handoff = control_frame(0, &ControlMsg::Handoff { pane });
        broker.apply_frame("a", &handoff, 1000).unwrap();
        assert!(broker.pane(pane).unwrap().lease.holder().is_none());
        broker
            .apply_frame("b", &data_frame(pane, b"x"), 2000)
            .unwrap();
        let held = broker.pane(pane).unwrap().lease.holder().unwrap();
        assert_eq!((held.client_id.as_str(), held.epoch), ("b", 2));
        // Non-holders cannot hand off.
        let err = broker.apply_frame("a", &handoff, 2000).unwrap_err();
        assert_eq!(err.code, codes::NOT_WRITER);
        // Takeover revokes, bumps, attaches, and notifies the revoked.
        broker.drain_outbox("a");
        broker.drain_outbox("b");
        let takeover = control_frame(0, &ControlMsg::Takeover { pane });
        broker.apply_frame("a", &takeover, 3000).unwrap();
        let held = broker.pane(pane).unwrap().lease.holder().unwrap();
        assert_eq!((held.client_id.as_str(), held.epoch), ("a", 3));
        assert_eq!(broker.client("a").unwrap().attached, Some(pane));
        let notes = broker.drain_outbox("b");
        assert!(
            notes.iter().any(|frame| matches!(
                decode_control(frame),
                ControlMsg::ActivityUpdate { detail, .. }
                    if detail == "writer-takeover:b"
            )),
            "revoked holder learns via activity note"
        );
        // Silence past 15 s expires the lease (strictly greater).
        assert!(broker.poll(3000 + LEASE_EXPIRY_MS).is_empty());
        assert!(broker.pane(pane).unwrap().lease.holder().is_some());
        broker.poll(3000 + LEASE_EXPIRY_MS + 1);
        assert!(broker.pane(pane).unwrap().lease.holder().is_none());
        // A beat before expiry keeps the holder.
        broker
            .apply_frame("a", &data_frame(pane, b"y"), 4000)
            .unwrap();
        broker.poll(4000 + LEASE_EXPIRY_MS);
        assert!(broker.pane(pane).unwrap().lease.holder().is_some());
    }

    #[test]
    fn ping_pongs_and_beats_held_leases() {
        let mut broker = SessionBroker::new();
        register(&mut broker, "a", 1000);
        let (pane, _) = create_pane(&mut broker, "a", 1000);
        broker.drain_outbox("a");
        let ping = control_frame(0, &ControlMsg::Ping { nonce: 77 });
        broker.apply_frame("a", &ping, 9000).unwrap();
        let frames = broker.drain_outbox("a");
        assert_eq!(frames.len(), 1);
        assert_eq!(decode_control(&frames[0]), ControlMsg::Pong { nonce: 77 });
        assert_eq!(
            broker
                .pane(pane)
                .unwrap()
                .lease
                .holder()
                .unwrap()
                .last_beat_ms,
            9000
        );
    }

    #[test]
    fn detach_removes_client_keeps_panes() {
        let mut broker = SessionBroker::new();
        register(&mut broker, "a", 1000);
        let (pane, _) = create_pane(&mut broker, "a", 1000);
        let detach = control_frame(0, &ControlMsg::Detach {});
        broker.apply_frame("a", &detach, 1000).unwrap();
        assert!(broker.client("a").is_none());
        assert_eq!(broker.client_count(), 0);
        // Panes and their journals survive the disconnect.
        assert_eq!(broker.pane_count(), 1);
        assert!(broker.pane(pane).is_some());
        assert!(broker.pane(pane).unwrap().lease.holder().is_none());
    }

    #[test]
    fn remove_client_frees_leases() {
        let mut broker = SessionBroker::new();
        register(&mut broker, "a", 1000);
        let (pane, _) = create_pane(&mut broker, "a", 1000);
        assert!(broker.pane(pane).unwrap().lease.holder().is_some());
        broker.remove_client("a");
        assert!(broker.pane(pane).unwrap().lease.holder().is_none());
        assert!(broker.pane(pane).is_some());
    }

    #[test]
    fn client_server_messages_rejected() {
        let mut broker = SessionBroker::new();
        register(&mut broker, "a", 1000);
        for msg in [
            ControlMsg::Hello {
                mux_protocol: MUX_PROTOCOL.to_string(),
                client_id: "x".to_string(),
                read_only: false,
                cols: 80,
                rows: 24,
                pane: None,
                last_gen: 0,
                last_seq: 0,
            },
            ControlMsg::Pong { nonce: 1 },
            ControlMsg::ErrMsg {
                code: codes::BAD_REQUEST.to_string(),
                message: "nope".to_string(),
            },
        ] {
            let frame = control_frame(0, &msg);
            let err = broker.apply_frame("a", &frame, 1000).unwrap_err();
            assert_eq!(err.code, codes::BAD_REQUEST);
        }
        assert!(broker.drain_outbox("a").len() >= 3);
    }

    #[test]
    fn unknown_client_frames_rejected() {
        let mut broker = SessionBroker::new();
        let err = broker
            .apply_frame("ghost", &data_frame(0, b"x"), 1000)
            .unwrap_err();
        assert_eq!(err.code, codes::BAD_REQUEST);
    }

    // -- broker: output, resize, acks ------------------------------------------

    #[test]
    fn output_broadcasts_and_slow_forces_resync() {
        let mut broker = SessionBroker::new();
        register(&mut broker, "a", 1000);
        let (pane, _) = create_pane(&mut broker, "a", 1000);
        broker.drain_outbox("a");
        let mut join = hello("b");
        join.pane = Some(pane);
        broker.hello(&join, 1000).unwrap();
        broker.drain_outbox("b");
        broker.pane_output(pane, b"hi", 1000);
        for client in ["a", "b"] {
            let frames = broker.drain_outbox(client);
            assert_eq!(frames.len(), 1);
            assert_eq!(frames[0].kind, FrameKind::Data);
            assert_eq!(frames[0].payload, b"hi");
        }
        // An undrained outbox past 256 frames resets to the latest
        // delta instead of growing without bound.
        for _ in 0..SLOW_SUBSCRIBER_FRAMES {
            broker.pane_output(pane, b"x", 1000);
        }
        broker.pane_output(pane, b"y", 1000);
        let frames = broker.drain_outbox("a");
        assert_eq!(frames.len(), 1);
        assert_eq!(frames[0].kind, FrameKind::Data);
        assert_eq!(frames[0].payload, b"y");
    }

    #[test]
    fn resize_debounce_applies_trailing_and_resyncs() {
        let mut broker = SessionBroker::new();
        register(&mut broker, "a", 1000);
        let (pane, _) = create_pane(&mut broker, "a", 1000);
        broker.drain_outbox("a");
        let resize = |cols, rows| MuxFrame {
            pane,
            seq: 0,
            kind: FrameKind::Resize,
            payload: encode_resize(cols, rows),
        };
        // First resize applies immediately (winsize + resync).
        let actions = broker.apply_frame("a", &resize(100, 30), 1000).unwrap();
        assert_eq!(
            actions,
            vec![BrokerAction::ApplyWinsize {
                pane,
                cols: 100,
                rows: 30,
            }]
        );
        assert_eq!(
            (
                broker.pane(pane).unwrap().cols,
                broker.pane(pane).unwrap().rows
            ),
            (100, 30)
        );
        let frames = broker.drain_outbox("a");
        assert_eq!(frames.len(), 1);
        assert!(matches!(
            decode_control(&frames[0]),
            ControlMsg::Resync { .. }
        ));
        // Same size is a no-op; a rapid second resize debounces.
        assert!(broker
            .apply_frame("a", &resize(100, 30), 1010)
            .unwrap()
            .is_empty());
        assert!(broker
            .apply_frame("a", &resize(90, 28), 1020)
            .unwrap()
            .is_empty());
        assert!(broker.poll(1030).is_empty());
        // The trailing edge fires once the window elapses.
        let actions = broker.poll(1000 + RESIZE_DEBOUNCE_MS);
        assert_eq!(
            actions,
            vec![BrokerAction::ApplyWinsize {
                pane,
                cols: 90,
                rows: 28,
            }]
        );
        assert!(broker.poll(2000).is_empty());
        // Bad dims and exited panes reject.
        let err = broker.apply_frame("a", &resize(0, 28), 2000).unwrap_err();
        assert_eq!(err.code, codes::BAD_REQUEST);
        broker.pane_eof(pane);
        broker.pane_exited(pane, 0, 2000);
        let err = broker.apply_frame("a", &resize(80, 24), 2000).unwrap_err();
        assert_eq!(err.code, codes::NO_SUCH_PANE);
    }

    #[test]
    fn ack_prunes_sent_log() {
        let mut broker = SessionBroker::new();
        register(&mut broker, "a", 1000);
        let (pane, _) = create_pane(&mut broker, "a", 1000);
        broker.drain_outbox("a");
        broker.pane_output(pane, b"one", 1000);
        broker.pane_output(pane, b"two", 1000);
        assert!(broker.client("a").unwrap().inflight() > 0);
        let frames = broker.drain_outbox("a");
        assert_eq!(frames.len(), 2);
        let ack = MuxFrame {
            pane,
            seq: 0,
            kind: FrameKind::Ack,
            payload: encode_ack(frames[1].seq),
        };
        broker.apply_frame("a", &ack, 1000).unwrap();
        assert_eq!(broker.client("a").unwrap().inflight(), 0);
        // Stale acks are harmless no-ops.
        let stale = MuxFrame {
            pane,
            seq: 0,
            kind: FrameKind::Ack,
            payload: encode_ack(0),
        };
        broker.apply_frame("a", &stale, 1000).unwrap();
    }

    #[test]
    fn exit_latches_only_verified_and_broadcasts() {
        let mut broker = SessionBroker::new();
        register(&mut broker, "a", 1000);
        let (pane, _) = create_pane(&mut broker, "a", 1000);
        broker.drain_outbox("a");
        // Exit without EOF never latches.
        broker.pane_exited(pane, 3, 1000);
        assert!(broker.pane(pane).unwrap().exited.is_none());
        assert!(!broker.pane(pane).unwrap().tracker.is_terminal());
        // EOF + exit latches, frees the lease, broadcasts once.
        broker.pane_eof(pane);
        broker.pane_exited(pane, 3, 1000);
        assert_eq!(broker.pane(pane).unwrap().exited, Some(3));
        assert_eq!(
            broker.pane(pane).unwrap().tracker.state(),
            ActivityState::Errored
        );
        assert!(broker.pane(pane).unwrap().lease.holder().is_none());
        let frames = broker.drain_outbox("a");
        assert_eq!(frames.len(), 1);
        let ControlMsg::ActivityUpdate { state, detail, .. } = decode_control(&frames[0]) else {
            panic!("want ActivityUpdate");
        };
        assert_eq!(state, ActivityState::Errored);
        assert_eq!(detail, "exit 3");
        // Input to exited panes rejects.
        let err = broker
            .apply_frame("a", &data_frame(pane, b"x"), 1000)
            .unwrap_err();
        assert_eq!(err.code, codes::NO_SUCH_PANE);
    }

    // -- activity ---------------------------------------------------------------

    #[test]
    fn activity_hysteresis_idle_working_blocked_idle() {
        let mut tracker = ActivityTracker::new(0);
        assert_eq!(tracker.state(), ActivityState::Idle);
        // A lone burst is not work yet.
        tracker.observe_output(100);
        assert_eq!(tracker.state(), ActivityState::Idle);
        assert!(!tracker.poll(200).0);
        // Sustained output past 500 ms latches Working.
        tracker.observe_output(100 + ACTIVITY_WORKING_MS);
        assert_eq!(tracker.state(), ActivityState::Working);
        // Quiet past 3 s decays to Blocked, past 10 s to Idle.
        let (changed, _) = tracker.poll(100 + ACTIVITY_WORKING_MS + ACTIVITY_BLOCKED_MS);
        assert!(changed);
        assert_eq!(tracker.state(), ActivityState::Blocked);
        let (changed, _) = tracker.poll(100 + ACTIVITY_WORKING_MS + ACTIVITY_IDLE_MS);
        assert!(changed);
        assert_eq!(tracker.state(), ActivityState::Idle);
        // Output from Blocked returns straight to Working.
        tracker.observe_output(10_700);
        tracker.observe_output(10_700 + ACTIVITY_WORKING_MS);
        assert_eq!(tracker.state(), ActivityState::Working);
        tracker.poll(10_700 + ACTIVITY_WORKING_MS + ACTIVITY_BLOCKED_MS);
        assert_eq!(tracker.state(), ActivityState::Blocked);
        tracker.observe_output(10_700 + ACTIVITY_WORKING_MS + ACTIVITY_BLOCKED_MS + 1);
        assert_eq!(tracker.state(), ActivityState::Working);
    }

    #[test]
    fn activity_cpu_ticks_heartbeats_and_terminal_latch() {
        let mut tracker = ActivityTracker::new(0);
        let live = |ticks| ProcSample {
            alive: true,
            utime_ticks: ticks,
            stime_ticks: 0,
            starttime_ticks: 1,
            wchan: String::new(),
            fg_pgid: None,
        };
        // Advancing CPU ticks count as progress.
        tracker.observe_sample(100, &live(10));
        tracker.observe_sample(100 + ACTIVITY_WORKING_MS, &live(20));
        assert_eq!(tracker.state(), ActivityState::Working);
        // Dead samples never latch anything.
        let mut idle = ActivityTracker::new(0);
        idle.observe_sample(
            100,
            &ProcSample {
                alive: false,
                utime_ticks: 99,
                stime_ticks: 99,
                starttime_ticks: 1,
                wchan: String::new(),
                fg_pgid: None,
            },
        );
        assert_eq!(idle.state(), ActivityState::Idle);
        // Heartbeats fire every 30 s without changing state.
        let mut beats = ActivityTracker::new(0);
        assert!(!beats.poll(ACTIVITY_HEARTBEAT_MS - 1).1);
        let (changed, heartbeat) = beats.poll(ACTIVITY_HEARTBEAT_MS);
        assert!(heartbeat);
        assert!(!changed);
        // Unverified exits never latch; verified ones freeze the state.
        tracker.observe_exit(0, false);
        assert!(!tracker.is_terminal());
        tracker.observe_exit(1, true);
        assert!(tracker.is_terminal());
        assert_eq!(tracker.state(), ActivityState::Errored);
        tracker.observe_output(ACTIVITY_HEARTBEAT_MS + 1);
        assert_eq!(tracker.state(), ActivityState::Errored);
    }

    #[test]
    fn pty_markers_detect_prompts() {
        assert_eq!(
            detect_pty_markers(b"Password: "),
            vec![PtyMarker::PasswordPrompt]
        );
        assert_eq!(
            detect_pty_markers(b"are you sure [y/N]? "),
            vec![PtyMarker::ConfirmPrompt]
        );
        assert!(detect_pty_markers(b"ordinary output\n").is_empty());
    }

    #[test]
    fn debouncer_first_immediate_trailing_once() {
        let mut debouncer = ResizeDebouncer::new();
        assert_eq!(debouncer.offer(0, 80, 24), Some((80, 24)));
        assert_eq!(debouncer.offer(10, 100, 30), None);
        assert_eq!(debouncer.poll(20), None);
        assert_eq!(debouncer.poll(RESIZE_DEBOUNCE_MS), Some((100, 30)));
        assert_eq!(debouncer.poll(RESIZE_DEBOUNCE_MS + 1), None);
    }
}
