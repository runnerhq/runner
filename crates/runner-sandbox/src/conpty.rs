//! Windows pseudo-console (ConPTY) sessions for container PTYs.
//!
//! [`CloseOrderTracker`] (cross-platform, pure) enforces the only safe
//! teardown order: drain the reader, join it, and only then close
//! the console — closing first strands the reader in its blocking
//! read forever. The Windows-only session type owns the pipes,
//! console, child, and reader thread behind that order.

use std::fmt;

/// Teardown-order phase: `Running` -> `DrainRequested` -> `Drained`
/// -> `ConsoleClosed`. Every transition is explicit so a misordered
/// close fails loudly instead of hanging a reader thread.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ClosePhase {
    /// Session pumps output.
    Running,
    /// Closer asked the reader to stop (`CancelIoEx` issued).
    DrainRequested,
    /// Reader observed EOF/cancel and exited; join complete.
    Drained,
    /// `ClosePseudoConsole` ran off the reader thread.
    ConsoleClosed,
}

/// Pure teardown-order state machine shared by every PTY driver that
/// must drain before it closes (ConPTY today; the logic is platform
/// free so the ordering itself stays unit-testable everywhere).
#[derive(Debug)]
pub struct CloseOrderTracker {
    phase: ClosePhase,
}

impl CloseOrderTracker {
    /// Fresh tracker in [`ClosePhase::Running`].
    pub fn new() -> Self {
        CloseOrderTracker {
            phase: ClosePhase::Running,
        }
    }

    /// Current phase.
    pub fn phase(&self) -> ClosePhase {
        self.phase
    }

    /// Closer side: stop the pump (`CancelIoEx` on the output pipe).
    /// Only from [`ClosePhase::Running`].
    pub fn request_drain(&mut self) -> Result<(), String> {
        if self.phase != ClosePhase::Running {
            return Err(format!(
                "PTY close out of order: request_drain from {:?}",
                self.phase
            ));
        }
        self.phase = ClosePhase::DrainRequested;
        Ok(())
    }

    /// Reader side: the pump observed EOF/cancel and exited (the
    /// closer joins the thread before recording this). Only from
    /// [`ClosePhase::DrainRequested`].
    pub fn note_drained(&mut self) -> Result<(), String> {
        if self.phase != ClosePhase::DrainRequested {
            return Err(format!(
                "PTY close out of order: note_drained from {:?}",
                self.phase
            ));
        }
        self.phase = ClosePhase::Drained;
        Ok(())
    }

    /// Closer side, off the reader thread: run `ClosePseudoConsole`
    /// now. Only from [`ClosePhase::Drained`] — closing earlier
    /// strands the reader in `ReadFile`.
    pub fn close_console(&mut self) -> Result<(), String> {
        if self.phase != ClosePhase::Drained {
            return Err(format!(
                "PTY close out of order: close_console from {:?} (drain first)",
                self.phase
            ));
        }
        self.phase = ClosePhase::ConsoleClosed;
        Ok(())
    }
}

impl Default for CloseOrderTracker {
    fn default() -> Self {
        Self::new()
    }
}

impl fmt::Display for ClosePhase {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{self:?}")
    }
}

/// Quote one argv element with C-runtime rules (backslashes before a
/// quote double, trailing backslashes double before the closing
/// quote, empty/spaced args quoted). Pure and cross-platform so the
/// Windows command line stays unit-testable on Linux.
pub fn quote_arg(arg: &str) -> String {
    if !arg.is_empty() && !arg.chars().any(|ch| ch.is_whitespace() || ch == '"') {
        return arg.to_string();
    }
    let mut out = String::with_capacity(arg.len() + 2);
    out.push('"');
    let bytes = arg.as_bytes();
    let mut index = 0;
    while index < bytes.len() {
        let mut slashes = 0;
        while index + slashes < bytes.len() && bytes[index + slashes] == b'\\' {
            slashes += 1;
        }
        if index + slashes == bytes.len() {
            // Trailing backslashes: double them (the closing quote
            // must not be escapable).
            out.extend(std::iter::repeat_n('\\', slashes * 2));
            break;
        }
        if bytes[index + slashes] == b'"' {
            // Backslashes before a quote double, then the quote.
            out.extend(std::iter::repeat_n('\\', slashes * 2 + 1));
            out.push('"');
        } else {
            out.extend(std::iter::repeat_n('\\', slashes));
            out.push(bytes[index + slashes] as char);
        }
        index += slashes + 1;
    }
    out.push('"');
    out
}

/// Join argv into one Windows command line.
pub fn quote_command_line(argv: &[String]) -> String {
    argv.iter()
        .map(|arg| quote_arg(arg))
        .collect::<Vec<_>>()
        .join(" ")
}

// ---------------------------------------------------------------------------
// Windows session
// ---------------------------------------------------------------------------

// Narrow kernel32 pipe ABI: `windows-sys` has no
// `Win32_System_Pipes`, so `CreatePipe`/`SetHandleInformation` link
// directly (exact signatures, no wider than needed).
#[cfg(windows)]
#[link(name = "kernel32")]
extern "system" {
    fn CreatePipe(
        hread: *mut windows_sys::Win32::Foundation::HANDLE,
        hwrite: *mut windows_sys::Win32::Foundation::HANDLE,
        attrs: *const windows_sys::Win32::Security::SECURITY_ATTRIBUTES,
        size: u32,
    ) -> windows_sys::core::BOOL;
    fn SetHandleInformation(
        h: windows_sys::Win32::Foundation::HANDLE,
        mask: u32,
        flags: u32,
    ) -> windows_sys::core::BOOL;
}

#[cfg(windows)]
mod session {
    use std::os::windows::ffi::OsStrExt;

    use windows_sys::core::PCWSTR;
    use windows_sys::Win32::Foundation::{HANDLE, INVALID_HANDLE_VALUE};
    use windows_sys::Win32::Security::SECURITY_ATTRIBUTES;
    use windows_sys::Win32::System::Console::{
        ClosePseudoConsole, CreatePseudoConsole, ResizePseudoConsole, COORD, HPCON,
    };
    use windows_sys::Win32::System::Threading::{
        CreateProcessW, DeleteProcThreadAttributeList, GetExitCodeProcess,
        InitializeProcThreadAttributeList, TerminateProcess, UpdateProcThreadAttribute,
        WaitForSingleObject, EXTENDED_STARTUPINFO_PRESENT, PROCESS_INFORMATION,
        PROC_THREAD_ATTRIBUTE_PSEUDOCONSOLE, STARTUPINFOEXW,
    };
    use windows_sys::Win32::System::IO::OVERLAPPED;

    use super::{quote_command_line, CloseOrderTracker};

    /// `CreatePseudoConsole` flags: exactly 0 — never
    /// `INHERIT_CURSOR` (the caller's cursor is none of ours).
    pub(super) const PSEUDO_CONSOLE_FLAGS: u32 = 0;
    /// `GetExitCodeProcess` while the child still runs.
    const STILL_ACTIVE_CODE: u32 = 259;
    /// Reader pump block size.
    const READ_BYTES: u32 = 8192;

    fn last_error(context: &str) -> String {
        let code = unsafe { windows_sys::Win32::Foundation::GetLastError() };
        format!("{context}: win32 error {code}")
    }

    fn wide_null(text: &str) -> Vec<u16> {
        std::ffi::OsStr::new(text)
            .encode_wide()
            .chain(std::iter::once(0))
            .collect()
    }

    /// One inheritable-by-default pipe pair.
    fn create_pipe() -> Result<(HANDLE, HANDLE), String> {
        let mut attrs: SECURITY_ATTRIBUTES = unsafe { std::mem::zeroed() };
        attrs.nLength = std::mem::size_of::<SECURITY_ATTRIBUTES>() as u32;
        attrs.bInheritHandle = 1;
        let (mut read, mut write) = (INVALID_HANDLE_VALUE, INVALID_HANDLE_VALUE);
        // SAFETY: valid out-params, default buffer size.
        let ok = unsafe { super::CreatePipe(&mut read, &mut write, &attrs, 0) };
        if ok == 0 {
            return Err(last_error("CreatePipe"));
        }
        Ok((read, write))
    }

    /// Mark one end parent-private so the child never inherits it
    /// (an inherited output handle would hold EOF open forever).
    fn uninherited(handle: HANDLE) -> Result<(), String> {
        // SAFETY: live pipe handle, inherit-flag mask.
        let ok = unsafe {
            super::SetHandleInformation(
                handle,
                windows_sys::Win32::Foundation::HANDLE_FLAG_INHERIT,
                0,
            )
        };
        if ok == 0 {
            return Err(last_error("SetHandleInformation"));
        }
        Ok(())
    }

    fn close_handle(handle: HANDLE) {
        // SAFETY: owned handle exactly once (see `Drop`).
        unsafe {
            windows_sys::Win32::Foundation::CloseHandle(handle);
        }
    }

    /// Owned session state (boxed behind `Option` so `close` and
    /// `Drop` never double-close).
    struct Inner {
        hpc: HPCON,
        stdin_write: HANDLE,
        stdout_read: HANDLE,
        child: HANDLE,
        tracker: CloseOrderTracker,
        reader: Option<std::thread::JoinHandle<()>>,
    }

    /// A live ConPTY session: pipes, console, child, and reader pump.
    /// Prefer [`ConPtySession::close`] (ordered teardown with an exit
    /// code); dropping runs the same order best-effort.
    pub struct ConPtySession {
        inner: Option<Inner>,
    }

    impl ConPtySession {
        /// Spawn `argv` under a `cols` x `rows` console in `cwd`,
        /// returning the session plus its output stream. `argv` must
        /// be non-empty.
        pub fn spawn(
            argv: &[String],
            cwd: &str,
            cols: u16,
            rows: u16,
        ) -> Result<(Self, std::sync::mpsc::Receiver<Vec<u8>>), String> {
            if argv.is_empty() {
                return Err("ConPTY argv must not be empty".to_string());
            }
            // Input pipe: parent writes, console reads. Output pipe:
            // console writes, parent reads.
            let (input_read, input_write) = create_pipe()?;
            let (output_read, output_write) = create_pipe()?;
            if let Err(error) = uninherited(input_write).and_then(|()| uninherited(output_read)) {
                close_handle(input_read);
                close_handle(input_write);
                close_handle(output_read);
                close_handle(output_write);
                return Err(error);
            }
            let size = COORD {
                X: cols.clamp(1, 512) as i16,
                Y: rows.clamp(1, 512) as i16,
            };
            let mut hpc: HPCON = 0;
            // SAFETY: live pipe ends, valid out-param. Flags are
            // exactly 0 (never `INHERIT_CURSOR`).
            let created = unsafe {
                CreatePseudoConsole(
                    size,
                    input_read,
                    output_write,
                    PSEUDO_CONSOLE_FLAGS,
                    &mut hpc,
                )
            };
            // The console owns its ends now; drop our copies.
            close_handle(input_read);
            close_handle(output_write);
            if created < 0 {
                close_handle(input_write);
                close_handle(output_read);
                return Err(format!("CreatePseudoConsole: HRESULT {created:#x}"));
            }
            let child = match Self::spawn_attached(&hpc, argv, cwd) {
                Ok(child) => child,
                Err(error) => {
                    // SAFETY: console created, no reader yet.
                    unsafe { ClosePseudoConsole(hpc) };
                    close_handle(input_write);
                    close_handle(output_read);
                    return Err(error);
                }
            };
            let (output_tx, output_rx) = std::sync::mpsc::channel::<Vec<u8>>();
            // `HANDLE` is not `Send`: cross the thread boundary as
            // `usize` (round-tripped before any syscall below).
            let stdout_bits = output_read as usize;
            let reader = std::thread::Builder::new()
                .name("conpty-reader".to_string())
                .spawn(move || Self::pump(stdout_bits, output_tx))
                .map_err(|e| {
                    // SAFETY: console created, no reader yet.
                    unsafe { ClosePseudoConsole(hpc) };
                    close_handle(input_write);
                    close_handle(output_read);
                    close_handle(child);
                    format!("spawn ConPTY reader: {e}")
                })?;
            Ok((
                ConPtySession {
                    inner: Some(Inner {
                        hpc,
                        stdin_write: input_write,
                        stdout_read: output_read,
                        child,
                        tracker: CloseOrderTracker::new(),
                        reader: Some(reader),
                    }),
                },
                output_rx,
            ))
        }

        /// Spawn the child attached to `hpc` via the attribute list
        /// (sized, then double-initialized, then updated).
        fn spawn_attached(hpc: &HPCON, argv: &[String], cwd: &str) -> Result<HANDLE, String> {
            // Size probe first (expected to fail with the size set).
            let mut bytes: usize = 0;
            // SAFETY: null list with a valid size out-param is the
            // documented probe.
            unsafe {
                InitializeProcThreadAttributeList(std::ptr::null_mut(), 1, 0, &mut bytes);
            }
            let mut list = vec![0u8; bytes];
            // SAFETY: backing store lives past `CreateProcessW`.
            let ok = unsafe {
                InitializeProcThreadAttributeList(
                    list.as_mut_ptr() as *mut core::ffi::c_void,
                    1,
                    0,
                    &mut bytes,
                )
            };
            if ok == 0 {
                return Err(last_error("InitializeProcThreadAttributeList"));
            }
            // SAFETY: initialized list, `HPCON` value by reference.
            let ok = unsafe {
                UpdateProcThreadAttribute(
                    list.as_mut_ptr() as *mut core::ffi::c_void,
                    0,
                    PROC_THREAD_ATTRIBUTE_PSEUDOCONSOLE as usize,
                    hpc as *const HPCON as *const core::ffi::c_void,
                    std::mem::size_of::<HPCON>(),
                    std::ptr::null_mut(),
                    std::ptr::null(),
                )
            };
            if ok == 0 {
                // SAFETY: initialized list, exactly once.
                unsafe {
                    DeleteProcThreadAttributeList(list.as_mut_ptr() as *mut core::ffi::c_void);
                }
                return Err(last_error("UpdateProcThreadAttribute"));
            }
            let mut startup: STARTUPINFOEXW = unsafe { std::mem::zeroed() };
            startup.StartupInfo.cb = std::mem::size_of::<STARTUPINFOEXW>() as u32;
            startup.lpAttributeList = list.as_mut_ptr() as *mut core::ffi::c_void;
            let command = quote_command_line(argv);
            let mut command_wide = wide_null(&command);
            let cwd_wide = wide_null(cwd);
            let mut info: PROCESS_INFORMATION = unsafe { std::mem::zeroed() };
            // SAFETY: valid startup + out-param; `CreateProcessW` may
            // mutate the command buffer (ours is owned).
            let ok = unsafe {
                CreateProcessW(
                    std::ptr::null(),
                    command_wide.as_mut_ptr(),
                    std::ptr::null(),
                    std::ptr::null(),
                    1,
                    EXTENDED_STARTUPINFO_PRESENT,
                    std::ptr::null(),
                    cwd_wide.as_ptr() as PCWSTR,
                    &startup.StartupInfo,
                    &mut info,
                )
            };
            // SAFETY: initialized list, exactly once.
            unsafe {
                DeleteProcThreadAttributeList(list.as_mut_ptr() as *mut core::ffi::c_void);
            }
            if ok == 0 {
                return Err(last_error("CreateProcessW"));
            }
            close_handle(info.hThread);
            Ok(info.hProcess)
        }

        /// Reader pump: blocking `ReadFile` until EOF/cancel, then the
        /// sender drops (EOF for the consumer). The pipe handle
        /// arrives as `usize` (`HANDLE` is not `Send`) and is owned
        /// by the session until the pump joins.
        fn pump(stdout_bits: usize, output: std::sync::mpsc::Sender<Vec<u8>>) {
            let stdout = stdout_bits as HANDLE;
            loop {
                let mut buf = vec![0u8; READ_BYTES as usize];
                let mut got: u32 = 0;
                // SAFETY: live handle, valid buffer, sync I/O.
                let ok = unsafe {
                    windows_sys::Win32::Storage::FileSystem::ReadFile(
                        stdout,
                        buf.as_mut_ptr(),
                        READ_BYTES,
                        &mut got,
                        std::ptr::null_mut::<OVERLAPPED>(),
                    )
                };
                if ok == 0 || got == 0 {
                    break;
                }
                buf.truncate(got as usize);
                if output.send(buf).is_err() {
                    break;
                }
            }
        }

        /// Write stdin bytes (full-buffer loop).
        pub fn write_stdin(&self, bytes: &[u8]) -> Result<(), String> {
            let inner = self.inner.as_ref().ok_or("ConPTY session closed")?;
            let mut written = 0;
            while written < bytes.len() {
                let mut got: u32 = 0;
                // SAFETY: live handle, valid buffer, sync I/O.
                let ok = unsafe {
                    windows_sys::Win32::Storage::FileSystem::WriteFile(
                        inner.stdin_write,
                        bytes[written..].as_ptr(),
                        (bytes.len() - written) as u32,
                        &mut got,
                        std::ptr::null_mut::<OVERLAPPED>(),
                    )
                };
                if ok == 0 {
                    return Err(last_error("ConPTY WriteFile"));
                }
                if got == 0 {
                    return Err("ConPTY WriteFile wrote zero bytes".to_string());
                }
                written += got as usize;
            }
            Ok(())
        }

        /// Resize the console (`cols` x `rows` clamped `1..=512`).
        pub fn resize(&self, cols: u16, rows: u16) -> Result<(), String> {
            let inner = self.inner.as_ref().ok_or("ConPTY session closed")?;
            let size = COORD {
                X: cols.clamp(1, 512) as i16,
                Y: rows.clamp(1, 512) as i16,
            };
            // SAFETY: live console.
            let resized = unsafe { ResizePseudoConsole(inner.hpc, size) };
            if resized < 0 {
                return Err(format!("ResizePseudoConsole: HRESULT {resized:#x}"));
            }
            Ok(())
        }

        /// Child exit code, or `None` while it still runs.
        pub fn try_exit_code(&self) -> Result<Option<u32>, String> {
            let inner = self.inner.as_ref().ok_or("ConPTY session closed")?;
            let mut code: u32 = 0;
            // SAFETY: live process handle, valid out-param.
            let ok = unsafe { GetExitCodeProcess(inner.child, &mut code) };
            if ok == 0 {
                return Err(last_error("GetExitCodeProcess"));
            }
            if code == STILL_ACTIVE_CODE {
                return Ok(None);
            }
            Ok(Some(code))
        }

        /// Ordered teardown with an exit code: request drain,
        /// `CancelIoEx` the reader, join it (drained), close the
        /// console off the reader thread, then reap the child (5 s
        /// grace, then terminate) and release every handle.
        pub fn close(mut self) -> Result<Option<u32>, String> {
            let mut inner = self.inner.take().ok_or("ConPTY session closed")?;
            inner.tracker.request_drain()?;
            // SAFETY: live pipe handle; null overlap cancels all I/O.
            unsafe {
                windows_sys::Win32::System::IO::CancelIoEx(
                    inner.stdout_read,
                    std::ptr::null::<OVERLAPPED>(),
                );
            }
            if let Some(reader) = inner.reader.take() {
                let _ = reader.join();
            }
            inner.tracker.note_drained()?;
            // SAFETY: reader joined — this runs off the reader thread.
            unsafe { ClosePseudoConsole(inner.hpc) };
            inner.tracker.close_console()?;
            // SAFETY: live process handle throughout.
            let code = unsafe {
                let waited = WaitForSingleObject(inner.child, 5000);
                if waited != 0 {
                    TerminateProcess(inner.child, 1);
                    WaitForSingleObject(inner.child, 5000);
                }
                let mut code: u32 = 1;
                if GetExitCodeProcess(inner.child, &mut code) == 0 {
                    code = 1;
                }
                Some(code)
            };
            close_handle(inner.child);
            close_handle(inner.stdin_write);
            close_handle(inner.stdout_read);
            Ok(code)
        }
    }

    impl Drop for ConPtySession {
        /// Best-effort teardown for sessions never `close`d: cancel
        /// the pump, detach the reader (it exits on the cancel),
        /// then close the console and handles. Prefer `close` for an
        /// exit code and a joined reader.
        fn drop(&mut self) {
            let Some(mut inner) = self.inner.take() else {
                return;
            };
            // SAFETY: live pipe handle; null overlap cancels all I/O.
            unsafe {
                windows_sys::Win32::System::IO::CancelIoEx(
                    inner.stdout_read,
                    std::ptr::null::<OVERLAPPED>(),
                );
            }
            // Detach: dropping the `JoinHandle` releases it; the pump
            // exits on the cancelled read.
            drop(inner.reader.take());
            // SAFETY: reader detached after cancel; handles owned.
            unsafe { ClosePseudoConsole(inner.hpc) };
            close_handle(inner.child);
            close_handle(inner.stdin_write);
            close_handle(inner.stdout_read);
        }
    }
}

#[cfg(windows)]
pub use session::ConPtySession;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn close_order_lifecycle_runs_to_closed() {
        let mut tracker = CloseOrderTracker::new();
        assert_eq!(tracker.phase(), ClosePhase::Running);
        tracker.request_drain().unwrap();
        assert_eq!(tracker.phase(), ClosePhase::DrainRequested);
        tracker.note_drained().unwrap();
        assert_eq!(tracker.phase(), ClosePhase::Drained);
        tracker.close_console().unwrap();
        assert_eq!(tracker.phase(), ClosePhase::ConsoleClosed);
    }

    #[test]
    fn close_order_rejects_every_misorder() {
        // Close before drain: the hang this tracker exists to stop.
        let mut fresh = CloseOrderTracker::new();
        assert!(fresh.close_console().is_err());
        assert!(fresh.note_drained().is_err());
        // Double drain request.
        fresh.request_drain().unwrap();
        assert!(fresh.request_drain().is_err());
        assert!(fresh.close_console().is_err());
        // Terminal phase accepts nothing further.
        fresh.note_drained().unwrap();
        fresh.close_console().unwrap();
        assert!(fresh.request_drain().is_err());
        assert!(fresh.note_drained().is_err());
        assert!(fresh.close_console().is_err());
    }

    #[test]
    fn quote_arg_covers_plain_spaces_quotes_and_slashes() {
        assert_eq!(quote_arg("sh"), "sh");
        assert_eq!(quote_arg(""), "\"\"");
        assert_eq!(quote_arg("a b"), "\"a b\"");
        assert_eq!(quote_arg("a\"b"), "\"a\\\"b\"");
        assert_eq!(quote_arg("a\\b"), "a\\b");
        // No spaces/quotes: backslashes stay literal, unquoted.
        assert_eq!(quote_arg("a\\"), "a\\");
        assert_eq!(quote_arg("a\\ b"), "\"a\\ b\"");
        assert_eq!(quote_arg("a b\\"), "\"a b\\\\\"");
        assert_eq!(quote_arg("a\\\"b"), "\"a\\\\\\\"b\"");
        assert_eq!(
            quote_command_line(&["prog".to_string(), "a b".to_string(), String::new()]),
            "prog \"a b\" \"\""
        );
    }

    /// Console flags stay exactly 0 (never `INHERIT_CURSOR`).
    #[cfg(windows)]
    #[test]
    fn pseudo_console_flags_exclude_inherit_cursor() {
        assert_eq!(
            super::session::PSEUDO_CONSOLE_FLAGS
                & windows_sys::Win32::System::Console::PSEUDOCONSOLE_INHERIT_CURSOR,
            0
        );
        assert_eq!(super::session::PSEUDO_CONSOLE_FLAGS, 0);
    }
}
