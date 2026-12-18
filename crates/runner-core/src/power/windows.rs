//! Windows power backend: suspend/resume notifications plus lid
//! state, delivered to a hidden message-only window pumping on a
//! dedicated thread (console daemons have no window of their own).

/// `WM_POWERBROADCAST` and friends, mirrored locally (plain `u32`)
///
/// so the mapper below unit-tests on every platform; the
/// `consts_match_windows_sys` test pins them against the vendored
/// values on Windows builds.
pub const WM_POWERBROADCAST: u32 = 536;
pub const PBT_APMSUSPEND: u32 = 4;
pub const PBT_APMRESUMESUSPEND: u32 = 7;
pub const PBT_APMRESUMEAUTOMATIC: u32 = 18;
pub const PBT_POWERSETTINGCHANGE: u32 = 32787;

/// Grace window behind `PreparingSleep`: window-message suspend
/// notifications carry no hold mechanism (legacy query-suspend vetoes
/// are ignored on modern Windows), so delivery is notify-only.
pub const WINDOWS_SLEEP_DELAY_MS: u64 = 0;

/// Pure `WM_POWERBROADCAST` wparam map (setting-change payloads are
/// decoded separately once the caller confirms the lid GUID).
pub fn map_wparam(wparam: u32) -> Option<crate::power::PowerEvent> {
    match wparam {
        PBT_APMSUSPEND => Some(crate::power::PowerEvent::PreparingSleep {
            delay_ms: WINDOWS_SLEEP_DELAY_MS,
        }),
        PBT_APMRESUMEAUTOMATIC | PBT_APMRESUMESUSPEND => Some(crate::power::PowerEvent::Resumed),
        _ => None,
    }
}

/// Pure lid-state byte map: the `PBT_POWERSETTINGCHANGE` payload for
/// `GUID_LIDSWITCH_STATE_CHANGE` carries 0 for closed, nonzero for
/// open (verify on a physical lid if this ever misbehaves).
pub fn map_lid_byte(closed_byte: u8) -> crate::power::PowerEvent {
    if closed_byte == 0 {
        crate::power::PowerEvent::LidClosed
    } else {
        crate::power::PowerEvent::LidOpened
    }
}

/// Milliseconds since `last_input_dw_time` on a wrapping `u32` tick
/// (`GetTickCount` / `LASTINPUTINFO.dwTime`).
pub fn idle_ms_since(last_input_dw_time: u32, now_tick: u32) -> u32 {
    now_tick.wrapping_sub(last_input_dw_time)
}

/// `SYSTEM_POWER_STATUS.ACLineStatus`: `0` is battery, `1` (online),
/// `255` (unknown), and every other value count as AC.
pub fn classify_system_power_status(ac_line_status: u8) -> crate::governor::thermal::PowerState {
    if ac_line_status == 0 {
        crate::governor::thermal::PowerState::Discharging
    } else {
        crate::governor::thermal::PowerState::Ac
    }
}

/// Live battery reading. Windows-only; other targets never call it.
#[cfg(windows)]
pub fn read_windows_power_state() -> crate::governor::thermal::PowerState {
    use windows_sys::Win32::System::Power::{GetSystemPowerStatus, SYSTEM_POWER_STATUS};
    let mut status = SYSTEM_POWER_STATUS::default();
    // SAFETY: `status` is a live out-struct of the documented layout.
    let ok = unsafe { GetSystemPowerStatus(&mut status) };
    if ok == 0 {
        crate::governor::thermal::PowerState::Ac
    } else {
        classify_system_power_status(status.ACLineStatus)
    }
}

/// Session-0-safe idle. Service sessions and any FFI failure read as
/// Active so a headless host never drops its reserved headroom.
#[cfg(windows)]
pub fn read_session_idle(idle_secs: u64) -> crate::governor::afk::IdleState {
    use crate::governor::afk::IdleState;
    // SAFETY: each call is a documented Win32 query. Null handles and
    // failed returns become Active; buffers we pass are live locals.
    unsafe {
        use windows_sys::Win32::Foundation::INVALID_HANDLE_VALUE;
        use windows_sys::Win32::System::SystemInformation::GetTickCount;
        use windows_sys::Win32::System::Threading::GetCurrentProcessId;
        let mut session = 0u32;
        if ProcessIdToSessionId(GetCurrentProcessId(), &mut session) == 0 {
            return IdleState::Active;
        }
        let console = WTSGetActiveConsoleSessionId();
        if session == 0 || session != console {
            return IdleState::Active;
        }
        let desk = OpenInputDesktop(0, 0, DESKTOP_READOBJECTS);
        if desk.is_null() || desk == INVALID_HANDLE_VALUE {
            return IdleState::Active;
        }
        let mut buf = [0u16; 64];
        let mut needed = 0u32;
        let named = GetUserObjectInformationW(
            desk,
            UOI_NAME,
            buf.as_mut_ptr().cast(),
            (buf.len() * 2) as u32,
            &mut needed,
        );
        CloseDesktop(desk);
        if named == 0 {
            return IdleState::Active;
        }
        let end = buf.iter().position(|c| *c == 0).unwrap_or(buf.len());
        let name = String::from_utf16_lossy(&buf[..end]);
        if name != "Default" {
            return IdleState::Idle;
        }
        let mut info = LastInputInfo {
            cb_size: std::mem::size_of::<LastInputInfo>() as u32,
            dw_time: 0,
        };
        if GetLastInputInfo(&mut info) == 0 {
            return IdleState::Active;
        }
        let idle_ms = idle_ms_since(info.dw_time, GetTickCount()) as u64;
        if idle_ms >= idle_secs.saturating_mul(1000) {
            IdleState::Idle
        } else {
            IdleState::Active
        }
    }
}

#[cfg(windows)]
const DESKTOP_READOBJECTS: u32 = 0x0001;
#[cfg(windows)]
const UOI_NAME: i32 = 2;

#[cfg(windows)]
#[repr(C)]
struct LastInputInfo {
    cb_size: u32,
    dw_time: u32,
}

#[cfg(windows)]
#[link(name = "kernel32")]
extern "system" {
    fn ProcessIdToSessionId(pid: u32, session: *mut u32) -> i32;
    fn WTSGetActiveConsoleSessionId() -> u32;
}

#[cfg(windows)]
#[link(name = "user32")]
extern "system" {
    fn GetLastInputInfo(info: *mut LastInputInfo) -> i32;
    fn OpenInputDesktop(
        flags: u32,
        inherit: i32,
        desired: u32,
    ) -> windows_sys::Win32::Foundation::HANDLE;
    fn CloseDesktop(desktop: windows_sys::Win32::Foundation::HANDLE) -> i32;
    fn GetUserObjectInformationW(
        object: windows_sys::Win32::Foundation::HANDLE,
        index: i32,
        info: *mut std::ffi::c_void,
        length: u32,
        needed: *mut u32,
    ) -> i32;
}

/// RAII execution-required request. The handle is a `usize` so the
/// guard stays `Send + Sync`. Display-required is never requested.
#[cfg(windows)]
pub struct WakeLockGuard {
    request: usize,
}

#[cfg(windows)]
impl WakeLockGuard {
    /// Acquire the veto; `None` when power management refuses.
    pub fn acquire() -> Option<Self> {
        use windows_sys::Win32::Foundation::{CloseHandle, INVALID_HANDLE_VALUE};
        use windows_sys::Win32::System::Power::{
            PowerCreateRequest, PowerRequestExecutionRequired, PowerSetRequest,
        };
        use windows_sys::Win32::System::SystemServices::POWER_REQUEST_CONTEXT_VERSION;
        use windows_sys::Win32::System::Threading::{
            POWER_REQUEST_CONTEXT_SIMPLE_STRING, REASON_CONTEXT, REASON_CONTEXT_0,
        };
        let mut reason: Vec<u16> = "runner job in flight\0".encode_utf16().collect();
        let context = REASON_CONTEXT {
            Version: POWER_REQUEST_CONTEXT_VERSION,
            Flags: POWER_REQUEST_CONTEXT_SIMPLE_STRING,
            Reason: REASON_CONTEXT_0 {
                SimpleReasonString: reason.as_mut_ptr(),
            },
        };
        // SAFETY: `context` and `reason` stay live for the call.
        // Power management copies the string before returning.
        // A null handle and `INVALID_HANDLE_VALUE` are both refusal.
        let handle = unsafe { PowerCreateRequest(&context) };
        if handle.is_null() || handle == INVALID_HANDLE_VALUE {
            return None;
        }
        let armed = unsafe { PowerSetRequest(handle, PowerRequestExecutionRequired) };
        if armed == 0 {
            unsafe { CloseHandle(handle) };
            return None;
        }
        Some(Self {
            request: handle as usize,
        })
    }
}

#[cfg(windows)]
impl Drop for WakeLockGuard {
    fn drop(&mut self) {
        use windows_sys::Win32::Foundation::{CloseHandle, HANDLE};
        use windows_sys::Win32::System::Power::{PowerClearRequest, PowerRequestExecutionRequired};
        let handle = self.request as HANDLE;
        // SAFETY: `request` came from a successful PowerCreateRequest.
        unsafe {
            PowerClearRequest(handle, PowerRequestExecutionRequired);
            CloseHandle(handle);
        }
    }
}

/// Process-wide pump channel: set once by `spawn`, read by the
/// window proc. Single-watcher assumption holds (the daemon starts
/// one pump; a second start would reuse the first channel).
#[cfg(windows)]
static TX: std::sync::OnceLock<tokio::sync::broadcast::Sender<crate::power::PowerEvent>> =
    std::sync::OnceLock::new();

#[cfg(windows)]
pub fn spawn(tx: tokio::sync::broadcast::Sender<crate::power::PowerEvent>) -> bool {
    let _ = TX.set(tx);
    let (ready_tx, ready_rx) = std::sync::mpsc::channel::<bool>();
    let pump = std::thread::Builder::new()
        .name("runner-power-pump".to_string())
        .spawn(move || pump(ready_tx));
    if pump.is_err() {
        eprintln!("[runner] power watcher disabled: pump thread failed");
        return false;
    }
    ready_rx.recv_timeout(std::time::Duration::from_secs(1)) == Ok(true)
}

/// Pump thread: hidden window, both registrations, then the message
/// loop for process lifetime. Handles intentionally leak: nothing
/// ever unregisters (mirrors the macOS runloop ownership).
#[cfg(windows)]
fn pump(ready: std::sync::mpsc::Sender<bool>) {
    use windows_sys::Win32::System::LibraryLoader::GetModuleHandleW;
    use windows_sys::Win32::System::Power::{
        RegisterPowerSettingNotification, RegisterSuspendResumeNotification,
    };
    use windows_sys::Win32::System::SystemServices::GUID_LIDSWITCH_STATE_CHANGE;
    use windows_sys::Win32::UI::WindowsAndMessaging::{
        CreateWindowExW, DispatchMessageW, GetMessageW, RegisterClassExW,
        DEVICE_NOTIFY_WINDOW_HANDLE, HWND_MESSAGE, WNDCLASSEXW,
    };

    // SAFETY: straight-line Win32 setup; every handle checked before
    // use; the class name outlives registration (leaked statics).
    unsafe {
        let class: Vec<u16> = "RunnerPower\0".encode_utf16().collect();
        let instance = GetModuleHandleW(std::ptr::null());
        let mut cls: WNDCLASSEXW = std::mem::zeroed();
        cls.cbSize = std::mem::size_of::<WNDCLASSEXW>() as u32;
        cls.lpfnWndProc = Some(wndproc);
        cls.hInstance = instance;
        cls.lpszClassName = class.as_ptr();
        if RegisterClassExW(&cls) == 0 {
            eprintln!("[runner] power watcher disabled: window class failed");
            let _ = ready.send(false);
            return;
        }
        let title: Vec<u16> = "RunnerPower\0".encode_utf16().collect();
        let hwnd = CreateWindowExW(
            0,
            class.as_ptr(),
            title.as_ptr(),
            0,
            0,
            0,
            0,
            0,
            HWND_MESSAGE,
            std::ptr::null_mut(),
            instance,
            std::ptr::null(),
        );
        // `class`/`title` must outlive CreateWindowExW (copied in).
        std::hint::black_box((&class, &title));
        if hwnd.is_null() {
            eprintln!("[runner] power watcher disabled: window creation failed");
            let _ = ready.send(false);
            return;
        }
        let lid = RegisterPowerSettingNotification(
            hwnd as _,
            &GUID_LIDSWITCH_STATE_CHANGE,
            DEVICE_NOTIFY_WINDOW_HANDLE,
        );
        let suspend = RegisterSuspendResumeNotification(hwnd as _, DEVICE_NOTIFY_WINDOW_HANDLE);
        if lid == 0 || suspend == 0 {
            eprintln!("[runner] power watcher disabled: registration failed");
            let _ = ready.send(false);
            return;
        }
        // Session 0 has no interactive window station. The callback
        // registration sits beside the HWND pump so a service still
        // observes suspend and resume. Failure here leaves the HWND
        // path in place.
        register_suspend_callback();
        let _ = ready.send(true);
        let mut message: windows_sys::Win32::UI::WindowsAndMessaging::MSG = std::mem::zeroed();
        while GetMessageW(&mut message, std::ptr::null_mut(), 0, 0) > 0 {
            DispatchMessageW(&message);
        }
    }
}

/// `PowerRegisterSuspendResumeNotification(DEVICE_NOTIFY_CALLBACK)`.
/// The parameters are leaked for process lifetime, same as the HWND.
#[cfg(windows)]
fn register_suspend_callback() {
    use windows_sys::Win32::Foundation::HANDLE;
    use windows_sys::Win32::System::Power::{
        PowerRegisterSuspendResumeNotification, DEVICE_NOTIFY_SUBSCRIBE_PARAMETERS,
    };
    use windows_sys::Win32::UI::WindowsAndMessaging::DEVICE_NOTIFY_CALLBACK;
    let params = Box::into_raw(Box::new(DEVICE_NOTIFY_SUBSCRIBE_PARAMETERS {
        Callback: Some(suspend_resume_callback),
        Context: std::ptr::null_mut(),
    }));
    let mut registration = std::ptr::null_mut();
    // SAFETY: `params` is leaked and outlives the registration.
    let status = unsafe {
        PowerRegisterSuspendResumeNotification(
            DEVICE_NOTIFY_CALLBACK,
            params as HANDLE,
            &mut registration,
        )
    };
    if status != 0 {
        eprintln!("[runner] power watcher: suspend callback unavailable ({status})");
    }
}

#[cfg(windows)]
unsafe extern "system" fn suspend_resume_callback(
    _context: *const std::ffi::c_void,
    typ: u32,
    _setting: *const std::ffi::c_void,
) -> u32 {
    let event = match typ {
        PBT_APMSUSPEND => Some(crate::power::PowerEvent::PreparingSleep {
            delay_ms: WINDOWS_SLEEP_DELAY_MS,
        }),
        PBT_APMRESUMEAUTOMATIC | PBT_APMRESUMESUSPEND => Some(crate::power::PowerEvent::Resumed),
        _ => None,
    };
    if let Some(event) = event {
        let _ = tx().send(event);
    }
    0
}

/// Hidden-window proc: route power messages, default the rest.
#[cfg(windows)]
extern "system" fn wndproc(
    hwnd: windows_sys::Win32::Foundation::HWND,
    msg: u32,
    wparam: windows_sys::Win32::Foundation::WPARAM,
    lparam: windows_sys::Win32::Foundation::LPARAM,
) -> windows_sys::Win32::Foundation::LRESULT {
    dispatch_window_message(msg, wparam, lparam);
    // Handled power messages return TRUE; everything else falls
    // through to default processing.
    if msg == WM_POWERBROADCAST {
        return 1;
    }
    // SAFETY: valid window + message; default processing.
    unsafe {
        windows_sys::Win32::UI::WindowsAndMessaging::DefWindowProcW(hwnd, msg, wparam, lparam)
    }
}

/// Window-message dispatch shared by the pump proc. Separated so the
/// routing (GUID check, payload bounds) stays readable beside the FFI.
#[cfg(windows)]
fn dispatch_window_message(msg: u32, wparam: usize, lparam: isize) {
    use windows_sys::Win32::System::Power::POWERBROADCAST_SETTING;
    use windows_sys::Win32::System::SystemServices::GUID_LIDSWITCH_STATE_CHANGE;

    if msg != WM_POWERBROADCAST {
        return;
    }
    let event = if wparam as u32 == PBT_POWERSETTINGCHANGE {
        // SAFETY: lparam is a live POWERBROADCAST_SETTING for setting
        // notifications; DataLength bounds the payload read.
        let setting = unsafe { &*(lparam as *const POWERBROADCAST_SETTING) };
        if !guid_eq(&setting.PowerSetting, &GUID_LIDSWITCH_STATE_CHANGE) || setting.DataLength < 1 {
            return;
        }
        map_lid_byte(setting.Data[0])
    } else {
        match map_wparam(wparam as u32) {
            Some(event) => event,
            None => return,
        }
    };
    let _ = tx().send(event);
}

/// Pump channel accessor. `spawn` always sets this before the pump
/// can deliver; a missing channel degrades to a dummy rather than
/// panicking in wndproc.
#[cfg(windows)]
fn tx() -> tokio::sync::broadcast::Sender<crate::power::PowerEvent> {
    TX.get_or_init(|| tokio::sync::broadcast::channel(16).0)
        .clone()
}

/// GUID equality (windows-sys `GUID` has no `PartialEq`).
#[cfg(windows)]
fn guid_eq(a: &windows_sys::core::GUID, b: &windows_sys::core::GUID) -> bool {
    a.data1 == b.data1 && a.data2 == b.data2 && a.data3 == b.data3 && a.data4 == b.data4
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn wparam_maps_suspend_resume_only() {
        use crate::power::PowerEvent;
        assert_eq!(
            map_wparam(PBT_APMSUSPEND),
            Some(PowerEvent::PreparingSleep {
                delay_ms: WINDOWS_SLEEP_DELAY_MS
            })
        );
        assert_eq!(
            map_wparam(PBT_APMRESUMEAUTOMATIC),
            Some(PowerEvent::Resumed)
        );
        assert_eq!(map_wparam(PBT_APMRESUMESUSPEND), Some(PowerEvent::Resumed));
        assert_eq!(map_wparam(PBT_POWERSETTINGCHANGE), None);
        assert_eq!(map_wparam(0), None);
    }

    #[test]
    fn idle_tick_wraps_on_u32() {
        assert_eq!(idle_ms_since(u32::MAX - 10, 5), 16);
        assert_eq!(idle_ms_since(1_000, 1_500), 500);
    }

    #[test]
    fn power_status_zero_is_battery_and_unknown_is_ac() {
        use crate::governor::thermal::PowerState;
        assert_eq!(classify_system_power_status(0), PowerState::Discharging);
        assert_eq!(classify_system_power_status(1), PowerState::Ac);
        assert_eq!(classify_system_power_status(255), PowerState::Ac);
        assert_eq!(classify_system_power_status(2), PowerState::Ac);
    }

    #[test]
    fn lid_byte_maps_closed_open() {
        use crate::power::PowerEvent;
        assert_eq!(map_lid_byte(0), PowerEvent::LidClosed);
        assert_eq!(map_lid_byte(1), PowerEvent::LidOpened);
    }

    // Full lifecycle against live power management (windows-native
    // CI; the call cannot realistically fail there).
    #[cfg(windows)]
    #[test]
    fn wake_lock_acquires_and_releases() {
        let guard = WakeLockGuard::acquire().expect("execution state");
        drop(guard);
        let guard = WakeLockGuard::acquire().expect("re-acquire after release");
        drop(guard);
    }

    // Pin the mirrored constants against the vendored values so the
    // ungated mapper above can never drift from Win32.
    #[cfg(windows)]
    #[test]
    fn consts_match_windows_sys() {
        use windows_sys::Win32::UI::WindowsAndMessaging::{
            PBT_APMRESUMEAUTOMATIC as SYS_RESUME, PBT_APMRESUMESUSPEND as SYS_RESUME_SUSPEND,
            PBT_APMSUSPEND as SYS_SUSPEND, PBT_POWERSETTINGCHANGE as SYS_SETTING,
            WM_POWERBROADCAST as SYS_BROADCAST,
        };
        assert_eq!(WM_POWERBROADCAST, SYS_BROADCAST);
        assert_eq!(PBT_APMSUSPEND, SYS_SUSPEND);
        assert_eq!(PBT_APMRESUMEAUTOMATIC, SYS_RESUME);
        assert_eq!(PBT_APMRESUMESUSPEND, SYS_RESUME_SUSPEND);
        assert_eq!(PBT_POWERSETTINGCHANGE, SYS_SETTING);
        assert_eq!(
            windows_sys::Win32::UI::WindowsAndMessaging::DEVICE_NOTIFY_CALLBACK,
            2
        );
        assert_eq!(
            windows_sys::Win32::System::SystemServices::POWER_REQUEST_CONTEXT_VERSION,
            0
        );
        assert_eq!(
            windows_sys::Win32::System::Power::PowerRequestExecutionRequired,
            3
        );
    }
}
