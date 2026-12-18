//! macOS power backend: IOKit system-power interest notifications
//! delivered on a dedicated thread pumping a CFRunLoop. Hand-rolled
//! FFI in the seatbelt.rs tradition (no new crates).
//!
//! Lifecycle: the pump thread runs until process exit (daemons never
//! unsubscribe), so its refcon is intentionally never reclaimed —
//! one small box for the process lifetime.

// IOMessage.h system-power values.
pub const K_IO_MESSAGE_SYSTEM_WILL_SLEEP: u32 = 0xe000_0270;
pub const K_IO_MESSAGE_SYSTEM_HAS_POWERED_ON: u32 = 0xe000_0280;

/// Grace window behind `PreparingSleep`: the callback holds the
/// transition this long before allowing sleep, so handover has a
/// bounded budget without stalling lid-close (IOKit would grant up
/// to 30 s; we deliberately take far less).
pub const MACOS_SLEEP_DELAY_MS: u64 = 2000;

/// Display and network at the moment a power message arrives.
/// Both false on `SYSTEM_HAS_POWERED_ON` is a DarkWake.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct WakeCaps {
    pub display_on: bool,
    pub network_reachable: bool,
}

/// True when `message` is a powered-on notification delivered while
/// the display is off and the network is unreachable.
pub fn is_dark_wake(message: u32, caps: &WakeCaps) -> bool {
    message == K_IO_MESSAGE_SYSTEM_HAS_POWERED_ON && !caps.display_on && !caps.network_reachable
}

/// Classified system-power message.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SystemPowerMessage {
    WillSleep,
    PoweredOn,
    Other,
}

/// Pure message map (unit-tested on every platform; the FFI around
/// it only compiles on macOS).
pub fn map_power_message(message: u32) -> SystemPowerMessage {
    match message {
        K_IO_MESSAGE_SYSTEM_WILL_SLEEP => SystemPowerMessage::WillSleep,
        K_IO_MESSAGE_SYSTEM_HAS_POWERED_ON => SystemPowerMessage::PoweredOn,
        _ => SystemPowerMessage::Other,
    }
}

/// RAII sleep veto: a `PreventUserIdleSystemSleep` power assertion
/// plus an App Nap opt-out. The activity token is a `usize` so the
/// guard stays `Send + Sync`. A missing Objective-C runtime still
/// counts as success when the assertion itself was created.
#[cfg(target_os = "macos")]
pub struct WakeLockGuard {
    id: u32,
    activity_token: usize,
}

#[cfg(target_os = "macos")]
impl WakeLockGuard {
    /// Acquire the veto; `None` when power management refuses.
    pub fn acquire() -> Option<Self> {
        // SAFETY: straight-line FFI; every pointer checked, both
        // transient strings released on all paths. The assertion type
        // is built at runtime: `kIOPMAssertionType...` names are
        // CFSTR macros in the headers, not exported symbols, so no
        // extern static can link them (this exact value is what
        // `pmset -g assertions` prints for the type).
        unsafe {
            let name = ffi::CFStringCreateWithCString(
                std::ptr::null(),
                c"Runner active compilation".as_ptr(),
                ffi::K_CF_STRING_ENCODING_UTF8,
            );
            let ty = ffi::CFStringCreateWithCString(
                std::ptr::null(),
                c"PreventUserIdleSystemSleep".as_ptr(),
                ffi::K_CF_STRING_ENCODING_UTF8,
            );
            if name.is_null() || ty.is_null() {
                if !name.is_null() {
                    ffi::CFRelease(name);
                }
                if !ty.is_null() {
                    ffi::CFRelease(ty);
                }
                return None;
            }
            let mut id = 0u32;
            let status =
                ffi::IOPMAssertionCreateWithName(ty, ffi::K_IOPM_ASSERTION_LEVEL_ON, name, &mut id);
            ffi::CFRelease(name);
            ffi::CFRelease(ty);
            if status != 0 {
                return None;
            }
            Some(Self {
                id,
                activity_token: begin_app_nap_opt_out(),
            })
        }
    }
}

#[cfg(target_os = "macos")]
impl Drop for WakeLockGuard {
    fn drop(&mut self) {
        if self.activity_token != 0 {
            end_app_nap_opt_out(self.activity_token);
        }
        // SAFETY: id came from a successful create call.
        unsafe {
            ffi::IOPMAssertionRelease(self.id);
        }
    }
}

/// Spawn the pump thread; `false` (with a loud note) when power
/// management is unreachable. Rendezvous-bounded so boot never
/// blocks on a broken backend.
#[cfg(target_os = "macos")]
pub fn spawn(tx: tokio::sync::broadcast::Sender<crate::power::PowerEvent>) -> bool {
    // SAFETY: single FFI call, no out-pointers; zero means unavailable.
    let power = unsafe { ffi::IOPMFindPowerManagement(0) };
    if power == 0 {
        eprintln!("[runner] power watcher disabled: power management unreachable");
        return false;
    }
    let ctx = Box::into_raw(Box::new(CallbackCtx { tx, power }));
    // Raw pointers are not Send: cross the thread boundary as an
    // address and reconstitute inside (the box outlives the thread).
    let ctx_addr = ctx as usize;
    let (ready_tx, ready_rx) = std::sync::mpsc::channel::<bool>();
    std::thread::Builder::new()
        .name("runner-power-pump".to_string())
        .spawn(move || pump(ctx_addr as *mut CallbackCtx, ready_tx))
        .ok();
    // Failure to even spawn the thread reads as backend failure.
    ready_rx.recv_timeout(std::time::Duration::from_secs(1)) == Ok(true)
}

#[cfg(target_os = "macos")]
struct CallbackCtx {
    tx: tokio::sync::broadcast::Sender<crate::power::PowerEvent>,
    power: u32,
}

/// Pump thread: register interest, attach to this thread's runloop,
/// signal readiness, then run forever.
#[cfg(target_os = "macos")]
fn pump(ctx: *mut CallbackCtx, ready: std::sync::mpsc::Sender<bool>) {
    use std::ffi::c_void;
    // SAFETY: straight-line FFI; every pointer is checked before use
    // and the refcon outlives this thread by design (never reclaimed).
    unsafe {
        let mut port = ffi::IONotificationPortCreate(0);
        if port.is_null() {
            eprintln!("[runner] power watcher disabled: notification port failed");
            let _ = ready.send(false);
            return;
        }
        let mut notifier: u32 = 0;
        let status = ffi::IORegisterForSystemPower(
            ctx as *mut c_void,
            &mut port as _,
            power_callback,
            &mut notifier,
        );
        if status != 0 || notifier == 0 {
            eprintln!("[runner] power watcher disabled: power registration failed");
            ffi::IONotificationPortDestroy(port);
            let _ = ready.send(false);
            return;
        }
        let source = ffi::IONotificationPortGetRunLoopSource(port);
        if source.is_null() {
            eprintln!("[runner] power watcher disabled: runloop source failed");
            let _ = ready.send(false);
            return;
        }
        let rl = ffi::CFRunLoopGetCurrent();
        ffi::CFRunLoopAddSource(rl, source, ffi::kCFRunLoopDefaultMode as _);
        let _ = ready.send(true);
        ffi::CFRunLoopRun();
    }
}

/// IOKit power callback: emit, then hold briefly before allowing
/// sleep (wake events just emit).
#[cfg(target_os = "macos")]
extern "C" fn power_callback(
    refcon: *mut std::ffi::c_void,
    _service: u32,
    message: u32,
    argument: *mut std::ffi::c_void,
) {
    // SAFETY: refcon is the live CallbackCtx box from spawn().
    let ctx = unsafe { &*(refcon as *const CallbackCtx) };
    match map_power_message(message) {
        SystemPowerMessage::WillSleep => {
            let snapshot = crate::power::handover_generation();
            let _ = ctx.tx.send(crate::power::PowerEvent::PreparingSleep {
                delay_ms: MACOS_SLEEP_DELAY_MS,
            });
            let _ = crate::power::wait_handover(
                snapshot,
                std::time::Duration::from_millis(MACOS_SLEEP_DELAY_MS),
            );
            // SAFETY: live power connect from spawn(); the notification
            // id arrives in the message argument.
            unsafe { ffi::IOAllowPowerChange(ctx.power, argument as isize) };
        }
        SystemPowerMessage::PoweredOn => {
            // Fail-open caps (display on) still emit Resumed. Only a
            // positive DarkWake classification suppresses it.
            if !is_dark_wake(message, &current_wake_caps()) {
                let _ = ctx.tx.send(crate::power::PowerEvent::Resumed);
            }
        }
        SystemPowerMessage::Other => {}
    }
}

/// Minimal IOKit + CoreFoundation surface for system-power interest.
/// Signatures follow IOKit/IOPMLib.h, IONotificationPort.h, and
/// CoreFoundation/CFRunLoop.h. `IOPMFindPowerManagement` is the
/// single-call root-domain connect (stable ABI since 10.0); the
/// registry-walk alternative would triple this surface for no gain.
#[cfg(target_os = "macos")]
mod ffi {
    use std::ffi::c_void;

    pub const K_IOPM_ASSERTION_LEVEL_ON: u32 = 255;
    pub const K_CF_STRING_ENCODING_UTF8: u32 = 0x0800_0100;

    #[link(name = "IOKit", kind = "framework")]
    extern "C" {
        pub fn IOPMFindPowerManagement(master: u32) -> u32;
        pub fn IOPMAssertionCreateWithName(
            assertion_type: *const c_void,
            level: u32,
            name: *const c_void,
            id: *mut u32,
        ) -> i32;
        pub fn IOPMAssertionRelease(id: u32) -> i32;
        pub fn IONotificationPortCreate(master: u32) -> *mut c_void;
        pub fn IONotificationPortGetRunLoopSource(port: *mut c_void) -> *mut c_void;
        pub fn IONotificationPortDestroy(port: *mut c_void);
        pub fn IORegisterForSystemPower(
            refcon: *mut c_void,
            port: *mut *mut c_void,
            callback: extern "C" fn(*mut c_void, u32, u32, *mut c_void),
            notifier: *mut u32,
        ) -> i32;
        pub fn IOAllowPowerChange(port: u32, notification: isize) -> i32;
    }

    #[link(name = "CoreFoundation", kind = "framework")]
    extern "C" {
        pub fn CFRunLoopGetCurrent() -> *mut c_void;
        pub fn CFRunLoopAddSource(rl: *mut c_void, src: *mut c_void, mode: *const c_void);
        pub fn CFRunLoopRun();
        pub static kCFRunLoopDefaultMode: *const c_void;
        pub fn CFStringCreateWithCString(
            alloc: *const c_void,
            bytes: *const i8,
            encoding: u32,
        ) -> *mut c_void;
        pub fn CFRelease(obj: *const c_void);
    }
}

/// `NSActivityUserInitiated`: opts the process out of App Nap for
/// as long as the token from `beginActivityWithOptions:reason:` is
/// held. Bit 20 (`NSActivityIdleSystemSleepDisabled`) is already
/// inside `0x00FF_FFFF`.
#[cfg(target_os = "macos")]
const NS_ACTIVITY_USER_INITIATED: u64 = 0x00FF_FFFF;

#[cfg(target_os = "macos")]
struct ObjcApi {
    msg: usize,
    sel: usize,
    class: usize,
}

#[cfg(target_os = "macos")]
fn objc_api() -> Option<&'static ObjcApi> {
    static API: std::sync::OnceLock<Option<ObjcApi>> = std::sync::OnceLock::new();
    API.get_or_init(load_objc).as_ref()
}

#[cfg(target_os = "macos")]
fn load_objc() -> Option<ObjcApi> {
    // SAFETY: paths are NUL-terminated literals. Handles are leaked
    // for process lifetime so a token we hand back stays valid.
    unsafe {
        let objc = libc::dlopen(c"/usr/lib/libobjc.dylib".as_ptr(), libc::RTLD_NOW);
        if objc.is_null() {
            return None;
        }
        let foundation = libc::dlopen(
            c"/System/Library/Frameworks/Foundation.framework/Foundation".as_ptr(),
            libc::RTLD_NOW,
        );
        if foundation.is_null() {
            return None;
        }
        let msg = libc::dlsym(objc, c"objc_msgSend".as_ptr());
        let sel = libc::dlsym(objc, c"sel_registerName".as_ptr());
        let class = libc::dlsym(objc, c"objc_getClass".as_ptr());
        if msg.is_null() || sel.is_null() || class.is_null() {
            return None;
        }
        Some(ObjcApi {
            msg: msg as usize,
            sel: sel as usize,
            class: class as usize,
        })
    }
}

#[cfg(target_os = "macos")]
fn sel(api: &ObjcApi, name: &std::ffi::CStr) -> *mut std::ffi::c_void {
    let register: unsafe extern "C" fn(*const std::ffi::c_char) -> *mut std::ffi::c_void =
        unsafe { std::mem::transmute(api.sel) };
    unsafe { register(name.as_ptr()) }
}

#[cfg(target_os = "macos")]
fn class_named(api: &ObjcApi, name: &std::ffi::CStr) -> *mut std::ffi::c_void {
    let get: unsafe extern "C" fn(*const std::ffi::c_char) -> *mut std::ffi::c_void =
        unsafe { std::mem::transmute(api.class) };
    unsafe { get(name.as_ptr()) }
}

#[cfg(target_os = "macos")]
fn msg_id(
    api: &ObjcApi,
    recv: *mut std::ffi::c_void,
    sel: *mut std::ffi::c_void,
) -> *mut std::ffi::c_void {
    let send: unsafe extern "C" fn(
        *mut std::ffi::c_void,
        *mut std::ffi::c_void,
    ) -> *mut std::ffi::c_void = unsafe { std::mem::transmute(api.msg) };
    unsafe { send(recv, sel) }
}

/// Begin an App Nap opt-out. `0` when Foundation or libobjc is missing.
#[cfg(target_os = "macos")]
fn begin_app_nap_opt_out() -> usize {
    let Some(api) = objc_api() else {
        return 0;
    };
    let pool_class = class_named(api, c"NSAutoreleasePool");
    let info_class = class_named(api, c"NSProcessInfo");
    let string_class = class_named(api, c"NSString");
    if pool_class.is_null() || info_class.is_null() || string_class.is_null() {
        return 0;
    }
    let pool = msg_id(api, pool_class, sel(api, c"alloc"));
    let pool = msg_id(api, pool, sel(api, c"init"));
    if pool.is_null() {
        return 0;
    }
    let info = msg_id(api, info_class, sel(api, c"processInfo"));
    let reason = {
        let send: unsafe extern "C" fn(
            *mut std::ffi::c_void,
            *mut std::ffi::c_void,
            *const std::ffi::c_char,
        ) -> *mut std::ffi::c_void = unsafe { std::mem::transmute(api.msg) };
        unsafe {
            send(
                string_class,
                sel(api, c"stringWithUTF8String:"),
                c"runner job".as_ptr(),
            )
        }
    };
    if info.is_null() || reason.is_null() {
        let drain: unsafe extern "C" fn(*mut std::ffi::c_void, *mut std::ffi::c_void) =
            unsafe { std::mem::transmute(api.msg) };
        unsafe { drain(pool, sel(api, c"drain")) };
        return 0;
    }
    let begin: unsafe extern "C" fn(
        *mut std::ffi::c_void,
        *mut std::ffi::c_void,
        u64,
        *mut std::ffi::c_void,
    ) -> *mut std::ffi::c_void = unsafe { std::mem::transmute(api.msg) };
    let token = unsafe {
        begin(
            info,
            sel(api, c"beginActivityWithOptions:reason:"),
            NS_ACTIVITY_USER_INITIATED,
            reason,
        )
    };
    if !token.is_null() {
        let retain: unsafe extern "C" fn(*mut std::ffi::c_void, *mut std::ffi::c_void) =
            unsafe { std::mem::transmute(api.msg) };
        unsafe { retain(token, sel(api, c"retain")) };
    }
    let drain: unsafe extern "C" fn(*mut std::ffi::c_void, *mut std::ffi::c_void) =
        unsafe { std::mem::transmute(api.msg) };
    unsafe { drain(pool, sel(api, c"drain")) };
    token as usize
}

#[cfg(target_os = "macos")]
fn end_app_nap_opt_out(token: usize) {
    let Some(api) = objc_api() else {
        return;
    };
    let info_class = class_named(api, c"NSProcessInfo");
    if info_class.is_null() || token == 0 {
        return;
    }
    let info = msg_id(api, info_class, sel(api, c"processInfo"));
    if info.is_null() {
        return;
    }
    let end: unsafe extern "C" fn(
        *mut std::ffi::c_void,
        *mut std::ffi::c_void,
        *mut std::ffi::c_void,
    ) = unsafe { std::mem::transmute(api.msg) };
    unsafe {
        end(
            info,
            sel(api, c"endActivity:"),
            token as *mut std::ffi::c_void,
        )
    };
    let release: unsafe extern "C" fn(*mut std::ffi::c_void, *mut std::ffi::c_void) =
        unsafe { std::mem::transmute(api.msg) };
    unsafe { release(token as *mut std::ffi::c_void, sel(api, c"release")) };
}

#[cfg(target_os = "macos")]
fn current_wake_caps() -> WakeCaps {
    WakeCaps {
        display_on: display_is_on().unwrap_or(true),
        network_reachable: network_is_reachable().unwrap_or(true),
    }
}

#[cfg(target_os = "macos")]
fn display_is_on() -> Option<bool> {
    // SAFETY: CoreGraphics symbols are resolved at runtime. A missing
    // library or symbol fails open via `None` (caller treats that as
    // display-on so a DarkWake is not invented).
    unsafe {
        let cg = libc::dlopen(
            c"/System/Library/Frameworks/CoreGraphics.framework/CoreGraphics".as_ptr(),
            libc::RTLD_NOW,
        );
        if cg.is_null() {
            return None;
        }
        let main = libc::dlsym(cg, c"CGMainDisplayID".as_ptr());
        let asleep = libc::dlsym(cg, c"CGDisplayIsAsleep".as_ptr());
        if main.is_null() || asleep.is_null() {
            return None;
        }
        let main: unsafe extern "C" fn() -> u32 = std::mem::transmute(main);
        let asleep: unsafe extern "C" fn(u32) -> i32 = std::mem::transmute(asleep);
        Some(asleep(main()) == 0)
    }
}

#[cfg(target_os = "macos")]
fn network_is_reachable() -> Option<bool> {
    #[repr(C)]
    struct SockAddrIn {
        len: u8,
        family: u8,
        port: u16,
        addr: u32,
        zero: [u8; 8],
    }
    // SAFETY: SystemConfiguration is optional. Querying the zero
    // address reads the routing table and does not transmit.
    unsafe {
        let sc = libc::dlopen(
            c"/System/Library/Frameworks/SystemConfiguration.framework/SystemConfiguration"
                .as_ptr(),
            libc::RTLD_NOW,
        );
        if sc.is_null() {
            return None;
        }
        let create = libc::dlsym(sc, c"SCNetworkReachabilityCreateWithAddress".as_ptr());
        let flags_fn = libc::dlsym(sc, c"SCNetworkReachabilityGetFlags".as_ptr());
        let cf = libc::dlopen(
            c"/System/Library/Frameworks/CoreFoundation.framework/CoreFoundation".as_ptr(),
            libc::RTLD_NOW,
        );
        let release = if cf.is_null() {
            std::ptr::null_mut()
        } else {
            libc::dlsym(cf, c"CFRelease".as_ptr())
        };
        if create.is_null() || flags_fn.is_null() {
            return None;
        }
        let create: unsafe extern "C" fn(
            *const std::ffi::c_void,
            *const SockAddrIn,
        ) -> *mut std::ffi::c_void = std::mem::transmute(create);
        let flags_fn: unsafe extern "C" fn(*mut std::ffi::c_void, *mut u32) -> u8 =
            std::mem::transmute(flags_fn);
        let addr = SockAddrIn {
            len: std::mem::size_of::<SockAddrIn>() as u8,
            family: 2,
            port: 0,
            addr: 0,
            zero: [0; 8],
        };
        let target = create(std::ptr::null(), &addr);
        if target.is_null() {
            return None;
        }
        let mut flags = 0u32;
        let ok = flags_fn(target, &mut flags);
        if !release.is_null() {
            let release: unsafe extern "C" fn(*const std::ffi::c_void) =
                std::mem::transmute(release);
            release(target);
        }
        if ok == 0 {
            return None;
        }
        const REACHABLE: u32 = 1 << 1;
        Some(flags & REACHABLE != 0)
    }
}

/// `NSProcessInfo.thermalState`. Missing frameworks are `Unknown`.
#[cfg(target_os = "macos")]
pub fn read_macos_thermal_state() -> crate::governor::thermal::ThermalState {
    use crate::governor::thermal::ThermalState;
    let Some(api) = objc_api() else {
        return ThermalState::Unknown;
    };
    let info_class = class_named(api, c"NSProcessInfo");
    if info_class.is_null() {
        return ThermalState::Unknown;
    }
    let info = msg_id(api, info_class, sel(api, c"processInfo"));
    if info.is_null() {
        return ThermalState::Unknown;
    }
    let send: unsafe extern "C" fn(*mut std::ffi::c_void, *mut std::ffi::c_void) -> isize =
        unsafe { std::mem::transmute(api.msg) };
    let state = unsafe { send(info, sel(api, c"thermalState")) };
    match state {
        0 => ThermalState::Nominal,
        1 => ThermalState::Fair,
        2 => ThermalState::Serious,
        3 => ThermalState::Critical,
        _ => ThermalState::Unknown,
    }
}

/// Internal battery on "Battery Power" is discharging. Every miss,
/// and every other source, is AC.
#[cfg(target_os = "macos")]
pub fn read_macos_power_state() -> crate::governor::thermal::PowerState {
    use crate::governor::thermal::PowerState;
    // SAFETY: IOKit and CoreFoundation are resolved at runtime. Any
    // missing symbol returns AC. Copied collections are released.
    unsafe {
        let iokit = libc::dlopen(
            c"/System/Library/Frameworks/IOKit.framework/IOKit".as_ptr(),
            libc::RTLD_NOW,
        );
        let cf = libc::dlopen(
            c"/System/Library/Frameworks/CoreFoundation.framework/CoreFoundation".as_ptr(),
            libc::RTLD_NOW,
        );
        if iokit.is_null() || cf.is_null() {
            return PowerState::Ac;
        }
        let info = libc::dlsym(iokit, c"IOPSCopyPowerSourcesInfo".as_ptr());
        let list = libc::dlsym(iokit, c"IOPSCopyPowerSourcesList".as_ptr());
        let desc = libc::dlsym(iokit, c"IOPSGetPowerSourceDescription".as_ptr());
        let make = libc::dlsym(cf, c"CFStringCreateWithCString".as_ptr());
        let get = libc::dlsym(cf, c"CFDictionaryGetValue".as_ptr());
        let count = libc::dlsym(cf, c"CFArrayGetCount".as_ptr());
        let at = libc::dlsym(cf, c"CFArrayGetValueAtIndex".as_ptr());
        let compare = libc::dlsym(cf, c"CFStringCompare".as_ptr());
        let release = libc::dlsym(cf, c"CFRelease".as_ptr());
        if info.is_null()
            || list.is_null()
            || desc.is_null()
            || make.is_null()
            || get.is_null()
            || count.is_null()
            || at.is_null()
            || compare.is_null()
            || release.is_null()
        {
            return PowerState::Ac;
        }
        type InfoFn = unsafe extern "C" fn() -> *mut std::ffi::c_void;
        type ListFn = unsafe extern "C" fn(*mut std::ffi::c_void) -> *mut std::ffi::c_void;
        type DescFn = unsafe extern "C" fn(
            *mut std::ffi::c_void,
            *mut std::ffi::c_void,
        ) -> *mut std::ffi::c_void;
        type MakeFn = unsafe extern "C" fn(
            *const std::ffi::c_void,
            *const std::ffi::c_char,
            u32,
        ) -> *mut std::ffi::c_void;
        type GetFn = unsafe extern "C" fn(
            *mut std::ffi::c_void,
            *const std::ffi::c_void,
        ) -> *const std::ffi::c_void;
        type CountFn = unsafe extern "C" fn(*mut std::ffi::c_void) -> isize;
        type AtFn = unsafe extern "C" fn(*mut std::ffi::c_void, isize) -> *mut std::ffi::c_void;
        type CmpFn =
            unsafe extern "C" fn(*const std::ffi::c_void, *const std::ffi::c_void, u32) -> isize;
        type RelFn = unsafe extern "C" fn(*const std::ffi::c_void);
        let info: InfoFn = std::mem::transmute(info);
        let list: ListFn = std::mem::transmute(list);
        let desc: DescFn = std::mem::transmute(desc);
        let make: MakeFn = std::mem::transmute(make);
        let get: GetFn = std::mem::transmute(get);
        let count: CountFn = std::mem::transmute(count);
        let at: AtFn = std::mem::transmute(at);
        let compare: CmpFn = std::mem::transmute(compare);
        let release: RelFn = std::mem::transmute(release);
        let blob = info();
        if blob.is_null() {
            return PowerState::Ac;
        }
        let sources = list(blob);
        if sources.is_null() {
            release(blob);
            return PowerState::Ac;
        }
        let transport = make(std::ptr::null(), c"Transport Type".as_ptr(), 0x0800_0100);
        let state_key = make(
            std::ptr::null(),
            c"Power Source State".as_ptr(),
            0x0800_0100,
        );
        let internal = make(std::ptr::null(), c"Internal".as_ptr(), 0x0800_0100);
        let battery = make(std::ptr::null(), c"Battery Power".as_ptr(), 0x0800_0100);
        let mut discharging = false;
        if !transport.is_null() && !state_key.is_null() && !internal.is_null() && !battery.is_null()
        {
            let n = count(sources);
            for i in 0..n {
                let source = at(sources, i);
                if source.is_null() {
                    continue;
                }
                let dict = desc(blob, source);
                if dict.is_null() {
                    continue;
                }
                let got_transport = get(dict, transport);
                let got_state = get(dict, state_key);
                if got_transport.is_null() || got_state.is_null() {
                    continue;
                }
                if compare(got_transport, internal, 0) == 0 && compare(got_state, battery, 0) == 0 {
                    discharging = true;
                    break;
                }
            }
        }
        for obj in [transport, state_key, internal, battery] {
            if !obj.is_null() {
                release(obj);
            }
        }
        release(sources);
        release(blob);
        if discharging {
            PowerState::Discharging
        } else {
            PowerState::Ac
        }
    }
}

/// CoreGraphics idle and lock. Missing symbols mean Active.
#[cfg(target_os = "macos")]
pub fn read_macos_idle(idle_secs: u64) -> crate::governor::afk::IdleState {
    use crate::governor::afk::IdleState;
    if session_screen_locked() == Some(true) {
        return IdleState::Idle;
    }
    match seconds_since_input() {
        Some(secs) if secs >= 0.0 && secs >= idle_secs as f64 => IdleState::Idle,
        _ => IdleState::Active,
    }
}

#[cfg(target_os = "macos")]
fn session_screen_locked() -> Option<bool> {
    // SAFETY: CoreGraphics session dictionary is optional. The
    // dictionary is released when it was created.
    unsafe {
        let cg = libc::dlopen(
            c"/System/Library/Frameworks/CoreGraphics.framework/CoreGraphics".as_ptr(),
            libc::RTLD_NOW,
        );
        let cf = libc::dlopen(
            c"/System/Library/Frameworks/CoreFoundation.framework/CoreFoundation".as_ptr(),
            libc::RTLD_NOW,
        );
        if cg.is_null() || cf.is_null() {
            return None;
        }
        let copy = libc::dlsym(cg, c"CGSessionCopyCurrentDictionary".as_ptr());
        let make = libc::dlsym(cf, c"CFStringCreateWithCString".as_ptr());
        let get = libc::dlsym(cf, c"CFDictionaryGetValue".as_ptr());
        let boolean = libc::dlsym(cf, c"CFBooleanGetValue".as_ptr());
        let release = libc::dlsym(cf, c"CFRelease".as_ptr());
        if copy.is_null()
            || make.is_null()
            || get.is_null()
            || boolean.is_null()
            || release.is_null()
        {
            return None;
        }
        let copy: unsafe extern "C" fn() -> *mut std::ffi::c_void = std::mem::transmute(copy);
        let make: unsafe extern "C" fn(
            *const std::ffi::c_void,
            *const std::ffi::c_char,
            u32,
        ) -> *mut std::ffi::c_void = std::mem::transmute(make);
        let get: unsafe extern "C" fn(
            *mut std::ffi::c_void,
            *const std::ffi::c_void,
        ) -> *const std::ffi::c_void = std::mem::transmute(get);
        let boolean: unsafe extern "C" fn(*const std::ffi::c_void) -> u8 =
            std::mem::transmute(boolean);
        let release: unsafe extern "C" fn(*const std::ffi::c_void) = std::mem::transmute(release);
        let dict = copy();
        if dict.is_null() {
            return None;
        }
        let key = make(
            std::ptr::null(),
            c"CGSSessionScreenIsLocked".as_ptr(),
            0x0800_0100,
        );
        let locked = if key.is_null() {
            None
        } else {
            let value = get(dict, key);
            let answer = if value.is_null() {
                Some(false)
            } else {
                Some(boolean(value) != 0)
            };
            release(key);
            answer
        };
        release(dict);
        locked
    }
}

#[cfg(target_os = "macos")]
fn seconds_since_input() -> Option<f64> {
    // SAFETY: a missing CoreGraphics symbol is `None`, which the
    // idle reader treats as Active.
    unsafe {
        let cg = libc::dlopen(
            c"/System/Library/Frameworks/CoreGraphics.framework/CoreGraphics".as_ptr(),
            libc::RTLD_NOW,
        );
        if cg.is_null() {
            return None;
        }
        let func = libc::dlsym(cg, c"CGEventSourceSecondsSinceLastEventType".as_ptr());
        if func.is_null() {
            return None;
        }
        let func: unsafe extern "C" fn(i32, u32) -> f64 = std::mem::transmute(func);
        // Combined session state, any input event.
        Some(func(0, u32::MAX))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dark_wake_needs_display_off_and_network_down() {
        let dark = WakeCaps {
            display_on: false,
            network_reachable: false,
        };
        assert!(is_dark_wake(K_IO_MESSAGE_SYSTEM_HAS_POWERED_ON, &dark));
        assert!(!is_dark_wake(
            K_IO_MESSAGE_SYSTEM_HAS_POWERED_ON,
            &WakeCaps {
                display_on: true,
                network_reachable: false,
            }
        ));
        assert!(!is_dark_wake(K_IO_MESSAGE_SYSTEM_WILL_SLEEP, &dark));
    }

    #[test]
    fn power_messages_classify() {
        assert_eq!(
            map_power_message(K_IO_MESSAGE_SYSTEM_WILL_SLEEP),
            SystemPowerMessage::WillSleep
        );
        assert_eq!(
            map_power_message(K_IO_MESSAGE_SYSTEM_HAS_POWERED_ON),
            SystemPowerMessage::PoweredOn
        );
        assert_eq!(map_power_message(0), SystemPowerMessage::Other);
        assert_eq!(map_power_message(0xe000_0271), SystemPowerMessage::Other);
    }

    // Full lifecycle against live power management (macOS runners
    // only; the Linux suite covers the shared contract instead).
    #[cfg(target_os = "macos")]
    #[test]
    fn wake_lock_acquires_and_releases() {
        let guard = WakeLockGuard::acquire().expect("power assertion");
        drop(guard);
        let guard = WakeLockGuard::acquire().expect("re-acquire after release");
        drop(guard);
    }
}
