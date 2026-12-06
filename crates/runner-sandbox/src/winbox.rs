//! Windows Tier-2 confinement: an AppContainer profile when the
//! host can create one, otherwise a restricted token.
//!
//! The portable types compile on every target. Process creation and
//! the ACL grant exist only on Windows. Package-SID bytes from a
//! successful profile are what WFP uses to cover descendant images.

#[cfg(windows)]
use std::path::Path;
use std::path::PathBuf;

use crate::mounts::validate_no_sensitive_mount;
#[cfg(windows)]
use crate::wfp::WfpPackageId;

/// How one Windows job is confined.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WindowsIsolationMode {
    /// AppContainer profile. Descendant processes keep the package SID.
    AppContainer,
    /// `CreateRestrictedToken` when a profile cannot be created.
    RestrictedToken,
}

/// Optional AppContainer capabilities. Empty flags still create a
/// profile; `internet_client` adds the well-known client capability.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct WindowsCapabilityFlags {
    pub internet_client: bool,
}

/// One confined launch. The workspace and tool cache are writable.
/// The worker package directory is read and execute only.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WindowsSandboxPlan {
    pub job_tag: String,
    pub workspace: PathBuf,
    /// `lpCurrentDirectory` for the confined process.
    pub cwd: PathBuf,
    pub readonly_dirs: Vec<PathBuf>,
    pub writable_dirs: Vec<PathBuf>,
    pub capabilities: WindowsCapabilityFlags,
}

impl WindowsSandboxPlan {
    pub fn new(
        job_tag: &str,
        workspace: PathBuf,
        cwd: PathBuf,
        readonly_dirs: Vec<PathBuf>,
        writable_dirs: Vec<PathBuf>,
        capabilities: WindowsCapabilityFlags,
    ) -> Result<Self, String> {
        appcontainer_profile_name(job_tag)?;
        for path in std::iter::once(&workspace)
            .chain(std::iter::once(&cwd))
            .chain(readonly_dirs.iter())
            .chain(writable_dirs.iter())
        {
            validate_no_sensitive_mount(&[path])?;
        }
        Ok(Self {
            job_tag: job_tag.to_string(),
            workspace,
            cwd,
            readonly_dirs,
            writable_dirs,
            capabilities,
        })
    }
}

/// Internet Client capability (`S-1-15-3-1`). This is never the
/// private-network capability `S-1-15-3-3`.
pub const INTERNET_CLIENT_SUBAUTHORITIES: [u32; 2] = [3, 1];
/// `SE_GROUP_ENABLED`. Set on a capability SID that is actually granted.
pub const CAPABILITY_ATTRIBUTE_ENABLED: u32 = 0x4;

/// How many capability SIDs a plan passes to AppContainer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CapabilitySetup {
    pub count: u32,
    pub attributes: u32,
}

/// `count == 1` with `SE_GROUP_ENABLED` when Internet Client is on,
/// otherwise `count == 0`.
pub fn capability_setup(flags: WindowsCapabilityFlags) -> CapabilitySetup {
    if flags.internet_client {
        CapabilitySetup {
            count: 1,
            attributes: CAPABILITY_ATTRIBUTE_ENABLED,
        }
    } else {
        CapabilitySetup {
            count: 0,
            attributes: 0,
        }
    }
}

/// Process environment keys an AppContainer still needs in order to
/// find `cmd.exe`, the Windows directory, and the user profile.
/// `BasepAppContainerEnvironmentExtension` returns
/// `ERROR_ENVVAR_NOT_FOUND` when `LOCALAPPDATA`, `windir`, or
/// `SystemDrive` are missing.
pub const INHERITED_ENV_KEYS: &[&str] = &[
    "ALLUSERSPROFILE",
    "APPDATA",
    "CommonProgramFiles",
    "CommonProgramFiles(x86)",
    "CommonProgramW6432",
    "COMPUTERNAME",
    "ComSpec",
    "HOMEDRIVE",
    "HOMEPATH",
    "LOCALAPPDATA",
    "NUMBER_OF_PROCESSORS",
    "OS",
    "PATH",
    "PATHEXT",
    "PROCESSOR_ARCHITECTURE",
    "PROCESSOR_IDENTIFIER",
    "ProgramData",
    "ProgramFiles",
    "ProgramFiles(x86)",
    "ProgramW6432",
    "PUBLIC",
    "SESSIONNAME",
    "SystemDrive",
    "SystemRoot",
    "TEMP",
    "TMP",
    "USERDOMAIN",
    "USERNAME",
    "USERPROFILE",
    "windir",
];

/// Keep the inherited Windows keys, replace any key case-insensitively
/// from `overrides`, and sort by key without regard to case.
pub fn merged_environment(
    inherited: impl IntoIterator<Item = (String, String)>,
    overrides: &[(String, String)],
) -> Vec<(String, String)> {
    let mut merged: Vec<(String, String)> = Vec::new();
    for (key, value) in inherited {
        if !INHERITED_ENV_KEYS
            .iter()
            .any(|want| want.eq_ignore_ascii_case(&key))
        {
            continue;
        }
        if let Some(slot) = merged
            .iter_mut()
            .find(|(existing, _)| existing.eq_ignore_ascii_case(&key))
        {
            *slot = (key, value);
        } else {
            merged.push((key, value));
        }
    }
    for (key, value) in overrides {
        if let Some(slot) = merged
            .iter_mut()
            .find(|(existing, _)| existing.eq_ignore_ascii_case(key))
        {
            *slot = (key.clone(), value.clone());
        } else {
            merged.push((key.clone(), value.clone()));
        }
    }
    // Win32 ordinal case-folding uppercases ASCII, so `_` sorts after `Z`.
    merged.sort_by(|left, right| {
        left.0
            .to_ascii_uppercase()
            .cmp(&right.0.to_ascii_uppercase())
    });
    merged
}

/// Wrap `.cmd` and `.bat` launchers in `ComSpec /d /c`. Other programs
/// are returned unchanged. An empty `ComSpec` falls back to `cmd.exe`.
pub fn resolve_windows_command(command: &[String], comspec: Option<&str>) -> Vec<String> {
    let Some(program) = command.first() else {
        return Vec::new();
    };
    let lower = program.to_ascii_lowercase();
    if lower.ends_with(".cmd") || lower.ends_with(".bat") {
        let shell = comspec
            .map(str::trim)
            .filter(|value| !value.is_empty())
            .unwrap_or("cmd.exe");
        let mut wrapped = Vec::with_capacity(command.len() + 3);
        wrapped.push(shell.to_string());
        wrapped.push("/d".to_string());
        wrapped.push("/c".to_string());
        wrapped.extend(command.iter().cloned());
        wrapped
    } else {
        command.to_vec()
    }
}

/// `runner-{tag}-{nonce}`, at most 64 characters. The tag is shortened
/// so a leftover profile from a crash cannot collide.
pub fn appcontainer_profile_name_with_nonce(
    job_tag: &str,
    nonce_hex: &str,
) -> Result<String, String> {
    let base = appcontainer_profile_name(job_tag)?;
    let nonce = nonce_hex.trim();
    if nonce.is_empty() || !nonce.bytes().all(|byte| byte.is_ascii_hexdigit()) {
        return Err("appcontainer profile nonce must be hex".to_string());
    }
    let suffix = format!("-{nonce}");
    if suffix.len() >= 64 {
        return Err("appcontainer profile nonce is too long".to_string());
    }
    let room = 64 - suffix.len();
    let mut stem: String = base.chars().take(room).collect();
    while stem.ends_with('.') || stem.ends_with('-') {
        stem.pop();
    }
    if !stem.starts_with("runner-") || stem.len() <= "runner-".len() {
        return Err("appcontainer profile name has no room for a nonce".to_string());
    }
    let name = format!("{stem}{suffix}");
    if name.len() > 64 || name.ends_with('.') {
        return Err(format!(
            "appcontainer profile name '{name}' exceeds 64 characters"
        ));
    }
    Ok(name)
}

#[cfg(windows)]
fn profile_nonce_hex() -> String {
    use rand::RngCore;
    let mut bytes = [0u8; 4];
    rand::rngs::OsRng.fill_bytes(&mut bytes);
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

/// `runner-` plus the tag, at most 64 ASCII characters.
/// Empty tags, slashes, and a trailing dot are rejected.
pub fn appcontainer_profile_name(job_tag: &str) -> Result<String, String> {
    let tag = job_tag.trim();
    if tag.is_empty() {
        return Err("appcontainer profile name is empty".to_string());
    }
    if tag.ends_with('.') || tag.contains('/') || tag.contains('\\') || tag.contains('\0') {
        return Err(format!(
            "appcontainer profile name rejects '{tag}': no slashes or trailing dots"
        ));
    }
    if !tag.is_ascii() || tag.chars().any(|ch| ch.is_control() || ch == ' ') {
        return Err(format!(
            "appcontainer profile name rejects '{tag}': ASCII letters, digits, and punctuation only"
        ));
    }
    let name = format!("runner-{tag}");
    if name.len() > 64 || name.ends_with('.') {
        return Err(format!(
            "appcontainer profile name '{name}' exceeds 64 characters"
        ));
    }
    Ok(name)
}

/// Windows hosts can attempt confinement. Other hosts cannot.
pub fn probe_ready() -> bool {
    cfg!(windows)
}

/// Running confined process. The profile, when one was created,
/// lives until this value drops.
#[cfg(windows)]
pub struct ConfinedProcess {
    pid: u32,
    process: windows_sys::Win32::Foundation::HANDLE,
    pub package: Option<WfpPackageId>,
    pub mode: WindowsIsolationMode,
    profile_name: Option<Vec<u16>>,
    _egress: Option<crate::egress::EgressGuard>,
}

// SAFETY: `process` is an owned Win32 process HANDLE — opened here,
// closed exactly once in Drop, with no thread affinity — so moving
// ownership across threads is safe. `Sync` is deliberately not
// implemented: concurrent shared use is not needed and gets no
// safety claim. The egress session is already `Send`.
#[cfg(windows)]
unsafe impl Send for ConfinedProcess {}

#[cfg(windows)]
impl ConfinedProcess {
    pub fn id(&self) -> u32 {
        self.pid
    }

    /// True when this process holds a live egress guard.
    pub fn egress_live(&self) -> bool {
        self._egress.as_ref().is_some_and(|guard| guard.is_live())
    }

    pub fn try_wait(&self) -> std::io::Result<Option<i32>> {
        use windows_sys::Win32::Foundation::{WAIT_OBJECT_0, WAIT_TIMEOUT};
        use windows_sys::Win32::System::Threading::{GetExitCodeProcess, WaitForSingleObject};
        let waited = unsafe { WaitForSingleObject(self.process, 0) };
        if waited == WAIT_TIMEOUT {
            return Ok(None);
        }
        if waited != WAIT_OBJECT_0 {
            return Err(std::io::Error::last_os_error());
        }
        let mut code = 0u32;
        if unsafe { GetExitCodeProcess(self.process, &mut code) } == 0 {
            return Err(std::io::Error::last_os_error());
        }
        Ok(Some(code as i32))
    }

    pub fn kill(&self) {
        unsafe {
            windows_sys::Win32::System::Threading::TerminateProcess(self.process, 1);
        }
    }
}

#[cfg(windows)]
impl Drop for ConfinedProcess {
    fn drop(&mut self) {
        unsafe {
            windows_sys::Win32::Foundation::CloseHandle(self.process);
            if let Some(name) = &self.profile_name {
                DeleteAppContainerProfile(name.as_ptr());
            }
        }
    }
}

/// Why an AppContainer launch did not produce a process.
#[cfg(windows)]
enum AppContainerFailure {
    /// Profile or capability setup failed. A restricted token may still run.
    Fallback(String),
    /// The executable is missing. Do not hide that behind a token fallback.
    Fatal(String),
}

#[cfg(windows)]
fn classify_process_error(err: String) -> AppContainerFailure {
    // `std::io::Error` renders Win32 codes as `(os error N)`.
    const FILE_NOT_FOUND: &str = "(os error 2)";
    const PATH_NOT_FOUND: &str = "(os error 3)";
    if err.contains(FILE_NOT_FOUND) || err.contains(PATH_NOT_FOUND) {
        AppContainerFailure::Fatal(err)
    } else {
        AppContainerFailure::Fallback(err)
    }
}

#[cfg(windows)]
pub fn spawn_confined(
    command: &[String],
    plan: &WindowsSandboxPlan,
    env: &[(String, String)],
    app_path: Option<&str>,
    network_egress_filtering: bool,
    strict: bool,
) -> Result<ConfinedProcess, String> {
    match spawn_appcontainer(command, plan, env, app_path, network_egress_filtering) {
        Ok(child) => Ok(child),
        Err(AppContainerFailure::Fatal(err)) => Err(err),
        Err(AppContainerFailure::Fallback(err)) if strict => Err(err),
        Err(AppContainerFailure::Fallback(err)) => {
            eprintln!("runner: AppContainer unavailable ({err}); restricted token");
            spawn_restricted(command, plan, env, app_path, network_egress_filtering)
        }
    }
}

#[cfg(windows)]
fn spawn_appcontainer(
    command: &[String],
    plan: &WindowsSandboxPlan,
    env: &[(String, String)],
    app_path: Option<&str>,
    network_egress_filtering: bool,
) -> Result<ConfinedProcess, AppContainerFailure> {
    use windows_sys::Win32::Security::{FreeSid, SID_AND_ATTRIBUTES};
    let profile = appcontainer_profile_name_with_nonce(&plan.job_tag, &profile_nonce_hex())
        .map_err(AppContainerFailure::Fallback)?;
    let name = wide(&profile);
    let mut capability = None;
    if capability_setup(plan.capabilities).count == 1 {
        capability = Some(alloc_internet_client_sid().map_err(AppContainerFailure::Fallback)?);
    }
    let cap_entry = capability.map(internet_capability_entry);
    let (cap_ptr, cap_count) = match cap_entry.as_ref() {
        Some(entry) => (entry as *const SID_AND_ATTRIBUTES, 1u32),
        None => (std::ptr::null(), 0u32),
    };
    let mut raw_sid = std::ptr::null_mut();
    let hr = unsafe {
        CreateAppContainerProfile(
            name.as_ptr(),
            name.as_ptr(),
            name.as_ptr(),
            cap_ptr,
            cap_count,
            &mut raw_sid,
        )
    };
    if let Some(sid) = capability {
        unsafe {
            FreeSid(sid);
        }
    }
    if hr != 0 || raw_sid.is_null() {
        return Err(AppContainerFailure::Fallback(format!(
            "CreateAppContainerProfile failed ({hr:#x})"
        )));
    }
    let package = match sid_to_package(raw_sid) {
        Ok(package) => package,
        Err(err) => {
            release_failed_profile(raw_sid, name.as_ptr());
            return Err(AppContainerFailure::Fallback(err));
        }
    };
    if let Err(err) = grant_sid(
        &plan.workspace,
        raw_sid,
        windows_sys::Win32::Storage::FileSystem::FILE_ALL_ACCESS,
    ) {
        release_failed_profile(raw_sid, name.as_ptr());
        return Err(AppContainerFailure::Fallback(err));
    }
    let read_exec = windows_sys::Win32::Storage::FileSystem::FILE_GENERIC_READ
        | windows_sys::Win32::Storage::FileSystem::FILE_GENERIC_EXECUTE;
    let read_write_exec = read_exec | windows_sys::Win32::Storage::FileSystem::FILE_GENERIC_WRITE;
    for extra in &plan.readonly_dirs {
        if let Err(err) = grant_sid(extra, raw_sid, read_exec) {
            release_failed_profile(raw_sid, name.as_ptr());
            return Err(AppContainerFailure::Fallback(err));
        }
    }
    for extra in &plan.writable_dirs {
        if let Err(err) = grant_sid(extra, raw_sid, read_write_exec) {
            release_failed_profile(raw_sid, name.as_ptr());
            return Err(AppContainerFailure::Fallback(err));
        }
    }
    let egress = match crate::egress::EgressGuard::acquire_for_package(
        network_egress_filtering,
        Some(&package),
        app_path,
    ) {
        Ok(guard) => guard,
        Err(err) => {
            release_failed_profile(raw_sid, name.as_ptr());
            return Err(AppContainerFailure::Fallback(err));
        }
    };
    let launched = launch_with_capabilities(command, plan, env, raw_sid);
    unsafe {
        FreeSid(raw_sid);
    }
    let (pid, process) = match launched {
        Ok(child) => child,
        Err(err) => {
            unsafe {
                DeleteAppContainerProfile(name.as_ptr());
            }
            return Err(classify_process_error(err));
        }
    };
    Ok(ConfinedProcess {
        pid,
        process,
        package: Some(package),
        mode: WindowsIsolationMode::AppContainer,
        profile_name: Some(name),
        _egress: egress,
    })
}

#[cfg(windows)]
fn spawn_restricted(
    command: &[String],
    plan: &WindowsSandboxPlan,
    env: &[(String, String)],
    app_path: Option<&str>,
    network_egress_filtering: bool,
) -> Result<ConfinedProcess, String> {
    use windows_sys::Win32::Foundation::CloseHandle;
    use windows_sys::Win32::Security::{
        CreateRestrictedToken, DISABLE_MAX_PRIVILEGE, LUA_TOKEN, TOKEN_ADJUST_DEFAULT,
        TOKEN_ADJUST_SESSIONID, TOKEN_ASSIGN_PRIMARY, TOKEN_DUPLICATE, TOKEN_QUERY,
    };
    use windows_sys::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};
    let mut token = std::ptr::null_mut();
    let opened = unsafe {
        OpenProcessToken(
            GetCurrentProcess(),
            TOKEN_DUPLICATE
                | TOKEN_QUERY
                | TOKEN_ASSIGN_PRIMARY
                | TOKEN_ADJUST_DEFAULT
                | TOKEN_ADJUST_SESSIONID,
            &mut token,
        )
    };
    if opened == 0 {
        return Err(format!(
            "OpenProcessToken failed ({})",
            std::io::Error::last_os_error()
        ));
    }
    let mut restricted = std::ptr::null_mut();
    let created = unsafe {
        CreateRestrictedToken(
            token,
            DISABLE_MAX_PRIVILEGE | LUA_TOKEN,
            0,
            std::ptr::null(),
            0,
            std::ptr::null(),
            0,
            std::ptr::null(),
            &mut restricted,
        )
    };
    unsafe {
        CloseHandle(token);
    }
    if created == 0 || restricted.is_null() {
        return Err(format!(
            "CreateRestrictedToken failed ({})",
            std::io::Error::last_os_error()
        ));
    }
    let egress = match crate::egress::EgressGuard::acquire_for_package(
        network_egress_filtering,
        None,
        app_path,
    ) {
        Ok(guard) => guard,
        Err(err) => {
            unsafe {
                CloseHandle(restricted);
            }
            return Err(err);
        }
    };
    let launched = launch_with_token(command, plan, env, restricted);
    unsafe {
        CloseHandle(restricted);
    }
    let (pid, process) = launched?;
    Ok(ConfinedProcess {
        pid,
        process,
        package: None,
        mode: WindowsIsolationMode::RestrictedToken,
        profile_name: None,
        _egress: egress,
    })
}

#[cfg(windows)]
fn launch_with_capabilities(
    command: &[String],
    plan: &WindowsSandboxPlan,
    env: &[(String, String)],
    sid: windows_sys::Win32::Security::PSID,
) -> Result<(u32, windows_sys::Win32::Foundation::HANDLE), String> {
    use windows_sys::Win32::Security::{SECURITY_CAPABILITIES, SID_AND_ATTRIBUTES};
    use windows_sys::Win32::System::Threading::{
        DeleteProcThreadAttributeList, InitializeProcThreadAttributeList,
        UpdateProcThreadAttribute, EXTENDED_STARTUPINFO_PRESENT,
        PROC_THREAD_ATTRIBUTE_SECURITY_CAPABILITIES, STARTUPINFOEXW,
    };
    let owned_cap = if capability_setup(plan.capabilities).count == 1 {
        Some(alloc_internet_client_sid()?)
    } else {
        None
    };
    let cap_entry = owned_cap.map(internet_capability_entry);
    let (cap_ptr, cap_count) = match cap_entry.as_ref() {
        Some(entry) => (entry as *const SID_AND_ATTRIBUTES, 1u32),
        None => (std::ptr::null(), 0u32),
    };
    let mut caps = SECURITY_CAPABILITIES {
        AppContainerSid: sid,
        Capabilities: cap_ptr as *mut SID_AND_ATTRIBUTES,
        CapabilityCount: cap_count,
        Reserved: 0,
    };
    let mut size = 0usize;
    unsafe {
        InitializeProcThreadAttributeList(std::ptr::null_mut(), 1, 0, &mut size);
    }
    let slots = size.div_ceil(std::mem::size_of::<usize>());
    let mut attr = vec![0usize; slots];
    let list =
        attr.as_mut_ptr() as windows_sys::Win32::System::Threading::LPPROC_THREAD_ATTRIBUTE_LIST;
    if unsafe { InitializeProcThreadAttributeList(list, 1, 0, &mut size) } == 0 {
        free_internet_client_sid(owned_cap);
        return Err(format!(
            "InitializeProcThreadAttributeList failed ({})",
            std::io::Error::last_os_error()
        ));
    }
    let updated = unsafe {
        UpdateProcThreadAttribute(
            list,
            0,
            PROC_THREAD_ATTRIBUTE_SECURITY_CAPABILITIES as usize,
            &mut caps as *mut SECURITY_CAPABILITIES as *const core::ffi::c_void,
            std::mem::size_of::<SECURITY_CAPABILITIES>(),
            std::ptr::null_mut(),
            std::ptr::null(),
        )
    };
    if updated == 0 {
        unsafe {
            DeleteProcThreadAttributeList(list);
        }
        free_internet_client_sid(owned_cap);
        return Err(format!(
            "UpdateProcThreadAttribute failed ({})",
            std::io::Error::last_os_error()
        ));
    }
    let mut startup = STARTUPINFOEXW::default();
    startup.StartupInfo.cb = std::mem::size_of::<STARTUPINFOEXW>() as u32;
    startup.lpAttributeList = list;
    let result = create_process(
        command,
        plan,
        env,
        &mut startup.StartupInfo as *mut _
            as *const windows_sys::Win32::System::Threading::STARTUPINFOW,
        EXTENDED_STARTUPINFO_PRESENT,
        std::ptr::null_mut(),
        CreateKind::Extended(&mut startup),
    );
    unsafe {
        DeleteProcThreadAttributeList(list);
    }
    free_internet_client_sid(owned_cap);
    result
}

#[cfg(windows)]
fn release_failed_profile(
    sid: windows_sys::Win32::Security::PSID,
    name: windows_sys::core::PCWSTR,
) {
    unsafe {
        windows_sys::Win32::Security::FreeSid(sid);
        DeleteAppContainerProfile(name);
    }
}

#[cfg(windows)]
enum CreateKind<'a> {
    Extended(&'a mut windows_sys::Win32::System::Threading::STARTUPINFOEXW),
}

#[cfg(windows)]
fn launch_with_token(
    command: &[String],
    plan: &WindowsSandboxPlan,
    env: &[(String, String)],
    token: windows_sys::Win32::Foundation::HANDLE,
) -> Result<(u32, windows_sys::Win32::Foundation::HANDLE), String> {
    use windows_sys::Win32::System::Threading::{
        CreateProcessAsUserW, CREATE_UNICODE_ENVIRONMENT, STARTUPINFOW,
    };
    let startup = STARTUPINFOW {
        cb: std::mem::size_of::<STARTUPINFOW>() as u32,
        ..STARTUPINFOW::default()
    };
    let resolved = resolve_windows_command(command, std::env::var("ComSpec").ok().as_deref());
    let mut cmdline = command_line(&resolved);
    let cwd = wide_path(&plan.cwd);
    let env_block = environment_block(env);
    let mut info = windows_sys::Win32::System::Threading::PROCESS_INFORMATION::default();
    let ok = unsafe {
        CreateProcessAsUserW(
            token,
            std::ptr::null(),
            cmdline.as_mut_ptr(),
            std::ptr::null(),
            std::ptr::null(),
            0,
            CREATE_UNICODE_ENVIRONMENT,
            env_ptr(&env_block),
            cwd.as_ptr(),
            &startup,
            &mut info,
        )
    };
    if ok == 0 {
        return Err(format!(
            "CreateProcessAsUserW failed ({})",
            std::io::Error::last_os_error()
        ));
    }
    unsafe {
        windows_sys::Win32::Foundation::CloseHandle(info.hThread);
    }
    Ok((info.dwProcessId, info.hProcess))
}

#[cfg(windows)]
fn create_process(
    command: &[String],
    plan: &WindowsSandboxPlan,
    env: &[(String, String)],
    startup: *const windows_sys::Win32::System::Threading::STARTUPINFOW,
    flags: windows_sys::Win32::System::Threading::PROCESS_CREATION_FLAGS,
    _token: windows_sys::Win32::Foundation::HANDLE,
    kind: CreateKind<'_>,
) -> Result<(u32, windows_sys::Win32::Foundation::HANDLE), String> {
    use windows_sys::Win32::System::Threading::{
        CreateProcessW, CREATE_UNICODE_ENVIRONMENT, PROCESS_INFORMATION,
    };
    let CreateKind::Extended(startup_ex) = kind;
    let _ = (startup, _token);
    let resolved = resolve_windows_command(command, std::env::var("ComSpec").ok().as_deref());
    let mut cmdline = command_line(&resolved);
    let cwd = wide_path(&plan.cwd);
    let env_block = environment_block(env);
    let mut info = PROCESS_INFORMATION::default();
    let ok = unsafe {
        CreateProcessW(
            std::ptr::null(),
            cmdline.as_mut_ptr(),
            std::ptr::null(),
            std::ptr::null(),
            0,
            flags | CREATE_UNICODE_ENVIRONMENT,
            env_ptr(&env_block),
            cwd.as_ptr(),
            startup_ex as *const _ as *const windows_sys::Win32::System::Threading::STARTUPINFOW,
            &mut info,
        )
    };
    if ok == 0 {
        return Err(format!(
            "CreateProcessW failed ({})",
            std::io::Error::last_os_error()
        ));
    }
    unsafe {
        windows_sys::Win32::Foundation::CloseHandle(info.hThread);
    }
    Ok((info.dwProcessId, info.hProcess))
}

#[cfg(windows)]
fn sid_to_package(sid: windows_sys::Win32::Security::PSID) -> Result<WfpPackageId, String> {
    use windows_sys::Win32::Security::{CopySid, GetLengthSid};
    let len = unsafe { GetLengthSid(sid) } as usize;
    if len == 0 {
        return Err("AppContainer SID length is zero".to_string());
    }
    let mut bytes = vec![0u8; len];
    let copied = unsafe { CopySid(len as u32, bytes.as_mut_ptr() as _, sid) };
    if copied == 0 {
        return Err("CopySid failed".to_string());
    }
    WfpPackageId::new(bytes)
}

#[cfg(windows)]
fn grant_sid(
    path: &Path,
    sid: windows_sys::Win32::Security::PSID,
    access: u32,
) -> Result<(), String> {
    use windows_sys::Win32::Foundation::LocalFree;
    use windows_sys::Win32::Security::Authorization::{
        GetNamedSecurityInfoW, SetEntriesInAclW, SetNamedSecurityInfoW, EXPLICIT_ACCESS_W,
        GRANT_ACCESS, NO_MULTIPLE_TRUSTEE, SE_FILE_OBJECT, TRUSTEE_IS_SID, TRUSTEE_IS_USER,
        TRUSTEE_W,
    };
    use windows_sys::Win32::Security::{
        CONTAINER_INHERIT_ACE, DACL_SECURITY_INFORMATION, OBJECT_INHERIT_ACE,
    };
    let wide_path = wide_path(path);
    let mut dacl = std::ptr::null_mut();
    let mut sd = std::ptr::null_mut();
    let read = unsafe {
        GetNamedSecurityInfoW(
            wide_path.as_ptr(),
            SE_FILE_OBJECT,
            DACL_SECURITY_INFORMATION,
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            &mut dacl,
            std::ptr::null_mut(),
            &mut sd,
        )
    };
    if read != 0 {
        return Err(format!("GetNamedSecurityInfoW failed ({read})"));
    }
    let entry = EXPLICIT_ACCESS_W {
        grfAccessPermissions: access,
        grfAccessMode: GRANT_ACCESS,
        grfInheritance: OBJECT_INHERIT_ACE | CONTAINER_INHERIT_ACE,
        Trustee: TRUSTEE_W {
            pMultipleTrustee: std::ptr::null_mut(),
            MultipleTrusteeOperation: NO_MULTIPLE_TRUSTEE,
            TrusteeForm: TRUSTEE_IS_SID,
            TrusteeType: TRUSTEE_IS_USER,
            ptstrName: sid as *mut u16,
        },
    };
    let mut new_acl = std::ptr::null_mut();
    let merged = unsafe { SetEntriesInAclW(1, &entry, dacl, &mut new_acl) };
    if merged != 0 {
        unsafe {
            LocalFree(sd as _);
        }
        return Err(format!("SetEntriesInAclW failed ({merged})"));
    }
    let wrote = unsafe {
        SetNamedSecurityInfoW(
            wide_path.as_ptr(),
            SE_FILE_OBJECT,
            DACL_SECURITY_INFORMATION,
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            new_acl,
            std::ptr::null(),
        )
    };
    unsafe {
        LocalFree(new_acl as _);
        LocalFree(sd as _);
    }
    if wrote != 0 {
        return Err(format!("SetNamedSecurityInfoW failed ({wrote})"));
    }
    Ok(())
}

#[cfg(windows)]
fn command_line(command: &[String]) -> Vec<u16> {
    let mut line = String::new();
    for (index, arg) in command.iter().enumerate() {
        if index > 0 {
            line.push(' ');
        }
        if arg.chars().any(|ch| ch.is_whitespace() || ch == '"') || arg.is_empty() {
            line.push('"');
            for ch in arg.chars() {
                if ch == '"' {
                    line.push('\\');
                }
                line.push(ch);
            }
            line.push('"');
        } else {
            line.push_str(arg);
        }
    }
    wide(&line)
}

#[cfg(windows)]
fn environment_block(env: &[(String, String)]) -> Vec<u16> {
    encode_environment_block(&merged_environment(std::env::vars(), env))
}

/// UTF-16 environment block: `KEY=VALUE\0` entries and a final `\0`.
pub fn encode_environment_block(entries: &[(String, String)]) -> Vec<u16> {
    if entries.is_empty() {
        return Vec::new();
    }
    let mut block = Vec::new();
    for (key, value) in entries {
        block.extend(format!("{key}={value}").encode_utf16());
        block.push(0);
    }
    block.push(0);
    block
}

#[cfg(windows)]
fn alloc_internet_client_sid() -> Result<windows_sys::Win32::Security::PSID, String> {
    use windows_sys::Win32::Security::{AllocateAndInitializeSid, SECURITY_APP_PACKAGE_AUTHORITY};
    let mut sid = std::ptr::null_mut();
    let ok = unsafe {
        AllocateAndInitializeSid(
            &SECURITY_APP_PACKAGE_AUTHORITY,
            2,
            INTERNET_CLIENT_SUBAUTHORITIES[0],
            INTERNET_CLIENT_SUBAUTHORITIES[1],
            0,
            0,
            0,
            0,
            0,
            0,
            &mut sid,
        )
    };
    if ok == 0 || sid.is_null() {
        return Err("internet client capability SID was not allocated".to_string());
    }
    Ok(sid)
}

#[cfg(windows)]
fn internet_capability_entry(
    sid: windows_sys::Win32::Security::PSID,
) -> windows_sys::Win32::Security::SID_AND_ATTRIBUTES {
    // `SE_GROUP_ENABLED` (WinNT.h). The enabled `windows-sys` features
    // do not re-export the constant.
    const SE_GROUP_ENABLED: u32 = CAPABILITY_ATTRIBUTE_ENABLED;
    windows_sys::Win32::Security::SID_AND_ATTRIBUTES {
        Sid: sid,
        Attributes: SE_GROUP_ENABLED,
    }
}

#[cfg(windows)]
fn free_internet_client_sid(sid: Option<windows_sys::Win32::Security::PSID>) {
    if let Some(sid) = sid {
        unsafe {
            windows_sys::Win32::Security::FreeSid(sid);
        }
    }
}

#[cfg(windows)]
fn env_ptr(block: &[u16]) -> *const core::ffi::c_void {
    if block.is_empty() {
        std::ptr::null()
    } else {
        block.as_ptr() as *const core::ffi::c_void
    }
}

#[cfg(windows)]
fn wide(text: &str) -> Vec<u16> {
    text.encode_utf16().chain(std::iter::once(0)).collect()
}

#[cfg(windows)]
fn wide_path(path: &Path) -> Vec<u16> {
    wide(&path.to_string_lossy())
}

#[cfg(windows)]
#[link(name = "userenv")]
extern "system" {
    fn CreateAppContainerProfile(
        name: windows_sys::core::PCWSTR,
        display: windows_sys::core::PCWSTR,
        description: windows_sys::core::PCWSTR,
        capabilities: *const windows_sys::Win32::Security::SID_AND_ATTRIBUTES,
        count: u32,
        sid: *mut windows_sys::Win32::Security::PSID,
    ) -> i32;
    fn DeleteAppContainerProfile(name: windows_sys::core::PCWSTR) -> i32;
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn profile_names_reject_empty_slashes_and_trailing_dots() {
        assert_eq!(appcontainer_profile_name("job1").unwrap(), "runner-job1");
        assert!(appcontainer_profile_name("").is_err());
        assert!(appcontainer_profile_name("   ").is_err());
        assert!(appcontainer_profile_name("job/1").is_err());
        assert!(appcontainer_profile_name("job\\1").is_err());
        assert!(appcontainer_profile_name("job.").is_err());
        assert!(appcontainer_profile_name(&"a".repeat(60)).is_err());
    }

    #[test]
    fn capability_setup_is_internet_client_or_empty() {
        assert_eq!(INTERNET_CLIENT_SUBAUTHORITIES, [3, 1]);
        let on = capability_setup(WindowsCapabilityFlags {
            internet_client: true,
        });
        assert_eq!(on.count, 1);
        assert_eq!(on.attributes, CAPABILITY_ATTRIBUTE_ENABLED);
        let off = capability_setup(WindowsCapabilityFlags::default());
        assert_eq!(off.count, 0);
        assert_eq!(off.attributes, 0);
    }

    #[test]
    fn environment_inherits_windows_keys_and_sorts() {
        let inherited = [
            ("PATH".to_string(), "C:\\Windows".to_string()),
            ("unused".to_string(), "no".to_string()),
            ("SystemRoot".to_string(), "C:\\Windows".to_string()),
            ("TEMP".to_string(), "C:\\Temp".to_string()),
            (
                "LOCALAPPDATA".to_string(),
                "C:\\Users\\me\\AppData\\Local".to_string(),
            ),
            ("windir".to_string(), "C:\\Windows".to_string()),
            ("SystemDrive".to_string(), "C:".to_string()),
        ];
        let overrides = [
            ("path".to_string(), "C:\\Tools".to_string()),
            ("RUNNER_TOOL_CACHE".to_string(), "D:\\cache".to_string()),
            ("AZ".to_string(), "before".to_string()),
            ("A_B".to_string(), "after".to_string()),
        ];
        let merged = merged_environment(inherited, &overrides);
        assert!(merged.iter().all(|(key, _)| key != "unused"));
        assert!(merged
            .iter()
            .any(|(key, value)| key == "LOCALAPPDATA" && value.contains("Local")));
        assert!(merged
            .iter()
            .any(|(key, value)| key == "windir" && value.ends_with("Windows")));
        assert!(merged
            .iter()
            .any(|(key, value)| key == "SystemDrive" && value == "C:"));
        let upper: Vec<String> = merged
            .iter()
            .map(|(key, _)| key.to_ascii_uppercase())
            .collect();
        let az = upper.iter().position(|key| key == "AZ").unwrap();
        let underscore = upper.iter().position(|key| key == "A_B").unwrap();
        assert!(az < underscore, "{upper:?}");
        assert_eq!(
            merged,
            vec![
                ("AZ".to_string(), "before".to_string()),
                ("A_B".to_string(), "after".to_string()),
                (
                    "LOCALAPPDATA".to_string(),
                    "C:\\Users\\me\\AppData\\Local".to_string()
                ),
                ("path".to_string(), "C:\\Tools".to_string()),
                ("RUNNER_TOOL_CACHE".to_string(), "D:\\cache".to_string()),
                ("SystemDrive".to_string(), "C:".to_string()),
                ("SystemRoot".to_string(), "C:\\Windows".to_string()),
                ("TEMP".to_string(), "C:\\Temp".to_string()),
                ("windir".to_string(), "C:\\Windows".to_string()),
            ]
        );
        let block = encode_environment_block(&merged);
        assert_eq!(*block.last().unwrap(), 0);
        assert!(block.windows(2).any(|pair| pair == [0, 0]));
    }

    #[test]
    fn cmd_and_bat_launchers_use_comspec() {
        let wrapped = resolve_windows_command(
            &[
                "run.cmd".to_string(),
                "--jitconfig".to_string(),
                "blob".to_string(),
            ],
            Some("C:\\Windows\\System32\\cmd.exe"),
        );
        assert_eq!(
            wrapped,
            vec![
                "C:\\Windows\\System32\\cmd.exe".to_string(),
                "/d".to_string(),
                "/c".to_string(),
                "run.cmd".to_string(),
                "--jitconfig".to_string(),
                "blob".to_string(),
            ]
        );
        assert_eq!(
            resolve_windows_command(&["tool.BAT".to_string()], Some("  ")),
            vec![
                "cmd.exe".to_string(),
                "/d".to_string(),
                "/c".to_string(),
                "tool.BAT".to_string()
            ]
        );
        assert_eq!(
            resolve_windows_command(&["pwsh.exe".to_string()], Some("cmd.exe")),
            vec!["pwsh.exe".to_string()]
        );
    }

    #[test]
    fn profile_nonce_stays_within_64_characters() {
        let named = appcontainer_profile_name_with_nonce("job1", "ab12cd34").unwrap();
        assert_eq!(named, "runner-job1-ab12cd34");
        assert!(named.len() <= 64);
        let long = appcontainer_profile_name_with_nonce(&"b".repeat(57), "abcd").unwrap();
        assert!(long.len() <= 64, "{long}");
        assert!(long.ends_with("-abcd"), "{long}");
        assert!(long.starts_with("runner-"), "{long}");
        assert!(appcontainer_profile_name_with_nonce("job1", "").is_err());
        assert!(appcontainer_profile_name_with_nonce("job1", "zz").is_err());
    }

    #[test]
    fn plan_splits_readonly_worker_dir_from_writable_toolcache() {
        let plan = WindowsSandboxPlan::new(
            "job1",
            PathBuf::from("/tmp/runner-jobs/job1"),
            PathBuf::from("/var/cache/runner/worker"),
            vec![PathBuf::from("/var/cache/runner/worker")],
            vec![PathBuf::from("/var/cache/runner/toolcache")],
            WindowsCapabilityFlags {
                internet_client: true,
            },
        )
        .unwrap();
        assert_eq!(plan.cwd, PathBuf::from("/var/cache/runner/worker"));
        assert_eq!(plan.readonly_dirs.len(), 1);
        assert_eq!(plan.writable_dirs.len(), 1);
        assert!(plan.capabilities.internet_client);
        assert!(WindowsSandboxPlan::new(
            "job1",
            PathBuf::from("/home/user/work"),
            PathBuf::from("/tmp/runner-jobs/job1"),
            Vec::new(),
            Vec::new(),
            WindowsCapabilityFlags::default(),
        )
        .is_err());
    }
}
