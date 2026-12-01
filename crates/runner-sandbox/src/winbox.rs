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

/// One confined launch. The workspace is the only directory that
/// receives a full inherited grant.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WindowsSandboxPlan {
    pub job_tag: String,
    pub workspace: PathBuf,
    pub extra_dirs: Vec<PathBuf>,
    pub capabilities: WindowsCapabilityFlags,
}

impl WindowsSandboxPlan {
    pub fn new(
        job_tag: &str,
        workspace: PathBuf,
        extra_dirs: Vec<PathBuf>,
        capabilities: WindowsCapabilityFlags,
    ) -> Result<Self, String> {
        appcontainer_profile_name(job_tag)?;
        validate_no_sensitive_mount(&[&workspace])?;
        for extra in &extra_dirs {
            validate_no_sensitive_mount(&[extra])?;
        }
        Ok(Self {
            job_tag: job_tag.to_string(),
            workspace,
            extra_dirs,
            capabilities,
        })
    }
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
        Err(err) if strict => Err(err),
        Err(err) => {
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
) -> Result<ConfinedProcess, String> {
    use windows_sys::Win32::Security::{
        AllocateAndInitializeSid, FreeSid, SECURITY_APP_PACKAGE_AUTHORITY, SID_AND_ATTRIBUTES,
    };
    let profile = appcontainer_profile_name(&plan.job_tag)?;
    let name = wide(&profile);
    let mut capability = None;
    if plan.capabilities.internet_client {
        let mut sid = std::ptr::null_mut();
        let ok = unsafe {
            AllocateAndInitializeSid(
                &SECURITY_APP_PACKAGE_AUTHORITY,
                2,
                3,
                1,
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
        capability = Some(sid);
    }
    let cap_entry = capability.map(|sid| SID_AND_ATTRIBUTES {
        Sid: sid,
        Attributes: 0,
    });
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
        return Err(format!("CreateAppContainerProfile failed ({hr:#x})"));
    }
    let package = match sid_to_package(raw_sid) {
        Ok(package) => package,
        Err(err) => {
            release_failed_profile(raw_sid, name.as_ptr());
            return Err(err);
        }
    };
    if let Err(err) = grant_sid(
        &plan.workspace,
        raw_sid,
        windows_sys::Win32::Storage::FileSystem::FILE_ALL_ACCESS,
    ) {
        release_failed_profile(raw_sid, name.as_ptr());
        return Err(err);
    }
    let read_exec = windows_sys::Win32::Storage::FileSystem::FILE_GENERIC_READ
        | windows_sys::Win32::Storage::FileSystem::FILE_GENERIC_EXECUTE;
    for extra in &plan.extra_dirs {
        if let Err(err) = grant_sid(extra, raw_sid, read_exec) {
            release_failed_profile(raw_sid, name.as_ptr());
            return Err(err);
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
            return Err(err);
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
            return Err(err);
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
        CreateRestrictedToken, DISABLE_MAX_PRIVILEGE, LUA_TOKEN, TOKEN_ASSIGN_PRIMARY,
        TOKEN_DUPLICATE, TOKEN_QUERY,
    };
    use windows_sys::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};
    let mut token = std::ptr::null_mut();
    let opened = unsafe {
        OpenProcessToken(
            GetCurrentProcess(),
            TOKEN_DUPLICATE | TOKEN_QUERY | TOKEN_ASSIGN_PRIMARY,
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
    use windows_sys::Win32::Security::SECURITY_CAPABILITIES;
    use windows_sys::Win32::System::Threading::{
        DeleteProcThreadAttributeList, InitializeProcThreadAttributeList,
        UpdateProcThreadAttribute, EXTENDED_STARTUPINFO_PRESENT,
        PROC_THREAD_ATTRIBUTE_SECURITY_CAPABILITIES, STARTUPINFOEXW,
    };
    let mut caps = SECURITY_CAPABILITIES {
        AppContainerSid: sid,
        Capabilities: std::ptr::null_mut(),
        CapabilityCount: 0,
        Reserved: 0,
    };
    let mut size = 0usize;
    unsafe {
        InitializeProcThreadAttributeList(std::ptr::null_mut(), 1, 0, &mut size);
    }
    let mut attr = vec![0u8; size];
    let list =
        attr.as_mut_ptr() as windows_sys::Win32::System::Threading::LPPROC_THREAD_ATTRIBUTE_LIST;
    if unsafe { InitializeProcThreadAttributeList(list, 1, 0, &mut size) } == 0 {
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
        CreateProcessWithTokenW, LOGON_WITH_PROFILE, STARTUPINFOW,
    };
    let startup = STARTUPINFOW {
        cb: std::mem::size_of::<STARTUPINFOW>() as u32,
        ..STARTUPINFOW::default()
    };
    let mut cmdline = command_line(command);
    let cwd = wide_path(&plan.workspace);
    let env_block = environment_block(env);
    let mut info = windows_sys::Win32::System::Threading::PROCESS_INFORMATION::default();
    let ok = unsafe {
        CreateProcessWithTokenW(
            token,
            LOGON_WITH_PROFILE,
            std::ptr::null(),
            cmdline.as_mut_ptr(),
            windows_sys::Win32::System::Threading::CREATE_UNICODE_ENVIRONMENT,
            env_ptr(&env_block),
            cwd.as_ptr(),
            &startup,
            &mut info,
        )
    };
    if ok == 0 {
        return Err(format!(
            "CreateProcessWithTokenW failed ({})",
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
    let mut cmdline = command_line(command);
    let cwd = wide_path(&plan.workspace);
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
    if env.is_empty() {
        return Vec::new();
    }
    let mut block = Vec::new();
    for (key, value) in env {
        block.extend(format!("{key}={value}").encode_utf16());
        block.push(0);
    }
    block.push(0);
    block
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
}
