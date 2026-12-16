//! Persistent named sandbox machines (Candidate U Phase 1).
//!
//! A [`MachineStore`] owns `<root>/<name>/` slots holding `meta.json`
//! ([`MachineRecord`]), a CoW-cloned `workspace/`, and backend
//! artifacts. Forks hydrate an independent workspace copy via
//! [`cow_clone_tree_excluding`] (minus `.git`/`.runner`),
//! so destroying a parent never breaks
//! forked children. `meta.json` never stores cloud or forge
//! secrets — it holds scheduling identity and resource shape only.
//!
//! `vsock_cid` allocation is monotonic (`>= 10`) and persisted in
//! `<root>/allocator.json` under an exclusive [`StoreLock`], so a
//! source Firecracker VM and its live fork can never collide.

use std::collections::HashMap;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use super::cow::cow_clone_tree_excluding;
use crate::auth::store::StoreLock;

/// First assignable guest vsock context id (1-2 are host/hypervisor).
pub const MIN_VSOCK_CID: u32 = 10;
/// Longest accepted machine name (`1 + 62` per the name grammar).
pub const MAX_MACHINE_NAME_LEN: usize = 63;
/// File holding the [`MachineRecord`] inside a machine slot.
pub const META_FILE: &str = "meta.json";
/// File holding the persisted `vsock_cid` allocator state.
pub const ALLOCATOR_FILE: &str = "allocator.json";
/// Lock file serializing every store mutation (slots, records,
/// and `vsock_cid` allocation share this one lock, so lock
/// ordering can never deadlock).
pub const STORE_LOCK_FILE: &str = "store.lock";
/// Workspace entries never carried into a fork (re-cloned instead).
pub const FORK_EXCLUDED_ENTRIES: [&str; 2] = [".git", ".runner"];
/// Workspace subdirectory inside a machine slot.
pub const MACHINE_WORKSPACE_SUBDIR: &str = "workspace";
/// Container bundle rootfs subdirectory inside a machine slot.
pub const MACHINE_BUNDLE_SUBDIR: &str = "rootfs";
/// Largest accepted machine metadata file (`meta.json`,
/// `allocator.json`). Records are kilobytes; anything bigger is a
/// corrupt or hostile store, never a real machine.
pub const MAX_MACHINE_META_BYTES: usize = 1024 * 1024;

/// Sandbox backend backing a machine slot.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MachineBackend {
    Microvm,
    Container,
    Process,
}

/// Lifecycle state of a machine slot.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MachineState {
    Created,
    Running,
    Paused,
    Stopped,
    Failed,
}

/// Root privilege available inside the sandbox.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RootMode {
    Unprivileged,
    UserNsRoot,
    GuestRoot,
}

/// Workload profile shaping the sandbox (resolved in
/// `runner-sandbox`, recorded here).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum WorkloadProfile {
    AgentWorkspace,
    CudaDev,
    LlmInference,
    MediaPipeline,
    NestedDocker,
}

/// One supervised guest service unit declared on a machine.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ServiceUnitSpec {
    pub name: String,
    pub argv: Vec<String>,
    pub cwd: String,
    pub restart_on_exit: bool,
    /// Optional readiness probe target (path or `host:port`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub readiness_target: Option<String>,
}

/// Scheduling identity and resource shape of a machine slot.
///
/// Never carries cloud or forge secrets.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct MachineRecord {
    pub name: String,
    pub id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub parent_machine: Option<String>,
    pub fork_generation: u32,
    pub backend: MachineBackend,
    pub profile: WorkloadProfile,
    pub state: MachineState,
    pub root_access: RootMode,
    pub services_enabled: bool,
    pub docker_enabled: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub gpu_sku: Option<String>,
    pub gpu_count: u32,
    pub vcpu_count: u32,
    pub mem_size_mib: u64,
    pub vsock_cid: u32,
    /// Supervisor/agent pid while running, `0` otherwise.
    pub pid: u32,
    pub created_secs: u64,
    pub updated_secs: u64,
    pub snapshot_count: u32,
    #[serde(default, skip_serializing_if = "HashMap::is_empty")]
    pub env: HashMap<String, String>,
    /// Owning control-plane tenant slug, when created through a
    /// tenant credential. Pre-tenant records load as `None`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tenant_id: Option<String>,
}

/// Inputs for [`MachineStore::create_machine`]. Identity fields
/// (`id`, `vsock_cid`, timestamps, `state`) are assigned by the
/// store, never taken from the caller.
#[derive(Debug, Clone, PartialEq)]
pub struct NewMachineSpec {
    pub name: String,
    pub backend: MachineBackend,
    pub profile: WorkloadProfile,
    pub root_access: RootMode,
    pub services_enabled: bool,
    pub docker_enabled: bool,
    pub gpu_sku: Option<String>,
    pub gpu_count: u32,
    pub vcpu_count: u32,
    pub mem_size_mib: u64,
    pub env: HashMap<String, String>,
    /// Owning tenant slug, stamped only by tenant-scoped creates.
    pub tenant_id: Option<String>,
}

impl NewMachineSpec {
    pub fn named(name: &str, backend: MachineBackend, profile: WorkloadProfile) -> Self {
        Self {
            name: name.to_string(),
            backend,
            profile,
            root_access: RootMode::Unprivileged,
            services_enabled: false,
            docker_enabled: false,
            gpu_sku: None,
            gpu_count: 0,
            vcpu_count: 2,
            mem_size_mib: 2048,
            env: HashMap::new(),
            tenant_id: None,
        }
    }
}

/// Lifecycle control actions shared by the CLI, MCP
/// `machine_control`, daemon IPC, and the control plane.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MachineControlAction {
    Start,
    Pause,
    Resume,
    Stop,
    Remove,
}

/// Parse a control action (`start|pause|resume|stop|rm`).
/// Anything else (including `list`/`inspect`, which are reads)
/// fails closed.
pub fn parse_control_action(action: &str) -> Result<MachineControlAction, String> {
    match action.trim().to_ascii_lowercase().as_str() {
        "start" => Ok(MachineControlAction::Start),
        "pause" => Ok(MachineControlAction::Pause),
        "resume" => Ok(MachineControlAction::Resume),
        "stop" => Ok(MachineControlAction::Stop),
        "rm" | "remove" => Ok(MachineControlAction::Remove),
        other => Err(format!(
            "unsupported machine control action {other:?}: want start|pause|resume|stop|rm"
        )),
    }
}

/// Validate a lifecycle transition, returning the target state.
/// Illegal transitions (pausing a stopped machine, starting a
/// running one, ...) fail closed with a descriptive error.
pub fn check_control_transition(
    from: MachineState,
    action: MachineControlAction,
) -> Result<MachineState, String> {
    let from_name = format!("{from:?}").to_ascii_lowercase();
    match (action, from) {
        (MachineControlAction::Start, MachineState::Created | MachineState::Stopped) => {
            Ok(MachineState::Running)
        }
        (MachineControlAction::Start, _) => Err(format!(
            "machine cannot start from state {from_name} (want created|stopped)"
        )),
        (MachineControlAction::Pause, MachineState::Running) => Ok(MachineState::Paused),
        (MachineControlAction::Pause, _) => Err(format!(
            "machine cannot pause from state {from_name} (want running)"
        )),
        (MachineControlAction::Resume, MachineState::Paused) => Ok(MachineState::Running),
        (MachineControlAction::Resume, _) => Err(format!(
            "machine cannot resume from state {from_name} (want paused)"
        )),
        (MachineControlAction::Stop, MachineState::Running | MachineState::Paused) => {
            Ok(MachineState::Stopped)
        }
        (MachineControlAction::Stop, _) => Err(format!(
            "machine cannot stop from state {from_name} (want running|paused)"
        )),
        (MachineControlAction::Remove, _) => {
            Err("machine rm deletes the slot directly and has no target state".to_string())
        }
    }
}

/// Validate a machine exec request: positive timeout and a
/// non-empty argv whose command is non-blank. The machine name
/// itself is validated separately via [`validate_machine_name`].
pub fn validate_machine_exec(timeout_secs: u64, argv: &[String]) -> Result<(), String> {
    if timeout_secs == 0 {
        return Err("machine exec timeout_secs must be >= 1".to_string());
    }
    let Some(command) = argv.first() else {
        return Err("machine exec needs a command (empty argv)".to_string());
    };
    if command.trim().is_empty() {
        return Err("machine exec command must not be blank".to_string());
    }
    Ok(())
}

/// Refuse anything but a single path segment:
/// `[a-zA-Z0-9][a-zA-Z0-9._-]{0,62}`. This rejects `.`, `..`,
/// slashes, whitespace, and control characters by construction.
pub fn validate_machine_name(name: &str) -> Result<(), String> {
    if name.is_empty() || name.len() > MAX_MACHINE_NAME_LEN {
        return Err(format!(
            "machine name must be 1..={MAX_MACHINE_NAME_LEN} chars: {name:?}"
        ));
    }
    let mut chars = name.chars();
    let first = chars.next().unwrap_or('\0');
    if !first.is_ascii_alphanumeric() {
        return Err(format!("machine name must start alphanumeric: {name:?}"));
    }
    if !chars.all(|c| c.is_ascii_alphanumeric() || c == '.' || c == '_' || c == '-') {
        return Err(format!(
            "machine name allows only [a-zA-Z0-9._-] after the first char: {name:?}"
        ));
    }
    Ok(())
}

/// Resolve the machine store root: `RUNNER_MACHINE_DIR` (when set
/// and non-blank) wins, then the explicit config dir, then
/// `$XDG_DATA_HOME/runner/machines`, then `~/.runner/machines`.
pub fn resolve_machine_dir(config_dir: Option<&Path>) -> PathBuf {
    if let Ok(dir) = std::env::var("RUNNER_MACHINE_DIR") {
        if !dir.trim().is_empty() {
            return PathBuf::from(dir.trim());
        }
    }
    if let Some(dir) = config_dir {
        return dir.to_path_buf();
    }
    if let Ok(xdg) = std::env::var("XDG_DATA_HOME") {
        if !xdg.trim().is_empty() {
            return PathBuf::from(xdg.trim()).join("runner/machines");
        }
    }
    std::env::var_os("HOME")
        .or_else(|| std::env::var_os("USERPROFILE"))
        .map(|home| PathBuf::from(home).join(".runner").join("machines"))
        .unwrap_or_else(|| PathBuf::from(".runner-machines"))
}

fn now_secs() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

/// Refuse symlink slot/root paths: a symlinked slot would redirect
/// reads, writes, and recursive deletes outside the store.
fn refuse_symlink(path: &Path, what: &str) -> Result<(), String> {
    match std::fs::symlink_metadata(path) {
        Ok(meta) if meta.file_type().is_symlink() => {
            Err(format!("{what} must not be a symlink: {}", path.display()))
        }
        _ => Ok(()),
    }
}

/// True when `pid` names a live process. Only a definitive miss
/// proves death; every ambiguous error (notably `EPERM`, an
/// exists-but-unowned pid) counts as alive so reconciliation never
/// stops a live machine's record on a permission artifact.
#[cfg(unix)]
fn pid_is_live(pid: u32) -> bool {
    if pid == 0 || pid > i32::MAX as u32 {
        return false;
    }
    // SAFETY: signal 0 performs no delivery; it only error-checks.
    if unsafe { libc::kill(pid as i32, 0) } == 0 {
        return true;
    }
    !matches!(
        std::io::Error::last_os_error().raw_os_error(),
        Some(code) if code == libc::ESRCH
    )
}

/// Windows liveness via a query-limited handle plus an exit-code
/// check: `OpenProcess` alone succeeds on an exited process while
/// any `HANDLE` to it stays open, so only
/// `ERROR_INVALID_PARAMETER` (no such pid) or a proven non-`STILL_ACTIVE`
/// exit code proves death; access denials, `STILL_ACTIVE`, and
/// ambiguous query errors count as alive.
#[cfg(windows)]
fn pid_is_live(pid: u32) -> bool {
    use windows_sys::Win32::Foundation::{
        CloseHandle, GetLastError, ERROR_INVALID_PARAMETER, STILL_ACTIVE,
    };
    use windows_sys::Win32::System::Threading::{
        GetExitCodeProcess, OpenProcess, PROCESS_QUERY_LIMITED_INFORMATION,
    };
    if pid == 0 {
        return false;
    }
    let handle = unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid) };
    if handle.is_null() {
        return unsafe { GetLastError() } != ERROR_INVALID_PARAMETER;
    }
    let mut exit_code = 0u32;
    let ok = unsafe { GetExitCodeProcess(handle, &mut exit_code) };
    unsafe {
        CloseHandle(handle);
    }
    !(ok != 0 && exit_code != STILL_ACTIVE as u32)
}

/// Bounded regular-file read refusing symlinks and non-files.
/// `NotFound` and other I/O errors propagate untouched so callers
/// keep their missing-file fallbacks; symlink/non-file targets
/// fail with [`std::io::ErrorKind::InvalidInput`] and bodies over
/// `max_bytes` fail with [`std::io::ErrorKind::InvalidData`].
/// Shared with `bench.rs` (same symlink/allocation threat model).
pub(crate) fn read_bounded_regular_bytes(
    path: &Path,
    max_bytes: usize,
    what: &str,
) -> std::io::Result<Vec<u8>> {
    use std::io::Read;
    let file_type = std::fs::symlink_metadata(path)?.file_type();
    if file_type.is_symlink() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            format!("{what} must not be a symlink: {}", path.display()),
        ));
    }
    if !file_type.is_file() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            format!("{what} must be a regular file: {}", path.display()),
        ));
    }
    let mut options = std::fs::OpenOptions::new();
    options.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.custom_flags(libc::O_NOFOLLOW);
    }
    let file = options.open(path)?;
    if !file.metadata()?.file_type().is_file() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            format!("{what} must be a regular file: {}", path.display()),
        ));
    }
    let mut bytes = Vec::new();
    file.take(max_bytes as u64 + 1).read_to_end(&mut bytes)?;
    if bytes.len() > max_bytes {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            format!("{what} exceeds {max_bytes} bytes: {}", path.display()),
        ));
    }
    Ok(bytes)
}

static ATOMIC_WRITE_SEQ: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

/// Atomic symlink-safe byte write: a unique exclusive sibling temp
/// (`create_new`, never a predictable staging name) is synced,
/// closed, and renamed over `path`. An existing `path` must
/// already be a regular non-symlink file; anything else fails
/// closed before the temp is created, and the temp is unlinked on
/// every error path. Shared with `bench.rs`.
pub(crate) fn atomic_write_regular_bytes(
    path: &Path,
    bytes: &[u8],
    what: &str,
) -> std::io::Result<()> {
    use std::io::Write;
    match std::fs::symlink_metadata(path) {
        Ok(meta) if meta.file_type().is_symlink() => {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                format!("{what} must not be a symlink: {}", path.display()),
            ));
        }
        Ok(meta) if !meta.file_type().is_file() => {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                format!("{what} must be a regular file: {}", path.display()),
            ));
        }
        Ok(_) => {}
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(e) => return Err(e),
    }
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let seq = ATOMIC_WRITE_SEQ.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let tmp = path.with_extension(format!("tmp.{}-{nanos}.{seq}", std::process::id()));
    let mut options = std::fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.custom_flags(libc::O_NOFOLLOW);
    }
    let result = (|| -> std::io::Result<()> {
        let mut file = options.open(&tmp)?;
        file.write_all(bytes)?;
        file.sync_all()?;
        drop(file);
        #[cfg(windows)]
        {
            // Windows cannot rename over an existing target: verify
            // it is still a regular non-symlink file, then remove it.
            match std::fs::symlink_metadata(path) {
                Ok(meta) if meta.file_type().is_symlink() || !meta.file_type().is_file() => {
                    return Err(std::io::Error::new(
                        std::io::ErrorKind::InvalidInput,
                        format!("{what} target changed under write: {}", path.display()),
                    ));
                }
                Ok(_) => std::fs::remove_file(path)?,
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
                Err(e) => return Err(e),
            }
        }
        std::fs::rename(&tmp, path)?;
        Ok(())
    })();
    if result.is_err() {
        let _ = std::fs::remove_file(&tmp);
    }
    result
}

/// Atomic JSON write (unique sibling temp + rename). `meta.json`
/// holds no secrets, so default file permissions apply.
fn atomic_write_json(path: &Path, value: &impl Serialize) -> Result<(), String> {
    let bytes =
        serde_json::to_vec_pretty(value).map_err(|e| format!("encode {}: {e}", path.display()))?;
    atomic_write_regular_bytes(path, &bytes, "machine metadata")
        .map_err(|e| format!("write {}: {e}", path.display()))
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
struct AllocatorState {
    next_cid: u32,
}

/// Persistent named-machine store. See the module docs.
pub struct MachineStore {
    root: PathBuf,
    max_machines: usize,
    max_fork_depth: u32,
}

impl MachineStore {
    /// Open (creating) the store root. Refuses symlink roots.
    pub fn open(root: PathBuf, max_machines: usize, max_fork_depth: u32) -> Result<Self, String> {
        refuse_symlink(&root, "machine store root")?;
        std::fs::create_dir_all(&root)
            .map_err(|e| format!("create machine store {}: {e}", root.display()))?;
        refuse_symlink(&root, "machine store root")?;
        Ok(Self {
            root,
            max_machines,
            max_fork_depth,
        })
    }

    pub fn root(&self) -> &Path {
        &self.root
    }

    fn slot_path(&self, name: &str) -> Result<PathBuf, String> {
        validate_machine_name(name)?;
        Ok(self.root.join(name))
    }

    fn live_slot_count(&self) -> Result<usize, String> {
        let entries =
            std::fs::read_dir(&self.root).map_err(|e| format!("list machine store: {e}"))?;
        let mut count = 0;
        for entry in entries {
            let entry = entry.map_err(|e| format!("list machine store: {e}"))?;
            let file_type = entry
                .file_type()
                .map_err(|e| format!("list machine store: {e}"))?;
            if file_type.is_dir() && entry.path().join(META_FILE).is_file() {
                count += 1;
            }
        }
        Ok(count)
    }

    /// Hold the store-wide mutation lock.
    fn lock_store(&self) -> Result<StoreLock, String> {
        StoreLock::acquire(&self.root.join(STORE_LOCK_FILE))
            .map_err(|e| format!("machine store lock: {e}"))
    }

    /// Allocate the next monotonic `vsock_cid`. Callers must hold
    /// the store lock (no inner lock: a single lock means no lock
    /// ordering to deadlock). Gaps are fine (a failed fork may
    /// consume one); collisions are impossible.
    fn allocate_vsock_cid_locked(&self) -> Result<u32, String> {
        let path = self.root.join(ALLOCATOR_FILE);
        let mut state = match read_bounded_regular_bytes(
            &path,
            MAX_MACHINE_META_BYTES,
            "vsock cid allocator",
        ) {
            Ok(bytes) => serde_json::from_slice::<AllocatorState>(&bytes)
                .map_err(|e| format!("decode {}: {e}", path.display()))?,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => AllocatorState {
                next_cid: MIN_VSOCK_CID,
            },
            Err(e) => return Err(format!("read {}: {e}", path.display())),
        };
        if state.next_cid < MIN_VSOCK_CID {
            state.next_cid = MIN_VSOCK_CID;
        }
        let cid = state.next_cid;
        state.next_cid = cid
            .checked_add(1)
            .ok_or_else(|| "vsock_cid allocator exhausted".to_string())?;
        atomic_write_json(&path, &state)?;
        Ok(cid)
    }

    fn write_record(&self, slot: &Path, record: &MachineRecord) -> Result<(), String> {
        atomic_write_json(&slot.join(META_FILE), record)
    }

    /// Create a root (`fork_generation: 0`) machine slot with a fresh
    /// `vsock_cid`, empty workspace, and `Created` state.
    pub fn create_machine(&self, spec: &NewMachineSpec) -> Result<MachineRecord, String> {
        self.create_machine_with_quota(spec, None)
    }

    /// [`Self::create_machine`] with an optional tenant machine cap
    /// enforced atomically under the store lock: when both
    /// `spec.tenant_id` and `tenant_max_machines` are set and the
    /// tenant already holds that many slots, fail closed before
    /// writing anything (no check-then-act race with concurrent
    /// creates).
    pub fn create_machine_with_quota(
        &self,
        spec: &NewMachineSpec,
        tenant_max_machines: Option<usize>,
    ) -> Result<MachineRecord, String> {
        let _lock = self.lock_store()?;
        let slot = self.slot_path(&spec.name)?;
        refuse_symlink(&slot, "machine slot")?;
        if slot.exists() {
            return Err(format!("machine {:?} already exists", spec.name));
        }
        if self.live_slot_count()? >= self.max_machines {
            return Err(format!(
                "machine capacity reached (max_machines {})",
                self.max_machines
            ));
        }
        if let (Some(tenant), Some(max)) = (spec.tenant_id.as_deref(), tenant_max_machines) {
            let current = self.count_for_tenant_locked(tenant)?;
            if current >= max {
                return Err(format!(
                    "tenant '{tenant}' machine quota reached (max_machines {max})"
                ));
            }
        }
        let cid = self.allocate_vsock_cid_locked()?;
        let now = now_secs();
        let record = MachineRecord {
            name: spec.name.clone(),
            id: format!("mach-{now:x}-{}-{cid}", std::process::id()),
            parent_machine: None,
            fork_generation: 0,
            backend: spec.backend,
            profile: spec.profile,
            state: MachineState::Created,
            root_access: spec.root_access,
            services_enabled: spec.services_enabled,
            docker_enabled: spec.docker_enabled,
            gpu_sku: spec.gpu_sku.clone(),
            gpu_count: spec.gpu_count,
            vcpu_count: spec.vcpu_count,
            mem_size_mib: spec.mem_size_mib,
            vsock_cid: cid,
            pid: 0,
            created_secs: now,
            updated_secs: now,
            snapshot_count: 0,
            env: spec.env.clone(),
            tenant_id: spec.tenant_id.clone(),
        };
        std::fs::create_dir_all(slot.join("workspace"))
            .map_err(|e| format!("create machine slot: {e}"))?;
        if let Err(err) = self.write_record(&slot, &record) {
            let _ = std::fs::remove_dir_all(&slot);
            return Err(err);
        }
        Ok(record)
    }

    /// Load one machine record. Refuses symlinked slots.
    pub fn load_machine(&self, name: &str) -> Result<MachineRecord, String> {
        let slot = self.slot_path(name)?;
        refuse_symlink(&slot, "machine slot")?;
        let path = slot.join(META_FILE);
        let bytes = read_bounded_regular_bytes(&path, MAX_MACHINE_META_BYTES, "machine record")
            .map_err(|e| format!("read machine {name:?}: {e}"))?;
        let record: MachineRecord =
            serde_json::from_slice(&bytes).map_err(|e| format!("decode machine {name:?}: {e}"))?;
        if record.name != name {
            return Err(format!(
                "machine slot {name:?} holds record for {:?}",
                record.name
            ));
        }
        Ok(record)
    }

    /// Count live slots attributed to one tenant slug. Used for
    /// control-plane quota checks.
    pub fn count_for_tenant(&self, tenant_id: &str) -> Result<usize, String> {
        self.count_for_tenant_locked(tenant_id)
    }

    /// [`Self::count_for_tenant`] for callers already holding the
    /// store lock (no inner lock: a single lock means no lock
    /// ordering to deadlock).
    fn count_for_tenant_locked(&self, tenant_id: &str) -> Result<usize, String> {
        Ok(self
            .list_machines()?
            .iter()
            .filter(|record| record.tenant_id.as_deref() == Some(tenant_id))
            .count())
    }

    /// List every slot whose `meta.json` loads. Slots with missing
    /// or corrupt records are skipped (a listing must stay useful
    /// while mutations fail closed); symlinked slots are skipped.
    pub fn list_machines(&self) -> Result<Vec<MachineRecord>, String> {
        let entries =
            std::fs::read_dir(&self.root).map_err(|e| format!("list machine store: {e}"))?;
        let mut out = Vec::new();
        for entry in entries {
            let entry = entry.map_err(|e| format!("list machine store: {e}"))?;
            let file_type = entry
                .file_type()
                .map_err(|e| format!("list machine store: {e}"))?;
            if !file_type.is_dir() {
                continue;
            }
            let Some(name) = entry.file_name().to_str().map(str::to_string) else {
                continue;
            };
            if validate_machine_name(&name).is_err() {
                continue;
            }
            if let Ok(record) = self.load_machine(&name) {
                out.push(record);
            }
        }
        out.sort_by(|a, b| a.name.cmp(&b.name));
        Ok(out)
    }

    /// Reconcile a `Running` slot against OS process liveness:
    /// when `pid > 0` and the pid is dead, transition to `Stopped`
    /// with `pid = 0` under the store lock. Slots with `pid == 0`
    /// (metadata-only state, never a live supervisor) and live pids
    /// are returned untouched, so store-only unit tests using bare
    /// state transitions never break.
    pub fn reconcile_pid_liveness(&self, name: &str) -> Result<MachineRecord, String> {
        let record = self.load_machine(name)?;
        if record.state != MachineState::Running || record.pid == 0 || pid_is_live(record.pid) {
            return Ok(record);
        }
        let _lock = self.lock_store()?;
        let slot = self.slot_path(name)?;
        refuse_symlink(&slot, "machine slot")?;
        // Re-verify under the lock: a concurrent starter may have
        // revived the slot after the unlocked check.
        let mut record = self.load_machine(name)?;
        if record.state != MachineState::Running || record.pid == 0 || pid_is_live(record.pid) {
            return Ok(record);
        }
        record.state = MachineState::Stopped;
        record.pid = 0;
        record.updated_secs = now_secs();
        self.write_record(&slot, &record)?;
        Ok(record)
    }

    /// Transition one machine's state (bumps `updated_secs`).
    pub fn update_state(&self, name: &str, state: MachineState) -> Result<MachineRecord, String> {
        let _lock = self.lock_store()?;
        let slot = self.slot_path(name)?;
        refuse_symlink(&slot, "machine slot")?;
        let mut record = self.load_machine(name)?;
        record.state = state;
        record.updated_secs = now_secs();
        self.write_record(&slot, &record)?;
        Ok(record)
    }

    /// Delete one machine slot recursively. Forks hold independent
    /// workspace copies, so removing a parent never breaks children.
    pub fn remove_machine(&self, name: &str) -> Result<(), String> {
        let _lock = self.lock_store()?;
        let slot = self.slot_path(name)?;
        refuse_symlink(&slot, "machine slot")?;
        // `symlink_metadata`, never `is_file()`: a symlinked
        // `meta.json` fails closed instead of counting as a live
        // slot headed for `remove_dir_all`.
        match std::fs::symlink_metadata(slot.join(META_FILE)) {
            Ok(meta) if meta.file_type().is_symlink() => {
                return Err(format!(
                    "machine {name:?} meta is a symlink; refusing to remove"
                ));
            }
            Ok(meta) if !meta.file_type().is_file() => {
                return Err(format!("machine {name:?} does not exist"));
            }
            Ok(_) => {}
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                return Err(format!("machine {name:?} does not exist"));
            }
            Err(e) => return Err(format!("remove machine {name:?}: {e}")),
        }
        std::fs::remove_dir_all(&slot).map_err(|e| format!("remove machine {name:?}: {e}"))?;
        Ok(())
    }

    /// Hydrate an independent workspace copy for a fork candidate.
    /// Used by the runtime before [`Self::commit_fork`].
    pub fn hydrate_fork_workspace(&self, parent: &str, dst: &Path) -> Result<(), String> {
        let slot = self.slot_path(parent)?;
        refuse_symlink(&slot, "machine slot")?;
        let src = slot.join("workspace");
        if !src.is_dir() {
            return Err(format!("machine {parent:?} has no workspace to fork"));
        }
        cow_clone_tree_excluding(&src, dst, &FORK_EXCLUDED_ENTRIES)
            .map_err(|e| format!("hydrate fork workspace: {e}"))?;
        Ok(())
    }

    /// Atomically publish a prepared staging slot as `fork_name`.
    /// The staging dir carries the backend artifacts and workspace;
    /// this call stamps identity (`parent_machine`,
    /// `fork_generation = parent + 1`, fresh `vsock_cid`,
    /// timestamps, `Created` state) and renames it into place.
    /// Refuses duplicates, self-forks, depth overflow, and capacity
    /// overflow; the staging dir is left untouched on refusal.
    /// Preflight a fork plan before any staging, hydration, or VM
    /// pause: validates both names, refuses self-forks, refused or
    /// occupied slots, depth overflow, and capacity overflow.
    /// Returns the loaded parent record. This is fail-fast only;
    /// [`Self::commit_fork`] re-validates authoritatively under the
    /// store lock, since slots can change between preflight and
    /// commit.
    pub fn validate_fork_plan(
        &self,
        parent: &str,
        fork_name: &str,
    ) -> Result<MachineRecord, String> {
        validate_machine_name(parent)?;
        validate_machine_name(fork_name)?;
        if fork_name == parent {
            return Err(format!("machine cannot fork itself: {fork_name:?}"));
        }
        let slot = self.root.join(fork_name);
        refuse_symlink(&slot, "machine slot")?;
        if slot.exists() {
            return Err(format!("machine {fork_name:?} already exists"));
        }
        let parent_record = self.load_machine(parent)?;
        let generation = parent_record
            .fork_generation
            .checked_add(1)
            .ok_or_else(|| "fork generation overflow".to_string())?;
        if generation > self.max_fork_depth {
            return Err(format!(
                "fork depth {generation} exceeds max_fork_depth {}",
                self.max_fork_depth
            ));
        }
        if self.live_slot_count()? >= self.max_machines {
            return Err(format!(
                "machine capacity reached (max_machines {})",
                self.max_machines
            ));
        }
        Ok(parent_record)
    }

    pub fn commit_fork(
        &self,
        staging: &Path,
        fork_name: &str,
        parent: &str,
    ) -> Result<MachineRecord, String> {
        self.commit_fork_with_quota(staging, fork_name, parent, None)
    }

    /// [`Self::commit_fork`] with an optional tenant machine cap
    /// enforced atomically under the store lock (the fork inherits
    /// the parent's `tenant_id`, so the cap counts the parent's
    /// tenant): at-cap tenants fail closed before the slot is
    /// written or published.
    pub fn commit_fork_with_quota(
        &self,
        staging: &Path,
        fork_name: &str,
        parent: &str,
        tenant_max_machines: Option<usize>,
    ) -> Result<MachineRecord, String> {
        // Authoritative under the store lock: the preflight in
        // `fork_machine` is fail-fast only.
        let _lock = self.lock_store()?;
        let parent_record = self.validate_fork_plan(parent, fork_name)?;
        if let (Some(tenant), Some(max)) = (parent_record.tenant_id.as_deref(), tenant_max_machines)
        {
            let current = self.count_for_tenant_locked(tenant)?;
            if current >= max {
                return Err(format!(
                    "tenant '{tenant}' machine quota reached (max_machines {max})"
                ));
            }
        }
        // Validated above: the increment cannot overflow.
        let generation = parent_record.fork_generation + 1;
        let slot = self.root.join(fork_name);
        refuse_symlink(staging, "fork staging dir")?;
        if !staging.is_dir() {
            return Err(format!(
                "fork staging is not a directory: {}",
                staging.display()
            ));
        }
        let cid = self.allocate_vsock_cid_locked()?;
        let now = now_secs();
        let mut record = parent_record.clone();
        record.name = fork_name.to_string();
        record.id = format!("mach-{now:x}-{}-{cid}", std::process::id());
        record.parent_machine = Some(parent.to_string());
        record.fork_generation = generation;
        record.state = MachineState::Created;
        record.vsock_cid = cid;
        record.pid = 0;
        record.created_secs = now;
        record.updated_secs = now;
        record.snapshot_count = 0;
        atomic_write_json(&staging.join(META_FILE), &record)?;
        std::fs::rename(staging, &slot).map_err(|e| {
            format!(
                "commit fork {} -> {}: {e}",
                staging.display(),
                slot.display()
            )
        })?;
        Ok(record)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_support::TempDir;

    fn store(tag: &str) -> (TempDir, MachineStore) {
        let dir = TempDir::new(tag).unwrap();
        let root = dir.path().join("machines");
        let store = MachineStore::open(root, 16, 8).unwrap();
        (dir, store)
    }

    #[test]
    fn name_validation_accepts_single_segments_only() {
        for good in ["a", "vm1", "my.vm-2_x", &"n".repeat(63)] {
            assert!(validate_machine_name(good).is_ok(), "{good:?}");
        }
        for bad in [
            "",
            ".",
            "..",
            "a/b",
            "a\\b",
            "a b",
            "a\nb",
            "-lead",
            ".lead",
            &"n".repeat(64),
            "semi;colon",
        ] {
            assert!(validate_machine_name(bad).is_err(), "{bad:?}");
        }
        // Interior dots are fine: still a single slash-free segment.
        assert!(validate_machine_name("up..up").is_ok());
    }

    #[test]
    fn create_load_update_remove_round_trip() {
        let (_dir, store) = store("machine-crud");
        let spec = NewMachineSpec::named(
            "web",
            MachineBackend::Microvm,
            WorkloadProfile::AgentWorkspace,
        );
        let created = store.create_machine(&spec).unwrap();
        assert_eq!(created.name, "web");
        assert_eq!(created.state, MachineState::Created);
        assert_eq!(created.parent_machine, None);
        assert_eq!(created.fork_generation, 0);
        assert!(created.vsock_cid >= MIN_VSOCK_CID);
        assert_eq!(created.pid, 0);
        assert!(store.root().join("web").join("workspace").is_dir());

        let loaded = store.load_machine("web").unwrap();
        assert_eq!(loaded, created);

        let running = store.update_state("web", MachineState::Running).unwrap();
        assert_eq!(running.state, MachineState::Running);
        assert!(running.updated_secs >= running.created_secs);

        let listed = store.list_machines().unwrap();
        assert_eq!(listed.len(), 1);

        store.remove_machine("web").unwrap();
        assert!(store.load_machine("web").is_err());
        assert!(store.list_machines().unwrap().is_empty());
        assert!(store.remove_machine("web").is_err());
    }

    #[test]
    fn duplicate_create_is_refused() {
        let (_dir, store) = store("machine-dup");
        let spec = NewMachineSpec::named(
            "dup",
            MachineBackend::Process,
            WorkloadProfile::AgentWorkspace,
        );
        store.create_machine(&spec).unwrap();
        let err = store.create_machine(&spec).unwrap_err();
        assert!(err.contains("already exists"), "{err}");
    }

    /// Create with retries on lock contention only: lock
    /// starvation under load is environmental, while the terminal
    /// verdict (`Ok` vs the expected refusal) is what the test pins.
    fn create_settling(store: &MachineStore, name: &str) -> Result<MachineRecord, String> {
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(60);
        loop {
            let result = store.create_machine(&NewMachineSpec::named(
                name,
                MachineBackend::Process,
                WorkloadProfile::AgentWorkspace,
            ));
            match &result {
                Err(err) if err.contains("machine store lock") => {
                    assert!(
                        std::time::Instant::now() < deadline,
                        "store lock never settled: {err}"
                    );
                    std::thread::sleep(std::time::Duration::from_millis(20));
                    continue;
                }
                _ => return result,
            }
        }
    }

    #[test]
    fn concurrent_same_name_create_yields_exactly_one_winner() {
        let (_dir, store) = store("machine-race-name");
        let shared = &store;
        let results: Vec<_> = std::thread::scope(|scope| {
            let mut handles = Vec::new();
            for _ in 0..8 {
                handles.push(scope.spawn(move || create_settling(shared, "contended")));
            }
            handles.into_iter().map(|h| h.join().unwrap()).collect()
        });
        let wins = results.iter().filter(|r| r.is_ok()).count();
        assert_eq!(wins, 1, "{results:?}");
        for err in results.iter().filter_map(|r| r.as_ref().err()) {
            assert!(err.contains("already exists"), "{err}");
        }
        assert_eq!(store.list_machines().unwrap().len(), 1);
    }

    #[test]
    fn concurrent_creates_near_capacity_never_exceed_max() {
        let dir = TempDir::new("machine-race-cap").unwrap();
        let store = MachineStore::open(dir.path().join("m"), 4, 8).unwrap();
        let shared = &store;
        let results: Vec<_> = std::thread::scope(|scope| {
            let mut handles = Vec::new();
            for thread in 0..8 {
                handles
                    .push(scope.spawn(move || create_settling(shared, &format!("racer-{thread}"))));
            }
            handles.into_iter().map(|h| h.join().unwrap()).collect()
        });
        let wins = results.iter().filter(|r| r.is_ok()).count();
        assert_eq!(wins, 4, "{results:?}");
        for err in results.iter().filter_map(|r| r.as_ref().err()) {
            assert!(err.contains("capacity reached"), "{err}");
        }
        assert_eq!(store.list_machines().unwrap().len(), 4);
    }

    #[test]
    fn capacity_is_enforced() {
        let dir = TempDir::new("machine-cap").unwrap();
        let store = MachineStore::open(dir.path().join("m"), 1, 8).unwrap();
        store
            .create_machine(&NewMachineSpec::named(
                "one",
                MachineBackend::Process,
                WorkloadProfile::AgentWorkspace,
            ))
            .unwrap();
        let err = store
            .create_machine(&NewMachineSpec::named(
                "two",
                MachineBackend::Process,
                WorkloadProfile::AgentWorkspace,
            ))
            .unwrap_err();
        assert!(err.contains("capacity"), "{err}");
    }

    #[test]
    fn symlinked_slots_are_refused() {
        let (_dir, store) = store("machine-symlink");
        #[cfg(unix)]
        {
            let target = store.root().join("real");
            std::fs::create_dir_all(&target).unwrap();
            std::os::unix::fs::symlink(&target, store.root().join("link")).unwrap();
            assert!(store.load_machine("link").is_err());
            assert!(store.remove_machine("link").is_err());
            assert!(store.list_machines().unwrap().is_empty());
        }
        #[cfg(windows)]
        {
            // Windows CI lacks symlink privilege; the charset still
            // blocks traversal names.
            assert!(store.load_machine("..").is_err());
        }
    }

    #[test]
    fn concurrent_creates_allocate_distinct_monotonic_cids() {
        let dir = TempDir::new("machine-cids").unwrap();
        let store = MachineStore::open(dir.path().join("machines"), 64, 8).unwrap();
        let _dir = dir;
        let shared = &store;
        std::thread::scope(|scope| {
            for thread in 0..8 {
                scope.spawn(move || {
                    for index in 0..4 {
                        let name = format!("t{thread}-{index}");
                        create_settling(shared, &name).unwrap();
                    }
                });
            }
        });
        let mut cids: Vec<u32> = store
            .list_machines()
            .unwrap()
            .iter()
            .map(|record| record.vsock_cid)
            .collect();
        assert_eq!(cids.len(), 32);
        cids.sort_unstable();
        cids.dedup();
        assert_eq!(cids.len(), 32);
        assert!(cids.iter().all(|cid| *cid >= MIN_VSOCK_CID));
        assert_eq!(*cids.first().unwrap(), MIN_VSOCK_CID);
    }

    #[test]
    fn fork_commit_assigns_identity_and_independent_workspace() {
        let (_dir, store) = store("machine-fork");
        let mut spec =
            NewMachineSpec::named("parent", MachineBackend::Process, WorkloadProfile::CudaDev);
        spec.gpu_count = 1;
        spec.gpu_sku = Some("sm_90".to_string());
        let parent = store.create_machine(&spec).unwrap();
        let workspace = store.root().join("parent").join("workspace");
        std::fs::write(workspace.join("app.txt"), "v1").unwrap();
        std::fs::create_dir_all(workspace.join(".git")).unwrap();
        std::fs::write(workspace.join(".git").join("HEAD"), "ref").unwrap();

        let staging = store.root().join(".staging-child");
        std::fs::create_dir_all(&staging).unwrap();
        store
            .hydrate_fork_workspace("parent", &staging.join("workspace"))
            .unwrap();
        // Excluded entries never hydrate into the fork.
        assert!(!staging.join("workspace").join(".git").exists());
        assert!(staging.join("workspace").join("app.txt").is_file());

        let child = store.commit_fork(&staging, "child", "parent").unwrap();
        assert_eq!(child.parent_machine.as_deref(), Some("parent"));
        assert_eq!(child.fork_generation, 1);
        assert_eq!(child.state, MachineState::Created);
        assert_ne!(child.vsock_cid, parent.vsock_cid);
        assert_ne!(child.id, parent.id);
        // Resource shape is inherited.
        assert_eq!(child.gpu_count, 1);
        assert_eq!(child.gpu_sku.as_deref(), Some("sm_90"));

        // Destroying the parent never breaks the forked child.
        store.remove_machine("parent").unwrap();
        let reloaded = store.load_machine("child").unwrap();
        assert_eq!(reloaded.id, child.id);
        assert!(store
            .root()
            .join("child")
            .join("workspace")
            .join("app.txt")
            .is_file());
    }

    #[test]
    fn validate_fork_plan_covers_every_refusal() {
        let dir = TempDir::new("machine-preflight").unwrap();
        let store = MachineStore::open(dir.path().join("m"), 2, 1).unwrap();
        store
            .create_machine(&NewMachineSpec::named(
                "root",
                MachineBackend::Process,
                WorkloadProfile::AgentWorkspace,
            ))
            .unwrap();
        // Happy path returns the parent record.
        let parent = store.validate_fork_plan("root", "child").unwrap();
        assert_eq!(parent.name, "root");
        // Bad names on either side.
        assert!(store.validate_fork_plan("ro/ot", "child").is_err());
        assert!(store.validate_fork_plan("root", "x/../../outside").is_err());
        // Self-fork, missing parent, duplicate slot.
        assert!(store.validate_fork_plan("root", "root").is_err());
        assert!(store.validate_fork_plan("ghost", "child").is_err());
        let staging = store.root().join(".staging-dup");
        std::fs::create_dir_all(&staging).unwrap();
        store.commit_fork(&staging, "taken", "root").unwrap();
        assert!(store.validate_fork_plan("root", "taken").is_err());
        // Depth overflow (max 1): root -> taken ok, taken -> x refused.
        assert!(store.validate_fork_plan("taken", "x").is_err());
        // Capacity overflow (max 2, store full).
        assert!(store.validate_fork_plan("root", "other").is_err());
    }

    #[test]
    fn fork_refusals_self_duplicate_depth() {
        let dir = TempDir::new("machine-fork-refuse").unwrap();
        let store = MachineStore::open(dir.path().join("m"), 16, 1).unwrap();
        store
            .create_machine(&NewMachineSpec::named(
                "root",
                MachineBackend::Process,
                WorkloadProfile::AgentWorkspace,
            ))
            .unwrap();
        let mk_staging = |tag: &str| {
            let staging = store.root().join(format!(".staging-{tag}"));
            std::fs::create_dir_all(&staging).unwrap();
            staging
        };
        // Self-fork.
        let err = store
            .commit_fork(&mk_staging("self"), "root", "root")
            .unwrap_err();
        assert!(err.contains("itself"), "{err}");
        // Missing parent.
        let err = store
            .commit_fork(&mk_staging("orphan"), "orphan", "ghost")
            .unwrap_err();
        assert!(err.contains("ghost"), "{err}");
        // Depth overflow (max_fork_depth 1: root -> a ok, a -> b refused).
        store.commit_fork(&mk_staging("a"), "a", "root").unwrap();
        let err = store.commit_fork(&mk_staging("b"), "b", "a").unwrap_err();
        assert!(err.contains("depth"), "{err}");
        // Duplicate name.
        let err = store
            .commit_fork(&mk_staging("dup"), "a", "root")
            .unwrap_err();
        assert!(err.contains("already exists"), "{err}");
    }

    #[test]
    fn record_carries_no_secret_fields() {
        let record = MachineRecord {
            name: "n".to_string(),
            id: "id".to_string(),
            parent_machine: None,
            fork_generation: 0,
            backend: MachineBackend::Microvm,
            profile: WorkloadProfile::AgentWorkspace,
            state: MachineState::Created,
            root_access: RootMode::Unprivileged,
            services_enabled: false,
            docker_enabled: false,
            gpu_sku: None,
            gpu_count: 0,
            vcpu_count: 2,
            mem_size_mib: 2048,
            vsock_cid: 10,
            pid: 0,
            created_secs: 0,
            updated_secs: 0,
            snapshot_count: 0,
            env: HashMap::new(),
            tenant_id: None,
        };
        let json = serde_json::to_string(&record).unwrap();
        for secret in ["token", "secret", "password", "key", "credential"] {
            assert!(!json.to_lowercase().contains(secret), "{json}");
        }
    }

    static ENV_MUTEX: std::sync::Mutex<()> = std::sync::Mutex::new(());

    #[test]
    fn resolve_machine_dir_precedence() {
        let _guard = ENV_MUTEX.lock().unwrap();
        let saved_runner = std::env::var_os("RUNNER_MACHINE_DIR");
        let saved_xdg = std::env::var_os("XDG_DATA_HOME");
        // Blank env values behave as unset.
        std::env::set_var("RUNNER_MACHINE_DIR", "  ");
        std::env::remove_var("XDG_DATA_HOME");
        assert_eq!(
            resolve_machine_dir(Some(Path::new("/cfg/dir"))),
            PathBuf::from("/cfg/dir")
        );
        std::env::set_var("RUNNER_MACHINE_DIR", "/env/dir");
        assert_eq!(
            resolve_machine_dir(Some(Path::new("/cfg/dir"))),
            PathBuf::from("/env/dir")
        );
        std::env::remove_var("RUNNER_MACHINE_DIR");
        std::env::set_var("XDG_DATA_HOME", "/xdg");
        assert_eq!(
            resolve_machine_dir(None),
            PathBuf::from("/xdg/runner/machines")
        );
        std::env::remove_var("XDG_DATA_HOME");
        let fallback = resolve_machine_dir(None);
        assert!(
            fallback.ends_with(".runner/machines")
                || fallback.as_path() == Path::new(".runner-machines"),
            "{}",
            fallback.display()
        );
        match saved_runner {
            Some(v) => std::env::set_var("RUNNER_MACHINE_DIR", v),
            None => std::env::remove_var("RUNNER_MACHINE_DIR"),
        }
        match saved_xdg {
            Some(v) => std::env::set_var("XDG_DATA_HOME", v),
            None => std::env::remove_var("XDG_DATA_HOME"),
        }
    }

    #[test]
    fn control_action_parsing_is_strict() {
        use MachineControlAction::*;
        assert_eq!(parse_control_action("start"), Ok(Start));
        assert_eq!(parse_control_action(" Pause "), Ok(Pause));
        assert_eq!(parse_control_action("RESUME"), Ok(Resume));
        assert_eq!(parse_control_action("stop"), Ok(Stop));
        assert_eq!(parse_control_action("rm"), Ok(Remove));
        assert!(parse_control_action("list").is_err());
        assert!(parse_control_action("inspect").is_err());
        assert!(parse_control_action("delete").is_err());
        assert!(parse_control_action("").is_err());
    }

    #[test]
    fn control_transitions_allow_legal_paths_only() {
        use MachineControlAction::*;
        use MachineState::*;
        assert_eq!(check_control_transition(Created, Start), Ok(Running));
        assert_eq!(check_control_transition(Stopped, Start), Ok(Running));
        assert_eq!(check_control_transition(Running, Pause), Ok(Paused));
        assert_eq!(check_control_transition(Paused, Resume), Ok(Running));
        assert_eq!(check_control_transition(Running, Stop), Ok(Stopped));
        assert_eq!(check_control_transition(Paused, Stop), Ok(Stopped));
        assert!(check_control_transition(Running, Start).is_err());
        assert!(check_control_transition(Created, Pause).is_err());
        assert!(check_control_transition(Running, Resume).is_err());
        assert!(check_control_transition(Created, Stop).is_err());
        assert!(check_control_transition(Stopped, Stop).is_err());
        assert!(check_control_transition(Failed, Start).is_err());
        assert!(check_control_transition(Running, Remove).is_err());
    }

    #[test]
    fn exec_validation_rejects_zero_timeout_and_empty_argv() {
        let argv = vec!["echo".to_string(), "hi".to_string()];
        assert!(validate_machine_exec(30, &argv).is_ok());
        assert!(validate_machine_exec(0, &argv).is_err());
        assert!(validate_machine_exec(30, &[]).is_err());
        assert!(validate_machine_exec(30, &["  ".to_string()]).is_err());
    }

    fn set_pid(store: &MachineStore, name: &str, pid: u32) {
        let slot = store.slot_path(name).unwrap();
        let mut record = store.load_machine(name).unwrap();
        record.pid = pid;
        store.write_record(&slot, &record).unwrap();
    }

    #[test]
    fn reconcile_pid_liveness_transitions_dead_pids_only() {
        let (_dir, store) = store("machine-reconcile");
        store
            .create_machine(&NewMachineSpec::named(
                "vm",
                MachineBackend::Microvm,
                WorkloadProfile::AgentWorkspace,
            ))
            .unwrap();
        store.update_state("vm", MachineState::Running).unwrap();
        // Metadata-only Running (pid 0): untouched.
        let record = store.reconcile_pid_liveness("vm").unwrap();
        assert_eq!(record.state, MachineState::Running);
        assert_eq!(record.pid, 0);
        // Live pid (our own): untouched.
        set_pid(&store, "vm", std::process::id());
        let record = store.reconcile_pid_liveness("vm").unwrap();
        assert_eq!(record.state, MachineState::Running);
        assert_eq!(record.pid, std::process::id());
        // Dead pid (a reaped child, deterministically gone):
        // Running -> Stopped with the pid cleared.
        // The `Child` drops at the end of this block so no open
        // `HANDLE` keeps the exited process queryable on Windows.
        let dead = {
            #[cfg(unix)]
            let mut child = std::process::Command::new("true").spawn().unwrap();
            #[cfg(windows)]
            let mut child = std::process::Command::new("cmd")
                .args(["/C", "exit", "0"])
                .spawn()
                .unwrap();
            let pid = child.id();
            child.wait().unwrap();
            pid
        };
        // Paranoia: never reconcile our own recycled pid.
        assert_ne!(dead, std::process::id());
        set_pid(&store, "vm", dead);
        let record = store.reconcile_pid_liveness("vm").unwrap();
        assert_eq!(record.state, MachineState::Stopped);
        assert_eq!(record.pid, 0);
        // Stopped slots never revive through reconciliation.
        set_pid(&store, "vm", std::process::id());
        let record = store.reconcile_pid_liveness("vm").unwrap();
        assert_eq!(record.state, MachineState::Stopped);
    }

    #[test]
    fn pid_probe_sees_self_and_rejects_zero() {
        assert!(pid_is_live(std::process::id()));
        assert!(!pid_is_live(0));
    }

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
    fn regular_byte_primitives_round_trip_and_refuse_non_files() {
        let dir = TempDir::new("machine-primitives").unwrap();
        let path = dir.path().join("meta.json");
        atomic_write_regular_bytes(&path, br#"{"a":1}"#, "test").unwrap();
        // Overwrite lands atomically with no temp left behind.
        atomic_write_regular_bytes(&path, br#"{"a":2}"#, "test").unwrap();
        assert_eq!(
            read_bounded_regular_bytes(&path, 1024, "test").unwrap(),
            br#"{"a":2}"#
        );
        assert_no_staging_temps(dir.path());
        // Missing files propagate `NotFound` (caller fallbacks intact).
        let missing = read_bounded_regular_bytes(&dir.path().join("absent"), 1024, "test");
        assert_eq!(missing.unwrap_err().kind(), std::io::ErrorKind::NotFound);
        // Directories are neither readable nor writable targets.
        let subdir = dir.path().join("sub");
        std::fs::create_dir(&subdir).unwrap();
        let err = read_bounded_regular_bytes(&subdir, 1024, "test").unwrap_err();
        assert_eq!(err.kind(), std::io::ErrorKind::InvalidInput);
        let err = atomic_write_regular_bytes(&subdir, b"x", "test").unwrap_err();
        assert_eq!(err.kind(), std::io::ErrorKind::InvalidInput);
        assert_no_staging_temps(dir.path());
        // Over-long bodies fail closed.
        let big = dir.path().join("big.json");
        std::fs::write(&big, vec![b'x'; 17]).unwrap();
        let err = read_bounded_regular_bytes(&big, 16, "test").unwrap_err();
        assert_eq!(err.kind(), std::io::ErrorKind::InvalidData);
    }

    #[test]
    fn oversize_meta_json_fails_closed() {
        let (_dir, store) = store("machine-oversize");
        store
            .create_machine(&NewMachineSpec::named(
                "big",
                MachineBackend::Process,
                WorkloadProfile::AgentWorkspace,
            ))
            .unwrap();
        let meta = store.root().join("big").join(META_FILE);
        std::fs::write(&meta, vec![b'{'; MAX_MACHINE_META_BYTES + 1]).unwrap();
        let err = store.load_machine("big").unwrap_err();
        assert!(err.contains("read machine"), "{err}");
        assert!(err.contains("exceeds"), "{err}");
        let err = store
            .update_state("big", MachineState::Running)
            .unwrap_err();
        assert!(err.contains("read machine"), "{err}");
        assert_no_staging_temps(&store.root().join("big"));
    }

    #[test]
    fn directory_meta_json_fails_closed_without_deleting() {
        let (_dir, store) = store("machine-dirmeta");
        store
            .create_machine(&NewMachineSpec::named(
                "odd",
                MachineBackend::Process,
                WorkloadProfile::AgentWorkspace,
            ))
            .unwrap();
        let slot = store.root().join("odd");
        std::fs::remove_file(slot.join(META_FILE)).unwrap();
        std::fs::create_dir(slot.join(META_FILE)).unwrap();
        assert!(store.load_machine("odd").is_err());
        let err = store.remove_machine("odd").unwrap_err();
        assert!(err.contains("does not exist"), "{err}");
        // The slot was not recursively deleted.
        assert!(slot.is_dir());
    }

    #[cfg(unix)]
    #[test]
    fn symlinked_meta_json_fails_closed_in_load_update_remove() {
        let (_dir, store) = store("machine-symlink-meta");
        store
            .create_machine(&NewMachineSpec::named(
                "linked",
                MachineBackend::Process,
                WorkloadProfile::AgentWorkspace,
            ))
            .unwrap();
        let slot = store.root().join("linked");
        let meta = slot.join(META_FILE);
        let target = slot.join("real.json");
        std::fs::rename(&meta, &target).unwrap();
        std::os::unix::fs::symlink(&target, &meta).unwrap();
        for result in [
            store.load_machine("linked").map(|_| ()),
            store
                .update_state("linked", MachineState::Running)
                .map(|_| ()),
            store.remove_machine("linked"),
        ] {
            let err = result.unwrap_err();
            assert!(
                err.contains("symlink") || err.contains("read machine"),
                "{err}"
            );
        }
        // Refused removal deleted nothing: slot and target survive.
        assert!(slot.is_dir());
        assert!(target.is_file());
        assert_no_staging_temps(&slot);
    }

    #[cfg(unix)]
    #[test]
    fn symlinked_allocator_fails_closed() {
        let (_dir, store) = store("machine-symlink-alloc");
        store
            .create_machine(&NewMachineSpec::named(
                "first",
                MachineBackend::Process,
                WorkloadProfile::AgentWorkspace,
            ))
            .unwrap();
        let allocator = store.root().join(ALLOCATOR_FILE);
        let target = store.root().join("real-allocator.json");
        std::fs::rename(&allocator, &target).unwrap();
        std::os::unix::fs::symlink(&target, &allocator).unwrap();
        let err = store
            .create_machine(&NewMachineSpec::named(
                "second",
                MachineBackend::Process,
                WorkloadProfile::AgentWorkspace,
            ))
            .unwrap_err();
        assert!(err.contains("symlink"), "{err}");
        assert_no_staging_temps(store.root());
    }
}
