//! In-memory registry of browser PTY sessions.
//!
//! Each SSE attach owns one command channel. Dropping the guard
//! (client disconnect, grant lapse, handler end) removes the slot
//! so the mux driver sees a closed receiver and detaches without
//! killing guest panes.

use std::collections::HashMap;
use std::sync::{Arc, Mutex};

use tokio::sync::mpsc;

use runner_sandbox::vsock::MuxWebCommand;

use super::auth::random_hex;

/// Simultaneous browser attaches on one control plane.
pub const MAX_WEB_PTY_SESSIONS: usize = 16;
/// Decoded keystroke payload cap (bytes).
pub const MAX_PTY_INPUT_BYTES: usize = 4096;

#[derive(Debug)]
struct Slot {
    machine_name: String,
    tenant_scope: Option<String>,
    cmd_tx: mpsc::Sender<MuxWebCommand>,
}

/// Why a POST could not be applied.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PtyCommandError {
    /// Unknown id, wrong machine, or the driver is gone.
    NotFound,
    /// Tenant scope does not own the slot.
    Forbidden,
    /// Command queue is full.
    Unavailable,
}

/// Process-local session table.
#[derive(Debug)]
pub struct WebPtyRegistry {
    inner: Mutex<HashMap<String, Slot>>,
}

impl WebPtyRegistry {
    /// Empty table.
    pub fn new() -> Self {
        Self {
            inner: Mutex::new(HashMap::new()),
        }
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, HashMap<String, Slot>> {
        self.inner.lock().unwrap_or_else(|err| err.into_inner())
    }

    /// Reserve a slot and the command receiver the driver consumes.
    ///
    /// The returned guard removes the slot on drop, which drops the
    /// stored sender and disconnects the driver.
    pub fn reserve(
        self: &Arc<Self>,
        machine_name: String,
        tenant_scope: Option<String>,
    ) -> Result<(String, mpsc::Receiver<MuxWebCommand>, WebPtyGuard), String> {
        let mut inner = self.lock();
        if inner.len() >= MAX_WEB_PTY_SESSIONS {
            return Err("web pty session cap reached".to_string());
        }
        let mut id = random_hex(16);
        while inner.contains_key(&id) {
            id = random_hex(16);
        }
        let (cmd_tx, cmd_rx) = mpsc::channel(32);
        inner.insert(
            id.clone(),
            Slot {
                machine_name,
                tenant_scope,
                cmd_tx,
            },
        );
        let guard = WebPtyGuard {
            id: id.clone(),
            registry: Arc::clone(self),
        };
        Ok((id, cmd_rx, guard))
    }

    /// Forward one command. Session callers (`tenant_scope == None`)
    /// may only touch unscoped slots. Tenant callers must match.
    pub fn send(
        &self,
        session_id: &str,
        machine_name: &str,
        tenant_scope: Option<&str>,
        cmd: MuxWebCommand,
    ) -> Result<(), PtyCommandError> {
        let inner = self.lock();
        let Some(slot) = inner.get(session_id) else {
            return Err(PtyCommandError::NotFound);
        };
        if slot.machine_name != machine_name {
            return Err(PtyCommandError::NotFound);
        }
        match (slot.tenant_scope.as_deref(), tenant_scope) {
            (Some(owner), Some(caller)) if owner == caller => {}
            (None, None) => {}
            (Some(_), _) | (None, Some(_)) => return Err(PtyCommandError::Forbidden),
        }
        slot.cmd_tx.try_send(cmd).map_err(|err| match err {
            mpsc::error::TrySendError::Full(_) => PtyCommandError::Unavailable,
            mpsc::error::TrySendError::Closed(_) => PtyCommandError::NotFound,
        })
    }

    fn release(&self, id: &str) {
        self.lock().remove(id);
    }
}

impl Default for WebPtyRegistry {
    fn default() -> Self {
        Self::new()
    }
}

/// RAII removal of one registry slot.
pub struct WebPtyGuard {
    id: String,
    registry: Arc<WebPtyRegistry>,
}

impl Drop for WebPtyGuard {
    fn drop(&mut self) {
        self.registry.release(&self.id);
    }
}
