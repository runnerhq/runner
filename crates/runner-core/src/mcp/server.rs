//! JSON-RPC 2.0 stdio transport for the MCP server.
//!
//! Implements the MCP lifecycle over newline-delimited stdin/stdout:
//! `initialize`, `notifications/initialized`, `tools/list`, `tools/call`,
//! and `ping`. Compatible with async MCP clients such as Goose.

use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};

use serde::{Deserialize, Serialize};
use serde_json::Value;
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::sync::{mpsc, Notify, Semaphore};
use tokio::task::JoinSet;

use super::tools::{execute_tool, tool_description, tool_schema, ToolContext, ALL_TOOLS};

/// Fallback protocol version when the client sends none. When the client
/// offers one, the server echoes it back (single-version interop).
pub const DEFAULT_PROTOCOL_VERSION: &str = "2024-11-05";

/// Maximum bytes buffered in RAM for one inbound JSON-RPC frame.
/// Overlong frames are drained unbuffered and answered `-32600`.
pub const MAX_MCP_FRAME_BYTES: usize = 2 * 1024 * 1024;

/// Maximum serialized `tools/call` text bytes served per response;
/// longer output is truncated on a UTF-8 boundary and flagged.
pub const MAX_MCP_OUTPUT_BYTES: usize = 1024 * 1024;

/// Default in-flight `tools/call` budget for a live session.
pub const MAX_CONCURRENT_TOOL_CALLS: usize = 16;

/// JSON-RPC 2.0 request envelope.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct JsonRpcRequest<T = Value> {
    pub jsonrpc: String,
    #[serde(default)]
    pub id: Option<Value>,
    pub method: String,
    #[serde(default)]
    pub params: Option<T>,
}

/// JSON-RPC 2.0 success response envelope.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct JsonRpcResponse<T = Value> {
    pub jsonrpc: String,
    pub id: Value,
    pub result: T,
}

/// JSON-RPC 2.0 error response envelope.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct JsonRpcErrorResponse {
    pub jsonrpc: String,
    pub id: Value,
    pub error: JsonRpcError,
}

/// JSON-RPC 2.0 error object.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct JsonRpcError {
    pub code: i64,
    pub message: String,
}

/// MCP session lifecycle. Live `serve` sessions start uninitialized.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum McpSessionPhase {
    Uninitialized,
    Initializing,
    Ready,
    ShuttingDown,
}

impl<T> JsonRpcRequest<T> {
    pub fn new(id: u64, method: impl Into<String>, params: Option<T>) -> Self {
        Self {
            jsonrpc: "2.0".to_string(),
            id: Some(Value::from(id)),
            method: method.into(),
            params,
        }
    }
}

fn ok(id: Value, result: Value) -> Value {
    serde_json::json!({ "jsonrpc": "2.0", "id": id, "result": result })
}

fn err(id: Value, code: i64, message: String) -> Value {
    serde_json::json!({ "jsonrpc": "2.0", "id": id,
        "error": { "code": code, "message": message } })
}

/// One frame read from the stdio transport.
enum FrameLine {
    /// A complete newline-terminated (or EOF-terminated) frame.
    Complete(Vec<u8>),
    /// A frame past the byte cap, already drained through its
    /// terminator; the loop must answer `-32600` and continue.
    Overlong,
    /// Clean EOF with no pending bytes.
    Eof,
}

/// Partial-frame buffer that survives `select!` cancellation.
#[derive(Default)]
struct FrameScratch {
    buf: Vec<u8>,
    overlong: bool,
}

/// Read one newline-delimited frame without ever buffering more than
/// `MAX_MCP_FRAME_BYTES` for it: overlong frames are drained
/// unbuffered through their newline (or EOF) and reported as
/// [`FrameLine::Overlong`] instead of being accumulated.
async fn read_bounded_line<R>(
    reader: &mut BufReader<R>,
    scratch: &mut FrameScratch,
) -> anyhow::Result<FrameLine>
where
    R: tokio::io::AsyncRead + Unpin,
{
    enum Step {
        Eof,
        Take { take: usize, newline: bool },
    }
    loop {
        let step = {
            let chunk = reader.fill_buf().await?;
            if chunk.is_empty() {
                Step::Eof
            } else {
                let (take, newline) = match chunk.iter().position(|&byte| byte == b'\n') {
                    Some(index) => (index + 1, true),
                    None => (chunk.len(), false),
                };
                if !scratch.overlong && scratch.buf.len() + take <= MAX_MCP_FRAME_BYTES {
                    scratch.buf.extend_from_slice(&chunk[..take]);
                } else {
                    scratch.overlong = true;
                    scratch.buf.clear();
                }
                Step::Take { take, newline }
            }
        };
        match step {
            Step::Eof => {
                if scratch.overlong {
                    scratch.overlong = false;
                    scratch.buf.clear();
                    return Ok(FrameLine::Overlong);
                }
                if scratch.buf.is_empty() {
                    return Ok(FrameLine::Eof);
                }
                let frame = std::mem::take(&mut scratch.buf);
                return Ok(FrameLine::Complete(frame));
            }
            Step::Take { take, newline } => {
                reader.consume(take);
                if newline {
                    if scratch.overlong {
                        scratch.overlong = false;
                        scratch.buf.clear();
                        return Ok(FrameLine::Overlong);
                    }
                    let frame = std::mem::take(&mut scratch.buf);
                    return Ok(FrameLine::Complete(frame));
                }
            }
        }
    }
}

/// Cap serialized tool output at `MAX_MCP_OUTPUT_BYTES` on a UTF-8
/// char boundary; shorter text passes through byte-identical.
fn truncate_mcp_output(text: &str) -> String {
    if text.len() <= MAX_MCP_OUTPUT_BYTES {
        return text.to_string();
    }
    let mut end = MAX_MCP_OUTPUT_BYTES;
    while !text.is_char_boundary(end) {
        end -= 1;
    }
    format!("{}\n... [truncated]", &text[..end])
}

/// Write one JSON-RPC response line.
async fn write_response<W>(writer: &mut W, response: &Value) -> anyhow::Result<()>
where
    W: tokio::io::AsyncWrite + Unpin,
{
    writer
        .write_all(serde_json::to_string(response)?.as_bytes())
        .await?;
    writer.write_all(b"\n").await?;
    writer.flush().await?;
    Ok(())
}

fn request_key(id: &Value) -> String {
    match id {
        Value::String(text) => format!("s:{text}"),
        Value::Number(number) => format!("n:{number}"),
        other => format!("j:{other}"),
    }
}

struct CancelSignal {
    cancelled: AtomicBool,
    notify: Notify,
}

impl CancelSignal {
    fn new() -> Self {
        Self {
            cancelled: AtomicBool::new(false),
            notify: Notify::new(),
        }
    }

    fn cancel(&self) {
        self.cancelled.store(true, Ordering::SeqCst);
        self.notify.notify_waiters();
    }

    fn is_cancelled(&self) -> bool {
        self.cancelled.load(Ordering::SeqCst)
    }

    async fn cancelled(&self) {
        loop {
            let notified = self.notify.notified();
            if self.is_cancelled() {
                return;
            }
            notified.await;
        }
    }
}

struct CancellationTable {
    inner: Mutex<HashMap<String, Arc<CancelSignal>>>,
}

impl CancellationTable {
    fn new() -> Self {
        Self {
            inner: Mutex::new(HashMap::new()),
        }
    }

    fn register(&self, id: &Value) -> Arc<CancelSignal> {
        let signal = Arc::new(CancelSignal::new());
        self.inner
            .lock()
            .unwrap_or_else(|poison| poison.into_inner())
            .insert(request_key(id), signal.clone());
        signal
    }

    fn cancel(&self, id: &Value) {
        if let Some(signal) = self
            .inner
            .lock()
            .unwrap_or_else(|poison| poison.into_inner())
            .get(&request_key(id))
        {
            signal.cancel();
        }
    }

    fn remove(&self, id: &Value) {
        self.inner
            .lock()
            .unwrap_or_else(|poison| poison.into_inner())
            .remove(&request_key(id));
    }

    #[cfg(test)]
    fn len(&self) -> usize {
        self.inner
            .lock()
            .unwrap_or_else(|poison| poison.into_inner())
            .len()
    }
}

struct CancelGuard {
    table: Arc<CancellationTable>,
    id: Value,
}

impl Drop for CancelGuard {
    fn drop(&mut self) {
        self.table.remove(&self.id);
    }
}

struct SessionShared {
    ctx: ToolContext,
    phase: Mutex<McpSessionPhase>,
    cancels: Arc<CancellationTable>,
    permits: Arc<Semaphore>,
}

impl SessionShared {
    fn phase(&self) -> McpSessionPhase {
        *self
            .phase
            .lock()
            .unwrap_or_else(|poison| poison.into_inner())
    }

    fn set_phase(&self, phase: McpSessionPhase) {
        *self
            .phase
            .lock()
            .unwrap_or_else(|poison| poison.into_inner()) = phase;
    }
}

/// MCP server bound to a tool context.
pub struct McpServer {
    ctx: ToolContext,
    lifecycle: bool,
    max_concurrent: usize,
    phase: Mutex<McpSessionPhase>,
    cancels: Arc<CancellationTable>,
}

impl McpServer {
    pub fn new(ctx: ToolContext) -> Self {
        Self {
            ctx,
            lifecycle: false,
            max_concurrent: MAX_CONCURRENT_TOOL_CALLS,
            phase: Mutex::new(McpSessionPhase::Uninitialized),
            cancels: Arc::new(CancellationTable::new()),
        }
    }

    /// Session-aware constructor. `handle_value` enforces the MCP FSM.
    pub fn with_lifecycle(ctx: ToolContext) -> Self {
        Self {
            ctx,
            lifecycle: true,
            max_concurrent: MAX_CONCURRENT_TOOL_CALLS,
            phase: Mutex::new(McpSessionPhase::Uninitialized),
            cancels: Arc::new(CancellationTable::new()),
        }
    }

    /// Clamp the live `tools/call` budget to at least one slot.
    pub fn with_max_concurrent_tools(mut self, max: usize) -> Self {
        self.max_concurrent = max.max(1);
        self
    }

    pub fn phase(&self) -> McpSessionPhase {
        *self
            .phase
            .lock()
            .unwrap_or_else(|poison| poison.into_inner())
    }

    fn set_phase(&self, phase: McpSessionPhase) {
        *self
            .phase
            .lock()
            .unwrap_or_else(|poison| poison.into_inner()) = phase;
    }

    #[cfg(test)]
    fn in_flight_calls(&self) -> usize {
        self.cancels.len()
    }

    /// Handle one parsed JSON-RPC value. Returns `None` for notifications
    /// (no `id`), which require no response.
    ///
    /// [`McpServer::new`] keeps the historical stateless dispatch so
    /// schema-freeze and unit tests can call tools without a handshake.
    /// [`McpServer::with_lifecycle`] enforces the session FSM.
    pub async fn handle_value(&self, value: Value) -> Option<Value> {
        if self.lifecycle {
            let session = SessionShared {
                ctx: self.ctx.clone(),
                phase: Mutex::new(self.phase()),
                cancels: self.cancels.clone(),
                permits: Arc::new(Semaphore::new(self.max_concurrent)),
            };
            let response = handle_session_value(&session, value, true).await;
            self.set_phase(session.phase());
            response
        } else {
            handle_stateless_value(&self.ctx, value).await
        }
    }

    /// Serve newline-delimited JSON-RPC on async reader/writer (stdio).
    /// Every live session starts [`McpSessionPhase::Uninitialized`].
    pub async fn serve<R, W>(&self, reader: R, writer: W) -> anyhow::Result<()>
    where
        R: tokio::io::AsyncRead + Unpin,
        W: tokio::io::AsyncWrite + Unpin,
    {
        self.set_phase(McpSessionPhase::Uninitialized);
        let session = Arc::new(SessionShared {
            ctx: self.ctx.clone(),
            phase: Mutex::new(McpSessionPhase::Uninitialized),
            cancels: self.cancels.clone(),
            permits: Arc::new(Semaphore::new(self.max_concurrent)),
        });
        let (writer_tx, mut writer_rx) = mpsc::channel::<Value>(128);
        let mut reader = BufReader::new(reader);
        let mut writer = writer;
        let mut scratch = FrameScratch::default();
        let mut tasks = JoinSet::new();
        let mut writer_error = None;

        loop {
            tokio::select! {
                frame = read_bounded_line(&mut reader, &mut scratch) => {
                    match frame? {
                        FrameLine::Eof => break,
                        FrameLine::Overlong => {
                            let response = err(
                                Value::Null,
                                -32600,
                                "request frame exceeds maximum byte limit".to_string(),
                            );
                            if writer_tx.send(response).await.is_err() {
                                break;
                            }
                        }
                        FrameLine::Complete(bytes) => {
                            if frame_is_notification(&bytes) {
                                let _ = handle_frame(&session, bytes).await;
                            } else {
                                let session = session.clone();
                                let writer_tx = writer_tx.clone();
                                tasks.spawn(async move {
                                    if let Some(response) = handle_frame(&session, bytes).await {
                                        let _ = writer_tx.send(response).await;
                                    }
                                });
                            }
                        }
                    }
                }
                Some(response) = writer_rx.recv() => {
                    if let Err(error) = write_response(&mut writer, &response).await {
                        writer_error = Some(error);
                        break;
                    }
                }
            }
        }

        session.set_phase(McpSessionPhase::ShuttingDown);
        self.set_phase(McpSessionPhase::ShuttingDown);
        drop(writer_tx);
        loop {
            tokio::select! {
                joined = tasks.join_next(), if !tasks.is_empty() => {
                    let _ = joined;
                }
                received = writer_rx.recv() => {
                    match received {
                        Some(response) => {
                            if writer_error.is_none() {
                                if let Err(error) = write_response(&mut writer, &response).await {
                                    writer_error = Some(error);
                                }
                            }
                        }
                        None => {
                            if tasks.is_empty() {
                                break;
                            }
                        }
                    }
                }
            }
            if tasks.is_empty() && writer_rx.is_empty() {
                break;
            }
        }
        writer.flush().await?;
        if let Some(error) = writer_error {
            return Err(error);
        }
        Ok(())
    }

    /// Serve on process stdin/stdout.
    pub async fn serve_stdio(&self) -> anyhow::Result<()> {
        self.serve(tokio::io::stdin(), tokio::io::stdout()).await
    }
}

fn frame_is_notification(bytes: &[u8]) -> bool {
    let Ok(line) = std::str::from_utf8(bytes) else {
        return false;
    };
    let Ok(value) = serde_json::from_str::<Value>(line.trim()) else {
        return false;
    };
    value.get("id").is_none() && value.get("method").is_some()
}

async fn handle_frame(session: &SessionShared, bytes: Vec<u8>) -> Option<Value> {
    let line = match String::from_utf8(bytes) {
        Ok(line) => line,
        Err(_) => {
            return Some(err(
                Value::Null,
                -32700,
                "parse error: frame is not valid UTF-8".to_string(),
            ));
        }
    };
    let line = line.trim();
    if line.is_empty() {
        return None;
    }
    match serde_json::from_str::<Value>(line) {
        Ok(value) => handle_session_value(session, value, true).await,
        Err(e) => Some(err(Value::Null, -32700, format!("parse error: {e}"))),
    }
}

async fn handle_stateless_value(ctx: &ToolContext, value: Value) -> Option<Value> {
    if value.is_array() {
        return Some(err(
            Value::Null,
            -32600,
            "batch requests are not supported".to_string(),
        ));
    }
    let req: JsonRpcRequest = match serde_json::from_value(value.clone()) {
        Ok(req) => req,
        Err(e) => {
            return Some(err(Value::Null, -32600, format!("invalid request: {e}")));
        }
    };
    if req.jsonrpc != "2.0" {
        let id = req
            .id
            .or_else(|| value.get("id").cloned())
            .unwrap_or(Value::Null);
        return Some(err(id, -32600, "jsonrpc must be \"2.0\"".into()));
    }
    let id = match req.id {
        Some(id) => id,
        None => return None,
    };
    Some(dispatch_stateless(ctx, &id, &req.method, req.params.as_ref()).await)
}

async fn dispatch_stateless(
    ctx: &ToolContext,
    id: &Value,
    method: &str,
    params: Option<&Value>,
) -> Value {
    match method {
        "initialize" => ok(id.clone(), initialize_result(params)),
        "tools/list" => ok(id.clone(), tools_list_result()),
        "tools/call" => match tools_call(ctx, params).await {
            Ok(result) => ok(id.clone(), result),
            Err(e) => err(id.clone(), e.code, e.message),
        },
        "ping" => ok(id.clone(), Value::Object(Default::default())),
        _ => err(id.clone(), -32601, format!("method not found: {method}")),
    }
}

async fn handle_session_value(
    session: &SessionShared,
    value: Value,
    enforce_fsm: bool,
) -> Option<Value> {
    if value.is_array() {
        return Some(err(
            Value::Null,
            -32600,
            "batch requests are not supported".to_string(),
        ));
    }
    let req: JsonRpcRequest = match serde_json::from_value(value.clone()) {
        Ok(req) => req,
        Err(e) => {
            return Some(err(Value::Null, -32600, format!("invalid request: {e}")));
        }
    };
    if req.jsonrpc != "2.0" {
        let id = req
            .id
            .clone()
            .or_else(|| value.get("id").cloned())
            .unwrap_or(Value::Null);
        return Some(err(id, -32600, "jsonrpc must be \"2.0\"".into()));
    }
    if req.id.is_none() {
        handle_notification(session, &req.method, req.params.as_ref(), enforce_fsm);
        return None;
    }
    let id = req.id.clone().unwrap_or(Value::Null);
    Some(dispatch_session(session, &id, &req.method, req.params.as_ref(), enforce_fsm).await)
}

fn handle_notification(
    session: &SessionShared,
    method: &str,
    params: Option<&Value>,
    enforce_fsm: bool,
) {
    match method {
        "notifications/initialized" => {
            if enforce_fsm && session.phase() == McpSessionPhase::Initializing {
                session.set_phase(McpSessionPhase::Ready);
            }
        }
        "notifications/cancelled" => {
            if let Some(request_id) = params.and_then(|value| value.get("requestId")) {
                session.cancels.cancel(request_id);
            }
        }
        _ => {}
    }
}

async fn dispatch_session(
    session: &SessionShared,
    id: &Value,
    method: &str,
    params: Option<&Value>,
    enforce_fsm: bool,
) -> Value {
    if enforce_fsm && session.phase() == McpSessionPhase::ShuttingDown {
        return err(id.clone(), -32600, "session is shutting down".to_string());
    }
    match method {
        "initialize" => {
            if enforce_fsm && session.phase() != McpSessionPhase::Uninitialized {
                return err(
                    id.clone(),
                    -32600,
                    "initialize already received".to_string(),
                );
            }
            if enforce_fsm {
                session.set_phase(McpSessionPhase::Initializing);
            }
            ok(id.clone(), initialize_result(params))
        }
        "ping" => ok(id.clone(), Value::Object(Default::default())),
        "tools/list" => {
            if enforce_fsm && session.phase() != McpSessionPhase::Ready {
                return err(id.clone(), -32602, "session not initialized".to_string());
            }
            ok(id.clone(), tools_list_result())
        }
        "tools/call" => {
            if enforce_fsm && session.phase() != McpSessionPhase::Ready {
                return err(id.clone(), -32602, "session not initialized".to_string());
            }
            match tools_call_cancellable(session, id, params).await {
                Ok(result) => ok(id.clone(), result),
                Err(e) => err(id.clone(), e.code, e.message),
            }
        }
        _ => err(id.clone(), -32601, format!("method not found: {method}")),
    }
}

fn initialize_result(params: Option<&Value>) -> Value {
    let version = params
        .and_then(|p| p.get("protocolVersion"))
        .and_then(Value::as_str)
        .filter(|version| !version.trim().is_empty())
        .unwrap_or(DEFAULT_PROTOCOL_VERSION);
    serde_json::json!({
        "protocolVersion": version,
        "capabilities": { "tools": {} },
        "serverInfo": { "name": "runner", "version": env!("CARGO_PKG_VERSION") },
    })
}

fn tools_list_result() -> Value {
    let tools: Vec<Value> = ALL_TOOLS
        .iter()
        .map(|name| {
            serde_json::json!({
                "name": name,
                "description": tool_description(name),
                "inputSchema": tool_schema(name),
            })
        })
        .collect();
    serde_json::json!({ "tools": tools })
}

async fn tools_call(
    ctx: &ToolContext,
    params: Option<&Value>,
) -> Result<Value, super::tools::ToolError> {
    use super::tools::ToolError;
    let params = params.ok_or_else(|| ToolError::invalid_params("missing params"))?;
    let name = params
        .get("name")
        .and_then(Value::as_str)
        .ok_or_else(|| ToolError::invalid_params("missing tools/call name"))?;
    let args = params.get("arguments");
    let value = execute_tool(name, args, ctx).await?;
    Ok(tool_result(value))
}

async fn tools_call_cancellable(
    session: &SessionShared,
    id: &Value,
    params: Option<&Value>,
) -> Result<Value, super::tools::ToolError> {
    use super::tools::ToolError;
    let signal = session.cancels.register(id);
    let _guard = CancelGuard {
        table: session.cancels.clone(),
        id: id.clone(),
    };
    if signal.is_cancelled() {
        return Err(ToolError {
            code: -32603,
            message: "request cancelled".to_string(),
        });
    }
    let permit = tokio::select! {
        permit = session.permits.acquire() => permit,
        _ = signal.cancelled() => {
            return Err(ToolError {
                code: -32603,
                message: "request cancelled".to_string(),
            });
        }
    };
    let _permit = permit.map_err(|_| ToolError::internal("tool semaphore closed"))?;
    tokio::select! {
        result = tools_call(&session.ctx, params) => result,
        _ = signal.cancelled() => Err(ToolError {
            code: -32603,
            message: "request cancelled".to_string(),
        }),
    }
}

fn tool_result(value: Value) -> Value {
    serde_json::json!({
        "content": [{ "type": "text",
            "text": truncate_mcp_output(
                &serde_json::to_string_pretty(&value).unwrap_or_default()
            ) }],
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::RunnerConfig;
    use crate::governor::supervisor::new_shared_state;
    use crate::mcp::reservation::ReservationRequest;
    use crate::mcp::tools::{
        AgentTools, ExecRequest, MachineControlArgs, MachineCreateArgs, MachineExecArgs,
        MachineForkArgs, ToolError,
    };
    use std::sync::atomic::AtomicUsize;
    use tokio::io::AsyncWriteExt;

    fn server() -> McpServer {
        McpServer::new(ToolContext::new(
            new_shared_state(),
            RunnerConfig::default(),
        ))
    }

    fn lifecycle_server() -> McpServer {
        McpServer::with_lifecycle(ToolContext::new(
            new_shared_state(),
            RunnerConfig::default(),
        ))
    }

    #[test]
    fn tools_call_envelope_serializes() {
        let req = JsonRpcRequest::new(
            1,
            "tools/call",
            Some(serde_json::json!({"name": "get_fleet_topology"})),
        );
        let json = serde_json::to_value(&req).unwrap();
        assert_eq!(json["jsonrpc"], "2.0");
        assert_eq!(json["method"], "tools/call");
        assert_eq!(json["params"]["name"], "get_fleet_topology");
    }

    #[tokio::test]
    async fn initialize_echoes_protocol_version() {
        let res = server()
            .handle_value(serde_json::json!({
                "jsonrpc": "2.0", "id": 1, "method": "initialize",
                "params": { "protocolVersion": "2024-11-05",
                    "capabilities": {}, "clientInfo": {"name": "t", "version": "0"} },
            }))
            .await
            .unwrap();
        assert_eq!(res["result"]["protocolVersion"], "2024-11-05");
        assert_eq!(res["result"]["serverInfo"]["name"], "runner");
    }

    #[tokio::test]
    async fn notifications_get_no_response() {
        let res = server()
            .handle_value(serde_json::json!({
                "jsonrpc": "2.0", "method": "notifications/initialized",
            }))
            .await;
        assert!(res.is_none());
    }

    #[tokio::test]
    async fn unknown_method_is_not_found() {
        let res = server()
            .handle_value(serde_json::json!(
                {"jsonrpc": "2.0", "id": 2, "method": "bogus"}))
            .await
            .unwrap();
        assert_eq!(res["error"]["code"], -32601);
    }

    #[tokio::test]
    async fn oversized_frame_rejected_then_next_line_served() {
        let pad = "a".repeat(MAX_MCP_FRAME_BYTES + 1024);
        let oversized =
            format!("{{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"ping\",\"pad\":\"{pad}\"}}");
        let input = format!("{oversized}\n{{\"jsonrpc\":\"2.0\",\"id\":7,\"method\":\"ping\"}}\n");
        let (mut client, server_side) = tokio::io::duplex(8 * 1024 * 1024);
        let serve = tokio::spawn(async move {
            let (reader, writer) = tokio::io::split(server_side);
            server().serve(reader, writer).await
        });
        client.write_all(input.as_bytes()).await.unwrap();
        let mut reader = BufReader::new(client);
        let mut first = String::new();
        reader.read_line(&mut first).await.unwrap();
        let mut second = String::new();
        reader.read_line(&mut second).await.unwrap();
        let rejected: Value = serde_json::from_str(&first).unwrap();
        assert_eq!(rejected["error"]["code"], -32600);
        assert!(
            rejected["error"]["message"]
                .as_str()
                .is_some_and(|message| message.contains("exceeds maximum byte limit")),
            "{rejected}"
        );
        let answered: Value = serde_json::from_str(&second).unwrap();
        assert_eq!(answered["id"], 7);
        assert!(answered.get("result").is_some(), "{answered}");
        drop(reader);
        serve.await.unwrap().unwrap();
    }

    #[tokio::test]
    async fn initialize_falls_back_on_blank_protocol_version() {
        for version in [serde_json::json!(""), serde_json::json!("   ")] {
            let res = server()
                .handle_value(serde_json::json!({
                    "jsonrpc": "2.0", "id": 1, "method": "initialize",
                    "params": { "protocolVersion": version, "capabilities": {} },
                }))
                .await
                .unwrap();
            assert_eq!(res["result"]["protocolVersion"], DEFAULT_PROTOCOL_VERSION);
        }
        // A missing version keeps the historical default too.
        let res = server()
            .handle_value(serde_json::json!(
                {"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}}))
            .await
            .unwrap();
        assert_eq!(res["result"]["protocolVersion"], DEFAULT_PROTOCOL_VERSION);
    }

    #[test]
    fn output_truncation_is_utf8_safe_at_the_cap() {
        // Small responses pass through byte-identical.
        assert_eq!(truncate_mcp_output(""), "");
        assert_eq!(truncate_mcp_output("ok"), "ok");
        let at_cap = "x".repeat(MAX_MCP_OUTPUT_BYTES);
        assert_eq!(truncate_mcp_output(&at_cap), at_cap);
        // A multi-byte character straddling the cap: the prefix stays
        // a valid string at the boundary, flagged as truncated.
        let straddling = format!("{}é", "x".repeat(MAX_MCP_OUTPUT_BYTES - 1));
        let clipped = truncate_mcp_output(&straddling);
        assert!(clipped.ends_with("\n... [truncated]"), "{clipped:?}");
        let prefix = clipped.strip_suffix("\n... [truncated]").unwrap();
        assert_eq!(prefix, "x".repeat(MAX_MCP_OUTPUT_BYTES - 1));
        // A wall of wide characters never splits one mid-codepoint.
        let wide = "é".repeat(MAX_MCP_OUTPUT_BYTES);
        let clipped = truncate_mcp_output(&wide);
        let prefix = clipped.strip_suffix("\n... [truncated]").unwrap();
        assert!(prefix.len() <= MAX_MCP_OUTPUT_BYTES);
        assert!(prefix.chars().all(|c| c == 'é'));
    }

    #[tokio::test]
    async fn lifecycle_handle_value_enforces_session_phase() {
        let server = lifecycle_server();
        assert_eq!(server.phase(), McpSessionPhase::Uninitialized);
        let blocked = server
            .handle_value(serde_json::json!({
                "jsonrpc": "2.0", "id": 1, "method": "tools/list", "params": {}
            }))
            .await
            .unwrap();
        assert_eq!(blocked["error"]["code"], -32602);
        assert_eq!(blocked["error"]["message"], "session not initialized");
        let ping = server
            .handle_value(serde_json::json!({
                "jsonrpc": "2.0", "id": 2, "method": "ping"
            }))
            .await
            .unwrap();
        assert!(ping.get("result").is_some(), "{ping}");
        let init = server
            .handle_value(serde_json::json!({
                "jsonrpc": "2.0", "id": 3, "method": "initialize",
                "params": { "protocolVersion": "2024-11-05" }
            }))
            .await
            .unwrap();
        assert!(init.get("result").is_some(), "{init}");
        assert_eq!(server.phase(), McpSessionPhase::Initializing);
        let again = server
            .handle_value(serde_json::json!({
                "jsonrpc": "2.0", "id": 4, "method": "initialize", "params": {}
            }))
            .await
            .unwrap();
        assert_eq!(again["error"]["code"], -32600);
        assert!(server
            .handle_value(serde_json::json!({
                "jsonrpc": "2.0", "method": "notifications/initialized"
            }))
            .await
            .is_none());
        assert_eq!(server.phase(), McpSessionPhase::Ready);
        let listed = server
            .handle_value(serde_json::json!({
                "jsonrpc": "2.0", "id": 5, "method": "tools/list", "params": {}
            }))
            .await
            .unwrap();
        assert!(listed.get("result").is_some(), "{listed}");
    }

    #[tokio::test]
    async fn batch_and_jsonrpc_errors_follow_jsonrpc_ids() {
        let batch = server()
            .handle_value(serde_json::json!([
                {"jsonrpc": "2.0", "id": 1, "method": "ping"}
            ]))
            .await
            .unwrap();
        assert_eq!(batch["error"]["code"], -32600);
        assert!(batch["id"].is_null());
        let bad = server()
            .handle_value(serde_json::json!({
                "jsonrpc": "1.0", "id": 9, "method": "ping"
            }))
            .await
            .unwrap();
        assert_eq!(bad["error"]["code"], -32600);
        assert_eq!(bad["id"], 9);
    }

    async fn write_line(client: &mut (impl tokio::io::AsyncWrite + Unpin), value: Value) {
        let mut line = serde_json::to_string(&value).unwrap();
        line.push('\n');
        client.write_all(line.as_bytes()).await.unwrap();
    }

    async fn read_json(reader: &mut BufReader<impl tokio::io::AsyncRead + Unpin>) -> Value {
        let mut line = String::new();
        reader.read_line(&mut line).await.unwrap();
        serde_json::from_str(&line).unwrap()
    }

    async fn handshake(
        client: &mut (impl tokio::io::AsyncWrite + Unpin),
        reader: &mut BufReader<impl tokio::io::AsyncRead + Unpin>,
    ) {
        write_line(
            client,
            serde_json::json!({
                "jsonrpc": "2.0", "id": 1, "method": "initialize",
                "params": { "protocolVersion": "2024-11-05" }
            }),
        )
        .await;
        let init = read_json(reader).await;
        assert!(init.get("result").is_some(), "{init}");
        write_line(
            client,
            serde_json::json!({ "jsonrpc": "2.0", "method": "notifications/initialized" }),
        )
        .await;
        write_line(
            client,
            serde_json::json!({ "jsonrpc": "2.0", "id": 2, "method": "ping" }),
        )
        .await;
        let ping = read_json(reader).await;
        assert_eq!(ping["id"], 2);
        assert!(ping.get("result").is_some(), "{ping}");
    }

    #[tokio::test]
    async fn live_serve_enforces_handshake_before_tools() {
        let (client, server_side) = tokio::io::duplex(64 * 1024);
        let serve = tokio::spawn(async move {
            let (reader, writer) = tokio::io::split(server_side);
            lifecycle_server().serve(reader, writer).await
        });
        let (client_read, mut client_write) = tokio::io::split(client);
        write_line(
            &mut client_write,
            serde_json::json!({
                "jsonrpc": "2.0", "id": 1, "method": "tools/call",
                "params": { "name": "get_ci_status" }
            }),
        )
        .await;
        let mut reader = BufReader::new(client_read);
        let blocked = read_json(&mut reader).await;
        assert_eq!(blocked["error"]["code"], -32602);
        assert_eq!(blocked["error"]["message"], "session not initialized");
        drop(client_write);
        drop(reader);
        serve.await.unwrap().unwrap();
    }

    #[derive(Debug)]
    struct MockSlowAgent {
        active: AtomicUsize,
        max_seen: AtomicUsize,
        released: AtomicBool,
        hold: Notify,
    }

    impl MockSlowAgent {
        fn new() -> Self {
            Self {
                active: AtomicUsize::new(0),
                max_seen: AtomicUsize::new(0),
                released: AtomicBool::new(false),
                hold: Notify::new(),
            }
        }

        fn release(&self) {
            self.released.store(true, Ordering::SeqCst);
            self.hold.notify_waiters();
        }

        async fn wait_until_released(&self) {
            loop {
                let notified = self.hold.notified();
                if self.released.load(Ordering::SeqCst) {
                    return;
                }
                notified.await;
            }
        }
    }

    struct ActiveGuard<'a>(&'a AtomicUsize);

    impl Drop for ActiveGuard<'_> {
        fn drop(&mut self) {
            self.0.fetch_sub(1, Ordering::SeqCst);
        }
    }

    #[async_trait::async_trait]
    impl AgentTools for MockSlowAgent {
        async fn diagnose(&self, _egress: bool, _enterprise: bool) -> Result<Value, ToolError> {
            Err(ToolError::internal("unused"))
        }
        async fn test_provider(&self, _provider: &str) -> Result<Value, ToolError> {
            Err(ToolError::internal("unused"))
        }
        async fn exec(&self, _request: ExecRequest) -> Result<Value, ToolError> {
            Err(ToolError::internal("unused"))
        }
        async fn manage_cloud(
            &self,
            _action: &str,
            _instance_id: Option<&str>,
        ) -> Result<Value, ToolError> {
            Err(ToolError::internal("unused"))
        }
        async fn cache_stats(&self) -> Result<Value, ToolError> {
            let now = self.active.fetch_add(1, Ordering::SeqCst) + 1;
            self.max_seen.fetch_max(now, Ordering::SeqCst);
            let _guard = ActiveGuard(&self.active);
            self.wait_until_released().await;
            Ok(serde_json::json!({ "entries": 0 }))
        }
        async fn reserve(&self, _request: ReservationRequest) -> Result<Value, ToolError> {
            Err(ToolError::offline("unused"))
        }
        async fn release(&self, _reservation_id: &str) -> Result<Value, ToolError> {
            Err(ToolError::offline("unused"))
        }
        async fn throttle(&self, _level: &str, _duration_minutes: u64) -> Result<Value, ToolError> {
            Err(ToolError::offline("unused"))
        }
        async fn drain(&self, _node_id: &str, _reason: &str) -> Result<Value, ToolError> {
            Err(ToolError::offline("unused"))
        }
        async fn request_cloud(
            &self,
            _provider: &str,
            _max_instances: u32,
            _duration_hours: f64,
            _reason: &str,
        ) -> Result<Value, ToolError> {
            Err(ToolError::offline("unused"))
        }
        async fn ci_status(&self) -> Result<Value, ToolError> {
            Err(ToolError::offline("unused"))
        }
        async fn fleet_topology(&self) -> Result<Value, ToolError> {
            Err(ToolError::offline("unused"))
        }
        async fn machine_create(&self, _args: &MachineCreateArgs) -> Result<Value, ToolError> {
            Err(ToolError::internal("unused"))
        }
        async fn machine_fork(&self, _args: &MachineForkArgs) -> Result<Value, ToolError> {
            Err(ToolError::internal("unused"))
        }
        async fn machine_exec(&self, _args: &MachineExecArgs) -> Result<Value, ToolError> {
            Err(ToolError::internal("unused"))
        }
        async fn machine_control(&self, _args: &MachineControlArgs) -> Result<Value, ToolError> {
            Err(ToolError::internal("unused"))
        }
    }

    fn slow_server(agent: Arc<MockSlowAgent>) -> McpServer {
        McpServer::with_lifecycle(
            ToolContext::new(new_shared_state(), RunnerConfig::default()).with_agent(agent),
        )
        .with_max_concurrent_tools(2)
    }

    async fn wait_for_active(agent: &MockSlowAgent, want: usize) {
        for _ in 0..200 {
            if agent.active.load(Ordering::SeqCst) >= want {
                return;
            }
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        }
        panic!(
            "timed out waiting for {want} active calls, saw {}",
            agent.active.load(Ordering::SeqCst)
        );
    }

    #[tokio::test]
    async fn ping_stays_unblocked_when_tool_slots_are_full() {
        let agent = Arc::new(MockSlowAgent::new());
        let server = slow_server(agent.clone());
        let (client, server_side) = tokio::io::duplex(64 * 1024);
        let serve = tokio::spawn(async move {
            let (reader, writer) = tokio::io::split(server_side);
            server.serve(reader, writer).await
        });
        let (client_read, mut client_write) = tokio::io::split(client);
        let mut reader = BufReader::new(client_read);
        handshake(&mut client_write, &mut reader).await;
        for id in [10, 11, 12] {
            write_line(
                &mut client_write,
                serde_json::json!({
                    "jsonrpc": "2.0", "id": id, "method": "tools/call",
                    "params": { "name": "get_cache_stats" }
                }),
            )
            .await;
        }
        wait_for_active(&agent, 2).await;
        write_line(
            &mut client_write,
            serde_json::json!({ "jsonrpc": "2.0", "id": 99, "method": "ping" }),
        )
        .await;
        let ping = tokio::time::timeout(std::time::Duration::from_secs(2), read_json(&mut reader))
            .await
            .expect("ping blocked behind full tool slots");
        assert_eq!(ping["id"], 99);
        assert!(ping.get("result").is_some(), "{ping}");
        assert!(agent.active.load(Ordering::SeqCst) <= 2);
        assert!(agent.max_seen.load(Ordering::SeqCst) <= 2);
        agent.release();
        for _ in 0..3 {
            let done = read_json(&mut reader).await;
            assert!(done.get("result").is_some(), "{done}");
        }
        drop(client_write);
        drop(reader);
        serve.await.unwrap().unwrap();
    }

    #[tokio::test]
    async fn cancelled_tool_call_returns_32603_and_leaks_nothing() {
        let agent = Arc::new(MockSlowAgent::new());
        let server = Arc::new(slow_server(agent.clone()));
        assert_eq!(server.in_flight_calls(), 0);
        let (client, server_side) = tokio::io::duplex(64 * 1024);
        let serve_server = server.clone();
        let serve = tokio::spawn(async move {
            let (reader, writer) = tokio::io::split(server_side);
            serve_server.serve(reader, writer).await
        });
        let (client_read, mut client_write) = tokio::io::split(client);
        let mut reader = BufReader::new(client_read);
        handshake(&mut client_write, &mut reader).await;
        write_line(
            &mut client_write,
            serde_json::json!({
                "jsonrpc": "2.0", "id": 11, "method": "tools/call",
                "params": { "name": "get_cache_stats" }
            }),
        )
        .await;
        wait_for_active(&agent, 1).await;
        write_line(
            &mut client_write,
            serde_json::json!({
                "jsonrpc": "2.0",
                "method": "notifications/cancelled",
                "params": { "requestId": 11 }
            }),
        )
        .await;
        let cancelled =
            tokio::time::timeout(std::time::Duration::from_secs(2), read_json(&mut reader))
                .await
                .expect("cancelled call produced no response");
        assert_eq!(cancelled["id"], 11);
        assert_eq!(cancelled["error"]["code"], -32603);
        assert_eq!(cancelled["error"]["message"], "request cancelled");
        write_line(
            &mut client_write,
            serde_json::json!({
                "jsonrpc": "2.0",
                "method": "notifications/cancelled",
                "params": { "requestId": 404 }
            }),
        )
        .await;
        write_line(
            &mut client_write,
            serde_json::json!({
                "jsonrpc": "2.0",
                "method": "notifications/cancelled",
                "params": { "requestId": 1 }
            }),
        )
        .await;
        write_line(
            &mut client_write,
            serde_json::json!({ "jsonrpc": "2.0", "id": 12, "method": "ping" }),
        )
        .await;
        let ping = read_json(&mut reader).await;
        assert_eq!(ping["id"], 12);
        agent.release();
        drop(client_write);
        drop(reader);
        serve.await.unwrap().unwrap();
        assert_eq!(server.in_flight_calls(), 0);
    }
}
