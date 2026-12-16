//! JSON-RPC 2.0 stdio transport for the MCP server.
//!
//! Implements the MCP lifecycle over newline-delimited stdin/stdout:
//! `initialize`, `notifications/initialized`, `tools/list`, `tools/call`,
//! and `ping`. Compatible with async MCP clients such as Goose.

use serde::{Deserialize, Serialize};
use serde_json::Value;
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};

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

/// Read one newline-delimited frame without ever buffering more than
/// `MAX_MCP_FRAME_BYTES` for it: overlong frames are drained
/// unbuffered through their newline (or EOF) and reported as
/// [`FrameLine::Overlong`] instead of being accumulated.
async fn read_bounded_line<R>(reader: &mut BufReader<R>) -> anyhow::Result<FrameLine>
where
    R: tokio::io::AsyncRead + Unpin,
{
    enum Step {
        Eof,
        Take { take: usize, newline: bool },
    }
    let mut frame: Vec<u8> = Vec::new();
    let mut overlong = false;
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
                if !overlong && frame.len() + take <= MAX_MCP_FRAME_BYTES {
                    frame.extend_from_slice(&chunk[..take]);
                } else {
                    overlong = true;
                    frame.clear();
                }
                Step::Take { take, newline }
            }
        };
        match step {
            Step::Eof => {
                if overlong {
                    return Ok(FrameLine::Overlong);
                }
                if frame.is_empty() {
                    return Ok(FrameLine::Eof);
                }
                return Ok(FrameLine::Complete(frame));
            }
            Step::Take { take, newline } => {
                reader.consume(take);
                if newline {
                    if overlong {
                        return Ok(FrameLine::Overlong);
                    }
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

/// MCP server bound to a tool context.
pub struct McpServer {
    ctx: ToolContext,
}

impl McpServer {
    pub fn new(ctx: ToolContext) -> Self {
        Self { ctx }
    }

    /// Handle one parsed JSON-RPC value. Returns `None` for notifications
    /// (no `id`), which require no response.
    pub async fn handle_value(&self, value: Value) -> Option<Value> {
        let req: JsonRpcRequest = match serde_json::from_value(value) {
            Ok(req) => req,
            Err(e) => {
                return Some(err(Value::Null, -32600, format!("invalid request: {e}")));
            }
        };
        if req.jsonrpc != "2.0" {
            return Some(err(Value::Null, -32600, "jsonrpc must be \"2.0\"".into()));
        }
        let id = match req.id {
            Some(id) => id,
            None => return None, // Notification: no response.
        };
        Some(self.dispatch(&id, &req.method, req.params.as_ref()).await)
    }

    async fn dispatch(&self, id: &Value, method: &str, params: Option<&Value>) -> Value {
        match method {
            "initialize" => ok(id.clone(), self.initialize(params)),
            "tools/list" => ok(id.clone(), self.tools_list()),
            "tools/call" => match self.tools_call(params).await {
                Ok(result) => ok(id.clone(), result),
                Err(e) => err(id.clone(), e.code, e.message),
            },
            "ping" => ok(id.clone(), Value::Object(Default::default())),
            _ => err(id.clone(), -32601, format!("method not found: {method}")),
        }
    }

    fn initialize(&self, params: Option<&Value>) -> Value {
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

    fn tools_list(&self) -> Value {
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

    async fn tools_call(&self, params: Option<&Value>) -> Result<Value, super::tools::ToolError> {
        use super::tools::ToolError;
        let params = params.ok_or_else(|| ToolError::invalid_params("missing params"))?;
        let name = params
            .get("name")
            .and_then(Value::as_str)
            .ok_or_else(|| ToolError::invalid_params("missing tools/call name"))?;
        let args = params.get("arguments");
        let value = execute_tool(name, args, &self.ctx).await?;
        Ok(serde_json::json!({
            "content": [{ "type": "text",
                "text": truncate_mcp_output(
                    &serde_json::to_string_pretty(&value).unwrap_or_default()
                ) }],
        }))
    }

    /// Serve newline-delimited JSON-RPC on async reader/writer (stdio).
    pub async fn serve<R, W>(&self, reader: R, mut writer: W) -> anyhow::Result<()>
    where
        R: tokio::io::AsyncRead + Unpin,
        W: tokio::io::AsyncWrite + Unpin,
    {
        let mut reader = BufReader::new(reader);
        loop {
            match read_bounded_line(&mut reader).await? {
                FrameLine::Eof => break,
                FrameLine::Overlong => {
                    let response = err(
                        Value::Null,
                        -32600,
                        "request frame exceeds maximum byte limit".to_string(),
                    );
                    write_response(&mut writer, &response).await?;
                }
                FrameLine::Complete(bytes) => {
                    let line = match String::from_utf8(bytes) {
                        Ok(line) => line,
                        Err(_) => {
                            let response = err(
                                Value::Null,
                                -32700,
                                "parse error: frame is not valid UTF-8".to_string(),
                            );
                            write_response(&mut writer, &response).await?;
                            continue;
                        }
                    };
                    let line = line.trim();
                    if line.is_empty() {
                        continue;
                    }
                    let response = match serde_json::from_str::<Value>(line) {
                        Ok(value) => self.handle_value(value).await,
                        Err(e) => Some(err(Value::Null, -32700, format!("parse error: {e}"))),
                    };
                    if let Some(response) = response {
                        write_response(&mut writer, &response).await?;
                    }
                }
            }
        }
        Ok(())
    }

    /// Serve on process stdin/stdout.
    pub async fn serve_stdio(&self) -> anyhow::Result<()> {
        self.serve(tokio::io::stdin(), tokio::io::stdout()).await
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::RunnerConfig;
    use crate::governor::supervisor::new_shared_state;

    fn server() -> McpServer {
        McpServer::new(ToolContext::new(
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
}
