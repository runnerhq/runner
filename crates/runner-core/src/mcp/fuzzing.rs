//! Side-effect-free MCP invariant driver. Every agent operation is
//! mocked: no process spawn and no snapshot disk walk.

use std::sync::{Arc, OnceLock};

use serde_json::Value;

use super::reservation::ReservationRequest;
use super::server::McpServer;
use super::tools::{
    AgentTools, ExecRequest, MachineControlArgs, MachineCreateArgs, MachineExecArgs,
    MachineForkArgs, RunnerSnapshotArgs, ToolContext, ToolError,
};
use crate::config::RunnerConfig;
use crate::governor::supervisor::new_shared_state;

/// Feed arbitrary bytes through JSON-RPC dispatch and the
/// newline server. Responses are JSON-RPC 2.0 envelopes.
/// Container-only `exec_command` fields are rejected on `process`.
pub fn mcp_jsonrpc(data: &[u8]) {
    let Some(runtime) = shared_runtime() else {
        return;
    };
    runtime.block_on(async move {
        let server = fuzz_server();
        if let Ok(value) = serde_json::from_slice::<Value>(data) {
            match server.handle_value(value).await {
                None => {}
                Some(response) => assert_envelope(&response),
            }
        }
        assert_canned_exec_rejection(&server).await;
        assert_throttle_overflow_rejected(&server).await;
        exercise_serve(data).await;
    });
}

/// One runtime for every fuzz input. Building a runtime per call
/// dominated the stable mutation gate.
fn shared_runtime() -> Option<&'static tokio::runtime::Runtime> {
    static RUNTIME: OnceLock<tokio::runtime::Runtime> = OnceLock::new();
    if let Some(runtime) = RUNTIME.get() {
        return Some(runtime);
    }
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .ok()?;
    let _ = RUNTIME.set(runtime);
    RUNTIME.get()
}

fn fuzz_server() -> McpServer {
    let ctx = ToolContext::new(new_shared_state(), RunnerConfig::default())
        .with_agent(Arc::new(FuzzAgentTools));
    McpServer::new(ctx)
}

async fn assert_canned_exec_rejection(server: &McpServer) {
    let call = serde_json::json!({
        "jsonrpc": "2.0",
        "id": 1,
        "method": "tools/call",
        "params": {
            "name": "exec_command",
            "arguments": {
                "command": ["true"],
                "driver": "process",
                "image": "ubuntu",
                "no_network": true,
                "volumes": ["/data:/data"],
                "gpus": ["all"],
                "kvm": true
            }
        }
    });
    let Some(response) = server.handle_value(call).await else {
        panic!("exec_command rejection produced no response");
    };
    assert_envelope(&response);
    let message = response
        .get("error")
        .and_then(|error| error.get("message"))
        .and_then(Value::as_str)
        .unwrap_or("");
    assert!(
        message.contains("container"),
        "process driver accepted container flags: {response}"
    );
}

async fn assert_throttle_overflow_rejected(server: &McpServer) {
    let call = serde_json::json!({
        "jsonrpc": "2.0",
        "id": 2,
        "method": "tools/call",
        "params": {
            "name": "throttle_runner",
            "arguments": {
                "level": "warning",
                "duration_minutes": u64::MAX
            }
        }
    });
    let Some(response) = server.handle_value(call).await else {
        panic!("overflowing throttle produced no response");
    };
    assert_envelope(&response);
    let code = response
        .get("error")
        .and_then(|error| error.get("code"))
        .and_then(Value::as_i64);
    assert_eq!(code, Some(-32602), "{response}");
    let message = response
        .get("error")
        .and_then(|error| error.get("message"))
        .and_then(Value::as_str)
        .unwrap_or("");
    assert!(
        message.contains("overflows the seconds range"),
        "throttle overflow was not rejected: {response}"
    );
}

async fn exercise_serve(data: &[u8]) {
    let server = fuzz_server();
    let (mut client, server_io) = tokio::io::duplex(64 * 1024);
    let (reader, writer) = tokio::io::split(server_io);
    let served = server.serve(reader, writer);
    let exchanged = async {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let mut payload = data.to_vec();
        if payload.len() > 32 * 1024 {
            payload.truncate(32 * 1024);
        }
        if !payload.ends_with(b"\n") {
            payload.push(b'\n');
        }
        let _ = client.write_all(&payload).await;
        let _ = client.shutdown().await;
        let mut buf = Vec::new();
        let _ = client.read_to_end(&mut buf).await;
        buf
    };
    let (served, buf) = tokio::join!(served, exchanged);
    let _ = served;
    for line in buf.split(|byte| *byte == b'\n') {
        if line.is_empty() {
            continue;
        }
        if let Ok(value) = serde_json::from_slice::<Value>(line) {
            assert_envelope(&value);
        }
    }
}

fn assert_envelope(value: &Value) {
    assert_eq!(
        value.get("jsonrpc").and_then(Value::as_str),
        Some("2.0"),
        "not a JSON-RPC envelope: {value}"
    );
    let has_result = value.get("result").is_some();
    let has_error = value.get("error").is_some();
    assert!(
        has_result != has_error,
        "envelope needs exactly one of result or error: {value}"
    );
}

#[derive(Debug)]
struct FuzzAgentTools;

#[async_trait::async_trait]
impl AgentTools for FuzzAgentTools {
    async fn diagnose(&self, _egress: bool, _enterprise: bool) -> Result<Value, ToolError> {
        Ok(serde_json::json!({ "ok": true, "checks": [] }))
    }

    async fn test_provider(&self, provider: &str) -> Result<Value, ToolError> {
        Ok(serde_json::json!({ "provider": provider, "ok": true }))
    }

    async fn exec(&self, _request: ExecRequest) -> Result<Value, ToolError> {
        Ok(serde_json::json!({ "exit_code": 0, "stdout": "", "stderr": "" }))
    }

    async fn manage_cloud(
        &self,
        action: &str,
        _instance_id: Option<&str>,
    ) -> Result<Value, ToolError> {
        Ok(serde_json::json!({ "action": action, "ok": true }))
    }

    async fn cache_stats(&self) -> Result<Value, ToolError> {
        Ok(serde_json::json!({ "entries": 0 }))
    }

    async fn reserve(&self, _request: ReservationRequest) -> Result<Value, ToolError> {
        Err(ToolError::offline("fuzz offline"))
    }

    async fn release(&self, _reservation_id: &str) -> Result<Value, ToolError> {
        Err(ToolError::offline("fuzz offline"))
    }

    async fn throttle(&self, _level: &str, _duration_minutes: u64) -> Result<Value, ToolError> {
        Err(ToolError::offline("fuzz offline"))
    }

    async fn drain(&self, _node_id: &str, _reason: &str) -> Result<Value, ToolError> {
        Err(ToolError::offline("fuzz offline"))
    }

    async fn request_cloud(
        &self,
        provider: &str,
        max_instances: u32,
        _duration_hours: f64,
        _reason: &str,
    ) -> Result<Value, ToolError> {
        Ok(serde_json::json!({ "provider": provider, "max_instances": max_instances }))
    }

    async fn ci_status(&self) -> Result<Value, ToolError> {
        Err(ToolError::offline("fuzz offline"))
    }

    async fn fleet_topology(&self) -> Result<Value, ToolError> {
        Err(ToolError::offline("fuzz offline"))
    }

    async fn snapshot(&self, args: &RunnerSnapshotArgs) -> Result<Value, ToolError> {
        Ok(serde_json::json!({ "action": args.action, "mocked": true }))
    }

    async fn machine_create(&self, args: &MachineCreateArgs) -> Result<Value, ToolError> {
        Ok(serde_json::json!({ "name": args.name, "mocked": true }))
    }

    async fn machine_fork(&self, args: &MachineForkArgs) -> Result<Value, ToolError> {
        Ok(serde_json::json!({ "fork_name": args.fork_name, "mocked": true }))
    }

    async fn machine_exec(&self, _args: &MachineExecArgs) -> Result<Value, ToolError> {
        Ok(serde_json::json!({ "exit_code": 0, "mocked": true }))
    }

    async fn machine_control(&self, args: &MachineControlArgs) -> Result<Value, ToolError> {
        Ok(serde_json::json!({ "action": args.action, "mocked": true }))
    }
}
