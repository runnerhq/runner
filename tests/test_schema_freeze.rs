//! v1.0 schema freeze: pin every machine-readable contract so any
//! shape change breaks the build until docs (`docs/mcp.md`,
//! `docs/cli-json.md`) are updated alongside. Key sets are asserted
//! as exact-or-subset (optional fields may be absent per host), never
//! as loose `contains` checks.

use std::collections::HashSet;

use runner::config::RunnerConfig;
use runner::governor::supervisor::new_shared_state;
use runner::mcp::server::McpServer;
use runner::mcp::tools::ToolContext;

fn keys(value: &serde_json::Value) -> HashSet<String> {
    value.as_object().expect("object").keys().cloned().collect()
}

/// Assert `value` carries exactly `required`, plus only allowlisted
/// `optional` keys. New keys fail; absent optionals pass (host-dependent).
fn assert_key_set(value: &serde_json::Value, required: &[&str], optional: &[&str]) {
    let got = keys(value);
    let required: HashSet<String> = required.iter().map(|s| s.to_string()).collect();
    let allowed: HashSet<String> = required
        .union(&optional.iter().map(|s| s.to_string()).collect())
        .cloned()
        .collect();
    for key in &required {
        assert!(got.contains(key), "missing key: {key}");
    }
    for key in &got {
        assert!(allowed.contains(key), "unfrozen new key: {key}");
    }
}

#[tokio::test]
async fn mcp_tools_list_pins_tool_names_and_schemas() {
    let server = McpServer::new(ToolContext::new(
        new_shared_state(),
        RunnerConfig::default(),
    ));
    let res = server
        .handle_value(serde_json::json!(
            { "jsonrpc": "2.0", "id": 1, "method": "tools/list", "params": {} }
        ))
        .await
        .expect("response");
    let tools = res["result"]["tools"].as_array().unwrap();
    // Literal names (not ALL_TOOLS): additions/removals must break here.
    let names: Vec<&str> = tools.iter().map(|t| t["name"].as_str().unwrap()).collect();
    assert_eq!(
        names,
        vec![
            "get_ci_status",
            "get_fleet_topology",
            "reserve_host_resources",
            "release_host_resources",
            "throttle_runner",
            "request_cloud_capacity",
            "drain_node",
            "diagnose_system",
            "test_provider",
            "exec_command",
            "manage_cloud_capacity",
            "get_cache_stats",
            "register_swarm_agent",
            "leave_swarm",
            "runner_snapshot",
            "get_flake_bisect",
            "machine_create",
            "machine_fork",
            "machine_exec",
            "machine_control",
        ]
    );
    // Exact served input schemas: any drift breaks the freeze.
    let empty = serde_json::json!({"type": "object", "properties": {}, "required": []});
    let mut expected = std::collections::HashMap::new();
    expected.insert("get_ci_status", empty.clone());
    expected.insert("get_fleet_topology", empty.clone());
    expected.insert("get_cache_stats", empty.clone());
    expected.insert(
        "reserve_host_resources",
        serde_json::json!({"type": "object",
            "properties": {
                "cores": { "type": "number" },
                "ram_gb": { "type": "number" },
                "duration_minutes": { "type": "integer" },
                "reason": { "type": "string" },
                "memory_mb": { "type": "integer" },
                "duration_secs": { "type": "integer" },
                "priority": { "type": "string",
                    "enum": ["low", "normal", "high", "critical"] }},
            "required": ["cores"]}),
    );
    expected.insert(
        "release_host_resources",
        serde_json::json!({"type": "object",
            "properties": { "reservation_id": { "type": "string" }},
            "required": ["reservation_id"]}),
    );
    expected.insert(
        "throttle_runner",
        serde_json::json!({"type": "object",
            "properties": {
                "level": { "type": "string", "enum": ["warning", "critical"] },
                "duration_minutes": { "type": "integer" }},
            "required": ["level", "duration_minutes"]}),
    );
    expected.insert(
        "request_cloud_capacity",
        serde_json::json!({"type": "object",
            "properties": {
                "provider": { "type": "string", "enum": ["digitalocean", "render", "hetzner", "aws", "gcp", "azure", "webhook"] },
                "max_instances": { "type": "integer" },
                "duration_hours": { "type": "number" },
                "reason": { "type": "string" }},
            "required": ["provider", "max_instances", "duration_hours", "reason"]}),
    );
    expected.insert(
        "drain_node",
        serde_json::json!({"type": "object",
            "properties": {
                "node_id": { "type": "string" },
                "reason": { "type": "string" }},
            "required": ["node_id", "reason"]}),
    );
    expected.insert(
        "diagnose_system",
        serde_json::json!({"type": "object",
            "properties": {
                "egress": { "type": "boolean" },
                "enterprise": { "type": "boolean" }},
            "required": []}),
    );
    expected.insert(
        "test_provider",
        serde_json::json!({"type": "object",
            "properties": {
                "provider": { "type": "string",
                    "enum": ["github", "gitlab", "bitbucket", "local"] }},
            "required": ["provider"]}),
    );
    expected.insert(
        "exec_command",
        serde_json::json!({"type": "object",
            "properties": {
                "command": { "type": "array", "items": { "type": "string" } },
                "timeout_secs": { "type": "integer" },
                "env": { "type": "object" },
                "driver": { "type": "string", "enum": ["process", "container"] },
                "image": { "type": "string" },
                "no_network": { "type": "boolean" },
                "volumes": { "type": "array", "items": { "type": "string" } },
                "gpus": { "type": "array", "items": { "type": "string" } },
                "kvm": { "type": "boolean" },
                "strict_devices": { "type": "boolean" },
                "selection_policy": { "type": "string", "enum": ["best-fit", "max-headroom", "local-first"] },
                "gpu_sku": { "type": "string" },
                "gpu_count": { "type": "integer", "minimum": 1 }},
            "required": ["command"]}),
    );
    expected.insert(
        "manage_cloud_capacity",
        serde_json::json!({"type": "object",
            "properties": {
                "action": { "type": "string", "enum": ["list", "terminate", "purge"] },
                "instance_id": { "type": "string" }},
            "required": ["action"]}),
    );
    expected.insert(
        "register_swarm_agent",
        serde_json::json!({"type": "object",
            "properties": {
                "swarm_id": { "type": "string" },
                "agent_id": { "type": "string" },
                "role": { "type": "string" },
                "priority": { "type": "integer" }},
            "required": ["swarm_id", "agent_id", "role"]}),
    );
    expected.insert(
        "leave_swarm",
        serde_json::json!({"type": "object",
            "properties": {
                "swarm_id": { "type": "string" },
                "agent_id": { "type": "string" }},
            "required": ["swarm_id", "agent_id"]}),
    );
    expected.insert(
        "runner_snapshot",
        serde_json::json!({"type": "object",
            "properties": {
                "action": { "type": "string", "enum": ["create", "restore", "list", "rm"] },
                "name": { "type": "string" },
                "force": { "type": "boolean" },
                "path": { "type": "string" }},
            "required": ["action"]}),
    );
    expected.insert(
        "get_flake_bisect",
        serde_json::json!({"type": "object",
            "properties": {
                "job_name": { "type": "string" },
                "repo_slug": { "type": "string" },
                "include_logs": { "type": "boolean" }},
            "required": []}),
    );
    expected.insert(
        "machine_create",
        serde_json::json!({"type": "object",
            "properties": {
                "name": { "type": "string" },
                "backend": { "type": "string", "enum": ["auto", "microvm", "container", "process"] },
                "profile": { "type": "string", "enum": ["agent-workspace", "cuda-dev", "llm-inference", "media-pipeline", "nested-docker"] },
                "agent": { "type": "string", "enum": ["claude-code", "codex", "opencode", "muse-cli"] },
                "root": { "type": "string", "enum": ["unprivileged", "userns-root", "guest-root"] },
                "gpu_count": { "type": "integer" },
                "gpu_sku": { "type": "string" },
                "vcpus": { "type": "integer" },
                "mem_mib": { "type": "integer" },
                "services": { "type": "boolean" }},
            "required": ["name"]}),
    );
    expected.insert(
        "machine_fork",
        serde_json::json!({"type": "object",
            "properties": {
                "parent": { "type": "string" },
                "fork_name": { "type": "string" }},
            "required": ["parent", "fork_name"]}),
    );
    expected.insert(
        "machine_exec",
        serde_json::json!({"type": "object",
            "properties": {
                "name": { "type": "string" },
                "command": { "type": "array", "items": { "type": "string" } },
                "timeout_secs": { "type": "integer" },
                "cwd": { "type": "string" }},
            "required": ["name", "command"]}),
    );
    expected.insert(
        "machine_control",
        serde_json::json!({"type": "object",
            "properties": {
                "action": { "type": "string", "enum": ["list", "inspect", "start", "pause", "resume", "stop", "rm"] },
                "name": { "type": "string" }},
            "required": ["action"]}),
    );
    for tool in tools {
        let name = tool["name"].as_str().unwrap();
        assert!(tool["description"].is_string(), "{name}");
        assert_eq!(
            &tool["inputSchema"], &expected[name],
            "schema drift for {name}"
        );
    }
}

#[test]
fn machine_record_json_pins_key_sets() {
    use runner::fs::machine::{
        MachineBackend, MachineRecord, MachineState, RootMode, WorkloadProfile,
    };

    let record = MachineRecord {
        name: "dev".to_string(),
        id: "mach-1".to_string(),
        parent_machine: Some("parent".to_string()),
        fork_generation: 1,
        backend: MachineBackend::Process,
        profile: WorkloadProfile::AgentWorkspace,
        state: MachineState::Running,
        root_access: RootMode::Unprivileged,
        services_enabled: false,
        docker_enabled: false,
        gpu_sku: Some("rtx-4090".to_string()),
        gpu_count: 1,
        vcpu_count: 4,
        mem_size_mib: 8192,
        vsock_cid: 11,
        pid: 1234,
        created_secs: 100,
        updated_secs: 200,
        snapshot_count: 0,
        env: std::collections::HashMap::from([(
            "HOME".to_string(),
            "/workspace/.agent-home".to_string(),
        )]),
        tenant_id: Some("acme".to_string()),
    };
    let value = serde_json::to_value(&record).unwrap();
    assert_key_set(
        &value,
        &[
            "name",
            "id",
            "parent_machine",
            "fork_generation",
            "backend",
            "profile",
            "state",
            "root_access",
            "services_enabled",
            "docker_enabled",
            "gpu_sku",
            "gpu_count",
            "vcpu_count",
            "mem_size_mib",
            "vsock_cid",
            "pid",
            "created_secs",
            "updated_secs",
            "snapshot_count",
            "env",
            "tenant_id",
        ],
        &[],
    );
    assert_eq!(value["backend"], "process");
    assert_eq!(value["profile"], "agent_workspace");
    assert_eq!(value["state"], "running");
    // Unset optionals are omitted, never null.
    let bare = MachineRecord {
        parent_machine: None,
        gpu_sku: None,
        env: std::collections::HashMap::new(),
        tenant_id: None,
        ..record
    };
    let bare_value = serde_json::to_value(&bare).unwrap();
    for key in ["parent_machine", "gpu_sku", "env", "tenant_id"] {
        assert!(
            bare_value.get(key).is_none(),
            "expected omitted key {key}: {bare_value}"
        );
    }
}

#[test]
fn status_json_pins_key_sets() {
    let report = runner::status::status_report();
    let value = serde_json::to_value(&report).unwrap();
    // `governor_error` appears only on degraded hosts; `forges` only
    // on state-enriched (daemon) reports.
    assert_key_set(
        &value,
        &[
            "status",
            "version",
            "host",
            "concurrency",
            "scheduling",
            "active_jobs",
            "mesh_nodes",
        ],
        &["governor_error", "forges"],
    );
    assert_key_set(
        &value["host"],
        &[
            "total_cores",
            "physical_cores",
            "available_cores_for_ci",
            "total_memory_bytes",
            "available_memory_bytes",
            "psi_pressure",
            "cgroup_weight",
            "temperature_c",
            "discharging",
            "gpu_devices",
        ],
        &[],
    );
    assert!(value["host"]["gpu_devices"].is_array());
    for device in value["host"]["gpu_devices"].as_array().unwrap() {
        assert_key_set(
            device,
            &["id", "total_mb", "free_mb"],
            &["sku", "compute_cap"],
        );
    }
    assert_key_set(
        &value["host"]["psi_pressure"],
        &[
            "cpu_some_avg10",
            "memory_some_avg10",
            "io_full_avg10",
            "cpu_level",
        ],
        &[],
    );
    assert_key_set(
        &value["concurrency"],
        &[
            "max_slots",
            "active_slots",
            "queued_github_jobs",
            "afk_boost",
            "afk_mode",
        ],
        &[],
    );
    assert_key_set(&value["scheduling"], &["default_selection_policy"], &[]);
    assert_eq!(value["scheduling"]["default_selection_policy"], "best-fit");
    // Stateless reads never populate the live arrays.
    assert!(value["active_jobs"].as_array().unwrap().is_empty());
    assert!(value["mesh_nodes"].as_array().unwrap().is_empty());
}

#[test]
fn status_json_with_state_pins_live_array_shapes() {
    let mut state = runner::governor::supervisor::SupervisorState::new();
    state.job_started("github", "42", "build");
    state.in_flight_inc();
    state.set_queue_depth(3);
    state.add_peer(runner::config::PeerRecord {
        node_id: "peer-1".to_string(),
        public_key: "pk".to_string(),
        endpoint: None,
        max_cores: 8,
        max_ram_mb: 16384,
        max_vram_mb: Some(24576),
        capabilities: vec!["cuda".to_string()],
        gpu_skus: vec!["h100".to_string()],
        gpu_count: Some(2),
        status: "active".to_string(),
        // L2 identity (literal completion only; assertions below untouched).
        host_id: None,
        node_origin: runner::mesh::proto::NodeOrigin::OwnHardware,
        last_seen_unix: None,
    });
    state.add_cloud_node(runner::mesh::cloud::CloudNode {
        id: "i-1".to_string(),
        provider: "aws".to_string(),
        status: "running".to_string(),
        launched_at: 1000,
        name: "runner-ci-1".to_string(),
    });
    let report = runner::status::status_report_with_state(&state);
    let value = serde_json::to_value(&report).unwrap();
    assert_eq!(value["concurrency"]["active_slots"], 1);
    assert_eq!(value["concurrency"]["queued_github_jobs"], 3);
    let jobs = value["active_jobs"].as_array().unwrap();
    assert_eq!(jobs.len(), 1);
    assert_key_set(
        &jobs[0],
        &["id", "provider", "name", "started_unix_ms"],
        &[],
    );
    let nodes = value["mesh_nodes"].as_array().unwrap();
    assert_eq!(nodes.len(), 2);
    assert_key_set(
        &nodes[0],
        &[
            "kind",
            "node_id",
            "status",
            "drained",
            "drain_reason",
            "active_jobs",
            "max_cores",
            "max_ram_mb",
            "max_vram_mb",
            "gpu_skus",
            "gpu_count",
            "capabilities",
        ],
        &[],
    );
    assert_eq!(nodes[0]["kind"], "peer");
    assert_key_set(
        &nodes[1],
        &[
            "kind",
            "node_id",
            "provider",
            "status",
            "name",
            "created_unix_ms",
        ],
        &[],
    );
    assert_eq!(nodes[1]["kind"], "cloud");
}

#[test]
fn doctor_json_pins_shape() {
    use runner_cli::doctor::{render_json, Check, Status};

    let checks = vec![
        Check {
            name: "cache".to_string(),
            status: Status::Pass,
            detail: "proxy on 127.0.0.1:8787".to_string(),
        },
        Check {
            name: "guards".to_string(),
            status: Status::Warn,
            detail: "power battery".to_string(),
        },
    ];
    let value: serde_json::Value = serde_json::from_str(&render_json(&checks)).unwrap();
    assert_key_set(&value, &["checks", "ok"], &[]);
    assert_eq!(value["ok"], true);
    for item in value["checks"].as_array().unwrap() {
        assert_key_set(item, &["name", "status", "detail"], &[]);
    }
    assert_eq!(value["checks"][0]["status"], "pass");
    assert_eq!(value["checks"][1]["status"], "warn");
}

#[test]
fn cache_stats_json_pins_keys() {
    use runner_cli::cache::{render_stats_json, CacheStats};

    let stats = CacheStats {
        entries: 3,
        size_bytes: 2048,
        hits: 9,
        misses: 1,
        hit_ratio: 0.9,
        bytes_served: 1024,
        bytes_uploaded: 2048,
        remote_hits: 2,
        remote_bytes_imported: 512,
        remote_bytes_served: 256,
    };
    let value: serde_json::Value = serde_json::from_str(&render_stats_json(&stats)).unwrap();
    assert_key_set(
        &value,
        &[
            "entries",
            "size_bytes",
            "hits",
            "misses",
            "hit_ratio",
            "bytes_served",
            "bytes_uploaded",
            "remote_hits",
            "remote_bytes_imported",
            "remote_bytes_served",
        ],
        &[],
    );
}

#[test]
fn cloud_list_json_pins_keys() {
    use runner_cli::cloud::{render_list_json, CloudList, ListedNode};

    let list = CloudList {
        nodes: vec![ListedNode {
            id: "i-1".to_string(),
            provider: "digitalocean".to_string(),
            status: "active".to_string(),
            uptime: "3m".to_string(),
        }],
        spend_usd: 1.5,
        cap_usd: 25.0,
        tracked: true,
        spend_error: None,
    };
    let value: serde_json::Value = serde_json::from_str(&render_list_json(&list)).unwrap();
    // The spend surface: nodes plus ledgered month spend vs cap.
    assert_key_set(
        &value,
        &[
            "nodes",
            "spend_usd",
            "max_monthly_spend_usd",
            "spend_tracked",
            "spend_error",
        ],
        &[],
    );
    assert_key_set(
        &value["nodes"][0],
        &["id", "provider", "status", "uptime"],
        &[],
    );
}
