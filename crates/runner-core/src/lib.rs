//! Core execution engine: configuration, resource governor, federated
//! mesh, local IPC, agent MCP server, and host status.

pub mod auth;
pub mod bench;
pub mod cache;
pub mod config;
pub mod flake;
pub mod fs;
pub mod governor;
pub mod ipc;
pub mod latency;
pub mod mcp;
pub mod mesh;
pub mod pidfile;
pub mod power;
pub mod status;
pub mod telemetry;
pub mod test_support;
#[cfg(windows)]
pub(crate) mod winacl;
