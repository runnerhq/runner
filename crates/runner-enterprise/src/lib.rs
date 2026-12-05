//! Enterprise governance: web control plane, tamper-evident audit
//! trail, multi-tenant fleet policy, and SSO provider hooks.

pub mod audit;
pub mod control_plane;
pub mod ha;
pub mod license;
pub mod policy;
pub mod provenance;
pub mod spend;
pub mod sso;
pub mod webhook;
