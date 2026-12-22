//! AetherVault 2.1.0 — local-first, offline password manager.
//!
//! * `crypto`, `vault`, `errors`, `log` — the vault engine.
//!   Vault, backup and recovery-key formats stay compatible
//!   with earlier releases.
//! * `autolock`, `service` — the engine's session surface.
//! * `model`, `logic`, `import`, `theme` — data model and pure rules.
//! * `ui`, `platform` — the native neumorphic shell.

pub mod autolock;
pub mod crypto;
pub mod errors;
pub mod import;
pub mod log;
pub mod logic;
pub mod model;
pub mod platform;
pub mod service;
pub mod theme;
pub mod ui;
pub mod vault;
