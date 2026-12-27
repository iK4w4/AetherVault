//! AetherVault 2.3.3 — local-first password manager.
//!
//! * `crypto`, `vault`, `errors`, `log` — the vault engine.
//!   Vault, backup and recovery-key formats stay compatible
//!   with earlier releases.
//! * `autolock`, `service` — the engine's session surface.
//! * `model`, `logic`, `import`, `theme` — data model and pure rules.
//! * `ui`, `platform` — the native neumorphic shell.
//! * `update` — the optional GitHub update check and install;
//!   it never touches vault data.

pub mod autolock;
pub mod crypto;
pub mod errors;
pub mod import;
pub mod install;
pub mod log;
pub mod logic;
pub mod model;
pub mod platform;
pub mod service;
pub mod theme;
pub mod ui;
pub mod update;
pub mod vault;
