//! AetherVault 2.0.1 — local-first, offline password manager.
//!
//! * `crypto`, `vault`, `errors`, `log` — the vault engine, carried
//!   over from 1.1.0 byte for byte (formats, crypto, tests).
//! * `autolock`, `service` — the engine's session surface.
//! * `model`, `logic`, `import`, `theme` — data model and pure rules.
//! * `ui`, `platform` — the native neumorphic shell.

pub mod autolock;
#[rustfmt::skip] // engine files stay byte-identical to 1.1.0
pub mod crypto;
#[rustfmt::skip] // engine files stay byte-identical to 1.1.0
pub mod errors;
pub mod import;
#[rustfmt::skip] // engine files stay byte-identical to 1.1.0
pub mod log;
pub mod logic;
pub mod model;
pub mod platform;
pub mod service;
pub mod theme;
pub mod ui;
#[rustfmt::skip] // engine files stay byte-identical to 1.1.0
pub mod vault;
