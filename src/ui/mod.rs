//! The native shell: an egui app whose every surface is painted
//! neumorphically (see `neu`). One window, no WebView.

pub mod app;
pub mod creator;
pub mod depth;
pub mod dialogs;
pub mod fonts;
pub mod icons;
pub mod jobs;
pub mod layout;
pub mod lock;
pub mod menu;
pub mod neu;
pub mod notices;
pub mod prefs;
pub mod style;
pub mod titlebar;
pub mod vault;
pub mod widgets;

use zeroize::Zeroize;

/// Overwrite and empty a string buffer that held a secret.
pub fn wipe(s: &mut String) {
    s.zeroize();
}

/// The window title — also how a second launch finds this window.
pub const WINDOW_TITLE: &str = "AetherVault";
pub const VERSION: &str = env!("CARGO_PKG_VERSION");
