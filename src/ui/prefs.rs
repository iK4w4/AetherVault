//! Device preferences — theme, palette, zoom, the remembered
//! Settings tab — kept in `aethervault.prefs.json` beside the exe,
//! never inside a vault. Nothing secret is ever written here.

use serde::{Deserialize, Serialize};

use crate::model::ThemeMode;
use crate::theme::palette::is_palette_id;
use crate::theme::zoom::clamp_zoom;

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct Prefs {
    pub dark: bool,
    pub palette: String,
    pub zoom: f64,
    pub settings_tab: u8,
}

impl Default for Prefs {
    fn default() -> Self {
        Self {
            dark: false,
            palette: "classic".into(),
            zoom: 1.0,
            settings_tab: 0,
        }
    }
}

fn path() -> std::path::PathBuf {
    crate::vault::exe_dir().join("aethervault.prefs.json")
}

impl Prefs {
    pub fn load() -> Self {
        let mut p: Prefs = std::fs::read_to_string(path())
            .ok()
            .and_then(|s| serde_json::from_str(&s).ok())
            .unwrap_or_default();
        if !is_palette_id(&p.palette) {
            p.palette = "classic".into();
        }
        p.zoom = clamp_zoom(p.zoom);
        p.settings_tab = p.settings_tab.min(2);
        p
    }

    /// Best effort: a read-only folder only costs the preference.
    pub fn save(&self) {
        if let Ok(json) = serde_json::to_string_pretty(self) {
            if std::fs::write(path(), json).is_err() {
                crate::log::line("preferences could not be saved");
            }
        }
    }

    pub fn mode(&self) -> ThemeMode {
        if self.dark {
            ThemeMode::Dark
        } else {
            ThemeMode::Light
        }
    }
}
