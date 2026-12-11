//! `VaultSettings` as stored in the payload, plus the device
//! preferences (theme, palette, zoom) that are never taken from a
//! vault file — 1.1.0 kept those per device, and so does 2.0.0.

use serde_json::{json, Map, Value};

use super::json::{js_num, take_rest};
use crate::theme::palette::is_palette_id;
use crate::theme::zoom::clamp_zoom;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ThemeMode {
    Light,
    Dark,
}

impl ThemeMode {
    pub fn as_str(self) -> &'static str {
        match self {
            ThemeMode::Light => "light",
            ThemeMode::Dark => "dark",
        }
    }

    pub fn toggled(self) -> Self {
        match self {
            ThemeMode::Light => ThemeMode::Dark,
            ThemeMode::Dark => ThemeMode::Light,
        }
    }
}

#[derive(Debug, Clone, PartialEq)]
pub struct VaultSettings {
    pub theme: ThemeMode,
    pub palette: String,
    pub zoom: f64,
    /// 0 means never.
    pub auto_lock_minutes: u32,
    pub clipboard_clear_seconds: u32,
    pub last_backup_at: Option<i64>,
    pub rest: Map<String, Value>,
}

impl Default for VaultSettings {
    fn default() -> Self {
        Self {
            theme: ThemeMode::Light,
            palette: "classic".to_string(),
            zoom: 1.0,
            auto_lock_minutes: 5,
            clipboard_clear_seconds: 20,
            last_backup_at: None,
            rest: Map::new(),
        }
    }
}

impl VaultSettings {
    /// `{...DEFAULT_SETTINGS, ...payload.settings}`.
    pub fn from_json(v: Option<&Value>) -> Self {
        let d = Self::default();
        let Some(obj) = v.and_then(Value::as_object) else {
            return d;
        };
        let num_or = |k: &str, fallback: i64| match obj.get(k) {
            None | Some(Value::Null) => fallback,
            other => js_num(other),
        };
        Self {
            theme: if obj.get("theme").and_then(Value::as_str) == Some("dark") {
                ThemeMode::Dark
            } else {
                ThemeMode::Light
            },
            palette: obj
                .get("palette")
                .and_then(Value::as_str)
                .filter(|p| is_palette_id(p))
                .unwrap_or("classic")
                .to_string(),
            zoom: clamp_zoom(obj.get("zoom").and_then(Value::as_f64).unwrap_or(1.0)),
            auto_lock_minutes: num_or("autoLockMinutes", 5).clamp(0, 1440) as u32,
            clipboard_clear_seconds: num_or("clipboardClearSeconds", 20).clamp(0, 3600) as u32,
            last_backup_at: obj
                .get("lastBackupAt")
                .filter(|v| !v.is_null())
                .map(|v| js_num(Some(v))),
            rest: take_rest(
                obj.clone(),
                &[
                    "theme",
                    "palette",
                    "zoom",
                    "autoLockMinutes",
                    "clipboardClearSeconds",
                    "lastBackupAt",
                ],
            ),
        }
    }

    pub fn to_json(&self) -> Value {
        let mut m = self.rest.clone();
        m.insert("theme".into(), json!(self.theme.as_str()));
        m.insert("palette".into(), json!(self.palette));
        m.insert("zoom".into(), json!(self.zoom));
        m.insert("autoLockMinutes".into(), json!(self.auto_lock_minutes));
        m.insert(
            "clipboardClearSeconds".into(),
            json!(self.clipboard_clear_seconds),
        );
        if let Some(t) = self.last_backup_at {
            m.insert("lastBackupAt".into(), json!(t));
        }
        Value::Object(m)
    }
}
