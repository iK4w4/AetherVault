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
            // Fresh installs start on Violet. A payload that
            // actually names a palette keeps it (see from_json);
            // only a missing/invalid palette falls back here.
            palette: "violet".to_string(),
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
        // A negative or unreadable value is damaged data, not
        // "never": clamping -5 to 0 silently disabled auto-lock /
        // clipboard clearing. Fall back to the default instead.
        // An explicit 0 still means never.
        let num_or = |k: &str, fallback: i64| -> i64 {
            let parsed = match obj.get(k) {
                None | Some(Value::Null) => return fallback,
                Some(Value::Number(n)) => n.as_f64(),
                Some(Value::String(s)) => s.trim().parse::<f64>().ok(),
                _ => None,
            };
            match parsed {
                // Fractional values are damaged data: 0.5 must
                // not truncate to 0 ("never") and silently
                // disable auto-lock.
                Some(v) if v.is_finite() && v >= 0.0 && v.fract() == 0.0 => v as i64,
                _ => fallback,
            }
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
                .unwrap_or("violet")
                .to_string(),
            zoom: clamp_zoom(obj.get("zoom").and_then(Value::as_f64).unwrap_or(1.0)),
            auto_lock_minutes: num_or("autoLockMinutes", 5).clamp(0, 1440) as u32,
            // Clipboard 0 is not "never" in the engine (clamp_ttl
            // reads it as the 20 s default), so store what will
            // actually happen instead of showing "0 seconds".
            clipboard_clear_seconds: match num_or("clipboardClearSeconds", 20) {
                0 => 20,
                v => v.clamp(0, 3600) as u32,
            },
            last_backup_at: obj
                .get("lastBackupAt")
                .filter(|v| !v.is_null())
                .map(|v| js_num(Some(v))),
            rest: take_rest(
                obj,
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fresh_default_palette_is_violet_and_named_palette_is_kept() {
        assert_eq!(VaultSettings::default().palette, "violet");
        assert_eq!(VaultSettings::from_json(None).palette, "violet");
        let named = VaultSettings::from_json(Some(&json!({"palette": "classic"})));
        assert_eq!(named.palette, "classic");
        let invalid = VaultSettings::from_json(Some(&json!({"palette": "nope"})));
        assert_eq!(invalid.palette, "violet");
    }

    #[test]
    fn negative_or_junk_timers_fall_back_to_defaults_not_never() {
        let s = VaultSettings::from_json(Some(
            &json!({"autoLockMinutes": -5, "clipboardClearSeconds": -1}),
        ));
        assert_eq!(s.auto_lock_minutes, 5);
        assert_eq!(s.clipboard_clear_seconds, 20);
        let junk = VaultSettings::from_json(Some(
            &json!({"autoLockMinutes": "soon", "clipboardClearSeconds": true}),
        ));
        assert_eq!(junk.auto_lock_minutes, 5);
        assert_eq!(junk.clipboard_clear_seconds, 20);
        // Explicit 0 still means never for auto-lock, and real
        // values are kept.
        let never = VaultSettings::from_json(Some(
            &json!({"autoLockMinutes": 0, "clipboardClearSeconds": 45}),
        ));
        assert_eq!(never.auto_lock_minutes, 0);
        assert_eq!(never.clipboard_clear_seconds, 45);
        // Clipboard 0 is the engine's 20 s default, not never:
        // store 20 so Settings never shows "0 seconds".
        let zero = VaultSettings::from_json(Some(&json!({"clipboardClearSeconds": 0})));
        assert_eq!(zero.clipboard_clear_seconds, 20);
    }

    #[test]
    fn fractional_timers_fall_back_not_truncate_to_never() {
        for value in [json!(0.5), json!("0.5"), json!(2.5)] {
            let s = VaultSettings::from_json(Some(&json!({"autoLockMinutes": value})));
            assert_eq!(s.auto_lock_minutes, 5);
        }
        let explicit = VaultSettings::from_json(Some(&json!({"autoLockMinutes": 0.0})));
        assert_eq!(explicit.auto_lock_minutes, 0);
    }
}
