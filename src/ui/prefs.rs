//! Device preferences — theme, palette, zoom, the remembered
//! Settings tab — kept in `aethervault.prefs.json` in the data
//! folder (beside the exe for a portable copy),
//! never inside a vault. Nothing secret is ever written here.

use serde_json::{json, Map, Value};

use crate::model::ThemeMode;
use crate::theme::palette::is_palette_id;
use crate::theme::zoom::{clamp_zoom, ZOOM_DEFAULT};

/// A fresh install starts light on the violet palette. A saved
/// choice always wins; only a missing or unreadable palette
/// falls back here.
pub const DEFAULT_PALETTE: &str = "violet";

#[derive(Debug, Clone)]
pub struct Prefs {
    pub dark: bool,
    pub palette: String,
    pub zoom: f64,
    pub settings_tab: u8,
    /// Ask GitHub on startup whether a newer release exists.
    /// Check-only: installing always needs the user's click.
    pub update_check: bool,
    /// Version the user answered Later to; the banner stays
    /// quiet for it, Settings still shows the update.
    pub update_dismissed: String,
    /// Keys this version does not know, kept verbatim so saving
    /// never throws away another version's preferences.
    extra: Map<String, Value>,
    /// The file on disk was over the size cap at load, so its
    /// contents were NOT read. Saving would overwrite it with
    /// defaults and destroy whatever it held (another
    /// version's preferences, most likely): refuse to save
    /// for the whole session instead.
    oversize_on_disk: bool,
}

impl Default for Prefs {
    fn default() -> Self {
        Self {
            dark: false,
            palette: DEFAULT_PALETTE.into(),
            zoom: ZOOM_DEFAULT,
            settings_tab: 0,
            update_check: true,
            update_dismissed: String::new(),
            extra: Map::new(),
            oversize_on_disk: false,
        }
    }
}

fn path() -> std::path::PathBuf {
    crate::vault::data_dir().join("aethervault.prefs.json")
}

/// Cap while reading AND writing: a bloated or hostile prefs
/// file must not hang startup, and a save that would grow
/// past the cap must not land (the next load would refuse it
/// and fall back to defaults).
const MAX_PREFS_BYTES: u64 = 64 * 1024;

impl Prefs {
    pub fn load() -> Self {
        Self::load_from(&path())
    }

    fn load_from(file_path: &std::path::Path) -> Self {
        let mut oversize = false;
        let text = std::fs::File::open(file_path).ok().and_then(|file| {
            use std::io::Read;
            let mut bytes = Vec::new();
            file.take(MAX_PREFS_BYTES + 1)
                .read_to_end(&mut bytes)
                .ok()?;
            if bytes.len() as u64 > MAX_PREFS_BYTES {
                oversize = true;
                return None;
            }
            String::from_utf8(bytes).ok()
        });
        let mut prefs = text.map(|s| Self::parse(&s)).unwrap_or_default();
        prefs.oversize_on_disk = oversize;
        if oversize {
            crate::log::line(
                "preferences file is oversize; keeping it untouched and using defaults",
            );
        }
        prefs
    }

    /// Per-field tolerant: one bad value costs only that field,
    /// never the whole file. Unknown keys are preserved.
    fn parse(text: &str) -> Self {
        let mut p = Self::default();
        let Ok(Value::Object(mut obj)) = serde_json::from_str::<Value>(text) else {
            return p;
        };
        if let Some(v) = obj.remove("dark") {
            if let Some(dark) = v.as_bool() {
                p.dark = dark;
            }
        }
        if let Some(v) = obj.remove("palette") {
            if let Some(id) = v.as_str().filter(|id| is_palette_id(id)) {
                p.palette = id.to_string();
            }
        }
        if let Some(v) = obj.remove("zoom") {
            if let Some(z) = v.as_f64() {
                p.zoom = clamp_zoom(z);
            }
        }
        if let Some(v) = obj.remove("settings_tab") {
            if let Some(t) = v.as_u64() {
                p.settings_tab = (t.min(2)) as u8;
            }
        }
        if let Some(v) = obj.remove("update_check") {
            if let Some(on) = v.as_bool() {
                p.update_check = on;
            }
        }
        if let Some(v) = obj.remove("update_dismissed") {
            if let Some(version) = v.as_str() {
                p.update_dismissed = version.chars().take(32).collect();
            }
        }
        p.extra = obj;
        p
    }

    fn to_json(&self) -> String {
        let mut obj = self.extra.clone();
        obj.insert("dark".into(), json!(self.dark));
        obj.insert("palette".into(), json!(self.palette));
        obj.insert("zoom".into(), json!(self.zoom));
        obj.insert("settings_tab".into(), json!(self.settings_tab));
        obj.insert("update_check".into(), json!(self.update_check));
        obj.insert("update_dismissed".into(), json!(self.update_dismissed));
        serde_json::to_string_pretty(&Value::Object(obj)).unwrap_or_default()
    }

    /// Best effort: a read-only folder only costs the preference.
    /// Written to a temp file and renamed over the old one, so a
    /// crash mid-write never leaves a half-written prefs file —
    /// and read back and compared, so a bad landing is reported
    /// as a failed save instead of silently resetting the theme
    /// and palette to defaults on the next launch.
    pub fn save(&self) {
        self.save_to(&path());
    }

    fn save_to(&self, file_path: &std::path::Path) -> bool {
        if self.oversize_on_disk {
            // Never overwrite a file we refused to read: its
            // contents are unknown, not worthless.
            crate::log::line("preferences not saved: oversize file left untouched");
            return false;
        }
        let json = self.to_json();
        if json.len() as u64 > MAX_PREFS_BYTES {
            // Preserved unknown keys pushed the file past the
            // load cap: landing it would make the next load
            // discard everything. Keep the last good file.
            crate::log::line("preferences not saved: serialized form is oversize");
            return false;
        }
        let saved =
            crate::platform::files::write_atomic_verified(file_path, json.as_bytes()).is_ok();
        if !saved {
            crate::log::line("preferences could not be saved");
        }
        saved
    }

    pub fn mode(&self) -> ThemeMode {
        if self.dark {
            ThemeMode::Dark
        } else {
            ThemeMode::Light
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fresh_default_is_light_violet_at_125() {
        let p = Prefs::default();
        assert!(!p.dark);
        assert_eq!(p.palette, "violet");
        assert_eq!(p.zoom, 1.25);
    }

    #[test]
    fn invalid_saved_palette_falls_back_to_violet_others_kept() {
        let p = Prefs::parse(r#"{"dark":true,"palette":"nope","zoom":1.25,"settings_tab":2}"#);
        assert!(p.dark);
        assert_eq!(p.palette, "violet");
        assert_eq!(p.zoom, 1.25);
        assert_eq!(p.settings_tab, 2);
    }

    #[test]
    fn one_bad_field_costs_only_that_field() {
        let p = Prefs::parse(r#"{"dark":"yes","palette":"forest","zoom":"big","settings_tab":9}"#);
        assert!(!p.dark);
        assert_eq!(p.palette, "forest");
        assert_eq!(p.zoom, 1.25);
        assert_eq!(p.settings_tab, 2);
    }

    #[test]
    fn unknown_fields_survive_a_round_trip() {
        let mut p = Prefs::parse(r#"{"dark":true,"future_thing":{"a":1}}"#);
        p.dark = false;
        let back = Prefs::parse(&p.to_json());
        assert!(!back.dark);
        assert!(back.to_json().contains("future_thing"));
    }

    #[test]
    fn update_check_defaults_on_and_round_trips() {
        assert!(Prefs::default().update_check);
        let p = Prefs::parse(r#"{"update_check":false,"update_dismissed":"2.2.0"}"#);
        assert!(!p.update_check);
        assert_eq!(p.update_dismissed, "2.2.0");
        let back = Prefs::parse(&p.to_json());
        assert!(!back.update_check);
        assert_eq!(back.update_dismissed, "2.2.0");
        // A bad value costs only that field.
        let bad = Prefs::parse(r#"{"update_check":"yes","update_dismissed":7}"#);
        assert!(bad.update_check);
        assert_eq!(bad.update_dismissed, "");
    }

    #[test]
    fn garbage_is_a_fresh_default() {
        let p = Prefs::parse("not json");
        assert_eq!(p.palette, "violet");
        assert!(!p.dark);
    }

    #[test]
    fn save_round_trips_and_loads_back() {
        // The save path is the test binary's directory; clean
        // up before and after so no prefs file is left behind.
        let _ = std::fs::remove_file(path());
        let p = Prefs {
            dark: true,
            palette: "forest".to_string(),
            zoom: 1.5,
            settings_tab: 2,
            ..Default::default()
        };
        p.save();
        let back = Prefs::load();
        assert!(back.dark);
        assert_eq!(back.palette, "forest");
        assert_eq!(back.zoom, 1.5);
        assert_eq!(back.settings_tab, 2);
        let _ = std::fs::remove_file(path());
    }
    #[test]
    fn oversize_prefs_file_is_never_overwritten() {
        let dir =
            std::env::temp_dir().join(format!("aethervault-prefs-oversize-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let file = dir.join("aethervault.prefs.json");
        let big = format!("{{\"future\":\"{}\"}}", "x".repeat(70 * 1024));
        std::fs::write(&file, &big).unwrap();
        let mut p = Prefs::load_from(&file);
        assert!(p.oversize_on_disk);
        p.dark = true;
        assert!(!p.save_to(&file), "oversize file must not be overwritten");
        assert_eq!(std::fs::read_to_string(&file).unwrap(), big);
        // Serialized-oversize (preserved unknown keys) also
        // refuses, keeping the last good file.
        std::fs::write(&file, r#"{"dark":false}"#).unwrap();
        let mut p = Prefs::parse(&format!("{{\"future\":\"{}\"}}", "y".repeat(70 * 1024)));
        p.dark = true;
        assert!(!p.save_to(&file));
        assert_eq!(std::fs::read_to_string(&file).unwrap(), r#"{"dark":false}"#);
        let _ = std::fs::remove_dir_all(&dir);
    }
}
