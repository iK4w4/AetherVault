//! `VaultPayload` — `{entries, settings}` plus any top-level keys
//! this version does not know about, carried in `rest` and written
//! back unchanged (the same rule entries and settings follow, so a
//! newer version's payload survives a save here).

use serde_json::{Map, Value};
use zeroize::Zeroize;

use super::entry::VaultEntry;
use super::json::{take_rest, wipe_map};
use super::settings::VaultSettings;

#[derive(Debug, Clone, Default, PartialEq)]
pub struct VaultPayload {
    pub entries: Vec<VaultEntry>,
    pub settings: VaultSettings,
    /// Top-level fields this version does not know about, kept
    /// verbatim.
    pub rest: Map<String, Value>,
}

impl VaultPayload {
    /// Entries that are not objects are dropped (1.1.0 dropped them
    /// on backup restore and could not render them anyway).
    pub fn from_json(v: &Value) -> Self {
        let entries = v
            .get("entries")
            .and_then(Value::as_array)
            .map(|a| a.iter().filter_map(VaultEntry::from_json).collect())
            .unwrap_or_default();
        let mut rest = v
            .as_object()
            .map(|obj| take_rest(obj, &["entries", "settings"]))
            .unwrap_or_default();
        // The backup export's authenticated date copy is
        // stripped on backup import; if an older version
        // restored such a backup and stored it in `rest`, do
        // not carry it forever or let it poison later exports.
        rest.remove("aevBackupExportedAt");
        Self {
            entries,
            settings: VaultSettings::from_json(v.get("settings")),
            rest,
        }
    }

    pub fn to_json(&self) -> Value {
        let mut m = self.rest.clone();
        m.insert(
            "entries".into(),
            Value::Array(self.entries.iter().map(VaultEntry::to_json).collect()),
        );
        m.insert("settings".into(), self.settings.to_json());
        Value::Object(m)
    }
}

impl Drop for VaultPayload {
    fn drop(&mut self) {
        // Unknown top-level keys can carry secrets too; entries
        // wipe their own strings in their Drop.
        wipe_map(&mut self.rest);
        wipe_map(&mut self.settings.rest);
        self.settings.palette.zeroize();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    /// Ported from crypto.test.ts: non-object entry elements are
    /// dropped instead of becoming phantom entries.
    #[test]
    fn drops_non_object_entry_elements() {
        let p = VaultPayload::from_json(&json!({
            "entries": [
                {"id": "ok1", "category": "login", "title": "Real Entry", "favorite": false,
                 "tags": ["t"], "notes": "", "customFields": [], "createdAt": 1, "updatedAt": 1},
                null, "a string is not an entry", 42, ["an", "array"]
            ],
            "settings": {"theme": "dark"}
        }));
        assert_eq!(p.entries.len(), 1);
        assert_eq!(p.entries[0].title, "Real Entry");
        assert_eq!(p.settings.theme, crate::model::settings::ThemeMode::Dark);
    }

    #[test]
    fn settings_keep_unknown_keys_and_defaults() {
        let p = VaultPayload::from_json(&json!({"entries": [], "settings": {"future": 1}}));
        assert_eq!(p.settings.auto_lock_minutes, 5);
        assert_eq!(p.settings.clipboard_clear_seconds, 20);
        assert_eq!(p.to_json()["settings"]["future"], 1);
    }

    #[test]
    fn unknown_top_level_keys_survive_a_round_trip() {
        let raw = json!({
            "entries": [],
            "settings": {"theme": "dark"},
            "futureFeature": {"enabled": true, "label": "kept"},
            "futureList": [1, "two", null]
        });
        let p = VaultPayload::from_json(&raw);
        let back = p.to_json();
        assert_eq!(back["futureFeature"], raw["futureFeature"]);
        assert_eq!(back["futureList"], raw["futureList"]);
        // Known keys still come from the typed fields, not `rest`.
        assert_eq!(back["settings"]["theme"], "dark");
        assert_eq!(back["entries"], json!([]));
        // A second round trip is stable.
        assert_eq!(VaultPayload::from_json(&back).to_json(), back);
    }

    #[test]
    fn non_object_payload_reads_as_empty() {
        let p = VaultPayload::from_json(&json!("not a payload"));
        assert!(p.entries.is_empty());
        assert!(p.rest.is_empty());
    }
}
