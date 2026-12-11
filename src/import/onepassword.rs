//! 1Password exports: the JSON (`export.data` from a .1pux, or a
//! JSON list) and the CSV.

use serde_json::Value;

use super::csv::{parse_rows, Columns};
use super::time::parse_imported_time;
use super::{
    check_size, field, normalize_expiry, normalize_totp, ImportError, ImportResult, Imported,
};
use crate::logic::ids::{new_id, now_ms};
use crate::model::json::{js_str, js_truthy};
use crate::model::{Category, VaultEntry};

fn text_or(v: Option<&Value>, fallback: &str) -> String {
    if js_truthy(v) {
        js_str(v)
    } else {
        fallback.to_string()
    }
}

fn entry(
    category: Category,
    title: &str,
    favorite: bool,
    tags: Vec<String>,
    notes: String,
    created: i64,
    updated: i64,
) -> VaultEntry {
    let mut e = VaultEntry::new(category, created);
    e.id = new_id();
    e.title = title.to_string();
    e.favorite = favorite;
    e.tags = tags;
    e.notes = notes;
    e.created_at = created;
    e.updated_at = updated;
    e
}

pub fn import(raw: &str) -> Imported {
    check_size(raw)?;
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err("That 1Password export is empty. Export it again and pick the new file.".into());
    }
    if trimmed.starts_with("PK\u{3}\u{4}") {
        return Err("That .1pux file is a packed archive AetherVault can't open directly. In 1Password, export as CSV or JSON instead, then import that file.".into());
    }
    if trimmed.starts_with('{') || trimmed.starts_with('[') {
        let data: Value = serde_json::from_str(trimmed).map_err(|_| {
            ImportError::from(
                "That doesn't look like a complete 1Password export. Make sure you picked or pasted the whole file.",
            )
        })?;
        return Ok(import_json(&data));
    }
    import_csv(raw)
}

fn import_json(data: &Value) -> ImportResult {
    let now = now_ms();
    let mut raw_items: Vec<Value> = Vec::new();
    if let Some(list) = data.as_array() {
        raw_items.extend(list.iter().cloned());
    } else if let Some(accounts) = data.get("accounts").and_then(Value::as_array) {
        for acc in accounts {
            for v in acc
                .get("vaults")
                .and_then(Value::as_array)
                .into_iter()
                .flatten()
            {
                for item in v
                    .get("items")
                    .and_then(Value::as_array)
                    .into_iter()
                    .flatten()
                {
                    raw_items.push(item.clone());
                }
            }
        }
    } else if let Some(list) = data.get("items").and_then(Value::as_array) {
        raw_items.extend(list.iter().cloned());
    }
    let mut entries = Vec::new();
    let mut skipped = Vec::new();
    let empty = Value::Object(Default::default());
    for item in &raw_items {
        if !item.is_object() {
            skipped.push("Skipped one item that couldn't be read.".to_string());
            continue;
        }
        let overview = item
            .get("overview")
            .filter(|v| js_truthy(Some(v)))
            .unwrap_or(&empty);
        let details = item
            .get("details")
            .filter(|v| js_truthy(Some(v)))
            .unwrap_or(&empty);
        let title = text_or(
            overview.get("title"),
            &text_or(item.get("title"), "Imported Item"),
        );
        let url = text_or(overview.get("url"), &text_or(item.get("url"), ""));
        let tags: Vec<String> = overview
            .get("tags")
            .and_then(Value::as_array)
            .map(|a| a.iter().map(|t| js_str(Some(t))).collect())
            .unwrap_or_default();
        let cat_hint = text_or(
            item.get("categoryUuid"),
            &text_or(item.get("templateUuid"), &text_or(item.get("category"), "")),
        )
        .to_uppercase();
        let (mut username, mut password, mut totp) = (String::new(), String::new(), String::new());
        for f in details
            .get("loginFields")
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
            .filter(|f| f.is_object())
        {
            match f.get("designation").and_then(Value::as_str) {
                Some("username") => username = text_or(f.get("value"), ""),
                Some("password") => password = text_or(f.get("value"), ""),
                _ => {}
            }
        }
        let created = parse_imported_time(item.get("createdAt")).unwrap_or(now);
        let updated = parse_imported_time(item.get("updatedAt")).unwrap_or(created);
        let (mut card_number, mut cardholder, mut expiry, mut cvv, mut card_pin) = (
            String::new(),
            String::new(),
            String::new(),
            String::new(),
            String::new(),
        );
        let mut totp_label = "One-time password".to_string();
        // (label, value, hidden, consumed by a card slot)
        let mut all_fields: Vec<(String, String, bool, bool)> = Vec::new();
        for s in details
            .get("sections")
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
            .filter(|s| s.is_object())
        {
            for f in s
                .get("fields")
                .and_then(Value::as_array)
                .into_iter()
                .flatten()
                .filter(|f| f.is_object())
            {
                let value = f.get("value");
                let vget = |k: &str| value.and_then(|v| v.get(k));
                let id = text_or(f.get("id"), "");
                let ftitle = text_or(f.get("title"), &id);
                if js_truthy(vget("totp")) {
                    totp = normalize_totp(&js_str(vget("totp")));
                    if !ftitle.is_empty() {
                        totp_label = ftitle.clone();
                    }
                }
                let lower = ftitle.to_lowercase();
                let date_ms = vget("date")
                    .filter(|d| d.is_number())
                    .and_then(|d| parse_imported_time(Some(d)));
                let val = ["string", "concealed", "email", "url", "phone", "menu"]
                    .iter()
                    .map(|k| text_or(vget(k), ""))
                    .find(|v| !v.is_empty())
                    .or_else(|| {
                        date_ms.map(|ms| {
                            crate::vault::backup::iso8601_utc(ms.div_euclid(1000))[..10].to_string()
                        })
                    })
                    .unwrap_or_default();
                // A concealed value imports as a hidden custom
                // field, never as plain text (notes are searched).
                let hidden = js_truthy(vget("concealed"));
                let slot = if lower.contains("card number") || id == "ccnum" {
                    Some(&mut card_number)
                } else if lower.contains("cardholder") || id == "cardholder" {
                    Some(&mut cardholder)
                } else if lower.contains("expiry") || id == "expiry" {
                    Some(&mut expiry)
                } else if lower.contains("verification") || lower.contains("cvv") || id == "cvv" {
                    Some(&mut cvv)
                } else if lower == "pin" || lower.contains("card pin") || id == "pin" {
                    Some(&mut card_pin)
                } else {
                    None
                };
                let consumed = slot.is_some();
                if let Some(slot) = slot {
                    *slot = val.clone();
                }
                if !val.is_empty() {
                    all_fields.push((
                        if ftitle.is_empty() {
                            "Field".to_string()
                        } else {
                            ftitle.clone()
                        },
                        val,
                        hidden,
                        consumed,
                    ));
                }
            }
        }
        let by_title = |needles: &[&str]| -> String {
            all_fields
                .iter()
                .find(|(l, _, _, _)| needles.iter().any(|n| l.to_lowercase().contains(n)))
                .map(|(_, v, _, _)| v.clone())
                .unwrap_or_default()
        };
        let favorite = js_truthy(overview.get("favorite"))
            || item.get("favIndex").and_then(Value::as_f64) == Some(1.0);
        let notes = text_or(details.get("notesPlain"), "");
        let as_fields = |skip_card_slots: bool| {
            all_fields
                .iter()
                .filter(|(_, _, _, consumed)| !(skip_card_slots && *consumed))
                .map(|(l, v, hidden, _)| field(l.clone(), v.clone(), *hidden))
                .collect::<Vec<_>>()
        };
        // Login-shaped data on a note/card/identity item has no
        // entry field of its own; keep it as custom fields
        // (password and TOTP hidden) instead of dropping it.
        let login_extras = |fields: &mut Vec<crate::model::CustomField>| {
            for (label, value, hidden) in [
                ("Username".to_string(), username.clone(), false),
                ("Password".to_string(), password.clone(), true),
                ("URL".to_string(), url.clone(), false),
                (totp_label.clone(), totp.clone(), true),
            ] {
                if !value.is_empty()
                    && !fields
                        .iter()
                        .any(|f| f.label == label && f.value == value)
                {
                    fields.push(field(label, value, hidden));
                }
            }
        };
        if cat_hint == "003" || cat_hint.contains("NOTE") {
            let mut e = entry(
                Category::Note,
                &title,
                favorite,
                tags,
                notes,
                created,
                updated,
            );
            e.custom_fields = as_fields(false);
            login_extras(&mut e.custom_fields);
            entries.push(e);
        } else if cat_hint == "004" || cat_hint.contains("IDENTITY") {
            let mut e = entry(
                Category::Identity,
                &title,
                favorite,
                tags,
                notes,
                created,
                updated,
            );
            e.custom_fields = as_fields(false);
            login_extras(&mut e.custom_fields);
            let first = by_title(&["first name", "given name"]);
            let last = by_title(&["last name", "family name", "surname"]);
            let joined = [first, last]
                .into_iter()
                .filter(|s| !s.is_empty())
                .collect::<Vec<_>>()
                .join(" ");
            e.full_name = if joined.is_empty() {
                by_title(&["full name", "name"])
            } else {
                joined
            };
            e.email = by_title(&["email", "e-mail"]);
            e.phone = by_title(&["phone", "mobile", "cell"]);
            e.address = by_title(&["address", "street"]);
            e.id_number = by_title(&["passport", "social security", "national id", "driver"]);
            entries.push(e);
        } else if cat_hint == "002" || cat_hint.contains("CREDIT_CARD") || !card_number.is_empty() {
            let mut e = entry(
                Category::Card,
                &title,
                favorite,
                tags,
                notes,
                created,
                updated,
            );
            e.cardholder_name = cardholder;
            e.card_number = card_number;
            e.card_expiry = Some(normalize_expiry(&expiry));
            e.card_cvv = Some(cvv);
            e.card_pin = Some(card_pin);
            // Section fields that are not card slots (bank, extra
            // secrets, …) survive as custom fields.
            e.custom_fields = as_fields(true);
            login_extras(&mut e.custom_fields);
            entries.push(e);
        } else {
            let mut e = entry(
                Category::Login,
                &title,
                favorite,
                tags,
                notes,
                created,
                updated,
            );
            e.custom_fields = as_fields(false);
            e.username = username;
            e.password = Some(password);
            e.url = url;
            e.totp_secret = Some(totp);
            e.password_updated_at = Some(updated);
            entries.push(e);
        }
    }
    ImportResult { entries, skipped }
}

fn import_csv(raw: &str) -> Imported {
    let rows = parse_rows(raw, false);
    if rows.len() < 2 {
        return Err("AetherVault doesn't recognize that file as a 1Password export. Check the format you picked above matches the file.".into());
    }
    let cols = Columns::new(&rows[0]);
    if !cols.has("title") && !cols.has("username") && !cols.has("password") {
        return Err("That CSV file doesn't look like a 1Password export. Check the format you picked above matches the file.".into());
    }
    let now = now_ms();
    let (mut entries, mut skipped) = (Vec::new(), Vec::new());
    for r in &rows[1..] {
        let g = |k: &str| cols.get(r, k).to_string();
        let first = |ks: &[&str]| {
            ks.iter()
                .map(|k| g(k))
                .find(|v| !v.is_empty())
                .unwrap_or_default()
        };
        let title = {
            let t = g("title");
            if t.is_empty() {
                "Imported Login".to_string()
            } else {
                t
            }
        };
        let url = first(&["url", "website"]);
        let username = g("username");
        let password = g("password");
        let totp = normalize_totp(&first(&["otpauth", "one-time password"]));
        let tags_raw = g("tags");
        let tags: Vec<String> = tags_raw
            .split([';', ','])
            .map(str::trim)
            .filter(|t| !t.is_empty())
            .map(str::to_string)
            .collect();
        let notes = g("notes");
        let type_col = g("type").to_lowercase();
        let fav = g("favorite").to_lowercase() == "true";
        if (type_col.contains("credit")
            || type_col.contains("card")
            || type_col.contains("identity"))
            && username.is_empty()
            && password.is_empty()
        {
            skipped.push(format!(
                "\"{title}\" — {}; 1Password CSV doesn't include its details. Import the 1Password JSON export to keep them.",
                if type_col.contains("identity") { "an identity row" } else { "a card row" }
            ));
        } else if type_col.contains("note") && username.is_empty() && password.is_empty() {
            entries.push(entry(Category::Note, &title, fav, tags, notes, now, now));
        } else {
            let mut e = entry(Category::Login, &title, fav, tags, notes, now, now);
            e.username = username;
            e.password = Some(password);
            e.url = url;
            e.totp_secret = Some(totp);
            e.password_updated_at = Some(now);
            entries.push(e);
        }
    }
    Ok(ImportResult { entries, skipped })
}

#[cfg(test)]
mod tests {
    //! Ported from importers.test.ts (1Password cases).
    use super::*;
    use serde_json::json;

    #[test]
    fn null_sections_fields_and_field_lists_are_skipped() {
        let data = json!({"accounts": [{"vaults": [{"items": [{"categoryUuid": "001",
            "overview": {"title": "Nullish Login"},
            "details": {"loginFields": [null, {"designation": "username", "value": "onep-user"},
                                        {"designation": "password", "value": "onep-pass"}],
                        "sections": [null, {"fields": null},
                                     {"fields": [null, {"title": "Nickname", "value": {"string": "nick"}}]}]}}]}]}]});
        let r = import(&data.to_string()).unwrap();
        assert_eq!(r.entries.len(), 1);
        assert_eq!(r.entries[0].username, "onep-user");
        assert!(r.entries[0].custom_fields.iter().any(|f| f.value == "nick"));
    }

    #[test]
    fn date_typed_section_fields_import_as_iso_dates() {
        let data = json!({"items": [{"categoryUuid": "004", "overview": {"title": "Person"},
            "details": {"sections": [{"fields": [
                {"title": "Birth date", "value": {"date": 631152000}},
                {"title": "First name", "value": {"string": "Ada"}}]}]}}]});
        let r = import(&data.to_string()).unwrap();
        assert_eq!(r.entries[0].category, Category::Identity);
        assert!(r.entries[0]
            .custom_fields
            .iter()
            .any(|f| f.value == "1990-01-01"));
    }

    #[test]
    fn compact_card_expiry_is_normalized() {
        let data = json!({"items": [{"categoryUuid": "002", "overview": {"title": "Card"},
            "details": {"sections": [{"fields": [
                {"id": "ccnum", "title": "Card Number", "value": {"string": "4111111111111111"}},
                {"id": "expiry", "title": "Expiry", "value": {"string": "203012"}}]}]}}]});
        let r = import(&data.to_string()).unwrap();
        assert_eq!(r.entries[0].card_expiry.as_deref(), Some("12/30"));
    }

    #[test]
    fn card_section_fields_and_pin_survive_concealed_hidden() {
        let data = json!({"items": [{"categoryUuid": "002", "overview": {"title": "Card"},
            "details": {"notesPlain": "main card", "sections": [{"fields": [
                {"id": "ccnum", "title": "number", "value": {"string": "4111111111111111"}},
                {"id": "cvv", "title": "verification number", "value": {"concealed": "321"}},
                {"title": "PIN", "value": {"concealed": "9876"}},
                {"title": "Bank", "value": {"string": "Example Bank"}},
                {"title": "Online banking password", "value": {"concealed": "bank-secret"}}
            ]}]}}]});
        let r = import(&data.to_string()).unwrap();
        let e = &r.entries[0];
        assert_eq!(e.category, Category::Card);
        assert_eq!(e.card_pin.as_deref(), Some("9876"));
        assert_eq!(e.card_cvv.as_deref(), Some("321"));
        assert!(e
            .custom_fields
            .iter()
            .any(|f| f.label == "Bank" && f.value == "Example Bank" && !f.hidden));
        assert!(e.custom_fields.iter().any(|f| {
            f.label == "Online banking password" && f.value == "bank-secret" && f.hidden
        }));
        // Card slots are not duplicated as custom fields.
        assert!(!e
            .custom_fields
            .iter()
            .any(|f| f.value == "4111111111111111" || f.value == "9876"));
    }

    #[test]
    fn note_section_fields_survive_concealed_hidden() {
        let data = json!({"items": [{"categoryUuid": "003", "overview": {"title": "Safe"},
            "details": {"notesPlain": "in the study", "sections": [{"fields": [
                {"title": "Combination", "value": {"concealed": "12-34-56"}},
                {"title": "Location", "value": {"string": "Study"}}
            ]}]}}]});
        let r = import(&data.to_string()).unwrap();
        let e = &r.entries[0];
        assert_eq!(e.category, Category::Note);
        assert_eq!(e.notes, "in the study");
        assert!(e
            .custom_fields
            .iter()
            .any(|f| f.label == "Combination" && f.value == "12-34-56" && f.hidden));
        assert!(e
            .custom_fields
            .iter()
            .any(|f| f.label == "Location" && !f.hidden));
        // Concealed values never land in searchable notes.
        assert!(!e.notes.contains("12-34-56"));
    }

    #[test]
    fn login_concealed_section_field_imports_hidden() {
        let data = json!({"items": [{"categoryUuid": "001", "overview": {"title": "Login"},
            "details": {"loginFields": [{"designation": "username", "value": "u"}],
                        "sections": [{"fields": [
                            {"title": "API key", "value": {"concealed": "k-123"}}
                        ]}]}}]});
        let r = import(&data.to_string()).unwrap();
        assert!(r.entries[0]
            .custom_fields
            .iter()
            .any(|f| f.label == "API key" && f.value == "k-123" && f.hidden));
    }

    #[test]
    fn keeps_unix_second_item_timestamps() {
        let data = json!({"items": [{"categoryUuid": "001", "createdAt": 1609459200, "updatedAt": 1640995200,
            "overview": {"title": "Timed"}, "details": {"loginFields": [{"designation": "username", "value": "u"}]}}]});
        let r = import(&data.to_string()).unwrap();
        assert_eq!(r.entries[0].created_at, 1609459200000);
        assert_eq!(r.entries[0].updated_at, 1640995200000);
    }
}
