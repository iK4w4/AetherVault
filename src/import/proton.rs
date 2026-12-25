//! Proton Pass JSON export (items at the top level or nested under
//! `vaults.<id>.items`).

use serde_json::Value;

use super::time::parse_imported_time;
use super::{
    check_size, extra_url_fields, field, normalize_expiry, normalize_totp, ImportError,
    ImportResult, Imported,
};
use crate::logic::ids::{new_id, now_ms};
use crate::logic::validate::has_no_visible_characters;
use crate::model::{Category, CustomField, VaultEntry};

fn s(v: Option<&Value>) -> String {
    match v {
        Some(Value::String(text)) => text.clone(),
        // Numeric PIN/CVV/expiry values are real data.
        Some(Value::Number(_)) | Some(Value::Bool(_)) => crate::model::json::js_str(v),
        _ => String::new(),
    }
}

fn first_nonempty(vals: &[String]) -> String {
    vals.iter()
        .find(|v| !has_no_visible_characters(v))
        .cloned()
        .unwrap_or_default()
}

/// A value with no visible characters lands as empty, so an invisible-only
/// cardholder/identity value never becomes stored text nobody can see.
fn vis(v: String) -> String {
    if has_no_visible_characters(&v) {
        String::new()
    } else {
        v
    }
}

pub fn import(raw: &str) -> Imported {
    check_size(raw)?;
    let trimmed = raw.trim().trim_start_matches('\u{feff}').trim();
    if trimmed.is_empty() {
        return Err(
            "That Proton Pass export is empty. Export it again and pick the new file.".into(),
        );
    }
    let data: Value = serde_json::from_str(trimmed).map_err(|_| {
        ImportError::from(
            "That doesn't look like a complete Proton Pass export. Make sure you picked or pasted the whole file.",
        )
    })?;
    if data.get("encrypted") == Some(&Value::Bool(true)) {
        return Err("That Proton Pass export is locked with PGP, which AetherVault can't open. In Proton Pass, export again without encryption (plain JSON) and import that file.".into());
    }
    let mut items: Vec<(Value, Option<String>)> = data
        .get("items")
        .and_then(Value::as_array)
        .map(|list| list.iter().cloned().map(|item| (item, None)).collect())
        .unwrap_or_default();
    if let Some(vaults) = data.get("vaults").and_then(Value::as_object) {
        for v in vaults.values() {
            let vault_name = {
                let name = s(v.get("name"));
                if has_no_visible_characters(&name) {
                    None
                } else {
                    Some(name)
                }
            };
            if let Some(list) = v.get("items").and_then(Value::as_array) {
                items.extend(list.iter().cloned().map(|item| (item, vault_name.clone())));
            }
        }
    }
    if items.is_empty() {
        return Err("No items were found in that Proton Pass export.".into());
    }
    let now = now_ms();
    let mut entries = Vec::new();
    let mut skipped = Vec::new();
    let mut warnings = Vec::new();
    let empty = Value::Object(Default::default());
    for (item, vault_name) in &items {
        if !item.is_object() {
            skipped.push("Skipped one item that couldn't be read.".to_string());
            continue;
        }
        let d = item.get("data").filter(|v| v.is_object()).unwrap_or(&empty);
        let c = d.get("content").filter(|v| v.is_object()).unwrap_or(&empty);
        let meta = d.get("metadata");
        let title = {
            let t = s(meta.and_then(|m| m.get("name")));
            if has_no_visible_characters(&t) {
                "Imported Item".to_string()
            } else {
                t
            }
        };
        let note = s(meta.and_then(|m| m.get("note")));
        let note = if has_no_visible_characters(&note) {
            String::new()
        } else {
            note
        };
        if item.get("state").and_then(Value::as_f64) == Some(2.0) {
            skipped.push(format!("\"{title}\" — was in Proton's trash."));
            continue;
        }
        let favorite = item.get("favorite") == Some(&Value::Bool(true));
        let created = parse_imported_time(item.get("createTime")).unwrap_or(now);
        let updated = parse_imported_time(item.get("modifyTime")).unwrap_or(created);
        let mut extra: Vec<CustomField> = Vec::new();
        let mut proton_totp = String::new();
        let mut hidden_totp: Vec<CustomField> = Vec::new();
        if let Some(list) = d.get("extraFields").and_then(Value::as_array) {
            for ef in list.iter().filter(|e| e.is_object()) {
                let data_rec = ef.get("data").filter(|v| v.is_object());
                let value = first_nonempty(&[
                    s(ef.get("value")),
                    s(ef.get("content")),
                    s(data_rec.and_then(|d| d.get("content"))),
                    s(ef.get("text")),
                ]);
                if value.is_empty() {
                    continue;
                }
                let ty = ef.get("type").and_then(Value::as_str);
                if ty == Some("totp") {
                    if proton_totp.is_empty() {
                        proton_totp = value.clone();
                    }
                    let label = first_nonempty(&[
                        s(ef.get("name")),
                        s(ef.get("title")),
                        "2FA secret".into(),
                    ]);
                    hidden_totp.push(field(label, value, true));
                    continue;
                }
                let label =
                    first_nonempty(&[s(ef.get("name")), s(ef.get("title")), "Field".into()]);
                extra.push(field(label, value, ty == Some("hidden")));
            }
        }
        let mut e = VaultEntry::new(Category::Login, created);
        e.id = new_id();
        e.title = title.clone();
        e.favorite = favorite;
        e.notes = note.clone();
        e.created_at = created;
        e.updated_at = updated;
        if let Some(name) = vault_name {
            e.tags = vec![name.clone()];
        }
        // Unknown scalar content fields are preserved; passkeys
        // cannot come over and are reported, never dropped.
        if let Some(content) = c.as_object() {
            let known = [
                "itemUsername",
                "username",
                "itemEmail",
                "email",
                "password",
                "urls",
                "totpUri",
                "note",
                "cardholderName",
                "number",
                "expirationDate",
                "verificationNumber",
                "pin",
                "fullName",
                "phoneNumber",
                "streetAddress",
                "city",
                "stateOrProvince",
                "zipOrPostalCode",
                "countryOrRegion",
                "passportNumber",
                "socialSecurityNumber",
                "licenseNumber",
                "birthdate",
                "company",
            ];
            for (key, value) in content {
                if key == "passkeys" {
                    if value.as_array().is_some_and(|list| !list.is_empty()) {
                        // The item itself imports: a warning, not a skipped/failed item.
                        warnings.push(format!("\"{title}\" — its passkey could not be imported."));
                    }
                    continue;
                }
                if known.contains(&key.as_str()) {
                    continue;
                }
                let text = s(Some(value));
                if !has_no_visible_characters(&text) {
                    let lower = key.to_lowercase();
                    let hidden = [
                        "password", "secret", "token", "key", "pin", "ssn", "passport", "license",
                        "seed", "recovery",
                    ]
                    .iter()
                    .any(|n| lower.contains(n));
                    extra.push(field(key.clone(), text, hidden));
                }
            }
        }
        match d.get("type").and_then(Value::as_str) {
            Some("login") => {
                let urls: Vec<String> = c
                    .get("urls")
                    .and_then(Value::as_array)
                    .map(|a| {
                        a.iter()
                            .map(|u| s(Some(u)))
                            .filter(|u| !has_no_visible_characters(u))
                            .collect()
                    })
                    .unwrap_or_default();
                let mut fields = extra_url_fields(urls.get(1..).unwrap_or(&[]));
                fields.extend(extra);
                // Username and email are separate Proton fields:
                // when both exist and differ, the email is kept
                // as a field instead of being shadowed.
                let username = first_nonempty(&[s(c.get("itemUsername")), s(c.get("username"))]);
                let email = first_nonempty(&[s(c.get("itemEmail")), s(c.get("email"))]);
                e.username = if username.is_empty() {
                    email.clone()
                } else {
                    if !email.is_empty() && email != username {
                        fields.push(field("Email", email, false));
                    }
                    username
                };
                let pw = s(c.get("password"));
                e.password = if has_no_visible_characters(&pw) {
                    None
                } else {
                    Some(pw)
                };
                e.url = urls.first().cloned().unwrap_or_default();
                let chosen_totp =
                    normalize_totp(&first_nonempty(&[s(c.get("totpUri")), proton_totp.clone()]));
                // Extra TOTP fields beyond the chosen secret are
                // kept hidden, not dropped.
                for f in hidden_totp {
                    if f.value != chosen_totp {
                        fields.push(f);
                    }
                }
                e.custom_fields = fields;
                e.totp_secret = Some(chosen_totp);
                e.password_updated_at = Some(updated);
            }
            Some("note") => {
                e.category = Category::Note;
                let content_note = s(c.get("note"));
                let content_note = if has_no_visible_characters(&content_note) {
                    String::new()
                } else {
                    content_note
                };
                e.notes = if !content_note.is_empty() && !note.is_empty() && content_note != note {
                    format!("{content_note}\n\n{note}")
                } else {
                    first_nonempty(&[content_note, note])
                };
                extra.extend(hidden_totp);
                e.custom_fields = extra;
            }
            Some("creditCard") => {
                e.category = Category::Card;
                extra.extend(hidden_totp);
                e.custom_fields = extra;
                e.cardholder_name = vis(s(c.get("cardholderName")));
                e.card_number = vis(s(c.get("number")));
                e.card_expiry = Some(normalize_expiry(&s(c.get("expirationDate"))));
                e.card_cvv = Some(vis(s(c.get("verificationNumber"))));
                e.card_pin = Some(vis(s(c.get("pin"))));
            }
            Some("identity") => {
                e.category = Category::Identity;
                let mut fields = extra;
                fields.extend(hidden_totp);
                for (label, key) in [("Birthdate", "birthdate"), ("Company", "company")] {
                    let v = vis(s(c.get(key)));
                    if !v.is_empty() {
                        fields.push(field(label, v, false));
                    }
                }
                let passport = vis(s(c.get("passportNumber")));
                let ssn = vis(s(c.get("socialSecurityNumber")));
                let license = vis(s(c.get("licenseNumber")));
                if !passport.is_empty() && !ssn.is_empty() {
                    fields.push(field("SSN", ssn.clone(), true));
                }
                let chosen = first_nonempty(&[passport, ssn, license.clone()]);
                if !license.is_empty() && license != chosen {
                    fields.push(field("License Number", license, true));
                }
                e.custom_fields = fields;
                e.full_name = vis(s(c.get("fullName")));
                e.email = vis(s(c.get("email")));
                e.phone = vis(s(c.get("phoneNumber")));
                e.address = [
                    "streetAddress",
                    "city",
                    "stateOrProvince",
                    "zipOrPostalCode",
                    "countryOrRegion",
                ]
                .iter()
                .map(|k| vis(s(c.get(*k))))
                .filter(|v| !v.is_empty())
                .collect::<Vec<_>>()
                .join(", ");
                e.id_number = chosen;
            }
            _ => {
                let ty = match d.get("type") {
                    None => "undefined".to_string(),
                    Some(v) => crate::model::json::js_str(Some(v)),
                };
                skipped.push(format!("\"{title}\" — unsupported Proton item type {ty}."));
                continue;
            }
        }
        entries.push(e);
    }
    Ok(ImportResult {
        entries,
        skipped,
        warnings,
    })
}

#[cfg(test)]
mod tests {
    //! Ported from importers.test.ts (Proton cases).
    use super::*;
    use serde_json::json;

    #[test]
    fn reads_vault_nested_items_and_maps_login() {
        let data = json!({"vaults": {"v1": {"items": [
            {"data": {"type": "login", "metadata": {"name": "P Login", "note": ""},
              "content": {"itemUsername": "pu", "itemEmail": "", "password": "pp",
                          "urls": ["https://p.example.com", "https://p2.example.com"], "totpUri": ""}}},
            {"data": {"type": "alias", "metadata": {"name": "Alias item"}, "content": {}}}
        ]}}});
        let r = import(&data.to_string()).unwrap();
        assert_eq!(r.entries.len(), 1);
        assert_eq!(r.entries[0].username, "pu");
        assert!(r.entries[0]
            .custom_fields
            .iter()
            .any(|f| f.value == "https://p2.example.com"));
        assert_eq!(r.skipped.len(), 1);
    }

    #[test]
    fn unknown_fields_kept_and_passkey_reported() {
        let data = json!({"items": [{"data": {"type": "identity",
            "metadata": {"name": "Person", "note": ""},
            "content": {"fullName": "Ada", "gender": "F", "organization": "Example",
                        "passkeys": [{"id": "abc"}]}}}]});
        let r = import(&data.to_string()).unwrap();
        assert!(r.entries[0]
            .custom_fields
            .iter()
            .any(|f| f.label == "gender" && f.value == "F"));
        assert!(r.entries[0]
            .custom_fields
            .iter()
            .any(|f| f.label == "organization" && f.value == "Example"));
        assert!(r.skipped.is_empty());
        assert!(r.warnings.iter().any(|s| s.contains("passkey")));
    }

    #[test]
    fn does_not_resurrect_trashed_items() {
        let data = json!({"vaults": {"v1": {"items": [{"state": 2, "data": {"type": "login",
            "metadata": {"name": "Deleted Login", "note": ""},
            "content": {"itemUsername": "gone", "password": "x", "urls": []}}}]}}});
        let r = import(&data.to_string()).unwrap();
        assert!(r.entries.is_empty());
        assert!(r.skipped.iter().any(|s| s.contains("Deleted Login")));
    }

    #[test]
    fn keeps_the_license_number_when_passport_and_ssn_are_present() {
        let data = json!({"items": [{"data": {"type": "identity", "metadata": {"name": "Full ID", "note": ""},
            "content": {"fullName": "A Person", "passportNumber": "P1234567",
                        "socialSecurityNumber": "123-45-6789", "licenseNumber": "LIC-42"}}}]});
        let r = import(&data.to_string()).unwrap();
        assert_eq!(r.entries[0].id_number, "P1234567");
        let labels: Vec<String> = r.entries[0]
            .custom_fields
            .iter()
            .map(|f| format!("{}={}", f.label, f.value))
            .collect();
        assert!(labels.contains(&"SSN=123-45-6789".to_string()));
        assert!(labels.contains(&"License Number=LIC-42".to_string()));
    }

    #[test]
    fn login_keeps_distinct_email_and_extra_totp_fields() {
        let data = json!({"items": [{"data": {"type": "login",
        "metadata": {"name": "P", "note": ""},
        "content": {"itemUsername": "alice", "itemEmail": "alice@example.com",
                    "password": "pp", "urls": [],
                    "totpUri": "otpauth://totp/P?secret=JBSWY3DPEHPK3PXP"},
        "extraFields": [
            {"type": "totp", "name": "Backup 2FA", "data": {"content": "GEZDGNBVGY3TQOJQ"}},
            {"type": "totp", "name": "Third 2FA", "data": {"content": "JBSWY3DPEHPK3PXQ"}}
        ]}}]});
        let r = import(&data.to_string()).unwrap();
        let e = &r.entries[0];
        assert_eq!(e.username, "alice");
        assert!(e
            .custom_fields
            .iter()
            .any(|f| f.label == "Email" && f.value == "alice@example.com"));
        for secret in ["GEZDGNBVGY3TQOJQ", "JBSWY3DPEHPK3PXQ"] {
            assert!(
                e.custom_fields
                    .iter()
                    .any(|f| f.value == secret && f.hidden),
                "{secret}"
            );
        }
    }

    #[test]
    fn a_totp_extra_field_fills_the_totp_secret() {
        let data = json!({"items": [{"data": {"type": "login", "metadata": {"name": "TOTP Login", "note": ""},
        "content": {"itemUsername": "pu", "password": "pp", "urls": []},
        "extraFields": [
            {"type": "totp", "name": "2FA", "data": {"content": "JBSWY3DPEHPK3PXP"}},
            {"type": "text", "name": "Note field", "data": {"content": "hello"}}
        ]}}]});
        let r = import(&data.to_string()).unwrap();
        let e = &r.entries[0];
        assert_eq!(e.totp(), "JBSWY3DPEHPK3PXP");
        assert!(!e
            .custom_fields
            .iter()
            .any(|f| f.value == "JBSWY3DPEHPK3PXP" && !f.hidden));
        assert!(e.custom_fields.iter().any(|f| f.value == "hello"));
    }

    #[test]
    fn invisible_only_login_fields_land_empty() {
        let data = json!({"vaults": {"v1": {"name": "\u{200b}", "items": [
            {"data": {"type": "login", "metadata": {"name": "\u{200b}", "note": "\u{200c}"},
              "content": {"itemUsername": "\u{200c}", "password": "\u{200b}\u{200b}",
                          "urls": ["\u{200b}"]}}}
        ]}}});
        let r = import(&data.to_string()).unwrap();
        let e = &r.entries[0];
        assert_eq!(e.title, "Imported Item");
        assert!(e.username.is_empty());
        assert!(e.password.is_none());
        assert!(e.url.is_empty());
        assert!(e.notes.is_empty());
        assert!(e.tags.is_empty());
    }

    #[test]
    fn invisible_only_card_and_identity_fields_land_empty() {
        let data = json!({"items": [
            {"data": {"type": "creditCard", "metadata": {"name": "Card", "note": ""},
              "content": {"cardholderName": "\u{200c}", "number": "\u{200b}",
                          "verificationNumber": "\u{200c}", "pin": "\u{200b}"}}},
            {"data": {"type": "identity", "metadata": {"name": "Person", "note": ""},
              "content": {"fullName": "\u{200c}", "email": "\u{200b}",
                          "phoneNumber": "\u{200c}", "passportNumber": "\u{200b}",
                          "socialSecurityNumber": "\u{200c}", "licenseNumber": "\u{200b}",
                          "birthdate": "\u{200c}", "company": "\u{200b}",
                          "streetAddress": "\u{200c}", "city": "\u{200b}"}}}
        ]});
        let r = import(&data.to_string()).unwrap();
        let card = &r.entries[0];
        assert!(card.cardholder_name.is_empty());
        assert!(card.card_number.is_empty());
        assert!(card.card_cvv.as_deref().unwrap_or_default().is_empty());
        assert!(card.card_pin.as_deref().unwrap_or_default().is_empty());
        let id = &r.entries[1];
        assert!(id.full_name.is_empty());
        assert!(id.email.is_empty());
        assert!(id.phone.is_empty());
        assert!(id.address.is_empty());
        assert!(id.id_number.is_empty());
        assert!(!id.custom_fields.iter().any(|f| f.label == "Birthdate"
            || f.label == "Company"
            || f.label == "SSN"
            || f.label == "License Number"));
    }
}
