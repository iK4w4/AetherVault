//! Proton Pass JSON export (items at the top level or nested under
//! `vaults.<id>.items`).

use serde_json::Value;

use super::time::parse_imported_time;
use super::{
    check_size, extra_url_fields, field, is_sensitive_label, normalize_expiry, normalize_totp,
    ImportError, ImportResult, Imported,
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
    // Borrowed, not cloned: cloning the vault name (and item)
    // per item let a 1 MB name x 200k null items request
    // gigabytes from a size-compliant file.
    let mut items: Vec<(&Value, Option<&str>)> = data
        .get("items")
        .and_then(Value::as_array)
        .map(|list| list.iter().map(|item| (item, None)).collect())
        .unwrap_or_default();
    if let Some(vaults) = data.get("vaults").and_then(Value::as_object) {
        for v in vaults.values() {
            let vault_name = v
                .get("name")
                .and_then(Value::as_str)
                .filter(|name| !has_no_visible_characters(name));
            if let Some(list) = v.get("items").and_then(Value::as_array) {
                items.extend(list.iter().map(|item| (item, vault_name)));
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
        let item = *item;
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
        // Bounded copy for warnings: repeating a huge title
        // in thousands of warnings was quadratic allocation.
        let warn_title: String = title.chars().take(128).collect();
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
                    // A non-scalar value (object/array) cannot be
                    // carried as a field; say so instead of
                    // dropping it silently.
                    let non_scalar = [
                        ef.get("value"),
                        ef.get("content"),
                        data_rec.and_then(|d| d.get("content")),
                        ef.get("text"),
                    ]
                    .into_iter()
                    .flatten()
                    .any(|v| v.is_object() || v.is_array());
                    if non_scalar {
                        let label = first_nonempty(&[
                            s(ef.get("name")),
                            s(ef.get("title")),
                            "Field".into(),
                        ]);
                        warnings.push(format!(
                            "\"{title}\" was imported, but its \"{label}\" field couldn't come with it — it isn't plain text AetherVault can store."
                        ));
                    }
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
                // "hidden" is Proton's concealed type; "text" is
                // known plain, hidden only when the label names
                // a secret. An unknown/missing type is hidden by
                // default, like every other importer.
                let hidden = match ty {
                    Some("hidden") => true,
                    Some("text") => is_sensitive_label(&label),
                    _ => true,
                };
                extra.push(field(label, value, hidden));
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
            e.tags = vec![(*name).to_string()];
        }
        // Content fields the item's own branch does not consume
        // are preserved, never dropped for being "known": a
        // login carrying card fields, a note carrying a
        // password, an identity carrying a TOTP URI all keep
        // that data as hidden fields. Unknown scalar fields are
        // hidden by default. Non-scalar values (objects/arrays
        // other than the login URL list) cannot be carried as
        // fields and are reported. Passkeys cannot come over
        // and are reported, never dropped.
        if let Some(content) = c.as_object() {
            let consumed: &[&str] = match d.get("type").and_then(Value::as_str) {
                Some("login") => &[
                    "itemUsername",
                    "username",
                    "itemEmail",
                    "email",
                    "password",
                    "urls",
                    "totpUri",
                ],
                Some("note") => &["note"],
                Some("creditCard") => &[
                    "cardholderName",
                    "number",
                    "expirationDate",
                    "verificationNumber",
                    "pin",
                ],
                Some("identity") => &[
                    "fullName",
                    "email",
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
                ],
                _ => &[],
            };
            for (key, value) in content {
                if key == "passkeys" {
                    // Any non-empty shape is reported, not just
                    // a nonempty array: a malformed passkeys
                    // object was silently discarded.
                    if !value.as_array().is_some_and(|list| list.is_empty()) {
                        // The item itself imports: a warning, not a skipped/failed item.
                        warnings.push(format!("\"{title}\" — its passkey could not be imported."));
                    }
                    continue;
                }
                if consumed.contains(&key.as_str()) {
                    // A consumed key with a non-scalar shape the
                    // branch cannot read (a password object, a
                    // urls string) is a drop to report, except
                    // the URL list itself.
                    if key != "urls" && (value.is_object() || value.is_array()) {
                        warnings.push(format!(
                            "\"{title}\" was imported, but its \"{key}\" field couldn't come with it — it isn't plain text AetherVault can store."
                        ));
                    }
                    continue;
                }
                if value.is_object() || value.is_array() {
                    // The URL list on a non-login item is real
                    // data: keep its entries as hidden fields.
                    if key == "urls" {
                        if let Some(list) = value.as_array() {
                            for u in list {
                                let text = s(Some(u));
                                if !has_no_visible_characters(&text) {
                                    extra.push(field("URL", text, true));
                                }
                            }
                            continue;
                        }
                    }
                    warnings.push(format!(
                        "\"{title}\" was imported, but its \"{key}\" field couldn't come with it — it isn't plain text AetherVault can store."
                    ));
                    continue;
                }
                let text = s(Some(value));
                if !has_no_visible_characters(&text) {
                    extra.push(field(key.clone(), text, true));
                }
            }
        }
        match d.get("type").and_then(Value::as_str) {
            Some("login") => {
                // `urls` is normally a list, but a scalar is
                // one URL, not a drop: accept it. A shape that
                // cannot be read is reported, never silent.
                let urls: Vec<String> = match c.get("urls") {
                    Some(Value::Array(list)) => {
                        if list.iter().any(|u| u.is_object() || u.is_array()) {
                            warnings.push(format!(
                                "\"{title}\" was imported, but one of its URLs couldn't come with it — it isn't plain text AetherVault can store."
                            ));
                        }
                        list.iter()
                            .map(|u| s(Some(u)))
                            .filter(|u| !has_no_visible_characters(u))
                            .collect()
                    }
                    Some(v @ (Value::String(_) | Value::Number(_) | Value::Bool(_))) => {
                        let url = s(Some(v));
                        if has_no_visible_characters(&url) {
                            Vec::new()
                        } else {
                            vec![url]
                        }
                    }
                    Some(Value::Object(_)) => {
                        warnings.push(format!(
                            "\"{title}\" was imported, but its \"urls\" field couldn't come with it — it isn't plain text AetherVault can store."
                        ));
                        Vec::new()
                    }
                    _ => Vec::new(),
                };
                let mut fields = extra_url_fields(urls.get(1..).unwrap_or(&[]));
                fields.extend(extra);
                // Username and email are separate Proton fields:
                // when both exist and differ, the email is kept
                // as a field instead of being shadowed.
                let username = first_nonempty(&[s(c.get("itemUsername")), s(c.get("username"))]);
                let email = first_nonempty(&[s(c.get("itemEmail")), s(c.get("email"))]);
                // Alias duplicates that differ are real data:
                // the shadowed value is kept, not dropped.
                for (label, alias, chosen) in [
                    ("Username", s(c.get("username")), &username),
                    ("Email", s(c.get("email")), &email),
                ] {
                    if !has_no_visible_characters(&alias) && alias != *chosen {
                        fields.push(field(label, alias, false));
                    }
                }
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
                    // Compare normalized: an otpauth URI and
                    // its bare secret are the same secret.
                    let normalized = normalize_totp(&f.value);
                    if normalized.is_empty() || normalized != chosen_totp {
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
                        fields.push(field(label, v, is_sensitive_label(label)));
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
                skipped.push(format!(
                    "\"{warn_title}\" — unsupported Proton item type {ty}."
                ));
                continue;
            }
        }
        entries.push(e);
    }
    // Bound report size: thousands of attacker-shaped
    // warnings/skips must not become the payload.
    for list in [&mut skipped, &mut warnings] {
        if list.len() > 1_000 {
            let omitted = list.len() - 1_000;
            list.truncate(1_000);
            list.push(format!("…and {omitted} more like these."));
        }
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

    #[test]
    fn known_keys_on_wrong_type_and_non_scalars_are_not_dropped_silently() {
        let data = json!({"items": [
            {"data": {"type": "note", "metadata": {"name": "Note", "note": ""},
              "content": {"note": "body", "password": "note-secret",
                          "urls": ["https://x.example.com"],
                          "mysteryObject": {"a": 1}, "mysteryScalar": "mystery-value"}}},
            {"data": {"type": "login", "metadata": {"name": "Site", "note": ""},
              "content": {"itemUsername": "first", "username": "second",
                          "password": "pw", "number": "4111111111111111",
                          "pin": "9876"}}}
        ]});
        let r = import(&data.to_string()).unwrap();
        let note = &r.entries[0];
        assert!(note
            .custom_fields
            .iter()
            .any(|f| f.label == "password" && f.value == "note-secret" && f.hidden));
        assert!(note
            .custom_fields
            .iter()
            .any(|f| f.label == "URL" && f.value == "https://x.example.com" && f.hidden));
        assert!(note
            .custom_fields
            .iter()
            .any(|f| f.label == "mysteryScalar" && f.hidden));
        assert!(
            r.warnings.iter().any(|w| w.contains("mysteryObject")),
            "{:?}",
            r.warnings
        );
        let login = &r.entries[1];
        assert_eq!(login.username, "first");
        assert!(login
            .custom_fields
            .iter()
            .any(|f| f.label == "Username" && f.value == "second"));
        assert!(login
            .custom_fields
            .iter()
            .any(|f| f.label == "number" && f.hidden));
        assert!(login
            .custom_fields
            .iter()
            .any(|f| f.label == "pin" && f.hidden));
    }

    #[test]
    fn scalar_urls_is_accepted_and_unreadable_urls_warn() {
        let data = json!({"items": [
            {"data": {"type": "login", "metadata": {"name": "Scalar", "note": ""},
              "content": {"itemUsername": "u", "password": "p",
                          "urls": "https://scalar.example.com"}}},
            {"data": {"type": "login", "metadata": {"name": "Object", "note": ""},
              "content": {"itemUsername": "u", "password": "p",
                          "urls": {"href": "https://object.example.com"}}}},
            {"data": {"type": "login", "metadata": {"name": "Mixed list", "note": ""},
              "content": {"itemUsername": "u", "password": "p",
                          "urls": ["https://list.example.com",
                                   {"href": "https://nested.example.com"}]}}}
        ]});
        let r = import(&data.to_string()).unwrap();
        assert_eq!(r.entries.len(), 3);
        // The scalar is the entry URL, with no warning.
        assert_eq!(r.entries[0].url, "https://scalar.example.com");
        assert!(
            !r.warnings.iter().any(|w| w.contains("Scalar")),
            "{:?}",
            r.warnings
        );
        // Unreadable shapes import the item but say what was
        // left behind.
        assert!(r.entries[1].url.is_empty());
        assert_eq!(r.entries[2].url, "https://list.example.com");
        assert!(
            r.warnings
                .iter()
                .any(|w| w.contains("Object") && w.contains("urls")),
            "{:?}",
            r.warnings
        );
        assert!(
            r.warnings.iter().any(|w| w.contains("Mixed list")),
            "{:?}",
            r.warnings
        );
    }

    #[test]
    fn extra_fields_hidden_by_label_unknown_type_and_non_scalar_warns() {
        let data = json!({"items": [
            {"data": {"type": "login", "metadata": {"name": "Site", "note": ""},
              "content": {"username": "u", "password": "p"},
              "extraFields": [
                {"name": "Recovery code", "type": "text", "data": {"content": "REC-1"}},
                {"name": "Nickname", "type": "text", "data": {"content": "nick"}},
                {"name": "Mystery", "type": "weird", "data": {"content": "mystery-value"}},
                {"name": "Blob", "type": "text", "data": {"content": {"x": 1}}}
              ]}}
        ]});
        let r = import(&data.to_string()).unwrap();
        let f = &r.entries[0].custom_fields;
        let get = |label: &str| f.iter().find(|x| x.label == label).unwrap();
        assert!(get("Recovery code").hidden);
        assert!(!get("Nickname").hidden);
        assert!(get("Mystery").hidden);
        assert!(
            r.warnings.iter().any(|w| w.contains("Blob")),
            "{:?}",
            r.warnings
        );
    }
}
