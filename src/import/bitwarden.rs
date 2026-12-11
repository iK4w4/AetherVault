//! Bitwarden JSON and CSV exports (encrypted JSON is decrypted by
//! the engine first and then comes through here as plaintext).

use std::collections::HashMap;

use serde_json::Value;

use super::csv::{parse_rows, Columns};
use super::time::{parse_imported_time, parse_imported_time_str};
use super::{check_size, field, normalize_totp, ImportError, ImportResult, Imported};
use crate::logic::ids::{new_id, now_ms};
use crate::model::json::{js_str, js_truthy};
use crate::model::{Category, CustomField, HistoryItem, VaultEntry};

fn or_default(v: Option<&Value>, fallback: &str) -> String {
    let s = if js_truthy(v) {
        js_str(v)
    } else {
        String::new()
    };
    if s.is_empty() {
        fallback.to_string()
    } else {
        s
    }
}

// One argument per field every Bitwarden item shares, in the export's order.
#[allow(clippy::too_many_arguments)]
fn base(
    category: Category,
    title: String,
    favorite: bool,
    tags: Vec<String>,
    notes: String,
    fields: Vec<CustomField>,
    created: i64,
    updated: i64,
) -> VaultEntry {
    let mut e = VaultEntry::new(category, created);
    e.id = new_id();
    e.title = title;
    e.favorite = favorite;
    e.tags = tags;
    e.notes = notes;
    e.custom_fields = fields;
    e.created_at = created;
    e.updated_at = updated;
    e
}

fn pad2(s: &str) -> String {
    format!("{s:0>2}")
}

fn last2(s: &str) -> String {
    let chars: Vec<char> = s.chars().collect();
    chars[chars.len().saturating_sub(2)..].iter().collect()
}

fn join_nonempty(parts: &[&str], sep: &str) -> String {
    parts
        .iter()
        .filter(|p| !p.is_empty())
        .copied()
        .collect::<Vec<_>>()
        .join(sep)
}

pub fn import(raw: &str) -> Imported {
    check_size(raw)?;
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err("That Bitwarden export is empty. Export it again and pick the new file.".into());
    }
    if trimmed.starts_with('{') {
        let data: Value = serde_json::from_str(trimmed).map_err(|_| {
            ImportError::from(
                "That doesn't look like a complete Bitwarden export. Make sure you picked or pasted the whole file.",
            )
        })?;
        return import_json(&data);
    }
    import_csv(raw)
}

fn import_json(data: &Value) -> Imported {
    if data.get("encrypted") == Some(&Value::Bool(true)) {
        return Err(ImportError::EncryptedBitwarden);
    }
    let now = now_ms();
    let mut folders = HashMap::new();
    if let Some(list) = data.get("folders").and_then(Value::as_array) {
        for f in list {
            let (id, name) = (js_str(f.get("id")), js_str(f.get("name")));
            if !id.is_empty() && !name.is_empty() && js_truthy(f.get("id")) {
                folders.insert(id, name);
            }
        }
    }
    let mut entries = Vec::new();
    let mut skipped = Vec::new();
    let items = data
        .get("items")
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_default();
    for item in &items {
        if !item.is_object() {
            skipped.push("Skipped one item that couldn't be read.".to_string());
            continue;
        }
        let name = |fallback: &str| or_default(item.get("name"), fallback);
        if js_truthy(item.get("deletedDate")) {
            skipped.push(format!(
                "Skipped \"{}\" — it was in the trash in the source vault.",
                name("Untitled")
            ));
            continue;
        }
        let tags: Vec<String> = item
            .get("folderId")
            .filter(|v| js_truthy(Some(v)))
            .and_then(|id| folders.get(&js_str(Some(id))))
            .cloned()
            .into_iter()
            .collect();
        let custom: Vec<CustomField> = item
            .get("fields")
            .and_then(Value::as_array)
            .map(|fs| {
                fs.iter()
                    .filter(|f| f.is_object())
                    .map(|f| {
                        field(
                            or_default(f.get("name"), "Field"),
                            or_default(f.get("value"), ""),
                            f.get("type").and_then(Value::as_f64) == Some(1.0),
                        )
                    })
                    .collect()
            })
            .unwrap_or_default();
        let created = parse_imported_time(item.get("creationDate")).unwrap_or(now);
        let updated = parse_imported_time(item.get("revisionDate")).unwrap_or(created);
        let favorite = js_truthy(item.get("favorite"));
        let notes = or_default(item.get("notes"), "");
        let ty = item.get("type").and_then(Value::as_f64);
        let card = item.get("card").filter(|c| js_truthy(Some(c)));
        let identity = item.get("identity").filter(|c| js_truthy(Some(c)));
        let login = item.get("login").filter(|c| js_truthy(Some(c)));
        if ty == Some(2.0) {
            entries.push(base(
                Category::Note,
                name("Imported Note"),
                favorite,
                tags,
                notes,
                custom,
                created,
                updated,
            ));
        } else if let (Some(3.0), Some(c)) = (ty, card) {
            let mut fields = custom;
            let brand = or_default(c.get("brand"), "");
            if !brand.is_empty() {
                fields.push(field("Brand", brand, false));
            }
            let mut e = base(
                Category::Card,
                name("Imported Card"),
                favorite,
                tags,
                notes,
                fields,
                created,
                updated,
            );
            e.cardholder_name = or_default(c.get("cardholderName"), "");
            e.card_number = or_default(c.get("number"), "");
            let (m, y) = (c.get("expMonth"), c.get("expYear"));
            e.card_expiry = Some(if js_truthy(m) && js_truthy(y) {
                format!("{}/{}", pad2(&js_str(m)), last2(&js_str(y)))
            } else {
                String::new()
            });
            e.card_cvv = Some(or_default(c.get("code"), ""));
            entries.push(e);
        } else if let (Some(4.0), Some(id)) = (ty, identity) {
            let s = |k: &str| or_default(id.get(k), "");
            let mut fields = custom;
            for (label, key) in [
                ("Title", "title"),
                ("Company", "company"),
                ("Username", "username"),
                ("License Number", "licenseNumber"),
                ("Address 2", "address2"),
                ("Address 3", "address3"),
                ("Country", "country"),
            ] {
                if let Some(Value::String(v)) = id.get(key) {
                    if !v.is_empty() {
                        fields.push(field(label, v.clone(), false));
                    }
                }
            }
            let (passport, ssn) = (s("passportNumber"), s("ssn"));
            if !passport.is_empty() && !ssn.is_empty() {
                fields.push(field("SSN", ssn.clone(), true));
            }
            let mut e = base(
                Category::Identity,
                name("Imported Identity"),
                favorite,
                tags,
                notes,
                fields,
                created,
                updated,
            );
            e.full_name = join_nonempty(&[&s("firstName"), &s("middleName"), &s("lastName")], " ");
            e.email = s("email");
            e.phone = s("phone");
            e.address = join_nonempty(
                &[&s("address1"), &s("city"), &s("state"), &s("postalCode")],
                ", ",
            );
            e.id_number = if passport.is_empty() { ssn } else { passport };
            entries.push(e);
        } else if ty == Some(1.0) || login.is_some() {
            let uris: Vec<Value> = login
                .and_then(|l| l.get("uris"))
                .and_then(Value::as_array)
                .cloned()
                .unwrap_or_default();
            let uri_of = |u: &Value| or_default(u.get("uri"), "");
            let first_uri = uris
                .first()
                .filter(|u| js_truthy(Some(u)))
                .map(uri_of)
                .unwrap_or_default();
            let mut fields = custom;
            for (i, u) in uris.iter().skip(1).enumerate() {
                let v = uri_of(u);
                if !v.is_empty() {
                    let label = if i == 0 {
                        "Additional URL".to_string()
                    } else {
                        format!("Additional URL {}", i + 1)
                    };
                    fields.push(field(label, v, false));
                }
            }
            let history: Vec<HistoryItem> = item
                .get("passwordHistory")
                .and_then(Value::as_array)
                .map(|hs| {
                    hs.iter()
                        .filter(|h| js_truthy(h.get("password")))
                        .map(|h| HistoryItem {
                            password: js_str(h.get("password")),
                            changed_at: h
                                .get("lastUsedDate")
                                .filter(|d| js_truthy(Some(d)))
                                .and_then(|d| parse_imported_time_str(&js_str(Some(d))))
                                .filter(|t| *t != 0)
                                .unwrap_or(now),
                            rest: Default::default(),
                        })
                        .take(15)
                        .collect()
                })
                .unwrap_or_default();
            let l = |k: &str| login.map(|l| or_default(l.get(k), "")).unwrap_or_default();
            let mut e = base(
                Category::Login,
                name("Imported Login"),
                favorite,
                tags,
                notes,
                fields,
                created,
                updated,
            );
            // Passkeys cannot be carried over (this app has no
            // passkey store); say so instead of dropping them
            // silently. The login itself still imports.
            if login
                .and_then(|l| l.get("fido2Credentials"))
                .and_then(Value::as_array)
                .is_some_and(|a| !a.is_empty())
            {
                skipped.push(format!(
                    "\"{}\" was imported, but its passkey couldn't come with it. Passkeys can't be moved between apps, so set up a new one on the site if you need it.",
                    name("Untitled item")
                ));
            }
            e.username = l("username");
            e.password = Some(l("password"));
            e.password_updated_at = Some(updated);
            e.password_history = history;
            e.url = first_uri;
            e.totp_secret = Some(normalize_totp(&l("totp")));
            entries.push(e);
        } else {
            let ty_text = match item.get("type") {
                None => "undefined".to_string(),
                Some(v) => js_str(Some(v)),
            };
            skipped.push(format!(
                "\"{}\" — unsupported Bitwarden item type {ty_text}.",
                name("Untitled item")
            ));
        }
    }
    Ok(ImportResult { entries, skipped })
}

fn import_csv(raw: &str) -> Imported {
    let rows = parse_rows(raw, true);
    if rows.len() < 2 {
        return Err("AetherVault doesn't recognize that file as a Bitwarden export. Check the format you picked above matches the file.".into());
    }
    let cols = Columns::new(&rows[0]);
    if !cols.has("name") && !cols.has("login_username") && !cols.has("login_password") {
        return Err("That CSV file doesn't look like a Bitwarden export. Check the format you picked above matches the file.".into());
    }
    let now = now_ms();
    let mut entries = Vec::new();
    for r in &rows[1..] {
        let g = |k: &str| cols.get(r, k).to_string();
        let or = |k: &str, d: &str| {
            let v = g(k);
            if v.is_empty() {
                d.to_string()
            } else {
                v
            }
        };
        let ty = or("type", "login").to_lowercase();
        let name = or("name", "Imported Item");
        let notes = g("notes");
        let folder = g("folder").trim().to_string();
        let tags = if folder.is_empty() {
            vec![]
        } else {
            vec![folder]
        };
        let fav = g("favorite") == "1" || g("favorite").to_lowercase() == "true";
        let fields_raw = g("fields");
        let custom: Vec<CustomField> = if fields_raw.is_empty() {
            Vec::new()
        } else {
            fields_raw
                .split('\n')
                .filter_map(|line| {
                    let sep = line.find(": ")?;
                    let label = line[..sep].trim();
                    Some(field(
                        if label.is_empty() { "Field" } else { label },
                        &line[sep + 2..],
                        false,
                    ))
                })
                .collect()
        };
        match ty.as_str() {
            "note" => entries.push(base(
                Category::Note,
                name,
                fav,
                tags,
                notes,
                custom,
                now,
                now,
            )),
            "card" => {
                let mut fields = custom;
                let brand = g("card_brand");
                if !brand.is_empty() {
                    fields.push(field("Brand", brand, false));
                }
                let mut e = base(Category::Card, name, fav, tags, notes, fields, now, now);
                e.cardholder_name = g("card_cardholdername");
                e.card_number = g("card_number");
                let (m, y) = (g("card_expmonth"), g("card_expyear"));
                e.card_expiry = Some(if !m.is_empty() && !y.is_empty() {
                    format!("{}/{}", pad2(&m), last2(&y))
                } else {
                    String::new()
                });
                e.card_cvv = Some(g("card_code"));
                entries.push(e);
            }
            "identity" => {
                let mut fields = custom;
                for (label, col) in [
                    ("Title", "identity_title"),
                    ("Company", "identity_company"),
                    ("Username", "identity_username"),
                    ("License Number", "identity_licensenumber"),
                    ("Address 2", "identity_address2"),
                    ("Address 3", "identity_address3"),
                    ("Country", "identity_country"),
                ] {
                    let v = g(col);
                    if !v.is_empty() {
                        fields.push(field(label, v, false));
                    }
                }
                let (passport, ssn) = (g("identity_passportnumber"), g("identity_ssn"));
                if !passport.is_empty() && !ssn.is_empty() {
                    fields.push(field("SSN", ssn.clone(), true));
                }
                let mut e = base(Category::Identity, name, fav, tags, notes, fields, now, now);
                e.full_name = join_nonempty(
                    &[
                        &g("identity_firstname"),
                        &g("identity_middlename"),
                        &g("identity_lastname"),
                    ],
                    " ",
                );
                e.email = g("identity_email");
                e.phone = g("identity_phone");
                e.address = join_nonempty(
                    &[
                        &g("identity_address1"),
                        &g("identity_city"),
                        &g("identity_state"),
                        &g("identity_postalcode"),
                    ],
                    ", ",
                );
                e.id_number = if passport.is_empty() { ssn } else { passport };
                entries.push(e);
            }
            _ => {
                let uris: Vec<String> = g("login_uri")
                    .split(',')
                    .map(|u| u.trim().to_string())
                    .filter(|u| !u.is_empty())
                    .collect();
                let mut fields = custom;
                fields.extend(super::extra_url_fields(uris.get(1..).unwrap_or(&[])));
                let mut e = base(Category::Login, name, fav, tags, notes, fields, now, now);
                e.url = uris.first().cloned().unwrap_or_default();
                e.username = g("login_username");
                e.password = Some(g("login_password"));
                e.totp_secret = Some(normalize_totp(&g("login_totp")));
                e.password_updated_at = Some(now);
                entries.push(e);
            }
        }
    }
    Ok(ImportResult {
        entries,
        skipped: Vec::new(),
    })
}

#[cfg(test)]
mod tests {
    //! Ported from importers.test.ts (Bitwarden cases).
    use super::*;
    use serde_json::json;

    fn run(text: &str) -> ImportResult {
        import(text).unwrap_or_else(|e| panic!("{e:?}"))
    }

    #[test]
    fn json_keeps_extra_uris_as_custom_fields_and_reports_unknown_types() {
        let data = json!({"encrypted": false, "folders": [], "items": [
            {"type": 1, "name": "Multi", "login": {"username": "u", "password": "p", "totp": null,
              "uris": [{"uri": "https://a.example.com"}, {"uri": "https://b.example.com"}]}},
            {"type": 5, "name": "Mystery"}
        ]});
        let r = run(&data.to_string());
        assert_eq!(r.entries.len(), 1);
        assert_eq!(r.entries[0].url, "https://a.example.com");
        assert!(r.entries[0]
            .custom_fields
            .iter()
            .any(|f| f.value == "https://b.example.com"));
        assert_eq!(r.skipped.len(), 1);
        assert!(r.skipped[0].contains("Mystery"));
    }

    #[test]
    fn json_card_brand_kept_and_passkey_reported_not_dropped_silently() {
        let data = json!({"encrypted": false, "items": [
            {"type": 3, "name": "Visa", "card": {"cardholderName": "Ada",
                "brand": "Visa", "number": "4111111111111111",
                "expMonth": "7", "expYear": "2031", "code": "321"}},
            {"type": 1, "name": "Passkey Site", "login": {"username": "u",
                "password": "p", "uris": [],
                "fido2Credentials": [{"credentialId": "abc"}]}}
        ]});
        let r = run(&data.to_string());
        assert_eq!(r.entries.len(), 2);
        assert!(r.entries[0]
            .custom_fields
            .iter()
            .any(|f| f.label == "Brand" && f.value == "Visa"));
        assert_eq!(r.entries[1].username, "u");
        assert_eq!(r.skipped.len(), 1);
        assert!(r.skipped[0].contains("Passkey Site") && r.skipped[0].contains("passkey"));
    }

    #[test]
    fn json_signals_the_encrypted_marker() {
        assert_eq!(
            import(&json!({"encrypted": true, "data": "x"}).to_string()).err(),
            Some(ImportError::EncryptedBitwarden)
        );
    }

    #[test]
    fn csv_splits_custom_fields_on_the_first_colon_space_and_never_trims_values() {
        let csv = "folder,favorite,type,name,notes,fields,reprompt,login_uri,login_username,login_password,login_totp\n,,login,Site,,\"Note: value: with colon\",,https://x.example.com,user,pass,";
        let r = run(csv);
        assert_eq!(r.entries.len(), 1);
        assert_eq!(r.entries[0].custom_fields[0].label, "Note");
        assert_eq!(r.entries[0].custom_fields[0].value, "value: with colon");
    }

    #[test]
    fn csv_splits_a_multi_uri_cell() {
        let csv = "folder,favorite,type,name,notes,fields,reprompt,login_uri,login_username,login_password,login_totp\n,,login,Multi,,,,\"https://a.example.com,https://b.example.com\",user,pass,";
        let r = run(csv);
        assert_eq!(r.entries[0].url, "https://a.example.com");
        assert!(r.entries[0]
            .custom_fields
            .iter()
            .any(|f| f.value == "https://b.example.com"));
    }

    #[test]
    fn csv_sniffs_semicolon_delimiters() {
        let csv = "folder;favorite;type;name;notes;fields;reprompt;login_uri;login_username;login_password;login_totp\n;;login;Semi;;;;https://s.example.com;user;pass;";
        let r = run(csv);
        assert_eq!(r.entries[0].title, "Semi");
        assert_eq!(r.entries[0].username, "user");
    }

    #[test]
    fn json_null_elements_inside_fields_are_skipped() {
        let data = json!({"encrypted": false, "items": [{"type": 1, "name": "Null Fields",
            "fields": [null, {"name": "PIN", "value": "1234", "type": 1}, "garbage"],
            "login": {"username": "u", "password": "p", "uris": []}}]});
        let r = run(&data.to_string());
        assert_eq!(r.entries[0].custom_fields.len(), 1);
        assert_eq!(r.entries[0].custom_fields[0].label, "PIN");
        assert!(r.entries[0].custom_fields[0].hidden);
    }

    #[test]
    fn json_keeps_the_identity_title_as_a_custom_field() {
        let data = json!({"encrypted": false, "items": [{"type": 4, "name": "ID",
            "identity": {"title": "Dr", "firstName": "Ada", "lastName": "Lovelace"}}]});
        let r = run(&data.to_string());
        assert!(r.entries[0]
            .custom_fields
            .iter()
            .any(|f| f.label == "Title" && f.value == "Dr"));
        assert_eq!(r.entries[0].full_name, "Ada Lovelace");
    }

    #[test]
    fn json_keeps_creation_and_revision_dates() {
        let created = "Thu 2020-01-02 6:34 AM (UTC+03:30)";
        let revised = "Mon 2021-06-07 12:39 PM (UTC+04:30)";
        let data = json!({"encrypted": false, "items": [{"type": 1, "name": "Timed",
            "creationDate": created, "revisionDate": revised,
            "login": {"username": "u", "password": "p", "uris": []}}]});
        let r = run(&data.to_string());
        assert_eq!(
            Some(r.entries[0].created_at),
            parse_imported_time_str(created)
        );
        assert_eq!(
            Some(r.entries[0].updated_at),
            parse_imported_time_str(revised)
        );
        assert_eq!(r.entries[0].created_at, 1_577_934_240_000);
    }

    #[test]
    fn identities_keep_passport_and_ssn_company_license_country() {
        let data = json!({"encrypted": false, "items": [{"type": 4, "name": "Full",
            "identity": {"firstName": "A", "passportNumber": "P1", "ssn": "123-45-6789",
                         "company": "Acme", "licenseNumber": "L9", "country": "IR"}}]});
        let r = run(&data.to_string());
        let e = &r.entries[0];
        assert_eq!(e.id_number, "P1");
        let has = |l: &str, v: &str| e.custom_fields.iter().any(|f| f.label == l && f.value == v);
        assert!(
            has("SSN", "123-45-6789")
                && has("Company", "Acme")
                && has("License Number", "L9")
                && has("Country", "IR")
        );
    }
}
