//! Bitwarden JSON and CSV exports (encrypted JSON is decrypted by
//! the engine first and then comes through here as plaintext).

use std::collections::HashMap;

use serde_json::Value;

use super::csv::{parse_rows, unsanitize_cell, Columns};
use super::export::decode_fields_cell;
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

/// Bitwarden type codes may arrive as strings ("1", "login")
/// from other exporters; read both shapes.
fn type_num(v: Option<&Value>) -> Option<f64> {
    match v {
        Some(Value::Number(n)) => n.as_f64(),
        Some(Value::String(s)) => {
            let t = s.trim().to_lowercase();
            t.parse::<f64>().ok().or(match t.as_str() {
                "login" => Some(1.0),
                "note" | "secure note" | "securenote" => Some(2.0),
                "card" => Some(3.0),
                "identity" => Some(4.0),
                _ => None,
            })
        }
        _ => None,
    }
}

fn flag(v: Option<&Value>) -> bool {
    match v {
        Some(Value::Bool(b)) => *b,
        Some(Value::Number(n)) => n.as_f64().is_some_and(|x| x != 0.0),
        Some(Value::String(s)) => matches!(s.trim().to_lowercase().as_str(), "true" | "1" | "yes"),
        _ => false,
    }
}

/// A linked field (type 3) points at another field of the same
/// item by `linkedId`; resolve it to that field's value so the
/// data is not dropped. Secrets resolve hidden.
fn linked_value(item: &Value, linked_id: f64) -> Option<(String, bool)> {
    let (obj, key, hidden) = match linked_id as i64 {
        100 => ("login", "username", false),
        101 => ("login", "password", true),
        300 => ("card", "cardholderName", false),
        301 => ("card", "expMonth", false),
        302 => ("card", "expYear", false),
        303 => ("card", "code", true),
        304 => ("card", "brand", false),
        305 => ("card", "number", true),
        400 => ("identity", "title", false),
        401 => ("identity", "middleName", false),
        402 => ("identity", "address2", false),
        403 => ("identity", "address3", false),
        404 => ("identity", "city", false),
        405 => ("identity", "state", false),
        406 => ("identity", "postalCode", false),
        407 => ("identity", "country", false),
        408 => ("identity", "company", false),
        409 => ("identity", "email", false),
        410 => ("identity", "phone", false),
        411 => ("identity", "ssn", true),
        412 => ("identity", "username", false),
        413 => ("identity", "passportNumber", true),
        414 => ("identity", "licenseNumber", false),
        415 => ("identity", "firstName", false),
        416 => ("identity", "lastName", false),
        _ => return None,
    };
    let v = or_default(item.get(obj).and_then(|o| o.get(key)), "");
    (!v.is_empty()).then_some((v, hidden))
}

fn append_note_lines(notes: String, lines: &[String]) -> String {
    if lines.is_empty() {
        return notes;
    }
    let extra = lines.join("\n");
    if notes.is_empty() {
        extra
    } else {
        format!("{notes}\n\n{extra}")
    }
}

/// Partial card expiry (only month or only year) is kept as a
/// custom field instead of being dropped with the empty slot.
fn partial_expiry_fields(month: &str, year: &str) -> Vec<CustomField> {
    let mut out = Vec::new();
    if !month.is_empty() && year.is_empty() {
        out.push(field("Card expiry month", month.to_string(), false));
    }
    if month.is_empty() && !year.is_empty() {
        out.push(field("Card expiry year", year.to_string(), false));
    }
    out
}

pub fn import(raw: &str) -> Imported {
    check_size(raw)?;
    let trimmed = raw.trim().trim_start_matches('\u{feff}').trim();
    if trimmed.is_empty() {
        return Err(
            "That Bitwarden export is empty. Export it again and pick the new file.".into(),
        );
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
        if data.get("passwordProtected") == Some(&Value::Bool(false)) {
            return Err(
                "That Bitwarden export is locked to your Bitwarden account, so no export password can open it here. Export again as password-protected or plain JSON, then import that file."
                    .into(),
            );
        }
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
    let mut collections = HashMap::new();
    if let Some(list) = data.get("collections").and_then(Value::as_array) {
        for c in list {
            let (id, name) = (js_str(c.get("id")), js_str(c.get("name")));
            if !id.is_empty() && !name.is_empty() {
                collections.insert(id, name);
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
    if items.is_empty() {
        return Err(
            "No items were found in that Bitwarden export. Export it again and pick the new file."
                .into(),
        );
    }
    for item in &items {
        if !item.is_object() {
            skipped.push("Skipped one item that couldn't be read.".to_string());
            continue;
        }
        let name = |fallback: &str| or_default(item.get("name"), fallback);
        if crate::model::json::js_bool(item.get("deletedDate"))
            || item
                .get("deletedDate")
                .and_then(Value::as_str)
                .is_some_and(|d| !d.trim().is_empty() && d.trim() != "false")
        {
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
                        let ftype = type_num(f.get("type"));
                        if ftype == Some(3.0) {
                            // Linked field: resolve to the target
                            // field's value, or say plainly that it
                            // was linked — never drop it silently.
                            let linked_id = type_num(f.get("linkedId"));
                            let (value, hidden) = linked_id
                                .and_then(|id| linked_value(item, id))
                                .unwrap_or_else(|| {
                                    (
                                        match linked_id {
                                            Some(id) => format!(
                                                "Linked field in Bitwarden (linkedId {})",
                                                id as i64
                                            ),
                                            None => "Linked field in Bitwarden".to_string(),
                                        },
                                        false,
                                    )
                                });
                            return field(or_default(f.get("name"), "Linked field"), value, hidden);
                        }
                        field(
                            or_default(f.get("name"), "Field"),
                            or_default(f.get("value"), ""),
                            ftype == Some(1.0),
                        )
                    })
                    .collect()
            })
            .unwrap_or_default();
        let created = parse_imported_time(item.get("creationDate")).unwrap_or(now);
        let updated = parse_imported_time(item.get("revisionDate")).unwrap_or(created);
        let favorite = flag(item.get("favorite"));
        // Things with no entry field of their own are noted in
        // the notes, not dropped: attachments (the files cannot
        // come over), collections, and the re-prompt setting.
        let mut note_lines: Vec<String> = Vec::new();
        if let Some(list) = item.get("attachments").and_then(Value::as_array) {
            for a in list.iter().filter(|a| a.is_object()) {
                let fname = or_default(a.get("fileName"), &or_default(a.get("name"), "file"));
                note_lines.push(format!("[Bitwarden attachment not imported: {fname}]"));
            }
        }
        if let Some(list) = item.get("collectionIds").and_then(Value::as_array) {
            for id in list {
                let id = js_str(Some(id));
                if !id.is_empty() {
                    let cname = collections.get(&id).cloned().unwrap_or(id);
                    note_lines.push(format!("[Bitwarden collection: {cname}]"));
                }
            }
        }
        if flag(item.get("reprompt")) {
            note_lines
                .push("[Master password re-prompt was on for this item in Bitwarden]".to_string());
        }
        let notes = append_note_lines(or_default(item.get("notes"), ""), &note_lines);
        let ty = type_num(item.get("type"));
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
            let (m, y) = (
                or_default(c.get("expMonth"), ""),
                or_default(c.get("expYear"), ""),
            );
            e.custom_fields.extend(partial_expiry_fields(&m, &y));
            e.card_expiry = Some(if !m.is_empty() && !y.is_empty() {
                format!("{}/{}", pad2(&m), last2(&y))
            } else {
                String::new()
            });
            e.card_cvv = Some(or_default(c.get("code"), ""));
            let pin = or_default(c.get("pin"), &or_default(c.get("cardPin"), ""));
            if !pin.is_empty() {
                e.card_pin = Some(pin);
            }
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
                let v = s(key);
                if !v.is_empty() {
                    fields.push(field(label, v, label == "License Number"));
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
            // First NON-EMPTY uri is the URL; empty slots in the
            // list must not shadow the real one.
            let uri_strings: Vec<String> = uris
                .iter()
                .map(|u| match u {
                    Value::String(s) => s.trim().to_string(),
                    _ => or_default(u.get("uri"), "").trim().to_string(),
                })
                .filter(|u| !u.is_empty())
                .collect();
            let first_uri = uri_strings.first().cloned().unwrap_or_default();
            let mut fields = custom;
            fields.extend(super::extra_url_fields(uri_strings.get(1..).unwrap_or(&[])));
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

/// Bitwarden packs several URIs into one cell, comma-separated.
/// Split only where the next part actually starts a new URI
/// (scheme:// or www.), so a comma inside one URL's path/query
/// does not tear it in half.
fn split_uri_cell(cell: &str) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    let mut rest = cell.trim();
    loop {
        let mut split_at = None;
        for (i, _) in rest.match_indices(',') {
            let next = rest[i + 1..].trim_start();
            let scheme_end = next.find("://");
            let starts_uri = next.to_lowercase().starts_with("www.")
                || scheme_end.is_some_and(|e| {
                    e > 0
                        && next[..e]
                            .chars()
                            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '+' | '.' | '-'))
                });
            if starts_uri {
                split_at = Some(i);
                break;
            }
        }
        match split_at {
            Some(i) => {
                out.push(rest[..i].trim().to_string());
                rest = rest[i + 1..].trim_start();
            }
            None => {
                if !rest.is_empty() {
                    out.push(rest.trim().to_string());
                }
                break;
            }
        }
    }
    out.into_iter().filter(|u| !u.is_empty()).collect()
}

fn import_csv(raw: &str) -> Imported {
    let mut rows = parse_rows(raw, false);
    if rows.len() < 2 {
        return Err("AetherVault doesn't recognize that file as a Bitwarden export. Check the format you picked above matches the file.".into());
    }
    let cols = Columns::new(&rows[0]);
    // Own-export marker: the card_pin/tags columns only our
    // exporter writes. The formula-unsanitize inverse runs ONLY
    // then — a genuine Bitwarden password starting with "'=" is
    // the user's real password, not our sanitisation.
    let own_export = cols.has("card_pin") && cols.has("tags");
    if own_export {
        for row in rows.iter_mut().skip(1) {
            for cell in row.iter_mut() {
                *cell = unsanitize_cell(cell);
            }
        }
    }
    if !cols.has("name") && !cols.has("login_username") && !cols.has("login_password") {
        return Err("That CSV file doesn't look like a Bitwarden export. Check the format you picked above matches the file.".into());
    }
    let now = now_ms();
    let mut entries = Vec::new();
    let mut skipped = Vec::new();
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
        let reprompt = g("reprompt");
        let notes = append_note_lines(
            g("notes"),
            &if reprompt == "1" || reprompt.to_lowercase() == "true" {
                vec!["[Master password re-prompt was on for this item in Bitwarden]".to_string()]
            } else {
                Vec::new()
            },
        );
        let folder = g("folder").trim().to_string();
        // Our tags column (JSON array) carries every tag; a plain
        // tags cell splits on ';'. Otherwise the folder is the tag.
        let tags_cell = g("tags");
        let tags: Vec<String> = if cols.has("tags") && !tags_cell.trim().is_empty() {
            match serde_json::from_str::<Vec<String>>(tags_cell.trim()) {
                Ok(list) => list,
                Err(_) => tags_cell
                    .split(';')
                    .map(|t| t.trim().to_string())
                    .filter(|t| !t.is_empty())
                    .collect(),
            }
        } else if cols.has("tags") {
            Vec::new()
        } else if folder.is_empty() {
            vec![]
        } else {
            vec![folder]
        };
        let fav = g("favorite") == "1" || g("favorite").to_lowercase() == "true";
        let custom: Vec<CustomField> = decode_fields_cell(&g("fields"));
        if !matches!(ty.as_str(), "login" | "note" | "card" | "identity") {
            skipped.push(format!(
                "Skipped \"{name}\" — unsupported Bitwarden item type {ty}."
            ));
            continue;
        }
        // Unknown, duplicate and overflow columns are preserved.
        let consumed = [
            "folder",
            "favorite",
            "type",
            "name",
            "notes",
            "fields",
            "reprompt",
            "login_uri",
            "login_username",
            "login_password",
            "login_totp",
            "card_brand",
            "card_cardholdername",
            "card_number",
            "card_expmonth",
            "card_expyear",
            "card_code",
            "card_pin",
            "tags",
            "identity_title",
            "identity_company",
            "identity_username",
            "identity_licensenumber",
            "identity_address2",
            "identity_address3",
            "identity_country",
            "identity_passportnumber",
            "identity_ssn",
            "identity_firstname",
            "identity_middlename",
            "identity_lastname",
            "identity_email",
            "identity_phone",
            "identity_address1",
            "identity_city",
            "identity_state",
            "identity_postalcode",
        ];
        let mut extra_fields = Vec::new();
        let mut seen: Vec<&str> = Vec::new();
        for (idx, (lower, orig)) in cols.headers().enumerate() {
            let duplicate = seen.contains(&lower);
            seen.push(lower);
            if !duplicate && consumed.contains(&lower) {
                continue;
            }
            let value = r.get(idx).cloned().unwrap_or_default();
            if !value.is_empty() {
                let sensitive = [
                    "password", "secret", "token", "key", "pin", "cvv", "card", "recovery", "totp",
                    "otp", "ssn", "passport", "license",
                ]
                .iter()
                .any(|n| lower.contains(n));
                extra_fields.push(field(
                    if orig.is_empty() {
                        format!("Extra column {}", idx + 1)
                    } else {
                        orig.to_string()
                    },
                    value,
                    sensitive,
                ));
            }
        }
        for (idx, value) in r.iter().enumerate().skip(cols.headers().count()) {
            if !value.is_empty() {
                extra_fields.push(field(
                    format!("Extra column {}", idx + 1),
                    value.clone(),
                    true,
                ));
            }
        }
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
                e.custom_fields.extend(partial_expiry_fields(&m, &y));
                e.card_expiry = Some(if !m.is_empty() && !y.is_empty() {
                    format!("{}/{}", pad2(&m), last2(&y))
                } else {
                    String::new()
                });
                e.card_cvv = Some(g("card_code"));
                if cols.has("card_pin") && !g("card_pin").is_empty() {
                    e.card_pin = Some(g("card_pin"));
                }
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
                        fields.push(field(label, v, label == "License Number"));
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
                // Our own export stores exactly one URL in the
                // cell (commas and all); Bitwarden's packs several.
                let uris: Vec<String> = if own_export {
                    let u = g("login_uri").trim().to_string();
                    if u.is_empty() {
                        Vec::new()
                    } else {
                        vec![u]
                    }
                } else {
                    split_uri_cell(&g("login_uri"))
                };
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
        if let Some(e) = entries.last_mut() {
            // Cross-category columns (our own export writes every
            // column for every entry) fill their slots instead
            // of being dropped on re-import.
            if e.username.is_empty() {
                e.username = g("login_username");
            }
            if e.password().is_empty() && !g("login_password").is_empty() {
                e.password = Some(g("login_password"));
            }
            if e.url.is_empty() {
                e.url = split_uri_cell(&g("login_uri"))
                    .first()
                    .cloned()
                    .unwrap_or_default();
            }
            if e.totp().is_empty() && !g("login_totp").is_empty() {
                e.totp_secret = Some(normalize_totp(&g("login_totp")));
            }
            if e.cardholder_name.is_empty() {
                e.cardholder_name = g("card_cardholdername");
            }
            if e.card_number.is_empty() {
                e.card_number = g("card_number");
            }
            if e.card_expiry.as_deref().unwrap_or("").is_empty() {
                let (m, y) = (g("card_expmonth"), g("card_expyear"));
                if !m.is_empty() && !y.is_empty() {
                    e.card_expiry = Some(format!("{}/{}", pad2(&m), last2(&y)));
                }
            }
            if e.card_cvv.as_deref().unwrap_or("").is_empty() && !g("card_code").is_empty() {
                e.card_cvv = Some(g("card_code"));
            }
            if e.card_pin.as_deref().unwrap_or("").is_empty() && !g("card_pin").is_empty() {
                e.card_pin = Some(g("card_pin"));
            }
            if e.email.is_empty() {
                e.email = g("identity_email");
            }
            if e.phone.is_empty() {
                e.phone = g("identity_phone");
            }
            if e.address.is_empty() {
                e.address = join_nonempty(
                    &[
                        &g("identity_address1"),
                        &g("identity_city"),
                        &g("identity_state"),
                        &g("identity_postalcode"),
                    ],
                    ", ",
                );
            }
            if e.id_number.is_empty() {
                let passport = g("identity_passportnumber");
                e.id_number = if passport.is_empty() {
                    g("identity_ssn")
                } else {
                    passport
                };
            }
            e.custom_fields.extend(extra_fields);
        }
    }
    Ok(ImportResult { entries, skipped })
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
    fn csv_unknown_type_reported_and_extra_columns_kept() {
        let csv = "folder,favorite,type,name,notes,fields,reprompt,login_uri,login_username,login_password,login_totp,Recovery Code\n,,sshkey,Key,,,,,,,,,REC-1\n,,login,Site,,,,https://x.example.com,user,pass,,REC-2";
        let r = run(csv);
        assert_eq!(r.entries.len(), 1);
        assert_eq!(r.skipped.len(), 1);
        assert!(r.entries[0]
            .custom_fields
            .iter()
            .any(|f| f.label == "Recovery Code" && f.value == "REC-2" && f.hidden));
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
    fn json_notes_attachments_collections_reprompt_and_linked_fields() {
        let data = json!({"encrypted": false,
            "collections": [{"id": "c1", "name": "Team"}],
            "items": [{"type": "1", "name": "Linked", "reprompt": 1,
                "collectionIds": ["c1"],
                "attachments": [{"fileName": "key.txt", "size": "10"}],
                "fields": [
                    {"name": "User again", "type": 3, "linkedId": 100},
                    {"name": "Pass again", "type": "3", "linkedId": "101"},
                    {"name": "Mystery link", "type": 3, "linkedId": 999}
                ],
                "login": {"username": "alice", "password": "s3cret",
                          "uris": [{"uri": ""}, {"uri": null},
                                   {"uri": "https://real.example.com"},
                                   {"uri": "https://two.example.com"}]}}]});
        let r = run(&data.to_string());
        let e = &r.entries[0];
        assert_eq!(e.url, "https://real.example.com");
        assert!(e.notes.contains("key.txt"), "{}", e.notes);
        assert!(e.notes.contains("Team"), "{}", e.notes);
        assert!(e.notes.contains("re-prompt"), "{}", e.notes);
        let has = |l: &str, v: &str, h: bool| {
            e.custom_fields
                .iter()
                .any(|f| f.label == l && f.value == v && f.hidden == h)
        };
        assert!(has("User again", "alice", false));
        assert!(has("Pass again", "s3cret", true));
        assert!(e
            .custom_fields
            .iter()
            .any(|f| f.label == "Mystery link" && f.value.contains("999")));
        assert!(e
            .custom_fields
            .iter()
            .any(|f| f.value == "https://two.example.com"));
    }

    #[test]
    fn json_partial_card_expiry_and_string_types_are_kept() {
        let data = json!({"items": [
            {"type": "card", "name": "Month only",
             "card": {"number": "4111", "expMonth": "7"}},
            {"type": "3", "name": "Year only",
             "card": {"number": "4222", "expYear": 2031}}
        ]});
        let r = run(&data.to_string());
        assert_eq!(r.entries.len(), 2);
        assert!(r.entries[0]
            .custom_fields
            .iter()
            .any(|f| f.label == "Card expiry month" && f.value == "7"));
        assert!(r.entries[1]
            .custom_fields
            .iter()
            .any(|f| f.label == "Card expiry year" && f.value == "2031"));
    }

    #[test]
    fn empty_json_is_an_error_not_zero_entries() {
        assert!(import("{}").is_err());
        assert!(import("{\"items\": []}").is_err());
    }

    #[test]
    fn csv_genuine_apostrophe_password_is_not_unsanitized() {
        // No own-export marker columns: "'=abc" is the real password.
        let csv = "folder,favorite,type,name,notes,fields,reprompt,login_uri,login_username,login_password,login_totp\n,,login,Site,,,,https://x.example.com,user,'=abc,";
        let r = run(csv);
        assert_eq!(r.entries[0].password(), "'=abc");
        // A comma inside one URL does not split it; a second
        // scheme does.
        let csv2 = "folder,favorite,type,name,notes,fields,reprompt,login_uri,login_username,login_password,login_totp\n,,login,Site,,,,\"https://x.example.com/a?b=1,2\",user,pass,";
        assert_eq!(run(csv2).entries[0].url, "https://x.example.com/a?b=1,2");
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
