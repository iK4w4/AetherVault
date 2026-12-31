//! 1Password exports: the JSON (`export.data` from a .1pux, or a
//! JSON list) and the CSV.

use serde_json::Value;

use super::csv::{parse_rows, Columns};
use super::time::parse_imported_time;
use super::{
    check_size, field, is_sensitive_label, normalize_expiry, normalize_totp, ImportError,
    ImportResult, Imported,
};
use crate::logic::ids::{new_id, now_ms};
use crate::logic::validate::has_no_visible_characters;
use crate::model::json::{js_bool, js_str, js_truthy};
use crate::model::{Category, HistoryItem, VaultEntry};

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
    let trimmed = raw.trim().trim_start_matches('\u{feff}').trim();
    if trimmed.is_empty() {
        return Err(
            "That 1Password export is empty. Export it again and pick the new file.".into(),
        );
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
        return import_json(&data);
    }
    import_csv(raw)
}

/// A 1Password item carries an `overview` and/or `details`
/// object, or a recognizable category (`categoryUuid` /
/// `templateUuid` / `category`) with a title or URL. Anything
/// else is another app's export picked by mistake: importing
/// it would create blank logins and report success.
fn recognizable_item(item: &Value) -> bool {
    let non_empty_object =
        |v: Option<&Value>| v.and_then(Value::as_object).is_some_and(|o| !o.is_empty());
    if non_empty_object(item.get("overview")) || non_empty_object(item.get("details")) {
        return true;
    }
    let category = text_or(
        item.get("categoryUuid"),
        &text_or(item.get("templateUuid"), &text_or(item.get("category"), "")),
    )
    .to_uppercase();
    // 001–006 are the modelled categories; 007 and up (bank
    // accounts, passports, servers, SSH keys, API credentials,
    // …) are real 1Password items too — they import as notes
    // or identities with their fields kept, never as blank
    // logins and never skipped as unrecognizable.
    let numeric_category =
        category.len() == 3 && category.bytes().all(|b| b.is_ascii_digit()) && category != "000";
    let known_category = numeric_category
        || [
            "LOGIN",
            "NOTE",
            "IDENTITY",
            "DOCUMENT",
            "PASSWORD",
            "CARD",
            "PASSPORT",
            "BANK",
            "SERVER",
            "DATABASE",
            "SSH",
            "API",
            "LICENSE",
            "LICENCE",
            "MEMBERSHIP",
            "REWARD",
            "ROUTER",
            "EMAIL",
            "SOCIAL",
            "MEDICAL",
            "CRYPTO",
            "SOFTWARE",
        ]
        .iter()
        .any(|k| category.contains(k));
    known_category
        && (!has_no_visible_characters(&text_or(item.get("title"), ""))
            || !has_no_visible_characters(&text_or(item.get("url"), "")))
}

fn import_json(data: &Value) -> Imported {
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
    if raw_items.is_empty() {
        return Err(
            "No items were found in that 1Password export. Export it again and pick the new file."
                .into(),
        );
    }
    let mut entries = Vec::new();
    let mut skipped = Vec::new();
    let mut warnings = Vec::new();
    let empty = Value::Object(Default::default());
    for item in &raw_items {
        if !item.is_object() {
            skipped.push("Skipped one item that couldn't be read.".to_string());
            continue;
        }
        if !recognizable_item(item) {
            skipped.push(
                "Skipped one item that doesn't look like a 1Password item. Check the format you picked matches the file."
                    .to_string(),
            );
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
        let title = {
            let t = text_or(
                overview.get("title"),
                &text_or(item.get("title"), "Imported Item"),
            );
            if has_no_visible_characters(&t) {
                "Imported Item".to_string()
            } else {
                t
            }
        };
        // Trashed items must not come back live: skip
        // and report, like the Bitwarden/Proton importers.
        if js_bool(item.get("trashed")) {
            skipped.push(format!(
                "Skipped \"{title}\" — it was in the trash in 1Password."
            ));
            continue;
        }
        // Every URL the item carries: overview/item `url` plus
        // the `urls[]` list ({label, href} objects or strings).
        // The first is the entry URL, the rest are kept as
        // Additional URL fields instead of dropped.
        let mut urls: Vec<String> = Vec::new();
        let mut seen_urls = std::collections::HashSet::new();
        let mut push_url = |u: String| {
            let u = u.trim().to_string();
            if !has_no_visible_characters(&u) && seen_urls.insert(u.clone()) {
                urls.push(u);
            }
        };
        push_url(text_or(overview.get("url"), ""));
        push_url(text_or(item.get("url"), ""));
        for list in [overview.get("urls"), item.get("urls")] {
            for u in list.and_then(Value::as_array).into_iter().flatten() {
                match u {
                    Value::String(s) => push_url(s.clone()),
                    _ => {
                        push_url(text_or(u.get("href"), ""));
                        push_url(text_or(u.get("url"), ""));
                    }
                }
            }
        }
        let url = urls.first().cloned().unwrap_or_default();
        let extra_urls: Vec<String> = urls.get(1..).unwrap_or(&[]).to_vec();
        let tags: Vec<String> = overview
            .get("tags")
            .and_then(Value::as_array)
            .map(|a| {
                a.iter()
                    .map(|t| js_str(Some(t)))
                    .filter(|t| !has_no_visible_characters(t))
                    .collect()
            })
            .unwrap_or_default();
        let cat_hint = text_or(
            item.get("categoryUuid"),
            &text_or(item.get("templateUuid"), &text_or(item.get("category"), "")),
        )
        .to_uppercase();
        let (mut username, mut password, mut totp) = (String::new(), String::new(), String::new());
        // Non-designated and duplicate login fields are real
        // data: keep them as custom fields, never drop them.
        let mut login_field_extras: Vec<(String, String, bool)> = Vec::new();
        for f in details
            .get("loginFields")
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
            .filter(|f| f.is_object())
        {
            let value = text_or(f.get("value"), "");
            if has_no_visible_characters(&value) {
                continue;
            }
            let label = text_or(f.get("name"), &text_or(f.get("designation"), "Field"));
            // A duplicate password-designated field is a secret
            // whatever its label/type say; a secret-named label
            // is hidden like in every other importer.
            let hidden = text_or(f.get("type"), "").eq_ignore_ascii_case("concealed")
                || is_sensitive_label(&label)
                || f.get("designation").and_then(Value::as_str) == Some("password");
            match f.get("designation").and_then(Value::as_str) {
                Some("username") if username.is_empty() => username = value,
                Some("password") if password.is_empty() => password = value,
                _ => login_field_extras.push((label, value, hidden)),
            }
        }
        let mut password_history: Vec<HistoryItem> = details
            .get("passwordHistory")
            .and_then(Value::as_array)
            .map(|list| {
                list.iter()
                    .filter_map(|h| {
                        let value = text_or(h.get("value"), &text_or(h.get("password"), ""));
                        if has_no_visible_characters(&value) {
                            return None;
                        }
                        Some(HistoryItem {
                            password: value,
                            changed_at: parse_imported_time(
                                h.get("time")
                                    .or_else(|| h.get("changedAt"))
                                    .or_else(|| h.get("lastUsedDate")),
                            )
                            .unwrap_or(now),
                            rest: Default::default(),
                        })
                    })
                    .collect()
            })
            .unwrap_or_default();
        if password_history.len() > 15 {
            warnings.push(format!(
                "\"{title}\" was imported with its newest 15 old passwords; {} older one{} in its 1Password password history couldn't be kept.",
                password_history.len() - 15,
                if password_history.len() - 15 == 1 { "" } else { "s" },
            ));
            password_history.sort_by_key(|a| std::cmp::Reverse(a.changed_at));
            password_history.truncate(15);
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
        // Every TOTP section field, in order: the first fills the
        // slot, the rest are kept as hidden custom fields.
        let mut totp_fields: Vec<(String, String)> = Vec::new();
        // (label, value, hidden, consumed by a card slot)
        let mut all_fields: Vec<(String, String, bool, bool)> = Vec::new();
        let mut has_file_field = false;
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
                if value.and_then(|v| v.get("file")).is_some() {
                    has_file_field = true;
                }
                let vget = |k: &str| value.and_then(|v| v.get(k));
                let id = text_or(f.get("id"), "");
                let ftitle = text_or(f.get("title"), &id);
                if js_truthy(vget("totp")) {
                    let secret = normalize_totp(&js_str(vget("totp")));
                    if !secret.is_empty() {
                        if totp.is_empty() {
                            totp = secret.clone();
                            if !ftitle.is_empty() {
                                totp_label = ftitle.clone();
                            }
                        }
                        totp_fields.push((
                            if ftitle.is_empty() {
                                "One-time password".to_string()
                            } else {
                                ftitle.clone()
                            },
                            secret,
                        ));
                    }
                }
                let lower = ftitle.to_lowercase();
                let date_ms = vget("date")
                    .filter(|d| d.is_number())
                    .and_then(|d| parse_imported_time(Some(d)));
                // `monthYear` is how 1Password encodes a card
                // expiry (a YYYYMM number or string);
                // normalize_expiry turns it into MM/YY when it
                // lands in the expiry slot.
                let known = [
                    "string",
                    "concealed",
                    "email",
                    "url",
                    "phone",
                    "menu",
                    "monthYear",
                ];
                let mut unknown_scalar = false;
                let val = known
                    .iter()
                    .map(|k| text_or(vget(k), ""))
                    .find(|v| !has_no_visible_characters(v))
                    .or_else(|| {
                        date_ms.map(|ms| {
                            crate::vault::backup::iso8601_utc(ms.div_euclid(1000))[..10].to_string()
                        })
                    })
                    .or_else(|| {
                        // Any other scalar value type (gender,
                        // creditCardType, reference, …) is kept
                        // rather than silently dropped. Objects
                        // and arrays (address, SSH key material
                        // shapes) are not stringified into junk.
                        let obj = value.and_then(Value::as_object)?;
                        obj.iter()
                            .filter(|(k, _)| {
                                !known.contains(&k.as_str()) && *k != "totp" && *k != "date"
                            })
                            .find_map(|(_, v)| match v {
                                Value::String(s) if !has_no_visible_characters(s) => {
                                    Some(s.clone())
                                }
                                Value::Number(_) | Value::Bool(_) => Some(js_str(Some(v))),
                                _ => None,
                            })
                            .inspect(|_| unknown_scalar = true)
                    })
                    .unwrap_or_default();
                // A concealed value imports as a hidden custom
                // field, never as plain text (notes are searched).
                // An unknown value type is hidden too: it may be
                // a secret shape this version doesn't recognise.
                let hidden = js_truthy(vget("concealed")) || unknown_scalar;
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
                // Card-slot fields are hidden wherever they land:
                // the consumed first value is excluded from the
                // card's custom fields, a duplicate second value
                // (or the same field on a non-card item) stays
                // only as a hidden field, never searchable plain
                // text under an innocent label like "number".
                let hidden = hidden || slot.is_some() || is_sensitive_label(&ftitle);
                let mut consumed = false;
                if let Some(slot) = slot {
                    if slot.is_empty() || *slot == val {
                        *slot = val.clone();
                        consumed = true;
                    }
                    // A second different value for the same slot
                    // stays as a custom field below.
                }
                if !has_no_visible_characters(&val) {
                    all_fields.push((
                        if has_no_visible_characters(&ftitle) {
                            "Field".to_string()
                        } else {
                            ftitle.clone()
                        },
                        val,
                        hidden,
                        consumed,
                    ));
                } else if let Some(obj) = value.and_then(Value::as_object) {
                    // Object-shaped values (address, SSH key,
                    // document metadata): keep scalar leaves as
                    // hidden fields instead of dropping them.
                    // Budgeted: every leaf duplicates its whole
                    // ancestor prefix, so a deeply prefixed
                    // array of short strings could expand a
                    // small field into gigabytes of labels.
                    fn collect(
                        prefix: &str,
                        value: &Value,
                        out: &mut Vec<(String, String)>,
                        budget: &mut usize,
                    ) {
                        if out.len() >= 1_000 || prefix.len() > 512 {
                            return;
                        }
                        match value {
                            Value::String(text) if !has_no_visible_characters(text) => {
                                let cost = prefix.len() + text.len();
                                if cost <= *budget {
                                    *budget -= cost;
                                    out.push((prefix.to_string(), text.clone()));
                                }
                            }
                            Value::Number(_) | Value::Bool(_) => {
                                let text = js_str(Some(value));
                                let cost = prefix.len() + text.len();
                                if cost <= *budget {
                                    *budget -= cost;
                                    out.push((prefix.to_string(), text));
                                }
                            }
                            Value::Object(map) => {
                                for (key, child) in map {
                                    collect(&format!("{prefix} {key}"), child, out, budget);
                                }
                            }
                            Value::Array(list) => {
                                for (index, child) in list.iter().enumerate() {
                                    collect(&format!("{prefix} {}", index + 1), child, out, budget);
                                }
                            }
                            _ => {}
                        }
                    }
                    let mut leaves = Vec::new();
                    let mut collect_budget = 1_000_000usize;
                    for (key, child) in obj {
                        if !known.contains(&key.as_str()) && key != "totp" && key != "date" {
                            collect(
                                &format!(
                                    "{} {key}",
                                    if has_no_visible_characters(&ftitle) {
                                        "Field"
                                    } else {
                                        &ftitle
                                    }
                                ),
                                child,
                                &mut leaves,
                                &mut collect_budget,
                            );
                        }
                    }
                    for (label, leaf) in leaves {
                        all_fields.push((label, leaf, true, false));
                    }
                }
            }
        }
        // Exact-ish label matching for identity slots: a
        // substring match put "Email address" in the address slot
        // and "Username" in the name slot. Labels must equal an
        // alias (case/space-insensitive).
        let by_title = |aliases: &[&str]| -> String {
            let norm = |l: &str| {
                l.trim()
                    .trim_end_matches(':')
                    .to_lowercase()
                    .split_whitespace()
                    .collect::<Vec<_>>()
                    .join(" ")
            };
            all_fields
                .iter()
                .find(|(l, _, _, _)| aliases.contains(&norm(l).as_str()))
                .map(|(_, v, _, _)| v.clone())
                .unwrap_or_default()
        };
        let favorite = js_bool(overview.get("favorite"))
            || item.get("favIndex").and_then(Value::as_f64) == Some(1.0);
        if cat_hint == "005" && password.is_empty() {
            if let Some((_, value, _, _)) = all_fields
                .iter()
                .find(|(label, _, hidden, _)| *hidden && label.to_lowercase().contains("password"))
            {
                password = value.clone();
            }
        }
        let notes = {
            let n = text_or(details.get("notesPlain"), "");
            if has_no_visible_characters(&n) {
                String::new()
            } else {
                n
            }
        };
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
            let mut extras: Vec<(String, String, bool)> = vec![
                ("Username".to_string(), username.clone(), false),
                ("Password".to_string(), password.clone(), true),
                ("URL".to_string(), url.clone(), false),
                (totp_label.clone(), totp.clone(), true),
            ];
            for f in super::extra_url_fields(&extra_urls) {
                extras.push((f.label, f.value, false));
            }
            for (label, secret) in totp_fields.iter().skip(1) {
                extras.push((label.clone(), secret.clone(), true));
            }
            extras.extend(login_field_extras.iter().cloned());
            for (label, value, hidden) in extras {
                if !value.is_empty() && !fields.iter().any(|f| f.label == label && f.value == value)
                {
                    fields.push(field(label, value, hidden));
                }
            }
        };
        let is_document = cat_hint == "006"
            || cat_hint.contains("DOCUMENT")
            || details.get("documentAttributes").is_some()
            || has_file_field;
        // A category AetherVault does not model (007 and up:
        // bank account, server, SSH key, API credential, …)
        // must not fall through to Login, where it landed as
        // a blank login. Identity-shaped ones (passport,
        // driver license, social security) become identities;
        // the rest become notes. Either way every field is
        // kept and the preview says what happened.
        let squashed: String = cat_hint.chars().filter(|c| c.is_alphanumeric()).collect();
        let identity_shaped = cat_hint == "004"
            || squashed.contains("IDENTITY")
            || squashed.contains("PASSPORT")
            || squashed.contains("DRIVER")
            || squashed.contains("SOCIALSECURITY");
        let modelled = matches!(
            cat_hint.as_str(),
            "001" | "002" | "003" | "004" | "005" | "006"
        ) || squashed.contains("LOGIN")
            || squashed.contains("PASSWORD")
            || squashed.contains("CREDITCARD")
            || squashed == "CARD"
            || squashed.contains("SECURENOTE")
            || squashed == "NOTE"
            || identity_shaped
            || is_document;
        let other_category = !cat_hint.is_empty() && !modelled;
        if is_document {
            // The item's fields import as a note; the document
            // file itself cannot come over.
            warnings.push(format!(
                "\"{title}\" was imported as a note, but its document file couldn't come with it. Documents can't be moved into AetherVault, so save the file from 1Password separately if you still need it."
            ));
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
        } else if cat_hint == "003" || cat_hint.contains("NOTE") {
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
        } else if identity_shaped {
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
            e.email = by_title(&[
                "email",
                "e-mail",
                "email address",
                "work email",
                "home email",
            ]);
            e.phone = by_title(&[
                "phone",
                "phone number",
                "mobile",
                "mobile phone",
                "cell",
                "cell phone",
                "home phone",
                "work phone",
                "telephone",
            ]);
            e.address = by_title(&[
                "address",
                "street",
                "street address",
                "home address",
                "mailing address",
            ]);
            e.id_number = by_title(&[
                "passport",
                "passport number",
                "social security",
                "social security number",
                "ssn",
                "national id",
                "national id number",
                "driver's license",
                "drivers license",
                "driver license",
                "license number",
            ]);
            entries.push(e);
        } else if other_category {
            warnings.push(format!(
                "\"{title}\" was imported as a note. AetherVault has no matching category for this 1Password item, so its fields were kept on the note instead of making a blank login."
            ));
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
        } else if cat_hint == "002"
            || cat_hint.contains("CREDIT_CARD")
            || cat_hint
                .chars()
                .filter(|c| c.is_ascii_alphanumeric())
                .collect::<String>()
                .contains("CREDITCARD")
            || (!card_number.is_empty() && username.is_empty() && password.is_empty())
        {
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
            for (label, value, hidden) in &login_field_extras {
                e.custom_fields
                    .push(field(label.clone(), value.clone(), *hidden));
            }
            e.custom_fields.extend(super::extra_url_fields(&extra_urls));
            for (label, secret) in totp_fields.iter().skip(1) {
                if *secret != totp {
                    e.custom_fields
                        .push(field(label.clone(), secret.clone(), true));
                }
            }
            e.username = username;
            e.password = Some(password);
            e.url = url;
            e.totp_secret = Some(totp);
            e.password_updated_at = Some(updated);
            entries.push(e);
        }
        if let Some(last) = entries.last_mut() {
            if last.password_history.is_empty() {
                last.password_history = password_history.clone();
            }
        }
    }
    Ok(ImportResult {
        entries,
        skipped,
        warnings,
    })
}

fn import_csv(raw: &str) -> Imported {
    let rows = parse_rows(raw, false);
    if rows.len() < 2 {
        return Err("AetherVault doesn't recognize that file as a 1Password export. Check the format you picked above matches the file.".into());
    }
    let cols = Columns::new(&rows[0]);
    // A real 1Password CSV always carries `title` plus at
    // least one credential/address column. Any one of
    // title/username/password alone also matches other
    // apps' exports (Chrome, LastPass, a title-only list),
    // which imported here as blank or title-less logins and
    // reported success.
    let credential_column = ["username", "password", "url", "website", "otpauth"]
        .iter()
        .any(|c| cols.has(c));
    if !cols.has("title") || !credential_column {
        return Err("That CSV file doesn't look like a 1Password export. Check the format you picked above matches the file.".into());
    }
    let now = now_ms();
    let (mut entries, mut skipped, mut warnings) = (Vec::new(), Vec::new(), Vec::new());
    // Built once: HashSet sweep, not a linear scan per header
    // per row.
    let consumed: std::collections::HashSet<&str> = [
        "title",
        "url",
        "website",
        "username",
        "password",
        "otpauth",
        "one-time password",
        "tags",
        "notes",
        "type",
        "favorite",
        "trashed",
        "archived",
    ]
    .into_iter()
    .collect();
    for r in &rows[1..] {
        let g = |k: &str| cols.get(r, k).to_string();
        let first = |ks: &[&str]| {
            ks.iter()
                .map(|k| g(k))
                .find(|v| !has_no_visible_characters(v))
                .unwrap_or_default()
        };
        let clean = |s: String| {
            if has_no_visible_characters(&s) {
                String::new()
            } else {
                s
            }
        };
        let title = {
            let t = g("title");
            if has_no_visible_characters(&t) {
                "Imported Login".to_string()
            } else {
                t
            }
        };
        let url = first(&["url", "website"]);
        let username = clean(g("username"));
        let password = clean(g("password"));
        let totp = normalize_totp(&first(&["otpauth", "one-time password"]));
        let tags_raw = g("tags");
        let tags: Vec<String> = tags_raw
            .split([';', ','])
            .map(str::trim)
            .filter(|t| !t.is_empty() && !has_no_visible_characters(t))
            .map(str::to_string)
            .collect();
        let notes = clean(g("notes"));
        let type_col = g("type").to_lowercase();
        let fav = matches!(
            g("favorite").trim().to_lowercase().as_str(),
            "true" | "yes" | "1"
        );
        // Preserve unknown/duplicate/overflow columns.
        let mut extra_fields = Vec::new();
        let mut seen: std::collections::HashSet<&str> = std::collections::HashSet::new();
        for (idx, (lower, orig)) in cols.headers().enumerate() {
            let duplicate = !seen.insert(lower);
            if !duplicate && consumed.contains(lower) {
                continue;
            }
            let value = r.get(idx).cloned().unwrap_or_default();
            if !has_no_visible_characters(&value) {
                // Unknown/duplicate columns are hidden by
                // default: unrecognised data is not indexed.
                extra_fields.push(field(
                    if orig.is_empty() {
                        format!("Extra column {}", idx + 1)
                    } else {
                        orig.to_string()
                    },
                    value,
                    true,
                ));
            }
        }
        for (idx, value) in r.iter().enumerate().skip(cols.headers().count()) {
            if !has_no_visible_characters(value) {
                extra_fields.push(field(
                    format!("Extra column {}", idx + 1),
                    value.clone(),
                    true,
                ));
            }
        }
        // Alias columns: the first visible value fills the slot,
        // a second DIFFERING alias value is real data, not a
        // duplicate — preserve it as a custom field (the same
        // mechanism extra/duplicate columns use) instead of
        // dropping it because both names are "consumed".
        let website = g("website");
        if !has_no_visible_characters(&website) && website.trim() != url.trim() {
            extra_fields.extend(super::extra_url_fields(&[website.trim().to_string()]));
        }
        let otp_alias = normalize_totp(&g("one-time password"));
        if !otp_alias.is_empty() && otp_alias != totp {
            extra_fields.push(field("One-time password", otp_alias, true));
        }
        // A trashed/archived row must not come back live.
        let flagged = |k: &str| matches!(g(k).trim().to_lowercase().as_str(), "true" | "yes" | "1");
        if flagged("trashed") || flagged("archived") {
            skipped.push(format!(
                "Skipped \"{title}\" — it was in the trash or archived in 1Password."
            ));
            continue;
        }
        if type_col.contains("document") {
            warnings.push(format!(
                "\"{title}\" was imported as a note, but its document file couldn't come with it. Documents can't be moved into AetherVault, so save the file from 1Password separately if you still need it."
            ));
        }
        // The type column names every 1Password category, not
        // just the modelled ones: a bank account, server, SSH
        // key or API credential used to fall through to Login
        // and land as a blank login. Identity-shaped types
        // become identities, the rest notes with a warning;
        // their columns are already kept as custom fields.
        let type_squashed: String = type_col.chars().filter(|c| c.is_alphanumeric()).collect();
        let category = if type_col.contains("document") || type_squashed == "006" {
            Category::Note
        } else if type_col.contains("identity")
            || type_col.contains("passport")
            || type_col.contains("driver")
            || type_col.contains("social security")
            || type_squashed == "004"
        {
            Category::Identity
        } else if type_col.contains("credit") || type_col.contains("card") || type_squashed == "002"
        {
            Category::Card
        } else if (type_col.contains("note") || type_squashed == "003")
            && username.is_empty()
            && password.is_empty()
        {
            Category::Note
        } else if type_col.contains("note") {
            // A secure note carrying credential columns: the
            // login slots are where those stay visible.
            Category::Login
        } else if type_squashed.is_empty()
            || type_squashed == "001"
            || type_squashed == "005"
            || type_col.contains("login")
            || type_col.contains("password")
            || type_col.contains("email account")
        {
            Category::Login
        } else {
            warnings.push(format!(
                "\"{title}\" was imported as a note. AetherVault has no matching category for this 1Password item, so its fields were kept on the note instead of making a blank login."
            ));
            Category::Note
        };
        let mut e = entry(category, &title, fav, tags, notes, now, now);
        e.username = username;
        e.password = Some(password);
        e.url = url;
        e.totp_secret = Some(totp);
        e.password_updated_at = Some(now);
        e.custom_fields = extra_fields;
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
    fn login_field_extras_and_password_history_survive() {
        let data = json!({"items": [{"categoryUuid": "001",
        "overview": {"title": "Site"},
        "details": {
            "loginFields": [
                {"designation": "username", "name": "username", "value": "first"},
                {"designation": "username", "name": "second username", "value": "second"},
                {"name": "PIN", "type": "concealed", "value": "1234"},
                {"designation": "password", "name": "password", "value": "current"}
            ],
            "passwordHistory": [{"value": "old-pass", "time": 1700000000}]
        }}]});
        let r = import(&data.to_string()).unwrap();
        let e = &r.entries[0];
        assert_eq!(e.username, "first");
        assert!(e.custom_fields.iter().any(|f| f.value == "second"));
        assert!(e
            .custom_fields
            .iter()
            .any(|f| f.label == "PIN" && f.value == "1234" && f.hidden));
        assert_eq!(e.password_history.len(), 1);
        assert_eq!(e.password_history[0].password, "old-pass");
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
    fn compact_mm_yyyy_card_expiry_is_normalized() {
        // MMYYYY compact ("122030") is the shape some exports
        // use; `normalize_expiry` only read YYYYMM, so it landed
        // raw "122030" — not MM/YY, and `valid_expiry` rejects
        // it the first time the card is edited.
        let data = json!({"items": [{"categoryUuid": "002", "overview": {"title": "Card"},
            "details": {"sections": [{"fields": [
                {"id": "ccnum", "title": "Card Number", "value": {"string": "4111111111111111"}},
                {"id": "expiry", "title": "Expiry", "value": {"string": "122030"}}]}]}}]});
        let r = import(&data.to_string()).unwrap();
        assert_eq!(r.entries[0].card_expiry.as_deref(), Some("12/30"));
    }

    #[test]
    fn dotted_and_spaced_card_expiry_is_normalized() {
        // Dot-separated ("12.28", the shape some European
        // exports use) and space-padded ("12 / 28") expiries
        // land raw — `normalize_expiry` only split on '/' and
        // '-', and a side with a space failed the digit check —
        // and `valid_expiry` rejects the raw value the first
        // time the card is edited. Same failure mode an earlier fix
        // closed for compact MMYYYY.
        for (raw, want) in [
            ("12.28", "12/28"),
            ("12 / 28", "12/28"),
            ("12.2030", "12/30"),
            ("2030.12", "12/30"),
        ] {
            let data = json!({"items": [{"categoryUuid": "002", "overview": {"title": "Card"},
                "details": {"sections": [{"fields": [
                    {"id": "ccnum", "title": "Card Number", "value": {"string": "4111111111111111"}},
                    {"id": "expiry", "title": "Expiry", "value": {"string": raw}}]}]}}]});
            let r = import(&data.to_string()).unwrap();
            assert_eq!(r.entries[0].card_expiry.as_deref(), Some(want), "{raw}");
        }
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
    fn urls_list_and_extra_totp_fields_are_kept() {
        let data = json!({"items": [{"categoryUuid": "001",
        "overview": {"title": "Multi", "url": "https://main.example.com",
            "urls": [{"label": "alt", "href": "https://alt.example.com"},
                     {"href": "https://main.example.com"},
                     "https://third.example.com"]},
        "details": {"loginFields": [{"designation": "username", "value": "u"}],
            "sections": [{"fields": [
                {"title": "One-time password", "value": {"totp": "JBSWY3DPEHPK3PXP"}},
                {"title": "Backup 2FA", "value": {"totp": "GEZDGNBVGY3TQOJQ"}}
            ]}]}}]});
        let r = import(&data.to_string()).unwrap();
        let e = &r.entries[0];
        assert_eq!(e.url, "https://main.example.com");
        assert_eq!(e.totp(), "JBSWY3DPEHPK3PXP");
        let has = |v: &str| e.custom_fields.iter().any(|f| f.value == v);
        assert!(has("https://alt.example.com"));
        assert!(has("https://third.example.com"));
        assert!(e
            .custom_fields
            .iter()
            .any(|f| f.label == "Backup 2FA" && f.value == "GEZDGNBVGY3TQOJQ" && f.hidden));
    }

    #[test]
    fn identity_slots_match_labels_exactly_not_by_substring() {
        let data = json!({"items": [{"categoryUuid": "004",
        "overview": {"title": "Person"},
        "details": {"sections": [{"fields": [
            {"title": "Username", "value": {"string": "ada99"}},
            {"title": "Email address", "value": {"email": "ada@example.com"}},
            {"title": "Company name", "value": {"string": "Acme"}},
            {"title": "First name", "value": {"string": "Ada"}},
            {"title": "Last name", "value": {"string": "Lovelace"}}
        ]}]}}]});
        let r = import(&data.to_string()).unwrap();
        let e = &r.entries[0];
        assert_eq!(e.full_name, "Ada Lovelace");
        assert_eq!(e.email, "ada@example.com");
        assert_eq!(e.address, "");
    }

    #[test]
    fn month_year_expiry_imports_numeric_and_string() {
        // real 1Password card expiry is a monthYear
        // value (YYYYMM), not a string field.
        for value in [json!(203012), json!("203012")] {
            let data = json!({"items": [{"categoryUuid": "002", "overview": {"title": "Card"},
                "details": {"sections": [{"fields": [
                    {"id": "ccnum", "title": "Card Number", "value": {"string": "4111111111111111"}},
                    {"id": "expiry", "title": "Expiry", "value": {"monthYear": value}}]}]}}]});
            let r = import(&data.to_string()).unwrap();
            assert_eq!(r.entries[0].card_expiry.as_deref(), Some("12/30"));
        }
    }

    #[test]
    fn trashed_items_are_skipped_and_reported_not_live() {
        let data = json!({"items": [
            {"categoryUuid": "001", "trashed": true, "overview": {"title": "Gone"},
             "details": {"loginFields": [{"designation": "username", "value": "u"}]}},
            {"categoryUuid": "001", "overview": {"title": "Kept"},
             "details": {"loginFields": [{"designation": "username", "value": "u"}]}}
        ]});
        let r = import(&data.to_string()).unwrap();
        assert_eq!(r.entries.len(), 1);
        assert_eq!(r.entries[0].title, "Kept");
        assert_eq!(r.skipped.len(), 1);
        assert!(r.skipped[0].contains("Gone"), "{}", r.skipped[0]);
        // CSV rows flagged trashed/archived likewise.
        let csv = "title,url,username,password,notes,otpauth,tags,type,favorite,trashed\n\
                   Gone,,u,p,,,,login,,true\n\
                   Kept,,u,p,,,,login,,false\n";
        let r = import(csv).unwrap();
        assert_eq!(r.entries.len(), 1);
        assert_eq!(r.entries[0].title, "Kept");
        assert_eq!(r.skipped.len(), 1);
    }

    #[test]
    fn unknown_scalar_value_types_are_kept_hidden() {
        let data = json!({"items": [{"categoryUuid": "001", "overview": {"title": "Login"},
        "details": {"loginFields": [{"designation": "username", "value": "u"}],
                    "sections": [{"fields": [
                        {"title": "Card type", "value": {"creditCardType": "visa"}}
                    ]}]}}]});
        let r = import(&data.to_string()).unwrap();
        assert!(r.entries[0]
            .custom_fields
            .iter()
            .any(|f| f.label == "Card type" && f.value == "visa" && f.hidden));
    }

    #[test]
    fn empty_json_is_an_error() {
        assert!(import("{}").is_err());
        assert!(import("[]").is_err());
    }

    #[test]
    fn wrong_source_json_is_skipped_not_blank_logins() {
        // Bitwarden- and Proton-shaped items (and a bare
        // name/username/password list) picked as 1Password
        // must be skipped and reported, never imported as
        // blank logins. An empty overview/details pair with
        // no title is blank too.
        for data in [
            json!({"items": [{"type": 1, "name": "Site",
                "login": {"username": "u", "password": "p"}}]}),
            json!({"items": [{"data": {"type": "login",
                "metadata": {"name": "Site"},
                "content": {"itemUsername": "u", "password": "p"}}}]}),
            json!([{"name": "Site", "username": "u", "password": "p"}]),
            json!({"items": [{"categoryUuid": "001", "overview": {}, "details": {}}]}),
        ] {
            let r = import(&data.to_string()).unwrap();
            assert!(r.entries.is_empty(), "{data}");
            assert_eq!(r.skipped.len(), 1, "{data}");
            assert!(
                r.skipped[0].contains("doesn't look like a 1Password item"),
                "{}",
                r.skipped[0]
            );
        }
        // Mixed file: the real item imports, the foreign one
        // is skipped.
        let data = json!({"items": [
            {"categoryUuid": "001", "overview": {"title": "Real"},
             "details": {"loginFields": [{"designation": "username", "value": "u"}]}},
            {"type": 1, "name": "Foreign", "login": {"username": "x"}}
        ]});
        let r = import(&data.to_string()).unwrap();
        assert_eq!(r.entries.len(), 1);
        assert_eq!(r.entries[0].title, "Real");
        assert_eq!(r.skipped.len(), 1);
        // A recognizable category with a title/URL (no
        // overview/details) still imports.
        let data = json!({"items": [{"category": "login", "title": "Titled",
            "url": "https://x.example.com"}]});
        let r = import(&data.to_string()).unwrap();
        assert_eq!(r.entries.len(), 1);
        assert_eq!(r.entries[0].title, "Titled");
        assert_eq!(r.entries[0].url, "https://x.example.com");
        assert!(r.skipped.is_empty());
    }

    #[test]
    fn invisible_only_login_fields_land_empty() {
        let zw = "\u{200b}";
        let data = json!({"items": [{"categoryUuid": "001",
            "overview": {"title": zw, "url": zw, "tags": [zw, "real-tag"]},
            "details": {"notesPlain": zw,
                "loginFields": [{"designation": "username", "value": zw},
                                {"designation": "password", "value": zw}],
                "passwordHistory": [{"value": zw, "time": 1700000000}]}}]});
        let r = import(&data.to_string()).unwrap();
        let e = &r.entries[0];
        assert_eq!(e.title, "Imported Item");
        assert_eq!(e.username, "");
        assert_eq!(e.password.as_deref(), Some(""));
        assert_eq!(e.url, "");
        assert_eq!(e.notes, "");
        assert_eq!(e.tags, vec!["real-tag".to_string()]);
        assert!(e.password_history.is_empty());
    }

    #[test]
    fn csv_differing_alias_columns_are_preserved_not_dropped() {
        // url+website and otpauth+one-time password are alias
        // pairs: first fills the slot, a second differing value
        // used to vanish (both names are "consumed").
        let csv = "title,url,website,username,password,notes,otpauth,one-time password,tags,type,favorite,trashed\n\
                   Site,https://a.example.com,https://b.example.com,u,p,,JBSWY3DPEHPK3PXP,GEZDGNBVGY3TQOJQ,,login,,false\n";
        let r = import(csv).unwrap();
        let e = &r.entries[0];
        assert_eq!(e.url, "https://a.example.com");
        assert_eq!(e.totp(), "JBSWY3DPEHPK3PXP");
        assert!(e
            .custom_fields
            .iter()
            .any(|f| f.label == "Additional URL" && f.value == "https://b.example.com"));
        assert!(e.custom_fields.iter().any(|f| {
            f.label == "One-time password" && f.value == "GEZDGNBVGY3TQOJQ" && f.hidden
        }));
        // Same value in both aliases: no duplicate field. Alias
        // alone still fills the slot.
        let csv = "title,url,website,username,password,notes,otpauth,one-time password,tags,type,favorite,trashed\n\
                   Site,https://a.example.com,https://a.example.com,u,p,,,JBSWY3DPEHPK3PXP,,login,,false\n\
                   Two,,https://only.example.com,u,p,,,,,login,,false\n";
        let r = import(csv).unwrap();
        assert!(r.entries[0].custom_fields.is_empty());
        assert_eq!(r.entries[0].totp(), "JBSWY3DPEHPK3PXP");
        assert_eq!(r.entries[1].url, "https://only.example.com");
        assert!(r.entries[1].custom_fields.is_empty());
    }

    #[test]
    fn csv_invisible_only_fields_land_empty() {
        let zw = "\u{200b}";
        let csv = format!(
            "title,url,username,password,notes,otpauth,tags,type,favorite,trashed\n{zw},{zw},{zw},{zw},{zw},,{zw},login,,false\n"
        );
        let r = import(&csv).unwrap();
        let e = &r.entries[0];
        assert_eq!(e.title, "Imported Login");
        assert_eq!(e.username, "");
        assert_eq!(e.password.as_deref(), Some(""));
        assert_eq!(e.url, "");
        assert_eq!(e.notes, "");
        assert!(e.tags.is_empty());
    }

    #[test]
    fn keeps_unix_second_item_timestamps() {
        let data = json!({"items": [{"categoryUuid": "001", "createdAt": 1609459200, "updatedAt": 1640995200,
            "overview": {"title": "Timed"}, "details": {"loginFields": [{"designation": "username", "value": "u"}]}}]});
        let r = import(&data.to_string()).unwrap();
        assert_eq!(r.entries[0].created_at, 1609459200000);
        assert_eq!(r.entries[0].updated_at, 1640995200000);
    }

    #[test]
    fn invisible_only_unknown_scalar_does_not_land_in_card_slot() {
        let zw = "\u{200b}";
        let data = json!({"items": [{"categoryUuid": "002", "overview": {"title": "Card"},
        "details": {"sections": [{"fields": [
            {"id": "ccnum", "title": "Card Number", "value": {"string": "4111111111111111"}},
            {"id": "cardholder", "title": "Cardholder", "value": {"creditCardType": zw}}
        ]}]}}]});
        let r = import(&data.to_string()).unwrap();
        let e = &r.entries[0];
        assert_eq!(e.category, Category::Card);
        assert!(e.cardholder_name.is_empty());
    }

    #[test]
    fn invisible_only_object_leaf_does_not_land_as_custom_field() {
        let zw = "\u{200b}";
        let data = json!({"items": [{"categoryUuid": "001", "overview": {"title": "Login"},
        "details": {"loginFields": [{"designation": "username", "value": "u"}],
                    "sections": [{"fields": [
                        {"title": "Address", "value": {"street": zw}}
                    ]}]}}]});
        let r = import(&data.to_string()).unwrap();
        let e = &r.entries[0];
        assert!(!e
            .custom_fields
            .iter()
            .any(|f| has_no_visible_characters(&f.value)));
    }

    #[test]
    fn card_slot_duplicates_hidden_and_consumed_excluded() {
        let data = json!({"items": [{"categoryUuid": "002", "overview": {"title": "Card"},
        "details": {"sections": [{"fields": [
            {"id": "ccnum", "title": "number", "value": {"string": "4111111111111111"}},
            {"id": "ccnum", "title": "number", "value": {"string": "5500005555555559"}},
            {"title": "Recovery code", "value": {"string": "REC-9"}},
            {"title": "Bank", "value": {"string": "Example Bank"}}
        ]}]}}]});
        let r = import(&data.to_string()).unwrap();
        let e = &r.entries[0];
        assert_eq!(e.card_number, "4111111111111111");
        // Consumed slot value excluded from custom fields; the
        // duplicate stays, hidden despite the innocent label.
        assert!(!e
            .custom_fields
            .iter()
            .any(|f| f.value == "4111111111111111"));
        assert!(e
            .custom_fields
            .iter()
            .any(|f| f.value == "5500005555555559" && f.hidden));
        assert!(e
            .custom_fields
            .iter()
            .any(|f| f.label == "Recovery code" && f.hidden));
        assert!(e
            .custom_fields
            .iter()
            .any(|f| f.label == "Bank" && !f.hidden));
        // Duplicate password-designated login field hidden too.
        let data = json!({"items": [{"categoryUuid": "001", "overview": {"title": "Site"},
        "details": {"loginFields": [
            {"designation": "password", "name": "password", "value": "current"},
            {"designation": "password", "name": "second", "value": "other-secret"}
        ]}}]});
        let r = import(&data.to_string()).unwrap();
        assert!(r.entries[0]
            .custom_fields
            .iter()
            .any(|f| f.value == "other-secret" && f.hidden));
    }

    #[test]
    fn document_items_warn_and_history_truncation_warns() {
        let history: Vec<_> = (0..16)
            .map(|i| json!({"value": format!("old-{i}"), "time": 1700000000}))
            .collect();
        let data = json!({"items": [
            {"categoryUuid": "006", "overview": {"title": "Passport scan"},
             "details": {"notesPlain": "scan", "documentAttributes": {"fileName": "passport.pdf"}}},
            {"categoryUuid": "001", "overview": {"title": "Site"},
             "details": {"loginFields": [{"designation": "password", "value": "pw"}],
                         "passwordHistory": history}}
        ]});
        let r = import(&data.to_string()).unwrap();
        assert_eq!(r.entries[0].category, Category::Note);
        assert_eq!(r.entries[1].password_history.len(), 15);
        assert!(
            r.warnings.iter().any(|w| w.contains("document file")),
            "{:?}",
            r.warnings
        );
        assert!(
            r.warnings.iter().any(|w| w.contains("newest 15")),
            "{:?}",
            r.warnings
        );
    }

    #[test]
    fn categories_007_and_up_import_as_notes_not_blank_logins() {
        let data = json!({"items": [
            {"categoryUuid": "007", "overview": {"title": "Bank"},
             "details": {"sections": [{"fields": [
                 {"title": "Account number", "value": {"concealed": "12345678"}},
                 {"title": "Bank name", "value": {"string": "Example Bank"}}]}]}},
            {"categoryUuid": "112", "overview": {"title": "API key"},
             "details": {"sections": [{"fields": [
                 {"title": "Credential", "value": {"concealed": "sk-live-123"}}]}]}},
            {"categoryUuid": "PASSPORT", "overview": {"title": "Passport"},
             "details": {"sections": [{"fields": [
                 {"title": "Passport number", "value": {"string": "X1234567"}},
                 {"title": "First name", "value": {"string": "Ada"}}]}]}},
            // No overview/details at all: a bare 007 item with a
            // title is still a 1Password item, not unrecognizable.
            {"categoryUuid": "007", "title": "Bare"}
        ]});
        let r = import(&data.to_string()).unwrap();
        assert_eq!(r.entries.len(), 4, "{:?}", r.skipped);
        assert_eq!(r.entries[0].category, Category::Note);
        assert!(r.entries[0]
            .custom_fields
            .iter()
            .any(|f| f.value == "12345678" && f.hidden));
        assert_eq!(r.entries[1].category, Category::Note);
        assert!(r.entries[1]
            .custom_fields
            .iter()
            .any(|f| f.value == "sk-live-123" && f.hidden));
        assert_eq!(r.entries[2].category, Category::Identity);
        assert_eq!(r.entries[2].id_number, "X1234567");
        assert_eq!(r.entries[3].category, Category::Note);
        assert_eq!(
            r.warnings
                .iter()
                .filter(|w| w.contains("imported as a note"))
                .count(),
            3,
            "{:?}",
            r.warnings
        );
    }

    #[test]
    fn csv_wrong_source_and_other_types() {
        // Chrome / LastPass / title-only files are not
        // 1Password exports, however many shared words.
        for csv in [
            "name,url,username,password,note\nSite,https://x.example.com,u,p,\n",
            "url,username,password,extra,name,grouping,fav\nhttps://x.example.com,u,p,,Site,,0\n",
            "title,notes\nSite,hello\n",
            "folder,favorite,type,name,notes,fields,reprompt,login_uri,login_username,login_password\n,,login,Site,,,,https://x.example.com,u,p\n",
        ] {
            assert!(import(csv).is_err(), "{csv}");
        }
        // Other 1Password types in a real export: note or
        // identity, never a blank login.
        let r = import(
            "title,url,username,password,notes,type,Account number\n\
             Bank,,,,,Bank Account,12345678\n\
             Passport,,,,,Passport,\n\
             Site,https://x.example.com,u,p,,Login,\n",
        )
        .unwrap();
        assert_eq!(r.entries[0].category, Category::Note);
        assert!(r.entries[0]
            .custom_fields
            .iter()
            .any(|f| f.value == "12345678"));
        assert_eq!(r.entries[1].category, Category::Identity);
        assert_eq!(r.entries[2].category, Category::Login);
        assert_eq!(r.entries[2].username, "u");
        assert!(r.warnings.iter().any(|w| w.contains("Bank")));
    }

    #[test]
    fn csv_unknown_extra_hidden_and_document_warns() {
        let r = import(
            "title,url,username,password,notes,type,Mystery\nDoc,,,,note,Document,mystery-value\n",
        )
        .unwrap();
        assert_eq!(r.entries[0].category, Category::Note);
        assert!(r.entries[0]
            .custom_fields
            .iter()
            .any(|f| f.label == "Mystery" && f.hidden));
        assert!(r.warnings.iter().any(|w| w.contains("document file")));
    }
}
