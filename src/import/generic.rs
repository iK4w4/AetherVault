//! One importer for the CSV exports of LastPass, KeePassXC, Chrome,
//! Firefox, Safari / Apple Passwords and Dashlane — told apart by
//! their header rows.

use super::csv::{parse_rows, Columns};
use super::time::parse_imported_time_str;
use super::{check_size, field, normalize_expiry, normalize_totp, ImportResult, Imported};
use crate::logic::ids::{new_id, now_ms};
use crate::logic::validate::has_no_visible_characters;
use crate::model::{Category, VaultEntry};

#[derive(Clone, Copy, PartialEq)]
enum Kind {
    KeePassXc,
    LastPass,
    Safari,
    Chrome,
    Dashlane,
    Firefox,
}

struct Map {
    kind: Kind,
    title: &'static str,
    notes: &'static str,
    totp: &'static str,
    group: &'static str,
    fav: &'static str,
}

fn detect(c: &Columns) -> Option<Map> {
    let all = |ks: &[&str]| ks.iter().all(|k| c.has(k));
    let m = |kind, title, notes, totp, group, fav| {
        Some(Map {
            kind,
            title,
            notes,
            totp,
            group,
            fav,
        })
    };
    if all(&["group", "title"]) {
        m(Kind::KeePassXc, "title", "notes", "totp", "group", "")
    } else if all(&["url", "extra", "grouping"]) {
        m(Kind::LastPass, "name", "extra", "totp", "grouping", "fav")
    } else if all(&["title", "url", "username", "password", "otpauth"]) {
        m(Kind::Safari, "title", "notes", "otpauth", "", "")
    } else if all(&["title", "url", "username", "password"])
        && !c.has("username2")
        && !c.has("name")
    {
        m(Kind::Safari, "title", "notes", "", "", "")
    } else if all(&["name", "url", "username", "password"]) {
        m(Kind::Chrome, "name", "note", "", "", "")
    } else if all(&["title", "username2", "url", "password"]) {
        let totp = ["otpsecret", "otpurl", "totp"]
            .into_iter()
            .find(|n| c.has(n))
            .unwrap_or("");
        m(Kind::Dashlane, "title", "note", totp, "category", "")
    } else if all(&["url", "username", "password", "httprealm"]) {
        m(Kind::Firefox, "", "", "", "", "")
    } else {
        None
    }
}

/// `new URL(url).hostname`, or `None` when it isn't a URL.
fn hostname(url: &str) -> Option<String> {
    let (scheme, rest) = url.split_once("://")?;
    if scheme.is_empty()
        || !scheme
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '+' | '.' | '-'))
    {
        return None;
    }
    let host = rest.split(['/', '?', '#']).next()?;
    let host = host.rsplit('@').next()?;
    let host = if host.starts_with('[') {
        host
    } else {
        host.split(':').next()?
    };
    Some(host.to_lowercase())
}

/// A LastPass secure note's structured body. LastPass packs
/// typed notes into the `extra` cell as `NoteType:Credit Card`
/// followed by `Key:Value` lines (card number, security code,
/// bank account number, passport number, …). Landing that blob
/// in plain notes put every secret in it into search; instead a
/// credit card becomes a Card entry with real card slots and
/// every other type's pairs become hidden custom fields.
struct StructuredNote {
    is_card: bool,
    fields: Vec<crate::model::CustomField>,
    cardholder: String,
    number: String,
    expiry: String,
    cvv: String,
    pin: String,
}

fn parse_lastpass_structured(notes: &str) -> Option<StructuredNote> {
    let mut lines = notes.lines();
    let first = lines.next()?.trim();
    let note_type = first
        .strip_prefix("NoteType:")
        .or_else(|| first.strip_prefix("notetype:"))?
        .trim()
        .to_string();
    // Key:Value pairs; a line with no plausible key continues
    // the previous value (multi-line Notes), and free text
    // before the first pair is kept as its own pair.
    let mut pairs: Vec<(String, String)> = Vec::new();
    for line in lines {
        let line = line.trim_end_matches('\r');
        let key_end = line.find(':').filter(|&i| {
            let key = &line[..i];
            !key.is_empty()
                && key.len() <= 48
                && key.chars().next().is_some_and(|c| c.is_ascii_alphabetic())
                && key.chars().all(|c| {
                    c.is_ascii_alphanumeric()
                        || matches!(c, ' ' | '/' | '(' | ')' | '&' | '-' | '\'')
                })
        });
        match key_end {
            Some(i) => pairs.push((
                line[..i].trim().to_string(),
                line[i + 1..].trim().to_string(),
            )),
            None if !line.trim().is_empty() => match pairs.last_mut() {
                Some((_, value)) => {
                    if !value.is_empty() {
                        value.push('\n');
                    }
                    value.push_str(line.trim());
                }
                None => pairs.push(("Note".to_string(), line.trim().to_string())),
            },
            None => {}
        }
    }
    let lower_type = note_type.to_lowercase();
    let has = |keys: &[&str]| {
        pairs
            .iter()
            .any(|(k, v)| keys.contains(&k.to_lowercase().as_str()) && !v.is_empty())
    };
    let is_card = lower_type.contains("credit card")
        || (has(&["number", "card number"])
            && has(&["security code", "cvv", "expiration date", "expiry date"]));
    let mut out = StructuredNote {
        is_card,
        fields: Vec::new(),
        cardholder: String::new(),
        number: String::new(),
        expiry: String::new(),
        cvv: String::new(),
        pin: String::new(),
    };
    if !is_card && !has_no_visible_characters(&note_type) && lower_type != "generic" {
        out.fields
            .push(field("Note type", note_type.clone(), false));
    }
    for (key, value) in pairs {
        if has_no_visible_characters(&value) {
            continue;
        }
        let slot = if is_card {
            match key.to_lowercase().as_str() {
                "name on card" | "cardholder name" | "cardholder" => Some(&mut out.cardholder),
                "number" | "card number" => Some(&mut out.number),
                "expiration date" | "expiry date" | "expiration" | "expiry" => {
                    Some(&mut out.expiry)
                }
                "security code" | "cvv" | "cvc" => Some(&mut out.cvv),
                "pin" => Some(&mut out.pin),
                _ => None,
            }
        } else {
            None
        };
        match slot {
            Some(slot) if slot.is_empty() => *slot = value,
            // A duplicate slot value, the card brand, and every
            // non-card pair: hidden, except the brand, which
            // the detail view shows in plain text for cards
            // imported from everywhere else too.
            _ if is_card && key.eq_ignore_ascii_case("type") => {
                out.fields.push(field("Brand", value, false));
            }
            _ => out.fields.push(field(key, value, true)),
        }
    }
    if is_card && !out.expiry.is_empty() {
        out.expiry = normalize_expiry(&out.expiry);
    }
    Some(out)
}

pub fn import(raw: &str) -> Imported {
    check_size(raw)?;
    if raw.trim().is_empty() {
        return Err("That CSV file is empty. Export it again and pick the new file.".into());
    }
    let rows = parse_rows(raw, false);
    if rows.len() < 2 {
        return Err("AetherVault doesn't recognize that CSV file. Check the format you picked above matches the file.".into());
    }
    let cols = Columns::new(&rows[0]);
    let Some(map) = detect(&cols) else {
        return Err("That CSV file doesn't match a LastPass, KeePassXC, Chrome, Firefox, Dashlane, or Safari export. Bitwarden and 1Password have their own options in the list above.".into());
    };
    let now = now_ms();
    // Columns the mapping consumes, built once: the extra-column
    // sweep below is a HashSet lookup per header, not a linear
    // scan of a Vec rebuilt for every row.
    let mut consumed: std::collections::HashSet<&str> = [
        "username",
        "password",
        "url",
        "timecreated",
        "timelastused",
        "timepasswordchanged",
        "created",
        "last modified",
        "totp seed",
        "totpseed",
        "totp_seed",
        "otp seed",
        "totp settings",
    ]
    .into_iter()
    .collect();
    for k in [map.title, map.notes, map.totp, map.group, map.fav] {
        if !k.is_empty() {
            consumed.insert(k);
        }
    }
    match map.kind {
        // Icon is KeePassXC's own artwork, not user data.
        Kind::KeePassXc => {
            consumed.insert("icon");
        }
        Kind::Firefox => consumed.extend(["httprealm", "formactionorigin"]),
        Kind::Dashlane => consumed.extend(["username2", "username3"]),
        _ => {}
    }
    let (mut entries, mut skipped, mut warnings) = (Vec::new(), Vec::new(), Vec::new());
    for (i, r) in rows.iter().enumerate().skip(1) {
        let g = |k: &str| {
            if k.is_empty() {
                String::new()
            } else {
                cols.get(r, k).to_string()
            }
        };
        let (mut username, mut password, mut url) = (g("username"), g("password"), g("url"));
        // A username / password / URL of only invisible paste marks
        // (ZWNJ, zero-width space, BOM, ...) is empty — `trim` misses
        // them, so the old `is_empty` checks kept them and the entry
        // landed with a password nobody can see or retype, a
        // blank-looking username, or an unopenable URL; the same hole
        // the editor closed in runs 28/29/31. Normalize to empty
        // before the row checks below.
        for v in [&mut username, &mut password, &mut url] {
            if has_no_visible_characters(v) {
                v.clear();
            }
        }
        let title_cell = g(map.title);
        let mut notes_cell = g(map.notes);
        if has_no_visible_characters(&notes_cell) {
            notes_cell.clear();
        }
        let totp_cell = g(map.totp);
        let has_note_data = !has_no_visible_characters(&title_cell)
            || !has_no_visible_characters(&notes_cell)
            || !has_no_visible_characters(&totp_cell);
        if username.is_empty() && password.is_empty() && url.is_empty() && !has_note_data {
            skipped.push(format!("Row {} was skipped. It was empty.", i + 1));
            continue;
        }
        let note_only = username.is_empty() && password.is_empty() && url.is_empty();
        let lastpass_note = map.kind == Kind::LastPass && url.trim() == "http://sn";
        let mut title = g(map.title);
        // A title of only invisible paste marks (ZWNJ, zero-width
        // space, BOM, ...) is no title at all — `trim` misses
        // them, so the old `is_empty` check kept the invisible
        // title and the entry landed with a title nobody can see,
        // the same hole the editor closed earlier. Fall back to
        // the host / URL / "Imported Login" instead.
        if has_no_visible_characters(&title) {
            title = match hostname(&url) {
                Some(h) if !has_no_visible_characters(&h) => h,
                _ if !url.is_empty() => url.clone(),
                _ => "Imported Login".to_string(),
            };
        }
        let group = g(map.group).trim().to_string();
        // A group of only invisible paste marks (ZWNJ, zero-width
        // space, BOM, ...) is not a tag — `trim` misses them, so
        // the old check kept it and the entry landed with an
        // invisible tag chip, unseeable and unremovable by name;
        // same hole the editor closed for typed tags earlier.
        let group = if has_no_visible_characters(&group) {
            String::new()
        } else {
            group
        };
        // TOTP Seed column (KeePassXC and friends) fills the
        // TOTP slot; it must not land as a plain searchable
        // custom field.
        // Every seed-alias column's visible value, in alias
        // order: the first fills the slot (below), a second
        // DIFFERING alias value is preserved as a hidden custom
        // field instead of dropped — all four names are
        // "consumed", so the extra-column sweep never sees them.
        // Invisible-only candidates are skipped, like the other
        // importers' first-nonempty picks: the first seed column
        // holding only paste marks must not win over a real
        // secret in a later column.
        let seed_aliases: Vec<(&str, String)> = ["totp seed", "totpseed", "totp_seed", "otp seed"]
            .into_iter()
            .map(|k| (k, g(k)))
            .filter(|(_, v)| !has_no_visible_characters(v))
            .collect();
        let mut seed = seed_aliases
            .first()
            .map(|(_, v)| v.clone())
            .unwrap_or_default();
        // A TOTP seed / secret of only invisible paste marks
        // (ZWNJ, zero-width space, BOM, ...) is no secret — `trim`
        // misses them, so the old check kept it and it landed as the
        // entry's TOTP secret while code generation strips it to
        // empty: `has_totp()` said yes, no code ever generated. Same
        // hole runs 40/41 closed for the other imported fields.
        if has_no_visible_characters(&seed) {
            seed.clear();
        }
        let mut totp_value = g(map.totp);
        if has_no_visible_characters(&totp_value) {
            totp_value.clear();
        }
        let totp_from_seed = totp_value.trim().is_empty() && !seed.is_empty();
        if totp_from_seed {
            totp_value = seed.clone();
        }
        // KeePassXC TOTP Settings ("60;8" or with algorithm):
        // fold them into an otpauth URI so codes use the right
        // period/digits instead of silently using defaults.
        // Settings that cannot be folded exactly — no seed to
        // attach them to, the TOTP cell already an otpauth URI
        // (whose own parameters win), an out-of-range or
        // unreadable part, extra parts — are preserved as a
        // hidden field with a warning, never dropped because
        // the column counts as "consumed".
        let totp_settings = g("totp settings");
        let mut preserved_totp_settings = false;
        if !has_no_visible_characters(&totp_settings) {
            let parts: Vec<&str> = totp_settings.split(';').map(str::trim).collect();
            let period = match parts.first() {
                Some(v) if !v.is_empty() => {
                    v.parse::<u32>().ok().filter(|p| (1..=86400).contains(p))
                }
                _ => None,
            };
            let digits = match parts.get(1) {
                Some(v) if !v.is_empty() => v.parse::<u32>().ok().filter(|d| (6..=8).contains(d)),
                _ => None,
            };
            let algorithm = match parts.get(2) {
                Some(v) if !v.is_empty() => {
                    let a: String = v
                        .to_uppercase()
                        .chars()
                        .filter(|c| c.is_ascii_alphanumeric())
                        .collect();
                    matches!(a.as_str(), "SHA1" | "SHA256" | "SHA512").then_some(a)
                }
                _ => None,
            };
            let part_ok =
                |idx: usize, parsed: bool| parts.get(idx).is_none_or(|v| v.is_empty()) || parsed;
            let foldable = !totp_value.trim().is_empty()
                && !totp_value.trim().to_lowercase().starts_with("otpauth://")
                && parts.len() <= 3
                && part_ok(0, period.is_some())
                && part_ok(1, digits.is_some())
                && part_ok(2, algorithm.is_some())
                && (period.is_some() || digits.is_some() || algorithm.is_some());
            if foldable {
                let mut uri = format!(
                    "otpauth://totp/Imported?secret={}",
                    totp_value.trim().replace(' ', "")
                );
                if let Some(period) = period {
                    uri.push_str(&format!("&period={period}"));
                }
                if let Some(digits) = digits {
                    uri.push_str(&format!("&digits={digits}"));
                }
                if let Some(algorithm) = algorithm {
                    uri.push_str(&format!("&algorithm={algorithm}"));
                }
                totp_value = uri;
            } else {
                preserved_totp_settings = true;
            }
        }
        let mut extra = Vec::new();
        if preserved_totp_settings {
            extra.push(field("TOTP Settings", totp_settings.clone(), true));
            warnings.push(format!(
                "\"{title}\" was imported, but its TOTP settings ({}) couldn't be applied to its 2FA secret. They are kept as a hidden field on the entry.",
                totp_settings.trim()
            ));
        }
        if !totp_from_seed && !seed.is_empty() && seed.trim() != totp_value.trim() {
            extra.push(field("TOTP Seed", seed.clone(), true));
        }
        // Second (and further) seed-alias values that differ
        // from both the chosen seed and the TOTP slot: hidden
        // custom fields under their own column name, deduped.
        for (alias, value) in seed_aliases.iter().skip(1) {
            let v = value.trim();
            if v == seed.trim()
                || v == totp_value.trim()
                || extra.iter().any(|f| f.value.trim() == v)
            {
                continue;
            }
            let label = cols
                .headers()
                .find(|(lower, _)| lower == alias)
                .map(|(_, orig)| orig.to_string())
                .filter(|orig| !has_no_visible_characters(orig))
                .unwrap_or_else(|| "TOTP Seed".to_string());
            extra.push(field(label, value.clone(), true));
        }
        // Preserve everything the mapping does not consume:
        // unknown columns, duplicate headers (2nd+ occurrence —
        // Columns::get only ever reads the first), and cells
        // beyond the header row. Unknown extras are hidden by
        // default: the importer cannot know a column it does
        // not recognise is safe to index, and a duplicate of a
        // known column may hold the secret the first one did
        // not. Known mapped extras (HTTP realm, secondary
        // usernames) stay visible below.
        {
            let mut seen: std::collections::HashSet<&str> = std::collections::HashSet::new();
            for (idx, (lower, orig)) in cols.headers().enumerate() {
                let duplicate = !seen.insert(lower);
                if !duplicate && consumed.contains(lower) {
                    continue;
                }
                let v = r.get(idx).cloned().unwrap_or_default();
                // An extra-column value of only invisible paste
                // marks (ZWNJ, zero-width space, BOM, ...) is no
                // value — `trim` misses them, so the old `is_empty`
                // check kept it and it landed as a custom field
                // nobody can see, the same hole the editor closed
                // for typed custom fields in runs 32/36; import
                // bypassed the editor.
                if has_no_visible_characters(&v) {
                    continue;
                }
                let label = if has_no_visible_characters(orig) {
                    format!("Extra column {}", idx + 1)
                } else {
                    orig.to_string()
                };
                extra.push(field(label, v, true));
            }
            for (idx, v) in r.iter().enumerate().skip(cols.headers().count()) {
                if !has_no_visible_characters(v) {
                    // Overflow cells have no header to judge:
                    // hidden by default, out of search.
                    extra.push(field(format!("Extra column {}", idx + 1), v.clone(), true));
                }
            }
        }
        if map.kind == Kind::Firefox {
            // The realm / form origin say which login form the
            // password belongs to; there is no entry field for
            // them, so they land as custom fields.
            let realm = g("httprealm");
            if !has_no_visible_characters(&realm) {
                extra.push(field("HTTP realm", realm, false));
            }
            let origin = g("formactionorigin");
            if !has_no_visible_characters(&origin) {
                extra.push(field("Form action origin", origin, false));
            }
        }
        if map.kind == Kind::Dashlane {
            let (u2, u3) = (g("username2"), g("username3"));
            if !has_no_visible_characters(&u2) {
                extra.push(field("Secondary username", u2, false));
            }
            if !has_no_visible_characters(&u3) {
                extra.push(field("Third username", u3, false));
            }
        }
        // LastPass structured secure notes (NoteType:…) become
        // a Card or hidden fields, never a searchable notes blob.
        let structured = if map.kind == Kind::LastPass {
            parse_lastpass_structured(&notes_cell)
        } else {
            None
        };
        let time = |k: &str| {
            if cols.has(k) {
                parse_imported_time_str(&g(k))
            } else {
                None
            }
        };
        // Firefox: timeCreated/timeLastUsed. KeePassXC:
        // Created/Last Modified.
        let created = time("timecreated")
            .or_else(|| time("created"))
            .unwrap_or(now);
        let updated = time("timelastused")
            .or_else(|| time("last modified"))
            .unwrap_or(created);
        let pw_updated = time("timepasswordchanged").unwrap_or(updated);
        let mut e = VaultEntry::new(
            if structured.as_ref().is_some_and(|s| s.is_card) {
                Category::Card
            } else if note_only || lastpass_note || structured.is_some() {
                Category::Note
            } else {
                Category::Login
            },
            created,
        );
        e.id = new_id();
        e.title = title;
        e.favorite = g(map.fav) == "1" || g(map.fav).to_lowercase() == "true";
        e.tags = if group.is_empty() {
            vec![]
        } else {
            vec![group]
        };
        e.notes = if structured.is_some() {
            String::new()
        } else {
            notes_cell
        };
        e.custom_fields = extra;
        if let Some(structured) = structured {
            e.custom_fields.extend(structured.fields);
            e.cardholder_name = structured.cardholder;
            e.card_number = structured.number;
            e.card_expiry = Some(structured.expiry);
            e.card_cvv = Some(structured.cvv);
            if !structured.pin.is_empty() {
                e.card_pin = Some(structured.pin);
            }
        }
        e.username = username;
        e.password = Some(password);
        e.url = if lastpass_note { String::new() } else { url };
        e.totp_secret = Some(normalize_totp(&totp_value));
        e.password_updated_at = Some(pw_updated);
        e.created_at = created;
        e.updated_at = updated;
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
    //! Ported from importers.test.ts (generic CSV cases).
    use super::*;

    fn run(lines: &[&str]) -> ImportResult {
        import(&lines.join("\n")).unwrap_or_else(|e| panic!("{e:?}"))
    }

    #[test]
    fn keepassxc_group_as_tag_and_totp() {
        let r = run(&[
            "Group,Title,Username,Password,URL,Notes,TOTP",
            "Web,K Site,kuser,kpass,https://k.example.com,note,JBSWY3DPEHPK3PXP",
        ]);
        assert_eq!(r.entries[0].title, "K Site");
        assert_eq!(r.entries[0].tags, vec!["Web".to_string()]);
        assert_eq!(r.entries[0].totp(), "JBSWY3DPEHPK3PXP");
    }

    #[test]
    fn note_only_rows_and_sensitive_extra_columns_survive() {
        let r = run(&[
            "Group,Title,Username,Password,URL,Notes,TOTP,Recovery Code",
            "Web,Only Note,,,,secret note,JBSWY3DPEHPK3PXP,REC-123",
        ]);
        assert_eq!(r.entries.len(), 1);
        assert_eq!(r.entries[0].category, Category::Note);
        assert_eq!(r.entries[0].notes, "secret note");
        let recovery = r.entries[0]
            .custom_fields
            .iter()
            .find(|f| f.label == "Recovery Code")
            .expect("recovery field");
        assert!(recovery.hidden);
    }

    #[test]
    fn lastpass_headers() {
        let r = run(&[
            "url,username,password,extra,name,grouping,fav",
            "https://l.example.com,luser,lpass,lnote,L Site,LG,1",
        ]);
        assert_eq!(r.entries[0].title, "L Site");
        assert!(r.entries[0].favorite);
        assert_eq!(r.entries[0].notes, "lnote");
    }

    #[test]
    fn lastpass_totp_column_imports() {
        let r = run(&[
            "url,username,password,totp,extra,name,grouping,fav",
            "https://l.example.com,luser,lpass,JBSWY3DPEHPK3PXP,lnote,L Site,LG,1",
        ]);
        assert_eq!(r.entries[0].totp(), "JBSWY3DPEHPK3PXP");
    }

    #[test]
    fn keepassxc_dates_and_extra_attributes_import() {
        let r = run(&[
            "Group,Title,Username,Password,URL,Notes,TOTP,Last Modified,Created,Recovery Email",
            "Web,K Site,kuser,kpass,https://k.example.com,note,JBSWY3DPEHPK3PXP,2024-01-01T00:00:00Z,2023-01-01T00:00:00Z,k@example.com",
        ]);
        assert_eq!(r.entries[0].created_at, 1672531200000);
        assert_eq!(r.entries[0].updated_at, 1704067200000);
        assert!(r.entries[0]
            .custom_fields
            .iter()
            .any(|f| f.label == "Recovery Email" && f.value == "k@example.com"));
    }

    #[test]
    fn firefox_realm_and_form_origin_import() {
        let r = run(&[
            "url,username,password,httpRealm,formActionOrigin,guid,timeCreated",
            "https://f.example.com,fuser,fpass,Members Area,https://f.example.com/login,,1609459200000",
        ]);
        assert!(r.entries[0]
            .custom_fields
            .iter()
            .any(|f| f.label == "HTTP realm" && f.value == "Members Area"));
        assert!(r.entries[0].custom_fields.iter().any(|f| {
            f.label == "Form action origin" && f.value == "https://f.example.com/login"
        }));
    }

    #[test]
    fn keeps_rows_after_an_unquoted_quote_inside_a_field() {
        let r = run(&[
            "url,username,password,extra,name,grouping,fav",
            "https://q.example.com,quser,my\"pass,,Q Site,,0",
            "https://r.example.com,ruser,rpass,,R Site,,0",
        ]);
        assert_eq!(r.entries.len(), 2);
        assert_eq!(r.entries[0].password(), "my\"pass");
        assert_eq!(r.entries[1].title, "R Site");
    }

    #[test]
    fn firefox_title_from_the_host() {
        let r = run(&[
            "url,username,password,httpRealm,formActionOrigin,guid,timeCreated",
            "https://f.example.com/login,fuser,fpass,,https://f.example.com,,1",
        ]);
        assert_eq!(r.entries[0].title, "f.example.com");
    }

    #[test]
    fn title_of_only_invisible_marks_falls_back_to_host() {
        let r = run(&[
            "Group,Title,Username,Password,URL,Notes,TOTP",
            "Web,\u{200c}\u{200b},kuser,kpass,https://k.example.com,,",
        ]);
        assert_eq!(r.entries[0].title, "k.example.com");
    }

    #[test]
    fn invisible_only_credentials_and_notes_land_empty() {
        let r = run(&[
            "Group,Title,Username,Password,URL,Notes,TOTP",
            "Web,Visible Site,\u{200c}\u{200b},\u{200c}\u{200b}\u{200c}\u{200b}\u{200c}\u{200b}\u{200c}\u{200b},\u{200c},\u{200c},",
        ]);
        assert_eq!(r.entries.len(), 1);
        assert_eq!(r.entries[0].title, "Visible Site");
        assert!(r.entries[0].username.is_empty());
        assert!(r.entries[0].password().is_empty());
        assert!(r.entries[0].url.is_empty());
        assert!(r.entries[0].notes.is_empty());
    }

    #[test]
    fn row_with_only_invisible_credentials_is_skipped() {
        let r = run(&[
            "Group,Title,Username,Password,URL,Notes,TOTP",
            "Web,,\u{200c},\u{200b},,,",
        ]);
        assert_eq!(r.entries.len(), 0);
        assert_eq!(r.skipped.len(), 1);
    }

    #[test]
    fn row_with_only_an_invisible_title_is_skipped() {
        let r = run(&[
            "Group,Title,Username,Password,URL,Notes,TOTP",
            "Web,\u{200c},,,,,",
        ]);
        assert_eq!(r.entries.len(), 0);
        assert_eq!(r.skipped.len(), 1);
    }

    #[test]
    fn invisible_only_first_seed_column_does_not_hide_real_second_seed() {
        // The seed pick scans several column names in order; an
        // invisible-only value in the first ("totp seed") must not
        // win over a real secret in a later one ("totpseed") — the
        // pick cleared the invisible value and the real seed was
        // lost, so the entry landed with no TOTP at all.
        let r = run(&[
            "Group,Title,Username,Password,URL,Notes,TOTP,totp seed,totpseed",
            "Web,Seed Site,suser,spass,https://s.example.com,,,\u{200c},JBSWY3DPEHPK3PXP",
        ]);
        assert_eq!(r.entries.len(), 1);
        assert_eq!(r.entries[0].totp(), "JBSWY3DPEHPK3PXP");
    }

    #[test]
    fn differing_totp_seed_alias_columns_are_preserved_not_dropped() {
        // All seed-alias names are "consumed", so a second
        // differing seed used to vanish.
        let r = run(&[
            "Group,Title,Username,Password,URL,Notes,TOTP,TOTP Seed,totpseed,otp seed",
            "Web,Seed Site,suser,spass,https://s.example.com,,,JBSWY3DPEHPK3PXP,GEZDGNBVGY3TQOJQ,JBSWY3DPEHPK3PXP",
        ]);
        let e = &r.entries[0];
        assert_eq!(e.totp(), "JBSWY3DPEHPK3PXP");
        assert!(e
            .custom_fields
            .iter()
            .any(|f| { f.label == "totpseed" && f.value == "GEZDGNBVGY3TQOJQ" && f.hidden }));
        // The alias repeating the chosen seed adds no duplicate.
        assert_eq!(
            e.custom_fields
                .iter()
                .filter(|f| f.value == "JBSWY3DPEHPK3PXP")
                .count(),
            0
        );
        // TOTP column filled too: both differing seeds survive.
        let r = run(&[
            "Group,Title,Username,Password,URL,Notes,TOTP,TOTP Seed,totp_seed",
            "Web,Seed Site,suser,spass,https://s.example.com,,AAAAAAAAAAAAAAAA,JBSWY3DPEHPK3PXP,GEZDGNBVGY3TQOJQ",
        ]);
        let e = &r.entries[0];
        assert_eq!(e.totp(), "AAAAAAAAAAAAAAAA");
        assert!(e
            .custom_fields
            .iter()
            .any(|f| f.value == "JBSWY3DPEHPK3PXP" && f.hidden));
        assert!(e
            .custom_fields
            .iter()
            .any(|f| f.value == "GEZDGNBVGY3TQOJQ" && f.hidden));
    }

    #[test]
    fn invisible_only_totp_lands_no_secret() {
        let r = run(&[
            "Group,Title,Username,Password,URL,Notes,TOTP,TOTP Seed",
            "Web,Visible Site,user,pass,https://k.example.com,,\u{200c},\u{200b}",
        ]);
        assert_eq!(r.entries.len(), 1);
        assert!(!r.entries[0].has_totp());
    }

    #[test]
    fn invisible_only_group_lands_no_tag() {
        let r = run(&[
            "Group,Title,Username,Password,URL,Notes,TOTP",
            "\u{200c},Visible Site,user,pass,https://k.example.com,,",
        ]);
        assert_eq!(r.entries.len(), 1);
        assert!(r.entries[0].tags.is_empty());
        // A visible group with a ZWNJ inside it (e.g. a Persian
        // group name) still lands as a tag.
        let r = run(&[
            "Group,Title,Username,Password,URL,Notes,TOTP",
            "کار\u{200c}ها,Visible Site,user,pass,https://k.example.com,,",
        ]);
        assert_eq!(r.entries[0].tags, vec!["کار\u{200c}ها".to_string()]);
    }

    #[test]
    fn invisible_only_extra_columns_land_no_custom_field() {
        let r = run(&[
            "Group,Title,Username,Password,URL,Notes,TOTP,Recovery Code,\u{200c}",
            "Web,Visible Site,user,pass,https://k.example.com,,\u{200c},\u{200c},visible extra",
        ]);
        assert_eq!(r.entries.len(), 1);
        // An invisible-only extra-column value used to land as a
        // custom field nobody can see — the editor rejects those
        // since runs 32/36, but import bypassed the editor.
        assert!(!r.entries[0]
            .custom_fields
            .iter()
            .any(|f| f.label == "Recovery Code"));
        // An invisible-only header label with a visible value
        // falls back to "Extra column N" instead of landing with
        // an invisible label.
        assert!(r.entries[0]
            .custom_fields
            .iter()
            .any(|f| f.label == "Extra column 9" && f.value == "visible extra"));
    }

    #[test]
    fn invisible_only_firefox_realm_and_dashlane_usernames_land_nothing() {
        let r = run(&[
            "url,username,password,httpRealm,formActionOrigin,guid,timeCreated",
            "https://f.example.com,fuser,fpass,\u{200c},\u{200b},,1",
        ]);
        assert!(!r.entries[0]
            .custom_fields
            .iter()
            .any(|f| f.label == "HTTP realm" || f.label == "Form action origin"));
        let r = run(&[
            "username,username2,username3,title,password,note,url,category,otpSecret",
            "john,\u{200c},\u{200b},D Site,dpass,dnote,https://d.example.com,Web,",
        ]);
        assert!(!r.entries[0]
            .custom_fields
            .iter()
            .any(|f| f.label == "Secondary username" || f.label == "Third username"));
    }

    #[test]
    fn dashlane_keeps_otp_secret_and_secondary_usernames() {
        let r = run(&[
            "username,username2,username3,title,password,note,url,category,otpSecret",
            "john,john@example.com,,D Site,dpass,dnote,https://d.example.com,Web,JBSWY3DPEHPK3PXP",
        ]);
        assert_eq!(r.entries[0].totp(), "JBSWY3DPEHPK3PXP");
        assert!(r.entries[0]
            .custom_fields
            .iter()
            .any(|f| f.value == "john@example.com"));
    }

    #[test]
    fn safari_with_otpauth() {
        let r = run(&["Title,URL,Username,Password,Notes,OTPAuth", "S Site,https://s.example.com,suser,spass,snote,otpauth://totp/S?secret=JBSWY3DPEHPK3PXP"]);
        assert_eq!(r.entries[0].title, "S Site");
        assert!(r.entries[0].totp().contains("JBSWY3DPEHPK3PXP"));
    }

    #[test]
    fn does_not_strip_a_genuine_leading_apostrophe() {
        let r = run(&[
            "name,url,username,password,note",
            "C Site,https://c.example.com,cuser,'@home,",
        ]);
        assert_eq!(r.entries[0].password(), "'@home");
    }

    #[test]
    fn safari_without_otpauth() {
        let r = run(&[
            "Title,URL,Username,Password,Notes",
            "Old Safari,https://old.example.com,su,sp,sn",
        ]);
        assert_eq!(r.entries[0].title, "Old Safari");
        assert_eq!(r.entries[0].username, "su");
    }

    #[test]
    fn recovers_rows_after_an_unterminated_quote() {
        let r = run(&[
            "url,username,password,extra,name,grouping,fav",
            "https://a.example.com,auser,\"oops,,A Site,,0",
            "https://b.example.com,buser,bpass,,B Site,,0",
        ]);
        assert_eq!(r.entries.len(), 2);
        assert_eq!(
            r.entries
                .iter()
                .map(|e| e.title.as_str())
                .collect::<Vec<_>>(),
            vec!["A Site", "B Site"]
        );
        assert_eq!(r.entries[1].password(), "bpass");
    }

    #[test]
    fn totp_seed_column_fills_the_totp_slot() {
        let r = run(&[
            "Group,Title,Username,Password,URL,Notes,TOTP Seed,TOTP Settings",
            "Web,K Site,kuser,kpass,https://k.example.com,note,JBSWY3DPEHPK3PXP,30;6",
        ]);
        assert!(r.entries[0].totp().contains("secret=JBSWY3DPEHPK3PXP"));
        // The seed is not duplicated as a plain custom field.
        assert!(!r.entries[0]
            .custom_fields
            .iter()
            .any(|f| f.value == "JBSWY3DPEHPK3PXP" && !f.hidden));
        assert!(r.entries[0].totp().contains("period=30"));
        assert!(r.entries[0].totp().contains("digits=6"));
    }

    #[test]
    fn extra_cells_and_duplicate_headers_are_preserved() {
        let r = run(&[
            "name,url,username,password,note,note",
            "C Site,https://c.example.com,cuser,cpass,first note,second note,overflow-cell",
        ]);
        let e = &r.entries[0];
        assert_eq!(e.notes, "first note");
        assert!(e
            .custom_fields
            .iter()
            .any(|f| f.label == "note" && f.value == "second note"));
        assert!(e.custom_fields.iter().any(|f| f.value == "overflow-cell"));
        // Unknown columns on other formats are kept too.
        let r2 = run(&[
            "url,username,password,extra,name,grouping,fav,Recovery Code",
            "https://l.example.com,luser,lpass,lnote,L Site,LG,1,RC-123",
        ]);
        assert!(r2.entries[0]
            .custom_fields
            .iter()
            .any(|f| f.label == "Recovery Code" && f.value == "RC-123"));
    }

    #[test]
    fn firefox_keeps_its_timestamps() {
        let r = run(&[
            "url,username,password,httpRealm,formActionOrigin,guid,timeCreated,timeLastUsed,timePasswordChanged",
            "https://f.example.com,fuser,fpass,,https://f.example.com,,1609459200000,1640995200000,1625097600000",
        ]);
        assert_eq!(r.entries[0].created_at, 1609459200000);
        assert_eq!(r.entries[0].updated_at, 1640995200000);
        assert_eq!(r.entries[0].password_updated_at, Some(1625097600000));
    }

    #[test]
    fn lastpass_structured_credit_card_becomes_card_not_notes() {
        let r = run(&[
            "url,username,password,extra,name,grouping,fav",
            "http://sn,,,\"NoteType:Credit Card\nName on Card:Ada Lovelace\nType:Visa\nNumber:4111111111111111\nSecurity Code:321\nStart Date:01/2024\nExpiration Date:12/2030\nNotes:main card\",My Card,,0",
        ]);
        let e = &r.entries[0];
        assert_eq!(e.category, Category::Card);
        assert_eq!(e.cardholder_name, "Ada Lovelace");
        assert_eq!(e.card_number, "4111111111111111");
        assert_eq!(e.card_cvv.as_deref(), Some("321"));
        assert_eq!(e.card_expiry.as_deref(), Some("12/30"));
        assert!(
            e.notes.is_empty(),
            "structured blob in notes: {:?}",
            e.notes
        );
        assert!(e
            .custom_fields
            .iter()
            .any(|f| f.label == "Brand" && f.value == "Visa" && !f.hidden));
        assert!(e
            .custom_fields
            .iter()
            .any(|f| f.label == "Notes" && f.value == "main card" && f.hidden));
    }

    #[test]
    fn lastpass_structured_bank_account_becomes_hidden_fields() {
        let r = run(&[
            "url,username,password,extra,name,grouping,fav",
            "http://sn,,,\"NoteType:Bank Account\nBank Name:Example Bank\nAccount Number:123456789\nRouting Number:021000021\nPin:9876\nNotes:joint\nsecond line\",Bank,,0",
        ]);
        let e = &r.entries[0];
        assert_eq!(e.category, Category::Note);
        assert!(e.notes.is_empty());
        for (label, value) in [
            ("Account Number", "123456789"),
            ("Routing Number", "021000021"),
            ("Pin", "9876"),
            ("Bank Name", "Example Bank"),
        ] {
            assert!(
                e.custom_fields
                    .iter()
                    .any(|f| f.label == label && f.value == value && f.hidden),
                "{label}"
            );
        }
        assert!(e
            .custom_fields
            .iter()
            .any(|f| f.label == "Notes" && f.value == "joint\nsecond line" && f.hidden));
    }

    #[test]
    fn keepass_totp_settings_that_cannot_fold_are_preserved_with_warning() {
        // Settings with no seed, settings beside an otpauth URI,
        // and unreadable settings all used to vanish (the column
        // is "consumed").
        for (totp, settings) in [
            ("", "60;8"),
            ("otpauth://totp/X?secret=JBSWY3DPEHPK3PXP", "60;8"),
            ("JBSWY3DPEHPK3PXP", "abc;def"),
            ("JBSWY3DPEHPK3PXP", "0;5"),
            ("JBSWY3DPEHPK3PXP", "30;6;SHA256;extra"),
        ] {
            let r = run(&[
                "Group,Title,Username,Password,URL,Notes,TOTP,TOTP Settings",
                &format!("Web,K Site,kuser,kpass,https://k.example.com,,{totp},{settings}"),
            ]);
            let e = &r.entries[0];
            assert!(
                e.custom_fields
                    .iter()
                    .any(|f| f.label == "TOTP Settings" && f.value == settings && f.hidden),
                "{totp} {settings}"
            );
            assert_eq!(r.warnings.len(), 1, "{totp} {settings}");
            assert!(r.warnings[0].contains("TOTP settings"));
        }
        // Foldable settings still fold, algorithm normalised.
        let r = run(&[
            "Group,Title,Username,Password,URL,Notes,TOTP,TOTP Settings",
            "Web,K Site,kuser,kpass,https://k.example.com,,JBSWY3DPEHPK3PXP,60;8;SHA-256",
        ]);
        assert!(r.entries[0].totp().contains("period=60"));
        assert!(r.entries[0].totp().contains("digits=8"));
        assert!(r.entries[0].totp().contains("algorithm=SHA256"));
        assert!(r.warnings.is_empty());
    }

    #[test]
    fn unknown_extra_columns_are_hidden_by_default() {
        let r = run(&[
            "name,url,username,password,note,Mystery Column,note",
            "C Site,https://c.example.com,cuser,cpass,first,mystery-value,second note",
        ]);
        let e = &r.entries[0];
        assert!(e
            .custom_fields
            .iter()
            .any(|f| f.label == "Mystery Column" && f.value == "mystery-value" && f.hidden));
        // A duplicate of a known column is an unknown extra too.
        assert!(e
            .custom_fields
            .iter()
            .any(|f| f.label == "note" && f.value == "second note" && f.hidden));
    }
}
