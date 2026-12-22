//! One importer for the CSV exports of LastPass, KeePassXC, Chrome,
//! Firefox, Safari / Apple Passwords and Dashlane — told apart by
//! their header rows.

use super::csv::{parse_rows, Columns};
use super::time::parse_imported_time_str;
use super::{check_size, field, normalize_totp, ImportResult, Imported};
use crate::logic::ids::{new_id, now_ms};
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
    let (mut entries, mut skipped) = (Vec::new(), Vec::new());
    for (i, r) in rows.iter().enumerate().skip(1) {
        let g = |k: &str| {
            if k.is_empty() {
                String::new()
            } else {
                cols.get(r, k).to_string()
            }
        };
        let (username, password, url) = (g("username"), g("password"), g("url"));
        let title_cell = g(map.title);
        let notes_cell = g(map.notes);
        let totp_cell = g(map.totp);
        let has_note_data = !title_cell.trim().is_empty()
            || !notes_cell.trim().is_empty()
            || !totp_cell.trim().is_empty();
        if username.is_empty() && password.is_empty() && url.is_empty() && !has_note_data {
            skipped.push(format!("Row {} was skipped. It was empty.", i + 1));
            continue;
        }
        let note_only = username.is_empty() && password.is_empty() && url.is_empty();
        let lastpass_note = map.kind == Kind::LastPass && url.trim() == "http://sn";
        let mut title = g(map.title);
        if title.is_empty() {
            title = match hostname(&url) {
                Some(h) if !h.is_empty() => h,
                _ if !url.is_empty() => url.clone(),
                _ => "Imported Login".to_string(),
            };
        }
        let group = g(map.group).trim().to_string();
        // TOTP Seed column (KeePassXC and friends) fills the
        // TOTP slot; it must not land as a plain searchable
        // custom field.
        let seed = ["totp seed", "totpseed", "totp_seed", "otp seed"]
            .into_iter()
            .map(&g)
            .find(|v| !v.trim().is_empty())
            .unwrap_or_default();
        let mut totp_value = g(map.totp);
        let totp_from_seed = totp_value.trim().is_empty() && !seed.is_empty();
        if totp_from_seed {
            totp_value = seed.clone();
        }
        // KeePassXC TOTP Settings ("60;8" or with algorithm):
        // fold them into an otpauth URI so codes use the right
        // period/digits instead of silently using defaults.
        let totp_settings = g("totp settings");
        if !totp_value.trim().is_empty()
            && !totp_value.trim().starts_with("otpauth://")
            && !totp_settings.trim().is_empty()
        {
            let parts: Vec<&str> = totp_settings.split(';').map(str::trim).collect();
            let period = parts.first().and_then(|v| v.parse::<u32>().ok());
            let digits = parts.get(1).and_then(|v| v.parse::<u32>().ok());
            let algorithm = parts.get(2).map(|v| v.to_uppercase());
            if period.is_some() || digits.is_some() || algorithm.is_some() {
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
                if let Some(algorithm) = algorithm.filter(|a| !a.is_empty()) {
                    uri.push_str(&format!("&algorithm={algorithm}"));
                }
                totp_value = uri;
            }
        }
        let mut extra = Vec::new();
        if !totp_from_seed && !seed.is_empty() && seed.trim() != totp_value.trim() {
            extra.push(field("TOTP Seed", seed.clone(), true));
        }
        // Preserve everything the mapping does not consume:
        // unknown columns, duplicate headers (2nd+ occurrence —
        // Columns::get only ever reads the first), and cells
        // beyond the header row. Sensitive-looking columns are
        // hidden so they stay out of search.
        {
            let mut consumed: Vec<&str> = vec![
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
            ];
            for k in [map.title, map.notes, map.totp, map.group, map.fav] {
                if !k.is_empty() {
                    consumed.push(k);
                }
            }
            match map.kind {
                // Icon is KeePassXC's own artwork, not user data.
                Kind::KeePassXc => consumed.push("icon"),
                Kind::Firefox => consumed.extend(["httprealm", "formactionorigin"]),
                Kind::Dashlane => consumed.extend(["username2", "username3"]),
                _ => {}
            }
            let sensitive = |lower: &str| {
                [
                    "password",
                    "totp",
                    "otp",
                    "secret",
                    "pin",
                    "cvv",
                    "recovery",
                    "backup",
                    "key",
                    "token",
                    "passphrase",
                    "seed",
                    "ssn",
                    "passport",
                    "license",
                    "card",
                    "auth",
                    "answer",
                ]
                .iter()
                .any(|n| lower.contains(n))
            };
            let mut seen: Vec<&str> = Vec::new();
            for (idx, (lower, orig)) in cols.headers().enumerate() {
                let duplicate = seen.contains(&lower);
                seen.push(lower);
                if !duplicate && consumed.contains(&lower) {
                    continue;
                }
                let v = r.get(idx).cloned().unwrap_or_default();
                if v.is_empty() {
                    continue;
                }
                let label = if orig.is_empty() {
                    format!("Extra column {}", idx + 1)
                } else {
                    orig.to_string()
                };
                extra.push(field(label, v, sensitive(lower)));
            }
            for (idx, v) in r.iter().enumerate().skip(cols.headers().count()) {
                if !v.is_empty() {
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
            if !realm.is_empty() {
                extra.push(field("HTTP realm", realm, false));
            }
            let origin = g("formactionorigin");
            if !origin.is_empty() {
                extra.push(field("Form action origin", origin, false));
            }
        }
        if map.kind == Kind::Dashlane {
            let (u2, u3) = (g("username2"), g("username3"));
            if !u2.is_empty() {
                extra.push(field("Secondary username", u2, false));
            }
            if !u3.is_empty() {
                extra.push(field("Third username", u3, false));
            }
        }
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
            if note_only || lastpass_note {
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
        e.notes = g(map.notes);
        e.custom_fields = extra;
        e.username = username;
        e.password = Some(password);
        e.url = if lastpass_note { String::new() } else { url };
        e.totp_secret = Some(normalize_totp(&totp_value));
        e.password_updated_at = Some(pw_updated);
        e.created_at = created;
        e.updated_at = updated;
        entries.push(e);
    }
    Ok(ImportResult { entries, skipped })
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
}
