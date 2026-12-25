//! Plaintext export in the Bitwarden CSV column layout, every cell
//! formula-sanitised (see `csv::sanitize_cell`).
//!
//! Two columns extend the Bitwarden layout so nothing is lost on
//! re-import here: `card_pin` (Bitwarden CSV has no PIN column)
//! and `tags` (a JSON array of every tag; `folder` still carries
//! the first tag for Bitwarden). Their presence is also the
//! own-export marker the importer uses before applying the
//! formula-unsanitize inverse. Custom fields stay in Bitwarden's
//! `label: value` lines when that is lossless; a hidden field, a
//! label with a colon, or a value with a newline switches the
//! cell to a JSON array, which the importer reads back exactly.

use super::csv::{escape, sanitize_cell};
use super::is_sensitive_label;
use crate::model::{Category, CustomField, VaultEntry};

const HEADERS: [&str; 31] = [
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
    "card_cardholdername",
    "card_brand",
    "card_number",
    "card_expmonth",
    "card_expyear",
    "card_code",
    "card_pin",
    "identity_title",
    "identity_firstname",
    "identity_lastname",
    "identity_username",
    "identity_email",
    "identity_phone",
    "identity_address1",
    "identity_city",
    "identity_state",
    "identity_postalcode",
    "identity_ssn",
    "identity_passportnumber",
    "tags",
];

/// The `fields` cell for `fields` (see module docs).
fn encode_fields(fields: &[CustomField]) -> String {
    let plain_safe = fields.iter().all(|f| {
        !f.hidden
            && !f.label.is_empty()
            && f.label.trim() == f.label
            && !f.label.contains([':', '\n', '\r'])
            && !f.value.contains(['\n', '\r'])
    });
    if plain_safe {
        fields
            .iter()
            .map(|f| format!("{}: {}", f.label, f.value))
            .collect::<Vec<_>>()
            .join("\n")
    } else {
        serde_json::to_string(
            &fields
                .iter()
                .map(|f| {
                    serde_json::json!({
                        "label": f.label, "value": f.value, "hidden": f.hidden
                    })
                })
                .collect::<Vec<_>>(),
        )
        .unwrap_or_default()
    }
}

/// Inverse of `encode_fields`, also reading genuine Bitwarden
/// `label: value` lines. A line with no `: ` is kept as a value
/// rather than dropped.
pub(crate) fn decode_fields_cell(raw: &str) -> Vec<CustomField> {
    let trimmed = raw.trim();
    if trimmed.starts_with('[') {
        if let Ok(serde_json::Value::Array(items)) =
            serde_json::from_str::<serde_json::Value>(trimmed)
        {
            let parsed: Option<Vec<CustomField>> = items
                .iter()
                .map(|f| {
                    let label = f.get("label")?.as_str()?.to_string();
                    // Our exporter always writes `hidden`; a
                    // fields cell without it is foreign data, so
                    // a secret-named label defaults hidden.
                    let hidden = f
                        .get("hidden")
                        .and_then(|h| h.as_bool())
                        .unwrap_or_else(|| is_sensitive_label(&label));
                    Some(super::field(
                        label,
                        f.get("value")?.as_str()?.to_string(),
                        hidden,
                    ))
                })
                .collect();
            if let Some(fields) = parsed {
                return fields;
            }
        }
    }
    if raw.is_empty() {
        return Vec::new();
    }
    raw.split('\n')
        .filter(|line| !line.is_empty())
        .map(|line| {
            let line = line.strip_suffix('\r').unwrap_or(line);
            match line.find(": ") {
                Some(sep) => {
                    let label = line[..sep].trim();
                    let label = if label.is_empty() { "Field" } else { label };
                    // Genuine Bitwarden fields lines carry no
                    // hidden flag: a secret-named label imports
                    // hidden, like every other importer.
                    super::field(label, &line[sep + 2..], is_sensitive_label(label))
                }
                // No label at all: unknown data, hidden by default.
                None => super::field("Field", line, true),
            }
        })
        .collect()
}

fn is_ssn_shaped(v: &str) -> bool {
    let s = v.trim();
    let b = s.as_bytes();
    let digits = |r: std::ops::Range<usize>| b[r].iter().all(u8::is_ascii_digit);
    (b.len() == 11 && digits(0..3) && b[3] == b'-' && digits(4..6) && b[6] == b'-' && digits(7..11))
        || (b.len() == 9 && digits(0..9))
}

/// (month, 4-digit year) from MM/YY, MM/YYYY or YYYY-MM.
fn split_expiry(raw: &str) -> (String, String) {
    // Normalize first: `normalize_expiry` already accepts the dotted
    // ("12.28"), spaced ("12 / 28") and compact shapes on import, but
    // this split only read '/' and '-', so a legacy stored expiry in
    // one of those shapes exported an invalid expmonth ("12.28").
    let normalized = super::normalize_expiry(raw);
    let s = normalized.trim();
    let all_digits = |t: &str| !t.is_empty() && t.bytes().all(|c| c.is_ascii_digit());
    if let Some(sep) = s.find(['/', '-']) {
        let (a, b) = (&s[..sep], &s[sep + 1..]);
        if (1..=2).contains(&a.len())
            && all_digits(a)
            && (2..=4).contains(&b.len())
            && all_digits(b)
            && (1..=12).contains(&a.parse::<u32>().unwrap_or(0))
        {
            let year = if b.len() == 2 {
                format!("20{b}")
            } else {
                b.to_string()
            };
            return (format!("{a:0>2}"), year);
        }
        if a.len() == 4
            && all_digits(a)
            && (1..=2).contains(&b.len())
            && all_digits(b)
            && (1..=12).contains(&b.parse::<u32>().unwrap_or(0))
        {
            return (format!("{b:0>2}"), a.to_string());
        }
    }
    // Unreadable shape ("13/29", "28.12", free text): no month
    // Bitwarden can use, so blank both cells instead of landing
    // the raw string as expmonth. Every valid shape is normalized
    // above, so only garbage reaches here.
    (String::new(), String::new())
}

/// One entry's export cells, in HEADERS order.
fn row_cells(e: &VaultEntry) -> Vec<String> {
    let ty = match e.category {
        Category::Login => "login",
        Category::Card => "card",
        Category::Identity => "identity",
        Category::Note => "note",
    };
    let fields = encode_fields(&e.custom_fields);
    let (month, year) = split_expiry(e.card_expiry.as_deref().unwrap_or(""));
    let ssn = is_ssn_shaped(&e.id_number);
    HEADERS
        .iter()
        .map(|h| match *h {
            "folder" => e.tags.first().cloned().unwrap_or_default(),
            "favorite" => if e.favorite { "1" } else { "0" }.to_string(),
            "type" => ty.to_string(),
            "name" => e.title.clone(),
            "notes" => e.notes.clone(),
            "fields" => fields.clone(),
            "reprompt" => "0".to_string(),
            "login_uri" => e.url.clone(),
            "login_username" => e.username.clone(),
            "login_password" => e.password().to_string(),
            "login_totp" => e.totp().to_string(),
            "card_cardholdername" => e.cardholder_name.clone(),
            "card_number" => e.card_number.clone(),
            "card_expmonth" => month.clone(),
            "card_expyear" => year.clone(),
            "card_code" => e.card_cvv.clone().unwrap_or_default(),
            "card_pin" => e.card_pin.clone().unwrap_or_default(),
            "tags" => serde_json::to_string(&e.tags).unwrap_or_default(),
            "identity_firstname" => e.full_name.clone(),
            "identity_email" => e.email.clone(),
            "identity_phone" => e.phone.clone(),
            "identity_address1" => e.address.clone(),
            "identity_ssn" => {
                if ssn {
                    e.id_number.clone()
                } else {
                    String::new()
                }
            }
            "identity_passportnumber" => {
                if ssn {
                    String::new()
                } else {
                    e.id_number.clone()
                }
            }
            _ => String::new(),
        })
        .collect()
}

pub fn bitwarden_csv(entries: &[VaultEntry]) -> String {
    // A UTF-8 BOM so spreadsheet apps read non-ASCII titles as
    // UTF-8 instead of mojibake; our own importer strips it.
    let mut lines = vec![format!("\u{feff}{}", HEADERS.join(","))];
    for e in entries.iter().filter(|e| !e.is_trashed()) {
        lines.push(
            row_cells(e)
                .iter()
                .map(|c| escape(c))
                .collect::<Vec<_>>()
                .join(","),
        );
    }
    lines.join("\r\n")
}

/// What the CSV export cannot carry exactly, for the UI to
/// surface before/after saving: an unreadable card expiry is
/// blanked (Bitwarden has no cell for the raw shape), and
/// formula-looking values gain a leading apostrophe that only
/// AetherVault's own importer strips back off.
pub fn export_warnings(entries: &[VaultEntry]) -> Vec<String> {
    let mut warnings = Vec::new();
    let mut formula_cells = 0usize;
    for e in entries.iter().filter(|e| !e.is_trashed()) {
        if let Some(expiry) = e.card_expiry.as_deref() {
            if !expiry.trim().is_empty() && split_expiry(expiry) == (String::new(), String::new()) {
                warnings.push(format!(
                    "\"{}\" has a card expiry ({}) the CSV format can't carry, so that cell is left blank in the export. The card itself is unchanged in your vault.",
                    e.title,
                    expiry.trim()
                ));
            }
        }
        formula_cells += row_cells(e)
            .iter()
            .filter(|c| sanitize_cell(c) != **c)
            .count();
    }
    if formula_cells > 0 {
        warnings.push(format!(
            "{formula_cells} value{} in the export start{} with a character spreadsheets treat as a formula (=, +, -, @), so the CSV puts an apostrophe in front of {}. Importing the file back into AetherVault removes it; another app may keep it as part of the value.",
            if formula_cells == 1 { "" } else { "s" },
            if formula_cells == 1 { "s" } else { "" },
            if formula_cells == 1 { "it" } else { "them" },
        ));
    }
    warnings
}

#[cfg(test)]
mod tests {
    //! Ported from importers.test.ts (export cases).
    use super::super::csv::sanitize_cell;
    use super::*;

    fn login(title: &str, pw: &str) -> VaultEntry {
        let mut e = VaultEntry::new(Category::Login, 1);
        e.title = title.into();
        e.username = "u".into();
        e.password = Some(pw.into());
        e.url = "https://x.example.com".into();
        e
    }

    fn reimport(csv: &str) -> Vec<VaultEntry> {
        super::super::bitwarden::import(csv)
            .unwrap_or_else(|e| panic!("{e:?}"))
            .entries
    }

    #[test]
    fn neutralizes_spreadsheet_formulas() {
        assert_eq!(sanitize_cell("=2+5"), "'=2+5");
        assert_eq!(sanitize_cell("+SUM(A1:A2)"), "'+SUM(A1:A2)");
        assert_eq!(sanitize_cell("@cmd"), "'@cmd");
        assert_eq!(sanitize_cell("-2+3"), "'-2+3");
        assert_eq!(sanitize_cell("normal"), "normal");
        assert_eq!(sanitize_cell(" spaced"), " spaced");
    }

    #[test]
    fn round_trips_through_the_bitwarden_importer() {
        let mut e = login("Round Trip", "rt-pass");
        e.favorite = true;
        e.notes = "a note".into();
        e.username = "rt-user".into();
        let back = reimport(&bitwarden_csv(&[e]));
        assert_eq!(back.len(), 1);
        assert_eq!(back[0].title, "Round Trip");
        assert_eq!(back[0].username, "rt-user");
        assert_eq!(back[0].password(), "rt-pass");
    }

    #[test]
    fn round_trips_full_name_on_non_identity_entries() {
        // The exporter writes full_name to identity_firstname for
        // every category; re-import only restored it for
        // identities, so a login/card/note lost it.
        for category in [Category::Login, Category::Card, Category::Note] {
            let mut e = VaultEntry::new(category, 1);
            e.title = "Named".into();
            e.full_name = "Ada Lovelace".into();
            let back = reimport(&bitwarden_csv(&[e]));
            assert_eq!(back[0].full_name, "Ada Lovelace", "{category:?}");
        }
    }

    #[test]
    fn round_trips_apostrophe_formula_passwords() {
        assert_eq!(sanitize_cell("'=abc123"), "''=abc123");
        assert_eq!(sanitize_cell("''=abc123"), "'''=abc123");
        assert_eq!(sanitize_cell("'@home"), "''@home");
        assert_eq!(sanitize_cell("'plain"), "'plain");
        for pw in ["'=abc123", "''=abc123", "'@home", "'  =abc123"] {
            let back = reimport(&bitwarden_csv(&[login("Apostrophe PW", pw)]));
            assert_eq!(back[0].password(), pw);
        }
    }

    #[test]
    fn exports_an_ssn_shaped_id_under_the_ssn_column() {
        let mut e = VaultEntry::new(Category::Identity, 1);
        e.title = "ID".into();
        e.full_name = "A Person".into();
        e.id_number = "123-45-6789".into();
        let csv = bitwarden_csv(&[e]);
        let mut lines = csv.split("\r\n");
        let cols: Vec<&str> = lines.next().unwrap().split(',').collect();
        let cells: Vec<&str> = lines.next().unwrap().split(',').collect();
        let at = |n: &str| cells[cols.iter().position(|c| *c == n).unwrap()];
        assert_eq!(at("identity_ssn"), "123-45-6789");
        assert_eq!(at("identity_passportnumber"), "");
        assert_eq!(reimport(&csv)[0].id_number, "123-45-6789");
    }

    #[test]
    fn round_trips_pin_all_tags_hidden_fields_and_comma_url() {
        let mut card = VaultEntry::new(Category::Card, 1);
        card.title = "Card".into();
        card.card_number = "4111111111111111".into();
        card.card_cvv = Some("321".into());
        card.card_pin = Some("9876".into());
        card.tags = vec!["bank".into(), "travel;eu".into(), "a,b".into()];
        let back = reimport(&bitwarden_csv(&[card]));
        assert_eq!(back[0].card_pin.as_deref(), Some("9876"));
        assert_eq!(back[0].tags, vec!["bank", "travel;eu", "a,b"]);

        let mut e = login("Fields", "pw");
        e.url = "https://example.com/path?a=1,2&b=x,y".into();
        e.custom_fields = vec![
            CustomField {
                id: "1".into(),
                label: "Recovery: codes".into(),
                value: "line one\nline two".into(),
                hidden: true,
                rest: Default::default(),
            },
            CustomField {
                id: "2".into(),
                label: "Plain".into(),
                value: "visible".into(),
                hidden: false,
                rest: Default::default(),
            },
        ];
        let back = reimport(&bitwarden_csv(&[e]));
        assert_eq!(back[0].url, "https://example.com/path?a=1,2&b=x,y");
        let f = &back[0].custom_fields;
        assert_eq!(f.len(), 2);
        assert_eq!(f[0].label, "Recovery: codes");
        assert_eq!(f[0].value, "line one\nline two");
        assert!(f[0].hidden);
        assert_eq!(f[1].value, "visible");
        assert!(!f[1].hidden);
    }

    #[test]
    fn split_expiry_handles_dotted_and_spaced_shapes() {
        // A legacy stored expiry can carry the shapes `normalize_expiry`
        // already accepts on import ("12.28", "12 / 28", "2030.12") —
        // the export split only read '/' and '-', so such a card
        // exported expmonth "12.28" (invalid) instead of "12"/"2028".
        assert_eq!(
            split_expiry("12.28"),
            ("12".to_string(), "2028".to_string())
        );
        assert_eq!(
            split_expiry("12 / 28"),
            ("12".to_string(), "2028".to_string())
        );
        assert_eq!(
            split_expiry("2030.12"),
            ("12".to_string(), "2030".to_string())
        );
        assert_eq!(
            split_expiry("12/28"),
            ("12".to_string(), "2028".to_string())
        );
        assert_eq!(
            split_expiry("12/2029"),
            ("12".to_string(), "2029".to_string())
        );
        assert_eq!(
            split_expiry("2030-12"),
            ("12".to_string(), "2030".to_string())
        );
    }

    #[test]
    fn split_expiry_blanks_an_unreadable_expiry() {
        // A stored expiry the audit flags as invalid ("13/29",
        // "28.12") has no month Bitwarden can read — the old
        // fallback returned it raw, so the CSV carried expmonth
        // "13/29" / "28.12" (invalid). Blank beats garbage: the
        // card still exports, its number and holder intact.
        assert_eq!(split_expiry("13/29"), (String::new(), String::new()));
        assert_eq!(split_expiry("28.12"), (String::new(), String::new()));
    }

    #[test]
    fn round_trips_a_password_that_starts_with_a_formula_character() {
        let csv = bitwarden_csv(&[login("Formula PW", "=abc123")]);
        assert!(csv.contains("'=abc123"));
        assert_eq!(reimport(&csv)[0].password(), "=abc123");
    }

    #[test]
    fn export_carries_bom_and_reimports() {
        let csv = bitwarden_csv(&[login("Café", "pw")]);
        assert!(csv.starts_with("\u{feff}folder,"), "{csv:?}");
        assert_eq!(reimport(&csv)[0].title, "Café");
    }

    #[test]
    fn export_warnings_surface_blanked_expiry_and_formula_apostrophes() {
        let mut card = VaultEntry::new(Category::Card, 1);
        card.title = "Odd Card".into();
        card.card_number = "4111111111111111".into();
        card.card_expiry = Some("13/29".into());
        let warnings = export_warnings(&[card, login("Formula PW", "=abc123")]);
        assert_eq!(warnings.len(), 2, "{warnings:?}");
        assert!(warnings[0].contains("Odd Card") && warnings[0].contains("13/29"));
        assert!(warnings[1].contains("apostrophe"));
        // A clean export warns about nothing.
        assert!(export_warnings(&[login("Clean", "pw")]).is_empty());
    }

    #[test]
    fn decode_fields_cell_hides_secret_labels_and_unlabelled_lines() {
        let fields = decode_fields_cell("Recovery code: REC-1\nNickname: nick\nbare-value");
        assert!(fields[0].hidden);
        assert!(!fields[1].hidden);
        assert!(fields[2].hidden);
        let fields = decode_fields_cell(
            r#"[{"label":"API key","value":"k"},{"label":"Bank","value":"b","hidden":false}]"#,
        );
        assert!(fields[0].hidden);
        assert!(!fields[1].hidden);
    }
}
