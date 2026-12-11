//! Plaintext export in the Bitwarden CSV column layout, every cell
//! formula-sanitised (see `csv::sanitize_cell`).

use super::csv::escape;
use crate::model::{Category, VaultEntry};

const HEADERS: [&str; 29] = [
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
];

fn is_ssn_shaped(v: &str) -> bool {
    let s = v.trim();
    let b = s.as_bytes();
    let digits = |r: std::ops::Range<usize>| b[r].iter().all(u8::is_ascii_digit);
    (b.len() == 11 && digits(0..3) && b[3] == b'-' && digits(4..6) && b[6] == b'-' && digits(7..11))
        || (b.len() == 9 && digits(0..9))
}

/// (month, 4-digit year) from MM/YY, MM/YYYY or YYYY-MM.
fn split_expiry(raw: &str) -> (String, String) {
    let s = raw.trim();
    let all_digits = |t: &str| !t.is_empty() && t.bytes().all(|c| c.is_ascii_digit());
    if let Some(sep) = s.find(['/', '-']) {
        let (a, b) = (&s[..sep], &s[sep + 1..]);
        if (1..=2).contains(&a.len())
            && all_digits(a)
            && (2..=4).contains(&b.len())
            && all_digits(b)
        {
            let year = if b.len() == 2 {
                format!("20{b}")
            } else {
                b.to_string()
            };
            return (format!("{a:0>2}"), year);
        }
        if s.as_bytes()[sep] == b'-'
            && a.len() == 4
            && all_digits(a)
            && (1..=2).contains(&b.len())
            && all_digits(b)
        {
            return (format!("{b:0>2}"), a.to_string());
        }
    }
    (s.to_string(), String::new())
}

pub fn bitwarden_csv(entries: &[VaultEntry]) -> String {
    let mut lines = vec![HEADERS.join(",")];
    for e in entries.iter().filter(|e| !e.is_trashed()) {
        let ty = match e.category {
            Category::Login => "login",
            Category::Card => "card",
            Category::Identity => "identity",
            Category::Note => "note",
        };
        let fields = e
            .custom_fields
            .iter()
            .map(|f| format!("{}: {}", f.label, f.value))
            .collect::<Vec<_>>()
            .join("\n");
        let (month, year) = split_expiry(e.card_expiry.as_deref().unwrap_or(""));
        let ssn = is_ssn_shaped(&e.id_number);
        let cell = |h: &str| -> String {
            match h {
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
            }
        };
        lines.push(
            HEADERS
                .iter()
                .map(|h| escape(&cell(h)))
                .collect::<Vec<_>>()
                .join(","),
        );
    }
    lines.join("\r\n")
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
    fn round_trips_a_password_that_starts_with_a_formula_character() {
        let csv = bitwarden_csv(&[login("Formula PW", "=abc123")]);
        assert!(csv.contains("'=abc123"));
        assert_eq!(reimport(&csv)[0].password(), "=abc123");
    }
}
