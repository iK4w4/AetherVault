//! The editor's field checks (1.1.0 `EntryEditorModal.validate`).

use crate::model::{Category, VaultEntry};

use super::totp_input;

/// Field key → message for every invalid field, in form order.
pub fn entry_errors(e: &VaultEntry) -> Vec<(&'static str, &'static str)> {
    let mut errors = Vec::new();
    if has_no_visible_characters(&e.title) {
        // `trim` misses invisible paste marks (none is
        // whitespace), so a title of only zero-width spaces
        // passed as "entered" and saved an entry whose title
        // is invisible in the list — the user cannot see it
        // or find it by its title.
        errors.push(("title", "Please enter a title for this entry."));
    }
    match e.category {
        Category::Login => {
            // An empty username is fine, but one made only of
            // invisible paste marks is not: it shows as blank
            // in the list/detail (same hole an earlier fix closed for
            // titles), while still stored as non-empty text.
            if !e.username.is_empty() && has_no_visible_characters(&e.username) {
                errors.push(("username", "Usernames can't be only invisible characters."));
            }
            // A password made only of invisible paste marks is
            // invisible in the masked field and cannot be retyped
            // anywhere — same hole an earlier fix closed for the master
            // and backup passwords. Empty stays fine: not every
            // login stores a password.
            if let Some(pw) = e.password.as_deref() {
                if !pw.is_empty() && has_no_visible_characters(pw) {
                    errors.push(("password", "Passwords can't be only invisible characters."));
                }
            }
            let url = e.url.trim();
            if !url.is_empty() && url.chars().any(char::is_whitespace) {
                errors.push(("url", "Website addresses can't contain spaces."));
            } else if !url.is_empty() && has_invisible(url) {
                // Same set `safe_href` refuses at open time: without
                // this the editor saves a URL that can never be
                // opened, and the entry looks fine until clicked.
                errors.push((
                    "url",
                    "Website addresses can't contain invisible characters.",
                ));
            }
            let totp = e.totp().trim();
            if !totp.is_empty() && !totp_input::is_valid(totp) {
                errors.push((
                    "totpSecret",
                    "That doesn't look like a valid 2FA setup key. Paste the key or otpauth:// link exactly as the site gave it to you.",
                ));
            }
        }
        Category::Card => {
            // A cardholder name made only of invisible paste
            // marks shows as blank in the detail view while
            // still stored as non-empty text — same hole run
            // 28 closed for titles. Empty stays fine.
            if !e.cardholder_name.is_empty() && has_no_visible_characters(&e.cardholder_name) {
                errors.push((
                    "cardholderName",
                    "Cardholder names can't be only invisible characters.",
                ));
            }
            let exp = e.card_expiry.as_deref().unwrap_or("").trim();
            if !exp.is_empty() && !valid_expiry(exp) {
                errors.push(("cardExpiry", "Use MM/YY format with a valid month (01–12)."));
            }
        }
        Category::Identity => {
            // Same hole for the identity name/number fields: a
            // full name, phone or ID number made only of
            // invisible paste marks shows as blank in the detail
            // view while still stored as non-empty text. Empty
            // stays fine — not every identity has all of these.
            if !e.full_name.is_empty() && has_no_visible_characters(&e.full_name) {
                errors.push(("fullName", "Full names can't be only invisible characters."));
            }
            if !e.phone.is_empty() && has_no_visible_characters(&e.phone) {
                errors.push(("phone", "Phone numbers can't be only invisible characters."));
            }
            if !e.id_number.is_empty() && has_no_visible_characters(&e.id_number) {
                errors.push(("idNumber", "ID numbers can't be only invisible characters."));
            }
            // Same hole for the address, the last free-text
            // field: an address made only of invisible paste
            // marks shows as blank in the detail view while
            // still stored as non-empty text. Empty stays fine.
            if !e.address.is_empty() && has_no_visible_characters(&e.address) {
                errors.push(("address", "Addresses can't be only invisible characters."));
            }
            let email = e.email.trim();
            // `valid_email` only rejects whitespace; a zero-width
            // space or BOM inside the address passes it and the
            // saved address is wrong, invisibly.
            if !email.is_empty() && (!valid_email(email) || has_invisible(email)) {
                errors.push(("email", "Enter a valid email address."));
            }
        }
        Category::Note => {}
    }
    // A custom-field label made only of invisible paste marks
    // shows as blank in the detail view while still stored as
    // non-empty text, so the value's meaning is lost — the same
    // hole an earlier fix closed for titles. Empty labels stay fine: a
    // field with a value and no label is a deliberate unlabeled
    // field, not a mistake.
    if e.custom_fields
        .iter()
        .any(|f| !f.label.is_empty() && has_no_visible_characters(&f.label))
    {
        errors.push((
            "customField",
            "Custom field labels can't be only invisible characters.",
        ));
    }
    // Same hole for the value: a custom-field value made only of
    // invisible paste marks shows as blank in the detail view
    // while still stored as non-empty text — and a hidden one is
    // a secret the user can see nothing of and cannot retype.
    // Empty values stay fine.
    if e.custom_fields
        .iter()
        .any(|f| !f.value.is_empty() && has_no_visible_characters(&f.value))
    {
        errors.push((
            "customField",
            "Custom field values can't be only invisible characters.",
        ));
    }
    // Same hole for notes: a note made only of invisible paste
    // marks shows as blank in the detail view while still stored
    // as non-empty text — the user thinks they wrote a note and
    // sees nothing. Empty notes stay fine.
    if !e.notes.is_empty() && has_no_visible_characters(&e.notes) {
        errors.push(("notes", "Notes can't be only invisible characters."));
    }
    errors
}

/// Invisible characters `safe_href` refuses at open time: control
/// chars, zero-width space (U+200B) and BOM (U+FEFF), plus the
/// invisible paste marks `search::normalize` strips (soft hyphen
/// U+00AD, LRM/RLM, bidi controls U+202A–U+202E, bidi isolates
/// U+2066–U+2069, invisible operators U+2061–U+2064, word joiner
/// U+2060, variation selectors U+FE00–U+FE0F). None of them is
/// `char::is_whitespace`, so the editor's space check misses
/// them — and a pasted URL carrying one opens a host that is not
/// the host the user sees (URL parsers strip them), so the
/// editor must catch them instead, or the entry saves a value
/// that can never be opened as shown.
pub(crate) fn is_invisible_paste_mark(c: char) -> bool {
    c.is_control()
        || c == '\u{200b}'
        || c == '\u{200c}'
        || c == '\u{200d}'
        || c == '\u{feff}'
        || c == '\u{00ad}'
        || c == '\u{200e}'
        || c == '\u{200f}'
        || ('\u{202a}'..='\u{202e}').contains(&c)
        || ('\u{2061}'..='\u{2064}').contains(&c)
        || ('\u{2066}'..='\u{2069}').contains(&c)
        || c == '\u{2060}'
        || c == '\u{61c}'
        || c == '\u{180e}'
        || ('\u{fe00}'..='\u{fe0f}').contains(&c)
        || ('\u{e0100}'..='\u{e01ef}').contains(&c)
}

fn has_invisible(s: &str) -> bool {
    s.chars().any(is_invisible_paste_mark)
}

/// Combining marks (Unicode Mn): U+0300–U+036F Combining
/// Diacritical Marks plus the extended blocks an earlier fix named for
/// `search::normalize` (U+1AB0–U+1AFF, U+1DC0–U+1DFF,
/// U+20D0–U+20F0, U+FE20–U+FE2F). With no base character they
/// render as nothing visible on their own — a lone U+0301 is not
/// an accent, it is an invisible value. Deliberately NOT part of
/// `is_invisible_paste_mark`: a mark ON a base letter is a real
/// accented character, so a decomposed "café" URL or email must
/// still open — combining marks only matter when a value is made
/// of nothing but them, which is exactly what
/// `has_no_visible_characters` asks.
pub(crate) fn is_combining_mark(c: char) -> bool {
    ('\u{300}'..='\u{36f}').contains(&c)
        || ('\u{1ab0}'..='\u{1aff}').contains(&c)
        || ('\u{1dc0}'..='\u{1dff}').contains(&c)
        || ('\u{20d0}'..='\u{20f0}').contains(&c)
        || ('\u{fe20}'..='\u{fe2f}').contains(&c)
}

/// True when `s` has no visible character at all — every char is
/// whitespace, an invisible paste mark, or a combining mark with
/// no base character to sit on. `str::trim` misses the paste marks
/// (none of them is whitespace), so a password of eight
/// zero-width spaces cleared the length floor in
/// `validate_master_password` and the backup export, and would
/// have protected a vault with a password the user can see
/// nothing of and cannot retype reliably. Combining marks are the
/// same hole one class further out: eight combining accents clear
/// the floor the same way, and zxcvbn scores them, so the meter
/// would call the password fair while the gate refused it.
pub(crate) fn has_no_visible_characters(s: &str) -> bool {
    s.chars()
        .all(|c| c.is_whitespace() || is_invisible_paste_mark(c) || is_combining_mark(c))
}

/// Split a comma-typed tag box into clean tags: trimmed, empty
/// pieces dropped, and pieces made only of invisible paste marks
/// dropped too — `trim` misses them (none is whitespace), so a
/// tag of only zero-width spaces passed both the editor's commit
/// path and the save path and landed as an invisible tag chip in
/// the list, unseeable and unremovable by name.
pub(crate) fn split_tags(input: &str) -> Vec<String> {
    input
        .split(',')
        .map(str::trim)
        .filter(|t| !t.is_empty() && !has_no_visible_characters(t))
        .map(str::to_string)
        .collect()
}

/// `^(\d{2})\/(\d{2,4})$` with month 01–12.
fn valid_expiry(s: &str) -> bool {
    let Some((m, y)) = s.split_once('/') else {
        return false;
    };
    let digits = |t: &str| !t.is_empty() && t.chars().all(|c| c.is_ascii_digit());
    // Only a 2-digit (MM/YY) or 4-digit (MM/YYYY) year is real:
    // `parse_expiry` (logic/card.rs) rejects a 3-digit year, so
    // accepting it here let the editor save an expiry the audit,
    // search and list all flag as invalid.
    if m.len() != 2 || !digits(m) || !matches!(y.len(), 2 | 4) || !digits(y) {
        return false;
    }
    let month: u32 = m.parse().unwrap_or(0);
    (1..=12).contains(&month)
}

/// `^[^\s@]+@[^\s@]+\.[^\s@]+$`.
fn valid_email(s: &str) -> bool {
    if s.chars().any(char::is_whitespace) {
        return false;
    }
    let Some((local, domain)) = s.split_once('@') else {
        return false;
    };
    if local.is_empty() || domain.contains('@') {
        return false;
    }
    // Some dot with non-empty text on both sides.
    domain
        .char_indices()
        .any(|(i, c)| c == '.' && i > 0 && i + 1 < domain.len())
}

/// A URL is opened only as https/http, never another scheme;
/// a bare host gets https:// (1.1.0 `safeHref`).
pub fn safe_href(url: &str) -> Option<String> {
    let t = url.trim();
    if t.is_empty() {
        return None;
    }
    // Invisible characters must never reach the browser: a pasted
    // URL carrying one opens a host that is not the host the user
    // sees — and in a password manager the shown URL is the
    // trust signal. Refuse it instead of opening something
    // different from what is displayed. (None of them is
    // `char::is_whitespace`, so the editor's space check does
    // not catch them either.)
    if t.chars().any(is_invisible_paste_mark) {
        return None;
    }
    if let Some(colon) = t.find(':') {
        let scheme = &t[..colon];
        let mut chars = scheme.chars();
        let is_scheme = chars.next().is_some_and(|c| c.is_ascii_alphabetic())
            && chars.all(|c| c.is_ascii_alphanumeric() || matches!(c, '+' | '.' | '-'))
            && !scheme.contains('.');
        if is_scheme {
            let lower = t.to_lowercase();
            if lower.starts_with("http://") || lower.starts_with("https://") {
                return Some(t.to_string());
            }
            // host:port with a single-label host (localhost:8080,
            // nas:5000) is a bare host, not a scheme: a numeric
            // port right after the colon gives it away.
            let rest = &t[colon + 1..];
            let port_len = rest.bytes().take_while(u8::is_ascii_digit).count();
            let is_host_port = port_len > 0
                && rest[port_len..]
                    .chars()
                    .next()
                    .is_none_or(|c| matches!(c, '/' | '?' | '#'));
            if is_host_port {
                // Local dev servers speak plain http.
                let scheme = if scheme.eq_ignore_ascii_case("localhost") {
                    "http"
                } else {
                    "https"
                };
                return Some(format!("{scheme}://{t}"));
            }
            return None;
        }
    }
    Some(format!("https://{t}"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn expiry_email_and_href_rules() {
        assert!(valid_expiry("12/29"));
        assert!(valid_expiry("01/2030"));
        assert!(!valid_expiry("13/29"));
        assert!(!valid_expiry("1/29"));
        // A 3-digit year is neither MM/YY nor MM/YYYY: `parse_expiry`
        // (logic/card.rs) rejects it, so the audit/search/list all
        // flag it as invalid — the editor must not call it valid.
        assert!(!valid_expiry("12/299"));
        assert!(valid_email("a@b.co"));
        assert!(!valid_email("a@b"));
        assert!(!valid_email("a b@c.d"));
        assert_eq!(
            safe_href("example.com:8080/x").as_deref(),
            Some("https://example.com:8080/x")
        );
        assert_eq!(
            safe_href("localhost:8080/admin").as_deref(),
            Some("http://localhost:8080/admin")
        );
        assert_eq!(safe_href("nas:5000").as_deref(), Some("https://nas:5000"));
        assert_eq!(safe_href("javascript:alert(1)"), None);
        assert_eq!(safe_href("data:text/html,x"), None);
        assert_eq!(safe_href("HTTP://x.y").as_deref(), Some("HTTP://x.y"));
        assert_eq!(
            safe_href("github.com").as_deref(),
            Some("https://github.com")
        );
    }

    #[test]
    fn title_of_only_invisible_characters_is_rejected() {
        // A title made only of zero-width spaces / BOM / ZWNJ
        // passed the old `trim().is_empty()` check (none is
        // whitespace) and saved an entry with an invisible
        // title in the list.
        let mut login = VaultEntry::new(Category::Login, 0);
        login.title = "\u{200b}\u{200b}\u{200b}".into();
        assert!(entry_errors(&login).iter().any(|(k, _)| *k == "title"));
        login.title = "\u{feff}".into();
        assert!(entry_errors(&login).iter().any(|(k, _)| *k == "title"));
        login.title = "\u{200c}\u{200c}".into();
        assert!(entry_errors(&login).iter().any(|(k, _)| *k == "title"));
        login.title = "   ".into();
        assert!(entry_errors(&login).iter().any(|(k, _)| *k == "title"));
        login.title = String::new();
        assert!(entry_errors(&login).iter().any(|(k, _)| *k == "title"));
        // Visible content still passes, even with an invisible
        // mark inside it (e.g. ZWNJ in a Persian title).
        login.title = "GitHub".into();
        assert!(entry_errors(&login).is_empty());
        login.title = "می\u{200c}خواهم".into();
        assert!(entry_errors(&login).is_empty());
    }

    #[test]
    fn title_of_only_combining_marks_is_rejected() {
        // A combining mark with no base character renders as
        // nothing visible on its own, and `has_no_visible_characters`
        // only knew whitespace + invisible paste marks — so a title
        // of eight combining accents passed the editor and saved an
        // entry nobody can see. Same hole runs 26/28 closed for the
        // paste-mark set; combining marks are the last invisible class.
        let mut login = VaultEntry::new(Category::Login, 0);
        login.title = "\u{301}\u{301}\u{301}\u{301}\u{301}\u{301}\u{301}\u{301}".into();
        assert!(entry_errors(&login).iter().any(|(k, _)| *k == "title"));
        login.title = "\u{34f}\u{1ab0}".into();
        assert!(entry_errors(&login).iter().any(|(k, _)| *k == "title"));
        // A combining mark ON a base letter is a real accented
        // letter and still passes.
        login.title = "Cafe\u{301}".into();
        assert!(entry_errors(&login).is_empty());
        login.title = "e\u{301}".into();
        assert!(entry_errors(&login).is_empty());
    }

    #[test]
    fn username_of_only_invisible_characters_is_rejected() {
        // A username made only of zero-width spaces / BOM / ZWNJ
        // shows as blank in the list and detail views, while
        // still stored as non-empty text (same hole an earlier fix
        // closed for titles, an earlier fix for passwords).
        let mut login = VaultEntry::new(Category::Login, 0);
        login.title = "GitHub".into();
        login.username = "\u{200b}\u{200b}".into();
        assert!(entry_errors(&login).iter().any(|(k, _)| *k == "username"));
        login.username = "\u{feff}".into();
        assert!(entry_errors(&login).iter().any(|(k, _)| *k == "username"));
        login.username = "\u{200c}".into();
        assert!(entry_errors(&login).iter().any(|(k, _)| *k == "username"));
        // Empty username is still fine — not every login has one.
        login.username = String::new();
        assert!(entry_errors(&login).is_empty());
        // Visible content still passes, even with an invisible
        // mark inside it (e.g. ZWNJ in a Persian username).
        login.username = "alice".into();
        assert!(entry_errors(&login).is_empty());
        login.username = "می\u{200c}خواهم".into();
        assert!(entry_errors(&login).is_empty());
    }

    #[test]
    fn password_of_only_invisible_characters_is_rejected() {
        // A password made only of zero-width spaces / BOM / ZWNJ
        // is invisible in the masked field and cannot be retyped
        // anywhere — same hole an earlier fix closed for the master and
        // backup passwords.
        let mut login = VaultEntry::new(Category::Login, 0);
        login.title = "GitHub".into();
        login.password = Some("\u{200b}\u{200b}".into());
        assert!(entry_errors(&login).iter().any(|(k, _)| *k == "password"));
        login.password = Some("\u{feff}".into());
        assert!(entry_errors(&login).iter().any(|(k, _)| *k == "password"));
        login.password = Some("\u{200c}".into());
        assert!(entry_errors(&login).iter().any(|(k, _)| *k == "password"));
        // Empty password is still fine — not every login stores one.
        login.password = Some(String::new());
        assert!(entry_errors(&login).is_empty());
        login.password = None;
        assert!(entry_errors(&login).is_empty());
        // Visible content still passes, even with an invisible
        // mark inside it (e.g. ZWNJ in a Persian password).
        login.password = Some("hunter2".into());
        assert!(entry_errors(&login).is_empty());
        login.password = Some("می\u{200c}خواهم".into());
        assert!(entry_errors(&login).is_empty());
    }

    #[test]
    fn custom_field_label_of_only_invisible_characters_is_rejected() {
        // A custom-field label made only of zero-width spaces /
        // BOM / ZWNJ shows as blank in the detail view while
        // still stored as non-empty text, so the value's meaning
        // is lost — same hole an earlier fix closed for titles.
        let mut login = VaultEntry::new(Category::Login, 0);
        login.title = "GitHub".into();
        login.custom_fields.push(crate::model::CustomField {
            id: "cf1".into(),
            label: "\u{200b}\u{200b}".into(),
            value: "secret answer".into(),
            hidden: false,
            rest: Default::default(),
        });
        assert!(entry_errors(&login)
            .iter()
            .any(|(k, _)| *k == "customField"));
        login.custom_fields[0].label = "\u{feff}".into();
        assert!(entry_errors(&login)
            .iter()
            .any(|(k, _)| *k == "customField"));
        login.custom_fields[0].label = "\u{200c}".into();
        assert!(entry_errors(&login)
            .iter()
            .any(|(k, _)| *k == "customField"));
        // Empty label is still fine — a value with no label is a
        // deliberate unlabeled field, not a mistake.
        login.custom_fields[0].label = String::new();
        assert!(entry_errors(&login).is_empty());
        // Visible content still passes, even with an invisible
        // mark inside it (e.g. ZWNJ in a Persian label).
        login.custom_fields[0].label = "Security question".into();
        assert!(entry_errors(&login).is_empty());
        login.custom_fields[0].label = "می\u{200c}خواهم".into();
        assert!(entry_errors(&login).is_empty());
    }

    #[test]
    fn custom_field_value_of_only_invisible_characters_is_rejected() {
        // A custom-field value made only of zero-width spaces /
        // BOM / ZWNJ shows as blank in the detail view while
        // still stored as non-empty text — and a hidden one is a
        // secret the user can see nothing of and cannot retype
        // (same hole an earlier fix closed for labels, an earlier fix for login
        // passwords).
        let mut login = VaultEntry::new(Category::Login, 0);
        login.title = "GitHub".into();
        login.custom_fields.push(crate::model::CustomField {
            id: "cf1".into(),
            label: "Security question".into(),
            value: "\u{200b}\u{200b}".into(),
            hidden: false,
            rest: Default::default(),
        });
        assert!(entry_errors(&login)
            .iter()
            .any(|(k, _)| *k == "customField"));
        login.custom_fields[0].value = "\u{feff}".into();
        assert!(entry_errors(&login)
            .iter()
            .any(|(k, _)| *k == "customField"));
        login.custom_fields[0].value = "\u{200c}".into();
        assert!(entry_errors(&login)
            .iter()
            .any(|(k, _)| *k == "customField"));
        // Empty value is still fine — a labeled field with no
        // value yet is not a mistake.
        login.custom_fields[0].value = String::new();
        assert!(entry_errors(&login).is_empty());
        // Visible content still passes, even with an invisible
        // mark inside it (e.g. ZWNJ in a Persian value).
        login.custom_fields[0].value = "first pet".into();
        assert!(entry_errors(&login).is_empty());
        login.custom_fields[0].value = "می\u{200c}خواهم".into();
        assert!(entry_errors(&login).is_empty());
    }

    #[test]
    fn notes_of_only_invisible_characters_are_rejected() {
        // A note made only of zero-width spaces / BOM / ZWNJ
        // shows as blank in the detail view while still stored
        // as non-empty text — the user thinks they wrote a note
        // and sees nothing (same hole an earlier fix closed for titles,
        // an earlier fix for custom-field values; the address was missed
        // and is closed by the address check).
        let mut login = VaultEntry::new(Category::Login, 0);
        login.title = "GitHub".into();
        login.notes = "\u{200b}\u{200b}".into();
        assert!(entry_errors(&login).iter().any(|(k, _)| *k == "notes"));
        login.notes = "\u{feff}".into();
        assert!(entry_errors(&login).iter().any(|(k, _)| *k == "notes"));
        login.notes = "\u{200c}".into();
        assert!(entry_errors(&login).iter().any(|(k, _)| *k == "notes"));
        // Empty notes are still fine.
        login.notes = String::new();
        assert!(entry_errors(&login).is_empty());
        // Visible content still passes, even with an invisible
        // mark inside it (e.g. ZWNJ in a Persian note).
        login.notes = "Recovery codes are in the safe.".into();
        assert!(entry_errors(&login).is_empty());
        login.notes = "می\u{200c}خواهم".into();
        assert!(entry_errors(&login).is_empty());
    }

    #[test]
    fn address_of_only_invisible_characters_is_rejected() {
        // An address made only of zero-width spaces / BOM / ZWNJ
        // shows as blank in the detail view while still stored
        // as non-empty text — the user thinks they wrote an
        // address and sees nothing. An earlier notes check called
        // notes the last free-text field; the address was missed.
        let mut identity = VaultEntry::new(Category::Identity, 0);
        identity.title = "Me".into();
        identity.address = "\u{200b}\u{200b}".into();
        assert!(entry_errors(&identity).iter().any(|(k, _)| *k == "address"));
        identity.address = "\u{feff}".into();
        assert!(entry_errors(&identity).iter().any(|(k, _)| *k == "address"));
        identity.address = "\u{200c}".into();
        assert!(entry_errors(&identity).iter().any(|(k, _)| *k == "address"));
        // Empty addresses are still fine.
        identity.address = String::new();
        assert!(entry_errors(&identity).is_empty());
        // Visible content still passes, even with an invisible
        // mark inside it (e.g. ZWNJ in a Persian address).
        identity.address = "Tehran, Valiasr St.".into();
        assert!(entry_errors(&identity).is_empty());
        identity.address = "می\u{200c}خواهم".into();
        assert!(entry_errors(&identity).is_empty());
    }

    #[test]
    fn cardholder_and_identity_fields_of_only_invisible_characters_are_rejected() {
        // A cardholder name / full name / phone / ID number made
        // only of zero-width spaces / BOM / ZWNJ shows as blank
        // in the detail view while still stored as non-empty
        // text — same hole an earlier fix closed for titles and
        // usernames. Card number / CVV / PIN are immune:
        // `card::digits` extracts only ASCII digits.
        let mut card = VaultEntry::new(Category::Card, 0);
        card.title = "Visa".into();
        card.cardholder_name = "\u{200b}\u{200b}".into();
        assert!(entry_errors(&card)
            .iter()
            .any(|(k, _)| *k == "cardholderName"));
        card.cardholder_name = "\u{feff}".into();
        assert!(entry_errors(&card)
            .iter()
            .any(|(k, _)| *k == "cardholderName"));
        card.cardholder_name = String::new();
        assert!(entry_errors(&card).is_empty());
        card.cardholder_name = "می\u{200c}خواهم".into();
        assert!(entry_errors(&card).is_empty());

        let mut identity = VaultEntry::new(Category::Identity, 0);
        identity.title = "Me".into();
        identity.full_name = "\u{200c}".into();
        assert!(entry_errors(&identity)
            .iter()
            .any(|(k, _)| *k == "fullName"));
        identity.full_name = "ELENA VANCE".into();
        identity.phone = "\u{200b}\u{200b}".into();
        assert!(entry_errors(&identity).iter().any(|(k, _)| *k == "phone"));
        identity.phone = String::new();
        identity.id_number = "\u{feff}".into();
        assert!(entry_errors(&identity)
            .iter()
            .any(|(k, _)| *k == "idNumber"));
        identity.id_number = String::new();
        assert!(entry_errors(&identity).is_empty());
        identity.phone = "می\u{200c}خواهم".into();
        assert!(entry_errors(&identity).is_empty());
    }

    #[test]
    fn split_tags_drops_invisible_only_tags() {
        // A tag of only zero-width spaces / BOM / ZWNJ passed
        // the old `trim` + non-empty filter and landed as an
        // invisible tag chip — unseeable, unremovable by name.
        assert_eq!(
            split_tags("\u{200b}\u{200b}, work, \u{feff}"),
            vec!["work".to_string()]
        );
        assert_eq!(
            split_tags("bank, \u{200c}, home"),
            vec!["bank".to_string(), "home".to_string()]
        );
        assert!(split_tags("\u{200b}, , \u{feff}").is_empty());
        // Visible tags still pass, even with an invisible mark
        // inside them (e.g. ZWNJ in a Persian tag).
        assert_eq!(
            split_tags("work, home"),
            vec!["work".to_string(), "home".to_string()]
        );
    }

    #[test]
    fn editor_rejects_invisible_characters_in_url_and_email() {
        // A pasted URL carrying a zero-width space passes the
        // editor's whitespace check but `safe_href` refuses it at
        // open time — the editor must flag it at save time.
        let mut login = VaultEntry::new(Category::Login, 0);
        login.title = "GitHub".into();
        login.url = "https://github.com\u{200b}".into();
        assert!(entry_errors(&login).iter().any(|(k, _)| *k == "url"));
        login.url = "https://github.com".into();
        assert!(entry_errors(&login).is_empty());
        // The wider paste-mark set: a soft hyphen or bidi control
        // in the host is invisible in the field and URL parsers
        // strip it, so the opened host would differ from the
        // shown one — the editor must flag it at save time.
        login.url = "https://gith\u{00ad}ub.com".into();
        assert!(entry_errors(&login).iter().any(|(k, _)| *k == "url"));
        login.url = "https://github.com\u{202e}".into();
        assert!(entry_errors(&login).iter().any(|(k, _)| *k == "url"));

        // Same for email: U+200B is not whitespace, so the old
        // `valid_email` accepted the address and saved it wrong.
        let mut identity = VaultEntry::new(Category::Identity, 0);
        identity.title = "Me".into();
        identity.email = "a@b\u{200b}.co".into();
        assert!(entry_errors(&identity).iter().any(|(k, _)| *k == "email"));
        identity.email = "a@b.co".into();
        assert!(entry_errors(&identity).is_empty());
    }

    #[test]
    fn href_rejects_invisible_characters() {
        // Zero-width space / BOM are invisible in the entry
        // field and are not whitespace, so neither the editor
        // check nor trim catches them — the open must refuse.
        assert_eq!(safe_href("https://github.com\u{200b}"), None);
        assert_eq!(safe_href("\u{feff}https://github.com"), None);
        // Control chars: a tab/newline inside the host is
        // stripped by URL parsers, so the opened host would
        // differ from the shown one.
        assert_eq!(safe_href("https://exam\tple.com"), None);
        assert_eq!(safe_href("https://github.com\n@evil.com"), None);
        // The wider paste-mark set (same set search strips):
        // soft hyphen, bidi controls, word joiner, variation
        // selectors are invisible in the field and stripped by
        // URL parsers, so the opened host would differ too.
        assert_eq!(safe_href("https://gith\u{00ad}ub.com"), None);
        assert_eq!(safe_href("https://github.com\u{202e}"), None);
        assert_eq!(safe_href("https://github\u{2060}.com"), None);
        assert_eq!(safe_href("https://github\u{fe0f}.com"), None);
        // Variation selectors supplement (U+E0100-U+E01EF):
        // same class as U+FE00-U+FE0F, invisible in the field.
        assert_eq!(safe_href("https://github\u{e0100}.com"), None);
        assert_eq!(safe_href("https://github\u{200e}.com"), None);
        // Zero-width joiners: ZWNJ/ZWJ are the joiners Persian
        // text is typed with, so a pasted URL carrying one is
        // the most likely invisible-mark case for this user.
        assert_eq!(safe_href("https://gith\u{200c}ub.com"), None);
        assert_eq!(safe_href("https://gith\u{200d}ub.com"), None);
        // Arabic letter mark and Mongolian vowel separator:
        // both Cf, invisible, not control chars — the same
        // trust gap for pasted Arabic/Persian text.
        assert_eq!(safe_href("https://gith\u{61c}ub.com"), None);
        assert_eq!(safe_href("https://gith\u{180e}ub.com"), None);
        // Bidi isolates and invisible operators: Cf, invisible,
        // not control chars, so the old set missed them — a
        // pasted URL carrying one opened a phantom host.
        assert_eq!(safe_href("https://gith\u{2066}ub.com"), None);
        assert_eq!(safe_href("https://gith\u{2069}ub.com"), None);
        assert_eq!(safe_href("https://gith\u{2061}ub.com"), None);
        assert_eq!(safe_href("https://gith\u{2064}ub.com"), None);
        // Clean URLs still open, with or without a scheme.
        assert_eq!(
            safe_href("https://github.com").as_deref(),
            Some("https://github.com")
        );
        assert_eq!(
            safe_href("github.com").as_deref(),
            Some("https://github.com")
        );
    }
}
