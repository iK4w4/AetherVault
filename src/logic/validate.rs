//! The editor's field checks (1.1.0 `EntryEditorModal.validate`).

use crate::model::{Category, VaultEntry};

use super::totp_input;

/// Field key → message for every invalid field, in form order.
pub fn entry_errors(e: &VaultEntry) -> Vec<(&'static str, &'static str)> {
    let mut errors = Vec::new();
    if e.title.trim().is_empty() {
        errors.push(("title", "Please enter a title for this entry."));
    }
    match e.category {
        Category::Login => {
            let url = e.url.trim();
            if !url.is_empty() && url.chars().any(char::is_whitespace) {
                errors.push(("url", "Website addresses can't contain spaces."));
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
            let exp = e.card_expiry.as_deref().unwrap_or("").trim();
            if !exp.is_empty() && !valid_expiry(exp) {
                errors.push(("cardExpiry", "Use MM/YY format with a valid month (01–12)."));
            }
        }
        Category::Identity => {
            let email = e.email.trim();
            if !email.is_empty() && !valid_email(email) {
                errors.push(("email", "Enter a valid email address."));
            }
        }
        Category::Note => {}
    }
    errors
}

/// `^(\d{2})\/(\d{2,4})$` with month 01–12.
fn valid_expiry(s: &str) -> bool {
    let Some((m, y)) = s.split_once('/') else {
        return false;
    };
    let digits = |t: &str| !t.is_empty() && t.chars().all(|c| c.is_ascii_digit());
    if m.len() != 2 || !digits(m) || !(2..=4).contains(&y.len()) || !digits(y) {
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
}
