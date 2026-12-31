//! Importing from other password managers' export files, and the
//! plaintext CSV export. Every importer returns the entries it
//! could read plus a plain-words list of what it skipped and why.

pub mod bitwarden;
pub mod csv;
pub mod export;
pub mod generic;
pub mod onepassword;
pub mod proton;
pub mod time;

use crate::model::{CustomField, VaultEntry};

pub struct ImportResult {
    pub entries: Vec<VaultEntry>,
    /// Items that did not import at all, and why.
    pub skipped: Vec<String>,
    /// Items that DID import, with something left behind (e.g. a
    /// passkey). Kept apart from `skipped` so the preview never
    /// counts a warning as a failed import.
    pub warnings: Vec<String>,
}

#[derive(Debug, PartialEq)]
pub enum ImportError {
    /// A password-protected Bitwarden export: ask for its password,
    /// decrypt in the engine, then import the plaintext.
    EncryptedBitwarden,
    Message(String),
}

impl From<&str> for ImportError {
    fn from(s: &str) -> Self {
        ImportError::Message(s.to_string())
    }
}

pub type Imported = Result<ImportResult, ImportError>;

/// The formats the import picker lists.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Source {
    Bitwarden,
    OnePassword,
    Proton,
    GenericCsv,
}

impl Source {
    pub const ALL: [Source; 4] = [
        Source::Bitwarden,
        Source::OnePassword,
        Source::Proton,
        Source::GenericCsv,
    ];

    pub fn label(self) -> &'static str {
        match self {
            Source::Bitwarden => "Bitwarden (JSON / CSV)",
            Source::OnePassword => "1Password (JSON / CSV)",
            Source::Proton => "Proton Pass (JSON)",
            Source::GenericCsv => {
                "LastPass · KeePassXC · Chrome · Firefox · Safari · Dashlane (CSV)"
            }
        }
    }

    pub fn short(self) -> &'static str {
        match self {
            Source::Bitwarden => "Bitwarden",
            Source::OnePassword => "1Password",
            Source::Proton => "Proton Pass",
            Source::GenericCsv => "CSV",
        }
    }

    pub fn extensions(self) -> &'static [&'static str] {
        match self {
            Source::Bitwarden | Source::OnePassword => &["json", "csv"],
            Source::Proton => &["json"],
            Source::GenericCsv => &["csv"],
        }
    }

    pub fn import(self, text: &str) -> Imported {
        let mut result = match self {
            Source::Bitwarden => bitwarden::import(text),
            Source::OnePassword => onepassword::import(text),
            Source::Proton => proton::import(text),
            Source::GenericCsv => generic::import(text),
        }?;
        // An imported 2FA secret that cannot make a code must
        // say so in the preview, whichever source it came
        // from: importing it silently left the user believing
        // the code had moved over, with only the health check
        // to find later. The value itself is kept exactly as
        // imported, so it can be fixed in the editor.
        for e in &result.entries {
            let totp = e.totp().trim();
            if !totp.is_empty() && !crate::logic::totp_input::is_valid(totp) {
                result.warnings.push(format!(
                    "\"{}\" was imported, but its 2FA secret couldn't be read, so it won't make codes. Check the secret in the source app and fix it on the entry before you delete the original.",
                    e.title
                ));
            }
        }
        Ok(result)
    }
}

/// Anti-OOM guard, not a vault-size limit: a decrypted
/// Bitwarden export or a foreign export of a near-cap vault can
/// legitimately pass 10 MiB of plaintext, and refusing it here
/// only surfaced after the password step. 16 MiB still bounds
/// the parse; if the merged vault then passes the 10 MiB save
/// cap, the save fails honestly and the import rolls back.
const MAX_IMPORT_BYTES: usize = 16 * 1024 * 1024;

pub(crate) fn check_size(text: &str) -> Result<(), ImportError> {
    if text.len() > MAX_IMPORT_BYTES {
        return Err("That import file is too large to open (over 16 MB).".into());
    }
    Ok(())
}

/// The one sensitive-label judge every importer shares. A field
/// whose label names a secret imports hidden (out of search)
/// even when the source format marks it plain text: a Bitwarden
/// text field called "Recovery code", a 1Password string field
/// called "API key", a Proton text field called "Seed phrase"
/// are secrets whatever type tag they carry.
///
/// Matching is token-based (camelCase, snake_case and spaces all
/// split) so short needles do not fire inside innocent words —
/// "shipping" is not a PIN, "author" is not auth, "monkey" is
/// not a key — plus substring checks for the long unambiguous
/// needles, which also catch concatenated labels ("otpsecret",
/// "recoverycode") that tokenising cannot split.
pub(crate) fn is_sensitive_label(label: &str) -> bool {
    // Tokenise: boundaries at non-alphanumerics, lower->upper
    // transitions, and acronym ends ("SSNNumber" -> ssn, number).
    let mut tokens: Vec<String> = Vec::new();
    let mut cur = String::new();
    let chars: Vec<char> = label.chars().collect();
    for (i, c) in chars.iter().enumerate() {
        if !c.is_alphanumeric() {
            if !cur.is_empty() {
                tokens.push(std::mem::take(&mut cur));
            }
            continue;
        }
        let boundary = !cur.is_empty()
            && c.is_uppercase()
            && (chars[i - 1].is_lowercase()
                || chars[i - 1].is_ascii_digit()
                || (chars[i - 1].is_uppercase()
                    && chars.get(i + 1).is_some_and(|n| n.is_lowercase())));
        if boundary {
            tokens.push(std::mem::take(&mut cur));
        }
        cur.extend(c.to_lowercase());
    }
    if !cur.is_empty() {
        tokens.push(cur);
    }
    const TOKEN_NEEDLES: &[&str] = &[
        "password",
        "passwd",
        "pwd",
        "passcode",
        "passphrase",
        "secret",
        "token",
        "totp",
        "otp",
        "pin",
        "cvv",
        "cvc",
        "ssn",
        "passport",
        "license",
        "licence",
        "recovery",
        "backup",
        "seed",
        "key",
        "auth",
        "answer",
        "iban",
        "dob",
        "birthdate",
        "credential",
        "credentials",
        "private",
        "mnemonic",
        "2fa",
        "cvv2",
    ];
    if tokens.iter().any(|t| TOKEN_NEEDLES.contains(&t.as_str())) {
        return true;
    }
    // Phrases whose parts are innocent alone.
    let joined = tokens.join(" ");
    const PHRASES: &[&str] = &[
        "social security",
        "card number",
        "account number",
        "routing number",
        "security code",
        "verification number",
        "verification code",
        "one time",
        "two factor",
        "date of birth",
        "birth date",
        "national id",
        "tax id",
        "access code",
        "login code",
        "security question",
    ];
    if PHRASES.iter().any(|p| joined.contains(p)) {
        return true;
    }
    // Concatenated labels with no boundary to split on.
    let squashed: String = tokens.concat();
    const SQUASHED_NEEDLES: &[&str] = &[
        "password",
        "passphrase",
        "passcode",
        "secret",
        "totp",
        "recovery",
        "passport",
        "token",
        "seedphrase",
        "privatekey",
        "apikey",
        "backupcode",
        "socialsecurity",
        "cardnumber",
        "accountnumber",
        "securitycode",
        "birthdate",
        "dateofbirth",
    ];
    SQUASHED_NEEDLES.iter().any(|n| squashed.contains(n))
}

pub(crate) fn field(
    label: impl Into<String>,
    value: impl Into<String>,
    hidden: bool,
) -> CustomField {
    CustomField {
        id: crate::logic::ids::new_id(),
        label: label.into(),
        value: value.into(),
        hidden,
        rest: Default::default(),
    }
}

/// "Additional URL", "Additional URL 2", …
pub(crate) fn extra_url_fields(urls: &[String]) -> Vec<CustomField> {
    urls.iter()
        .enumerate()
        .map(|(i, u)| {
            let label = if i == 0 {
                "Additional URL".to_string()
            } else {
                format!("Additional URL {}", i + 1)
            };
            field(label, u.clone(), false)
        })
        .collect()
}

/// otpauth URIs are trimmed; anything else is trimmed too (1.1.0
/// `normalizeTotpImport`). Empty stays empty. A value of only
/// invisible paste marks (ZWNJ, zero-width space, BOM, ...) is no
/// secret — `trim` misses them, so it used to land as the entry's
/// TOTP while code generation strips it to empty: `has_totp()` said
/// yes, no code ever generated. This is the one funnel every
/// importer sends TOTP values through, so the fix covers Bitwarden
/// (JSON + CSV), 1Password (JSON + CSV), Proton and generic alike;
/// a real seed carrying a mark inside still passes.
pub(crate) fn normalize_totp(raw: &str) -> String {
    let trimmed = raw.trim();
    if crate::logic::validate::has_no_visible_characters(trimmed) {
        return String::new();
    }
    trimmed.to_string()
}

/// MM/YY from "12/2030", "2030-12", "203012", "122030", "1230"; unknown
/// shapes pass through unchanged.
pub(crate) fn normalize_expiry(raw: &str) -> String {
    let s = raw.trim();
    let all_digits = |t: &str| !t.is_empty() && t.bytes().all(|b| b.is_ascii_digit());
    if let Some(sep) = s.find(['/', '-', '.']) {
        // Sides may carry spaces ("12 / 28"); '.' is the
        // separator some European exports use ("12.28").
        let (a, b) = (s[..sep].trim(), s[sep + 1..].trim());
        if (1..=2).contains(&a.len())
            && all_digits(a)
            && (2..=4).contains(&b.len())
            && all_digits(b)
            && (1..=12).contains(&a.parse::<u32>().unwrap_or(0))
        {
            // Stored form is MM/YY; split_expiry's pivot
            // (70-99 -> 19xx, else 20xx) round-trips years
            // 1970-2069. Outside that range keep the full
            // year: truncating 1969 to 69 resurrects it as
            // 2069.
            let year = if b.len() == 4 && !(1970..=2069).contains(&b.parse::<u32>().unwrap_or(0)) {
                b
            } else {
                &b[b.len() - 2..]
            };
            return format!("{a:0>2}/{year}");
        }
        if a.len() == 4
            && all_digits(a)
            && (1..=2).contains(&b.len())
            && all_digits(b)
            && (1..=12).contains(&b.parse::<u32>().unwrap_or(0))
        {
            let year = if (1970..=2069).contains(&a.parse::<u32>().unwrap_or(0)) {
                &a[2..]
            } else {
                a
            };
            return format!("{b:0>2}/{year}");
        }
    }
    if s.len() == 6 && all_digits(s) {
        let yyyymm_year: u32 = s[..4].parse().unwrap_or(0);
        let month: u32 = s[4..].parse().unwrap_or(0);
        let compact_month: u32 = s[..2].parse().unwrap_or(0);
        let compact_year: u32 = s[2..].parse().unwrap_or(0);
        let compact_valid = (1..=12).contains(&compact_month);
        let plausible = |y: u32| (1900..=2099).contains(&y);
        // Both readings can have a valid month ("112005" =
        // Nov 2005 as MMYYYY, or year 1120 month 05 as
        // YYYYMM). Prefer MMYYYY only when its year is
        // plausible and YYYYMM's is not; otherwise the
        // legacy YYYYMM winner stands ("120112" -> "12/01").
        if (1..=12).contains(&month)
            && (plausible(yyyymm_year) || !compact_valid || !plausible(compact_year))
        {
            return format!("{}/{}", &s[4..], &s[2..4]);
        }
        if compact_valid {
            return format!("{}/{}", &s[..2], &s[4..]);
        }
    }
    if s.len() == 4 && all_digits(s) {
        let month: u32 = s[..2].parse().unwrap_or(0);
        if (1..=12).contains(&month) {
            return format!("{}/{}", &s[..2], &s[2..]);
        }
    }
    raw.to_string()
}

#[cfg(test)]
mod tests {
    use super::{is_sensitive_label, normalize_expiry, Source};

    #[test]
    fn expiry_century_and_compact_disambiguation() {
        assert_eq!(normalize_expiry("12/1969"), "12/1969");
        assert_eq!(normalize_expiry("1969-12"), "12/1969");
        assert_eq!(normalize_expiry("12/2030"), "12/30");
        assert_eq!(normalize_expiry("112005"), "11/05");
        assert_eq!(normalize_expiry("203012"), "12/30");
        assert_eq!(normalize_expiry("122030"), "12/30");
        assert_eq!(normalize_expiry("120112"), "12/01");
    }

    #[test]
    fn invalid_imported_totp_warns_instead_of_importing_silently() {
        let csv = "folder,favorite,type,name,notes,fields,reprompt,login_uri,login_username,login_password,login_totp\n\
                   ,,login,Site,,,0,https://x.example.com,u,p,not-a-real-secret!\n\
                   ,,login,Good,,,0,https://y.example.com,u,p,JBSWY3DPEHPK3PXP\n";
        let r = Source::Bitwarden.import(csv).expect("import");
        assert_eq!(r.entries.len(), 2);
        // The unreadable secret is kept for fixing, and named.
        assert_eq!(r.entries[0].totp(), "not-a-real-secret!");
        assert_eq!(r.warnings.len(), 1, "{:?}", r.warnings);
        assert!(r.warnings[0].contains("Site") && r.warnings[0].contains("2FA"));
    }

    #[test]
    fn sensitive_labels_match_across_spellings() {
        for label in [
            "Recovery code",
            "recoveryCode",
            "api_key",
            "API Key",
            "otpsecret",
            "OTP secret",
            "totp_seed",
            "card_number",
            "Card Number",
            "identity_ssn",
            "SSNNumber",
            "login_password",
            "Seed phrase",
            "privateKey",
            "Security answer",
            "PIN",
            "pin_code",
            "CVV2",
            "dateOfBirth",
            "Social Security Number",
            "backupCodes",
            "One-time password",
            "verification number",
            "IBAN",
            "driver's license",
        ] {
            assert!(is_sensitive_label(label), "{label}");
        }
    }

    #[test]
    fn innocent_labels_do_not_match_short_needles() {
        for label in [
            "Shipping address",
            "Author",
            "Monkey",
            "Bank",
            "Nickname",
            "Cardholder",
            "Brand",
            "Additional URL",
            "HTTP realm",
            "Secondary username",
            "Company",
            "Keyboard layout",
            "Pinterest",
        ] {
            assert!(!is_sensitive_label(label), "{label}");
        }
    }
}
