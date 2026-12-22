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
    pub skipped: Vec<String>,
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
        match self {
            Source::Bitwarden => bitwarden::import(text),
            Source::OnePassword => onepassword::import(text),
            Source::Proton => proton::import(text),
            Source::GenericCsv => generic::import(text),
        }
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
/// `normalizeTotpImport`). Empty stays empty.
pub(crate) fn normalize_totp(raw: &str) -> String {
    raw.trim().to_string()
}

/// MM/YY from "12/2030", "2030-12", "203012", "1230"; unknown
/// shapes pass through unchanged.
pub(crate) fn normalize_expiry(raw: &str) -> String {
    let s = raw.trim();
    let all_digits = |t: &str| !t.is_empty() && t.bytes().all(|b| b.is_ascii_digit());
    if let Some(sep) = s.find(['/', '-']) {
        let (a, b) = (&s[..sep], &s[sep + 1..]);
        if (1..=2).contains(&a.len())
            && all_digits(a)
            && (2..=4).contains(&b.len())
            && all_digits(b)
            && (1..=12).contains(&a.parse::<u32>().unwrap_or(0))
        {
            return format!("{a:0>2}/{}", &b[b.len() - 2..]);
        }
        if a.len() == 4
            && all_digits(a)
            && (1..=2).contains(&b.len())
            && all_digits(b)
            && (1..=12).contains(&b.parse::<u32>().unwrap_or(0))
        {
            return format!("{b:0>2}/{}", &a[2..]);
        }
    }
    if s.len() == 6 && all_digits(s) {
        let month: u32 = s[4..].parse().unwrap_or(0);
        if (1..=12).contains(&month) {
            return format!("{}/{}", &s[4..], &s[2..4]);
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
