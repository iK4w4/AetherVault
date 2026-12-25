//! Parsing and validation of what the user typed into the 2FA
//! secret field. Codes themselves are computed by the engine
//! (`vault::totp`); this module decides what to ask it for and
//! whether the input is a usable secret at all.
//!
//! This is the ONE otpauth parser: the engine builds codes from
//! the same `OtpUri` split and the same parameter validation, so
//! what validates here is exactly what generates a code there
//! (duplicate params first-wins, fragment stripped, no-label URIs
//! accepted, percent-decoded case-insensitive keys, digits /
//! period / algorithm checked the same way).

#[derive(Debug, Clone, PartialEq)]
pub struct ParsedTotp {
    pub secret: String,
    pub period: u32,
    pub digits: u32,
    pub algorithm: &'static str,
    pub steam: bool,
    pub counter_based: bool,
    pub period_specified: bool,
    pub digits_specified: bool,
    /// The URI shape itself is unusable (unknown host, or a
    /// digits/period/algorithm the engine would reject).
    pub malformed: bool,
}

impl ParsedTotp {
    fn plain(secret: String) -> Self {
        Self {
            secret,
            period: 30,
            digits: 6,
            algorithm: "SHA-1",
            steam: false,
            counter_based: false,
            period_specified: false,
            digits_specified: false,
            malformed: false,
        }
    }

    fn steam(secret: String) -> Self {
        Self {
            digits: 5,
            steam: true,
            ..Self::plain(secret)
        }
    }
}

fn algorithm_key(raw: &str) -> String {
    raw.to_uppercase()
        .chars()
        .filter(char::is_ascii_alphanumeric)
        .collect()
}

fn normalize_algorithm(raw: Option<&str>) -> &'static str {
    match algorithm_key(raw.unwrap_or("")).as_str() {
        "SHA256" => "SHA-256",
        "SHA512" => "SHA-512",
        _ => "SHA-1",
    }
}

/// Shared with the engine: an absent/empty algorithm means SHA-1,
/// a named one must be SHA1/256/512 — anything else is rejected,
/// never silently clamped.
pub(crate) fn algorithm_ok(raw: &str) -> bool {
    matches!(
        algorithm_key(raw).as_str(),
        "" | "SHA1" | "SHA256" | "SHA512"
    )
}

/// Shared with the engine: URI period must be a whole number of
/// seconds, 1–86400.
pub(crate) fn valid_period(raw: &str) -> Option<u32> {
    raw.trim()
        .parse::<u32>()
        .ok()
        .filter(|v| (1..=86_400).contains(v))
}

/// Shared with the engine: URI digits must be a whole number 6–8.
pub(crate) fn valid_digits(raw: &str) -> Option<u32> {
    raw.trim()
        .parse::<u32>()
        .ok()
        .filter(|v| (6..=8).contains(v))
}

fn percent_decode(s: &str) -> String {
    let bytes = s.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        match bytes[i] {
            // No `+`-as-space: the otpauth query is not
            // form-encoded, and `+` is a real character in a
            // Steam base64 secret. Translating it to a space
            // (then filtering whitespace) silently changed the
            // secret. Real spaces arrive percent-encoded.
            b'%' if i + 2 < bytes.len() => match s
                .get(i + 1..i + 3)
                .and_then(|h| u8::from_str_radix(h, 16).ok())
            {
                Some(v) => {
                    out.push(v);
                    i += 2;
                }
                None => out.push(b'%'),
            },
            b => out.push(b),
        }
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

/// An `otpauth://` URI split into lowercased host and decoded
/// query parameters (first occurrence wins, like
/// `searchParams.get`). Keys are percent-decoded and lowercased,
/// the fragment is stripped, and a label is optional
/// (`otpauth://totp?secret=…`). The engine uses this same split.
pub(crate) struct OtpUri {
    pub host: String,
    params: Vec<(String, String)>,
}

impl OtpUri {
    pub(crate) fn parse(input: &str) -> Option<Self> {
        let rest = input.get("otpauth://".len()..)?;
        // The fragment is not part of the label or the query.
        let rest = rest.split('#').next().unwrap_or("");
        let host_end = rest.find(['/', '?']).unwrap_or(rest.len());
        let host = rest[..host_end].to_lowercase();
        if host.is_empty() {
            return None;
        }
        let query = rest.find('?').map(|q| &rest[q + 1..]).unwrap_or("");
        let params = query
            .split('&')
            .filter(|p| !p.is_empty())
            .map(|p| match p.split_once('=') {
                Some((k, v)) => (percent_decode(k).to_lowercase(), percent_decode(v)),
                None => (percent_decode(p).to_lowercase(), String::new()),
            })
            .collect();
        Some(Self { host, params })
    }

    pub(crate) fn get(&self, key: &str) -> Option<&str> {
        self.params
            .iter()
            .find(|(k, _)| k == key)
            .map(|(_, v)| v.as_str())
    }
}

pub fn parse(input: &str) -> ParsedTotp {
    let trimmed = input.trim();
    let lower = trimmed.to_lowercase();
    if lower.starts_with("steam://") {
        return ParsedTotp::steam(clean_secret(&trimmed["steam://".len()..]));
    }
    if lower.starts_with("otpauth://") {
        let Some(uri) = OtpUri::parse(trimmed) else {
            return ParsedTotp {
                malformed: true,
                ..ParsedTotp::plain(String::new())
            };
        };
        if uri.host == "hotp" {
            return ParsedTotp {
                counter_based: true,
                ..ParsedTotp::plain(String::new())
            };
        }
        let secret = uri.get("secret").unwrap_or("");
        if uri.host == "steam" {
            return ParsedTotp::steam(clean_secret(secret));
        }
        if uri.host != "totp" {
            // The engine rejects unknown hosts; validation must too.
            return ParsedTotp {
                malformed: true,
                ..ParsedTotp::plain(clean_secret(secret))
            };
        }
        // Same validation the engine applies: a present but
        // invalid period/digits/algorithm makes the URI unusable
        // (fallbacks below only keep `parse` total for display).
        let malformed = uri.get("period").is_some_and(|p| valid_period(p).is_none())
            || uri.get("digits").is_some_and(|d| valid_digits(d).is_none())
            || uri.get("algorithm").is_some_and(|a| !algorithm_ok(a));
        return ParsedTotp {
            secret: clean_secret(secret),
            period: uri.get("period").and_then(valid_period).unwrap_or(30),
            digits: uri.get("digits").and_then(valid_digits).unwrap_or(6),
            algorithm: normalize_algorithm(uri.get("algorithm")),
            steam: false,
            counter_based: false,
            period_specified: uri.get("period").is_some(),
            digits_specified: uri.get("digits").is_some(),
            malformed,
        };
    }
    ParsedTotp::plain(clean_secret(trimmed))
}

/// Clean a base32 secret the way authenticator apps do: drop
/// spaces/hyphens and trailing '=', uppercase, map 0→O 1→L 8→B.
/// A BOM (U+FEFF) or zero-width space (U+200B) pasted in from a
/// web page is not `is_whitespace`, so it is dropped explicitly —
/// otherwise a pasted secret silently failed validation.
pub fn clean_secret(secret: &str) -> String {
    // Same full invisible paste-mark set as the engine's
    // `sanitize_secret`, which must stay in lockstep with this
    // function: a soft hyphen, bidi control or variation
    // selector pasted into a secret used to fail validation and
    // never generate a code.
    let mut s: String = secret
        .chars()
        .filter(|c| {
            !c.is_whitespace() && *c != '-' && !super::validate::is_invisible_paste_mark(*c)
        })
        .collect();
    while s.ends_with('=') {
        s.pop();
    }
    // ASCII-only, exactly like the engine's sanitize_secret:
    // full Unicode uppercase turns ß into SS (and ﬀ into FF),
    // which validated here but could never generate a code.
    s.chars()
        .map(|c| match c.to_ascii_uppercase() {
            '0' => 'O',
            '1' => 'L',
            '8' => 'B',
            other => other,
        })
        .collect()
}

fn raw_steam_secret(input: &str) -> Option<String> {
    let trimmed = input.trim();
    let lower = trimmed.to_lowercase();
    if lower.starts_with("steam://") {
        return Some(trimmed["steam://".len()..].trim().to_string());
    }
    if lower.starts_with("otpauth://") {
        let uri = OtpUri::parse(trimmed)?;
        if uri.host == "steam" {
            return Some(uri.get("secret").unwrap_or("").trim().to_string());
        }
    }
    None
}

/// The one canonical base32 shape, shared with the engine
/// (`vault::totp`): alphabet A–Z2–7, a length that can encode
/// whole bytes (remainder 1/3/6 mod 8 cannot — the base32
/// decoder would silently truncate those), at least 10 bytes.
pub(crate) fn is_valid_base32_secret(secret: &str) -> bool {
    if secret.is_empty() || !secret.chars().all(|c| matches!(c, 'A'..='Z' | '2'..='7')) {
        return false;
    }
    let remainder = secret.len() % 8;
    if matches!(remainder, 1 | 3 | 6) {
        return false;
    }
    secret.len() * 5 / 8 >= 10
}

/// A padded base32 string (`…===`, whole groups of 8, body in
/// the base32 alphabet) must be read as base32 or rejected —
/// never quietly base64-decoded into different bytes.
pub(crate) fn looks_like_padded_base32(compact: &str) -> bool {
    let body = compact.trim_end_matches('=');
    let padding = compact.len() - body.len();
    padding > 0
        && compact.len().is_multiple_of(8)
        && !body.is_empty()
        && body
            .chars()
            .all(|c| c.is_ascii_alphabetic() || matches!(c, '2'..='7'))
}

/// Padding that can only be base64's: one or two `=` where the
/// total length is not a whole group of 8. Canonical padded
/// base32 always totals a multiple of 8 (its padding is 1, 3, 4
/// or 6), so e.g. a 20-byte Steam shared secret (28 base64 chars,
/// one `=`) or a 13-byte one (20 chars, `==`) must be read as
/// base64 even when the body also fits the base32 alphabet and
/// a canonical base32 length. Excess padding (3+) keeps the
/// historical base32 leniency. Shared with the engine.
pub(crate) fn steam_padding_is_base64(compact: &str) -> bool {
    let body = compact.trim_end_matches('=');
    let padding = compact.len() - body.len();
    (1..=2).contains(&padding) && !compact.len().is_multiple_of(8)
}

/// Canonical base64 trailing bits: the final body character of
/// an unpadded/padded encoding carries zero bits in its unused
/// low positions. The engine's decoder rejects non-zero ones,
/// so validation must too — otherwise a secret validates here
/// and generates nothing there.
fn base64_trailing_bits_ok(body: &str, padding: usize) -> bool {
    let value = |c: u8| -> Option<u8> {
        match c {
            b'A'..=b'Z' => Some(c - b'A'),
            b'a'..=b'z' => Some(c - b'a' + 26),
            b'0'..=b'9' => Some(c - b'0' + 52),
            b'+' => Some(62),
            b'/' => Some(63),
            _ => None,
        }
    };
    let Some(last) = body.bytes().last().and_then(value) else {
        return false;
    };
    // Body remainder 2 (one byte in the last group, padding 2
    // when present): low 4 bits unused. Remainder 3 (two bytes,
    // padding 1): low 2 bits unused. Remainder 0: none unused.
    let unused = match (body.len() % 4, padding) {
        (2, 0 | 2) => 4,
        (3, 0 | 1) => 2,
        (0, 0) => 0,
        _ => return false,
    };
    last & ((1u8 << unused) - 1) == 0
}

pub fn is_valid(input: &str) -> bool {
    let parsed = parse(input);
    if parsed.counter_based || parsed.malformed {
        return false;
    }
    if parsed.steam {
        let raw: String = raw_steam_secret(input)
            .unwrap_or_default()
            .chars()
            .filter(|c| !c.is_whitespace())
            .collect();
        // Base64 padding wins over a base32-looking body: the
        // engine decodes it as base64 (see
        // `steam_padding_is_base64`), so validating it as
        // base32 would bless different bytes than generate.
        if !steam_padding_is_base64(&raw.replace('-', "")) && is_valid_base32_secret(&parsed.secret)
        {
            return true;
        }
        if looks_like_padded_base32(&raw.replace('-', "")) {
            return false;
        }
        let body = raw.trim_end_matches('=');
        let padding = raw.len() - body.len();
        let shape_ok = !raw.is_empty()
            && padding <= 2
            && body
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || c == '+' || c == '/')
            && raw.len() % 4 != 1
            && base64_trailing_bits_ok(body, padding);
        if shape_ok {
            let bytes = (body.len() * 3 / 4) as i64;
            return bytes >= 10;
        }
        return false;
    }
    is_valid_base32_secret(&parsed.secret)
}

/// Period and digits to ask the engine for: Steam and URI-specified
/// values win over the caller's defaults.
pub fn request_params(
    input: &str,
    default_period: u32,
    default_digits: u32,
) -> (u32, u32, &'static str) {
    let p = parse(input);
    let period = if p.steam || p.period_specified {
        p.period
    } else {
        default_period
    };
    let digits = if p.steam || p.digits_specified {
        p.digits
    } else {
        default_digits
    };
    (period, digits, p.algorithm)
}

/// Remaining seconds in the current window.
pub fn countdown(period: u64, now_unix: u64) -> u64 {
    let period = period.max(1);
    period - now_unix % period
}

#[cfg(test)]
mod tests {
    //! Ported 1:1 from totp.test.ts.
    use super::*;

    #[test]
    fn parses_a_standard_otpauth_uri() {
        let p = parse("otpauth://totp/Example:alice?secret=JBSWY3DPEHPK3PXP&digits=8&period=60");
        assert_eq!(p.secret, "JBSWY3DPEHPK3PXP");
        assert_eq!(p.digits, 8);
        assert_eq!(p.period, 60);
        assert!(!p.counter_based);
    }

    #[test]
    fn flags_counter_based_hotp_uris() {
        let p = parse("otpauth://hotp/Example:alice?secret=JBSWY3DPEHPK3PXP&counter=1");
        assert!(p.counter_based);
        assert!(!is_valid(
            "otpauth://hotp/Example:alice?secret=JBSWY3DPEHPK3PXP&counter=1"
        ));
    }

    #[test]
    fn rejects_a_non_integer_digits_parameter_back_to_6() {
        let p = parse("otpauth://totp/X?secret=JBSWY3DPEHPK3PXP&digits=7.5");
        assert_eq!(p.digits, 6);
    }

    #[test]
    fn accepts_a_bare_base32_secret() {
        let p = parse("JBSWY3DPEHPK3PXP");
        assert_eq!(p.secret, "JBSWY3DPEHPK3PXP");
        assert!(is_valid("JBSWY3DPEHPK3PXP"));
        assert!(!is_valid("not a secret!!"));
    }

    #[test]
    fn accepts_a_base32_steam_secret_via_steam_and_otpauth_steam() {
        assert!(is_valid("steam://63BEDWCQZKTQWPESARIERL5DTTQFCJTK"));
        assert!(is_valid(
            "otpauth://steam/Steam?secret=63BEDWCQZKTQWPESARIERL5DTTQFCJTK"
        ));
    }

    #[test]
    fn accepts_a_base64_steam_shared_secret() {
        let shared = "AAECAwQFBgcICQoLDA0ODxAREhM=";
        assert!(is_valid(&format!("steam://{shared}")));
        assert!(is_valid(&format!("otpauth://steam/Steam?secret={shared}")));
    }

    #[test]
    fn steam_base64_plus_and_padding_shapes_validate_as_base64() {
        // Unencoded `+` in an otpauth query is a base64
        // character, not a space (H2); the %2B form agrees.
        let shared = "9sJB2FDKpws8kgRQSK+jnOBRJmo=";
        assert!(is_valid(&format!("steam://{shared}")));
        assert!(is_valid(&format!("otpauth://steam/Steam?secret={shared}")));
        assert!(is_valid(
            "otpauth://steam/Steam?secret=9sJB2FDKpws8kgRQSK%2BjnOBRJmo="
        ));
        // `==` padding on a body that is also canonical-length
        // base32 is base64 (13 bytes), not base32.
        assert!(is_valid("steam://AAECAwQFBgcICQoLDA=="));
        // Non-canonical base64 trailing bits: the engine's
        // decoder rejects these, so validation must too.
        assert!(!is_valid("steam://AAECAwQFBgcICQoLDA0ODxAREhN="));
        // `digits=+7` still parses (the `+` is now literal and
        // the number parser accepts a leading plus).
        assert!(is_valid(
            "otpauth://totp/X?secret=JBSWY3DPEHPK3PXP&digits=+7&period=+30"
        ));
    }

    #[test]
    fn still_rejects_too_short_steam_secrets_in_either_encoding() {
        assert!(!is_valid("steam://QUJD"));
        assert!(!is_valid("steam://JBSWY3DP"));
        assert!(!is_valid("steam://"));
    }

    #[test]
    fn honors_the_caller_period_and_digits_for_a_bare_secret() {
        assert_eq!(request_params("JBSWY3DPEHPK3PXP", 60, 8), (60, 8, "SHA-1"));
    }

    #[test]
    fn validation_matches_the_engine_on_uri_shape() {
        // No label, fragment, duplicate params (first wins),
        // percent-encoded and upper-case keys.
        assert!(is_valid("otpauth://totp?secret=JBSWY3DPEHPK3PXP"));
        assert!(is_valid(
            "otpauth://totp/X?secret=JBSWY3DPEHPK3PXP&digits=8#frag"
        ));
        let dup = parse(
            "otpauth://totp/X?secret=JBSWY3DPEHPK3PXP&secret=AAAAAAAAAAAAAAAA&digits=8&digits=6",
        );
        assert_eq!(dup.secret, "JBSWY3DPEHPK3PXP");
        assert_eq!(dup.digits, 8);
        assert!(is_valid(
            "otpauth://totp/X?%73ECRET=JBSWY3DPEHPK3PXP&DIGITS=7"
        ));
        // Parameters the engine rejects must not validate.
        for bad in [
            "otpauth://totp/X?secret=JBSWY3DPEHPK3PXP&digits=7.5",
            "otpauth://totp/X?secret=JBSWY3DPEHPK3PXP&digits=10",
            "otpauth://totp/X?secret=JBSWY3DPEHPK3PXP&period=0",
            "otpauth://totp/X?secret=JBSWY3DPEHPK3PXP&period=86401",
            "otpauth://totp/X?secret=JBSWY3DPEHPK3PXP&period=30.5",
            "otpauth://totp/X?secret=JBSWY3DPEHPK3PXP&algorithm=MD5",
            "otpauth://foo/X?secret=JBSWY3DPEHPK3PXP",
        ] {
            assert!(!is_valid(bad), "{bad}");
        }
        // Engine-accepted ranges validate and parse as given.
        assert!(is_valid(
            "otpauth://totp/X?secret=JBSWY3DPEHPK3PXP&period=1&algorithm=SHA-512"
        ));
        assert_eq!(
            parse("otpauth://totp/X?secret=JBSWY3DPEHPK3PXP&period=3600").period,
            3600
        );
        // Padded base32 is a valid secret; padded-but-invalid
        // base32 must not pass as Steam base64.
        assert!(is_valid("JBSWY3DPEHPK3PXP===="));
        assert!(is_valid("steam://JBSWY3DPEHPK3PXP===="));
        assert!(!is_valid("steam://JBSWY3DPEHPK3P=="));
    }

    #[test]
    fn unicode_uppercase_expansions_do_not_validate() {
        // ß uppercases to SS and ﬀ to FF under full Unicode
        // casing; the engine only ASCII-uppercases, so these
        // must not validate into secrets that generate nothing.
        assert!(!is_valid("JBSWY3DPEHPK3Pß"));
        assert!(!is_valid("JBSWY3DPEHPK3ﬀ"));
        assert_eq!(parse("JBSWY3DPEHPK3Pß").secret, "JBSWY3DPEHPK3Pß");
    }

    #[test]
    fn bom_and_zero_width_space_in_pasted_secret_are_dropped() {
        // Secrets copied from a web page can carry a BOM or a
        // zero-width space; neither is `is_whitespace`, so they
        // used to fail validation and never generate a code.
        assert_eq!(clean_secret("\u{feff}JBSWY3DPEHPK3PXP"), "JBSWY3DPEHPK3PXP");
        assert_eq!(clean_secret("JBSW\u{200b}Y3DPEHPK3PXP"), "JBSWY3DPEHPK3PXP");
        assert!(is_valid("\u{feff}JBSWY3DPEHPK3PXP"));
        assert!(is_valid("JBSW\u{200b}Y3DPEHPK3PXP"));
        // The full invisible paste-mark set, not just BOM/ZWSP:
        // soft hyphen, LRM, bidi embedding, ZWNJ, variation
        // selector — all pasted from web/RTL text, none whitespace.
        assert_eq!(clean_secret("JBSW\u{00ad}Y3DPEHPK3PXP"), "JBSWY3DPEHPK3PXP");
        assert_eq!(clean_secret("JBSW\u{200e}Y3DPEHPK3PXP"), "JBSWY3DPEHPK3PXP");
        assert_eq!(clean_secret("JBSW\u{202a}Y3DPEHPK3PXP"), "JBSWY3DPEHPK3PXP");
        assert_eq!(clean_secret("JBSW\u{200c}Y3DPEHPK3PXP"), "JBSWY3DPEHPK3PXP");
        assert_eq!(clean_secret("JBSW\u{fe0f}Y3DPEHPK3PXP"), "JBSWY3DPEHPK3PXP");
        assert!(is_valid("JBSW\u{00ad}Y3DPEHPK3PXP"));
        assert!(is_valid("JBSW\u{202a}Y3DPEHPK3PXP"));
    }

    #[test]
    fn uri_specified_period_and_digits_win_over_caller_defaults() {
        let (period, digits, _) = request_params(
            "otpauth://totp/X?secret=JBSWY3DPEHPK3PXP&period=45&digits=7",
            60,
            8,
        );
        assert_eq!((period, digits), (45, 7));
    }
}
