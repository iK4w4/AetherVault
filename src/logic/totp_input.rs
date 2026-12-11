//! Parsing and validation of what the user typed into the 2FA
//! secret field. Codes themselves are computed by the engine
//! (`vault::totp`); this module decides what to ask it for and
//! whether the input is a usable secret at all.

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

fn normalize_algorithm(raw: Option<&str>) -> &'static str {
    let upper: String = raw
        .unwrap_or("")
        .to_uppercase()
        .chars()
        .filter(char::is_ascii_alphanumeric)
        .collect();
    match upper.as_str() {
        "SHA256" => "SHA-256",
        "SHA512" => "SHA-512",
        _ => "SHA-1",
    }
}

fn percent_decode(s: &str) -> String {
    let bytes = s.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        match bytes[i] {
            b'+' => out.push(b' '),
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
/// query parameters (first occurrence wins, like `searchParams.get`).
struct OtpUri {
    host: String,
    params: Vec<(String, String)>,
}

impl OtpUri {
    fn parse(input: &str) -> Option<Self> {
        let rest = input.get("otpauth://".len()..)?;
        let host_end = rest.find(['/', '?', '#']).unwrap_or(rest.len());
        let host = rest[..host_end].to_lowercase();
        if host.is_empty() {
            return None;
        }
        let query = rest
            .find('?')
            .map(|q| {
                let tail = &rest[q + 1..];
                &tail[..tail.find('#').unwrap_or(tail.len())]
            })
            .unwrap_or("");
        let params = query
            .split('&')
            .filter(|p| !p.is_empty())
            .map(|p| match p.split_once('=') {
                Some((k, v)) => (percent_decode(k), percent_decode(v)),
                None => (percent_decode(p), String::new()),
            })
            .collect();
        Some(Self { host, params })
    }

    fn get(&self, key: &str) -> Option<&str> {
        self.params
            .iter()
            .find(|(k, _)| k == key)
            .map(|(_, v)| v.as_str())
    }
}

/// JavaScript `Number(s)` for the integer-ish values URIs carry:
/// empty → 0, unparseable → NaN (None).
fn js_number(s: Option<&str>) -> Option<f64> {
    match s {
        None => Some(0.0),
        Some(v) if v.trim().is_empty() => Some(0.0),
        Some(v) => v.trim().parse::<f64>().ok(),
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
            return ParsedTotp::plain(String::new());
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
        let raw_period = js_number(uri.get("period"))
            .filter(|n| n.is_finite() && *n != 0.0)
            .map(f64::floor)
            .unwrap_or(30.0);
        let period = if (5.0..=300.0).contains(&raw_period) {
            raw_period as u32
        } else {
            30
        };
        let digits = match js_number(uri.get("digits")) {
            Some(n) if n.fract() == 0.0 && (6.0..=8.0).contains(&n) => n as u32,
            _ => 6,
        };
        return ParsedTotp {
            secret: clean_secret(secret),
            period,
            digits,
            algorithm: normalize_algorithm(uri.get("algorithm")),
            steam: false,
            counter_based: false,
            period_specified: uri.get("period").is_some(),
            digits_specified: uri.get("digits").is_some(),
        };
    }
    ParsedTotp::plain(clean_secret(trimmed))
}

/// Clean a base32 secret the way authenticator apps do: drop
/// spaces/hyphens and trailing '=', uppercase, map 0→O 1→L 8→B.
pub fn clean_secret(secret: &str) -> String {
    let mut s: String = secret
        .chars()
        .filter(|c| !c.is_whitespace() && *c != '-')
        .collect();
    while s.ends_with('=') {
        s.pop();
    }
    s.to_uppercase()
        .chars()
        .map(|c| match c {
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

fn is_valid_base32_secret(secret: &str) -> bool {
    if secret.is_empty() || !secret.chars().all(|c| matches!(c, 'A'..='Z' | '2'..='7')) {
        return false;
    }
    let remainder = secret.len() % 8;
    if matches!(remainder, 1 | 3 | 6) {
        return false;
    }
    secret.len() * 5 / 8 >= 10
}

pub fn is_valid(input: &str) -> bool {
    let parsed = parse(input);
    if parsed.counter_based {
        return false;
    }
    if parsed.steam {
        if is_valid_base32_secret(&parsed.secret) {
            return true;
        }
        let raw: String = raw_steam_secret(input)
            .unwrap_or_default()
            .chars()
            .filter(|c| !c.is_whitespace())
            .collect();
        let body = raw.trim_end_matches('=');
        let padding = raw.len() - body.len();
        let shape_ok = !raw.is_empty()
            && padding <= 2
            && body
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || c == '+' || c == '/')
            && raw.len() % 4 != 1;
        if shape_ok {
            let bytes = (raw.len() * 3 / 4) as i64 - padding as i64;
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
    fn uri_specified_period_and_digits_win_over_caller_defaults() {
        let (period, digits, _) = request_params(
            "otpauth://totp/X?secret=JBSWY3DPEHPK3PXP&period=45&digits=7",
            60,
            8,
        );
        assert_eq!((period, digits), (45, 7));
    }
}
