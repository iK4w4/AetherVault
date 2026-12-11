//! RFC 6238 TOTP engine, backed by `totp-rs`.
//!
//! Accepts either a bare base32 secret or a full `otpauth://totp/...`
//! URI (as scanned from a QR code elsewhere and pasted in). Codes are
//! generated locally, on demand, per frame — the secret never leaves
//! the encrypted vault. All codes are produced by `code_with_params`
//! (the `totp_code` command); the frontend validates secret shape
//! with its own `isValidTotpSecret` before saving.

use totp_rs::{Algorithm, Secret, TOTP};

use crate::errors::{Result, VaultError};

/// TOTP validity period in seconds (RFC default).
pub const TOTP_PERIOD: u64 = 30;

/// Seconds remaining in the current window of `period`.
pub fn seconds_remaining_in(now_unix: u64, period: u64) -> u64 {
    let period = period.max(1);
    period - (now_unix % period)
}

/// Clamp helpers shared by the `totp_code` command: period
/// outside 5–300 s falls back to 30 s; digit counts 6, 7 and 8
/// are honored as-is (some banks/enterprise issuers use 7);
/// anything else falls back to 6.
pub fn clamp_period(period: u32) -> u64 {
    if (5..=300).contains(&period) {
        period as u64
    } else {
        TOTP_PERIOD
    }
}

pub fn clamp_digits(digits: u32) -> usize {
    if (6..=8).contains(&digits) {
        digits as usize
    } else {
        6
    }
}

/// Parse a TOTP hash algorithm name. SHA1 is the RFC default
/// and is what an absent/empty value means — but an unknown
/// NON-empty value (MD5, SHA384, a typo) is rejected, not
/// silently clamped to SHA1: the old clamp produced plausible
/// but wrong codes with no explanation.
pub fn parse_algorithm(raw: &str) -> Result<Algorithm> {
    let upper: String = raw
        .to_uppercase()
        .chars()
        .filter(|c| c.is_ascii_alphanumeric())
        .collect();
    match upper.as_str() {
        "" | "SHA1" => Ok(Algorithm::SHA1),
        "SHA256" => Ok(Algorithm::SHA256),
        "SHA512" => Ok(Algorithm::SHA512),
        other => Err(VaultError::InvalidTotpSecret(format!(
            "unsupported TOTP algorithm {other} (expected SHA1, SHA256 or SHA512)"
        ))),
    }
}

/// Clean a user-typed base32 secret at PARSE time only (stored
/// bytes are never rewritten): uppercase, drop whitespace and
/// hyphens, and map the classic confusables 0→O, 1→L, 8→B the
/// way peer authenticators do — one mistyped character should
/// not silently produce wrong codes forever. Anything else
/// outside the base32 alphabet still fails decoding below.
pub fn sanitize_secret(raw: &str) -> String {
    raw.chars()
        .filter(|c| !c.is_whitespace() && *c != '-')
        .map(|c| match c.to_ascii_uppercase() {
            '0' => 'O',
            '1' => 'L',
            '8' => 'B',
            other => other,
        })
        .collect()
}

fn decode_secret(cleaned: &str) -> Result<Vec<u8>> {
    let secret = Secret::Encoded(cleaned.to_string()).to_bytes().map_err(|_| {
        VaultError::InvalidTotpSecret(
            "not valid base32 (check for typos — the secret itself is never shown)".into(),
        )
    })?;
    if secret.len() < 10 {
        return Err(VaultError::InvalidTotpSecret(format!(
            "TOTP secret is only {} bytes — at least 10 bytes (80 bits) are required",
            secret.len()
        )));
    }
    Ok(secret)
}

/// Steam Guard secrets come in two shapes: base32, and base64 —
/// the shared secret Steam itself issues (e.g. from a maFile).
/// Try base32 first (the historical behaviour); on failure, try
/// base64 on the RAW value: `sanitize_secret` uppercases and
/// remaps characters, which would destroy a base64 secret. The
/// frontend validator accepts exactly these two shapes.
fn decode_steam_secret(raw: &str) -> Result<Vec<u8>> {
    if let Ok(secret) = decode_secret(&sanitize_secret(raw)) {
        return Ok(secret);
    }
    use base64::Engine as _;
    let compact: String = raw.chars().filter(|c| !c.is_whitespace()).collect();
    let engine = base64::engine::general_purpose::STANDARD;
    let decoded = engine.decode(&compact).or_else(|_| {
        // Tolerate missing padding, like the frontend validator.
        let mut padded = compact.clone();
        while !padded.len().is_multiple_of(4) {
            padded.push('=');
        }
        engine.decode(&padded)
    });
    match decoded {
        Ok(bytes) if bytes.len() >= 10 => Ok(bytes),
        _ => Err(VaultError::InvalidTotpSecret(
            "not valid base32 or base64 (check for typos — the secret itself is never shown)"
                .into(),
        )),
    }
}

/// Generate the current code for a secret that may be a bare base32
/// string, a full `otpauth://totp/...` URI, or a Steam Guard
/// secret (`steam://...` or an otpauth URI whose host is `steam`).
/// Returns (code, seconds remaining, step) — all derived from ONE
/// clock sample, so the code and the countdown can never disagree
/// about which window they belong to.
///
/// Precedence: parameters present in the URI win (validated —
/// a malformed URI parameter is an error, not a silent clamp);
/// parameters absent from the URI fall back to the caller's
/// values (clamped); a bare secret always uses the caller's
/// values. `otpauth://hotp/...` URIs are rejected — HOTP is
/// counter-based, not time-based.
pub fn code_with_params(
    secret_field: &str,
    period: u32,
    digits: u32,
    algorithm: &str,
) -> Result<(String, u64, u64)> {
    let field = secret_field.trim();
    if field.is_empty() {
        return Err(VaultError::InvalidTotpSecret("empty secret".into()));
    }
    let lower = field.to_lowercase();
    let totp = if lower.starts_with("steam://") {
        // Steam Guard: the whole remainder is the secret (base32,
        // or base64 as Steam itself issues it).
        let secret = decode_steam_secret(&field["steam://".len()..])?;
        TOTP::new_unchecked(Algorithm::Steam, 5, 1, TOTP_PERIOD, secret, None, "Steam".to_string())
    } else if lower.starts_with("otpauth://") {
        build_from_uri_with_params(field, period, digits, algorithm)?
    } else {
        let secret = decode_secret(&sanitize_secret(field))?;
        TOTP::new_unchecked(
            parse_algorithm(algorithm)?,
            clamp_digits(digits),
            1,
            clamp_period(period),
            secret,
            None,
            "AetherVault".to_string(),
        )
    };
    // One clock sample for both the code and the countdown.
    let now = now_unix_secs();
    let code = totp.generate(now);
    let remaining = seconds_remaining_in(now, totp.step);
    Ok((code, remaining, totp.step))
}

fn now_unix_secs() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

/// Minimal `otpauth://` query parsing (no `url` crate in the tree):
/// returns (secret, period?, digits?, algorithm?) with the raw
/// query values still unclamped; clamping happens in the caller.
fn parse_otpauth_query(uri: &str) -> (String, Option<String>, Option<String>, Option<String>) {
    let query = uri.split_once('?').map(|x| x.1).unwrap_or("");
    let mut secret = String::new();
    let mut period = None;
    let mut digits = None;
    let mut algorithm = None;
    for pair in query.split('&') {
        let Some((k, v)) = pair.split_once('=') else {
            continue;
        };
        // Percent-decode the few escapes a QR-scanned URI can carry
        // (+ is a space in query strings; %XX is a raw byte).
        let v = percent_decode(v);
        match k.to_lowercase().as_str() {
            "secret" => secret = v,
            "period" => period = Some(v),
            "digits" => digits = Some(v),
            "algorithm" => algorithm = Some(v),
            _ => {}
        }
    }
    (secret, period, digits, algorithm)
}

fn percent_decode(s: &str) -> String {
    let bytes = s.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        match bytes[i] {
            b'%' if i + 2 < bytes.len() => {
                let hex = std::str::from_utf8(&bytes[i + 1..i + 3]).unwrap_or("");
                if let Ok(b) = u8::from_str_radix(hex, 16) {
                    out.push(b);
                    i += 3;
                    continue;
                }
                out.push(bytes[i]);
                i += 1;
            }
            b'+' => {
                out.push(b' ');
                i += 1;
            }
            b => {
                out.push(b);
                i += 1;
            }
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn build_from_uri_with_params(
    uri: &str,
    period: u32,
    digits: u32,
    algorithm: &str,
) -> Result<TOTP> {
    // Host part between "otpauth://" and the next '/': "hotp" is a
    // different (counter-based) scheme — reject, don't silently
    // treat it as TOTP.
    let after_scheme = uri.split_once("://").map(|x| x.1).unwrap_or("");
    let host = after_scheme.split('/').next().unwrap_or("");
    if host.eq_ignore_ascii_case("hotp") {
        return Err(VaultError::InvalidTotpSecret(
            "HOTP (counter-based) URIs are not supported — only TOTP.".into(),
        ));
    }
    let (secret_raw, uri_period, uri_digits, uri_algo) = parse_otpauth_query(uri);
    if secret_raw.trim().is_empty() {
        return Err(VaultError::InvalidTotpSecret("missing secret".into()));
    }
    if host.eq_ignore_ascii_case("steam") {
        let secret = decode_steam_secret(&secret_raw)?;
        return Ok(TOTP::new_unchecked(
            Algorithm::Steam,
            5,
            1,
            TOTP_PERIOD,
            secret,
            None,
            "Steam".to_string(),
        ));
    }
    if !host.eq_ignore_ascii_case("totp") {
        return Err(VaultError::InvalidTotpSecret(
            "not an otpauth://totp URI".into(),
        ));
    }
    let secret = decode_secret(&sanitize_secret(&secret_raw))?;
    // URI params win when present, but they are VALIDATED, not
    // silently clamped: a pasted URI saying digits=7.5 or
    // period=0 is broken input, and quietly substituting other
    // values would produce wrong codes with no explanation.
    // Absent params fall back to the caller's (clamped) values.
    let step = match uri_period.as_deref() {
        Some(p) => p
            .parse::<u32>()
            .ok()
            .filter(|v| (1..=86_400).contains(v))
            .map(|v| v as u64)
            .ok_or_else(|| {
                VaultError::InvalidTotpSecret(
                    "the URI's period must be a whole number of seconds (1–86400)".into(),
                )
            })?,
        None => clamp_period(period),
    };
    let dig = match uri_digits.as_deref() {
        Some(d) => d
            .parse::<u32>()
            .ok()
            .filter(|v| (6..=8).contains(v))
            .map(|v| v as usize)
            .ok_or_else(|| {
                VaultError::InvalidTotpSecret(
                    "the URI's digits must be a whole number from 6 to 8".into(),
                )
            })?,
        None => clamp_digits(digits),
    };
    let algo = match uri_algo.as_deref() {
        Some(a) => parse_algorithm(a)?,
        None => parse_algorithm(algorithm)?,
    };
    Ok(TOTP::new_unchecked(algo, dig, 1, step, secret, None, "AetherVault".to_string()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rfc6238_sha1_vector() {
        // RFC 6238 Appendix B seed for SHA-1: ASCII "12345678901234567890",
        // base32-encoded below. At T=59 the 8-digit code is 94287082,
        // so the 6-digit code must be 287082.
        let secret_b32 = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ";
        let totp = TOTP::new(
            Algorithm::SHA1,
            6,
            1,
            30,
            Secret::Encoded(secret_b32.to_string())
                .to_bytes()
                .expect("base32"),
            None,
            "test".to_string(),
        )
        .expect("totp");
        assert_eq!(totp.generate(59), "287082");
    }

    #[test]
    fn bare_secret_generates_six_digits() {
        let (code, _, _) = code_with_params("JBSWY3DPEHPK3PXP", 30, 6, "SHA1").expect("code");
        assert_eq!(code.len(), 6);
        assert!(code.chars().all(|c| c.is_ascii_digit()));
    }

    #[test]
    fn otpauth_uri_with_80bit_secret_works() {
        // Integration test for the otpauth:// path in
        // code_with_params — 16 base32 chars = 80 bits, under
        // totp-rs's 128-bit floor, so a checked constructor
        // would reject this URI outright.
        let uri = "otpauth://totp/Example:alice?secret=JBSWY3DPEHPK3PXP&issuer=Example";
        let (code, _, _) = code_with_params(uri, 30, 6, "SHA1").expect("code from uri");
        assert_eq!(code.len(), 6);
        assert_eq!(code, code_with_params("JBSWY3DPEHPK3PXP", 30, 6, "SHA1").expect("bare").0);
    }

    #[test]
    fn otpauth_uri_invalid_and_missing_secret_rejected() {
        // Unchecked must not mean unvalidated: a URI whose
        // secret is not base32, and a URI with no secret at
        // all, must still fail instead of producing a code.
        assert!(code_with_params(
            "otpauth://totp/Example:alice?secret=!!!not-base32!!!&issuer=Example",
            30,
            6,
            "SHA1"
        )
        .is_err());
        assert!(code_with_params(
            "otpauth://totp/Example:alice?issuer=Example",
            30,
            6,
            "SHA1"
        )
        .is_err());
    }

    #[test]
    fn totp_floor_and_param_handling() {
        // Exactly 80 bits (16 base32 chars) is the floor — accepted.
        assert!(code_with_params("JBSWY3DPEHPK3PXP", 30, 6, "SHA1").is_ok());
        // Below 80 bits is rejected in both paths.
        assert!(code_with_params("JBSWY3DP", 30, 6, "SHA1").is_err()); // 8 chars = 40 bits
        assert!(code_with_params(
            "otpauth://totp/Example:alice?secret=JBSWY3DP&issuer=Example",
            30,
            6,
            "SHA1"
        )
        .is_err());
        // Caller params are clamped (see clamp_period /
        // clamp_digits), never rejected: out-of-range period falls
        // back to 30, digits outside 6-8 fall back to 6, and
        // unknown algorithms fall back to SHA-1. URI params win
        // when present (also clamped).
        let (_, rem, _) = code_with_params(
            "otpauth://totp/Example:alice?secret=JBSWY3DPEHPK3PXP&digits=8&period=15&algorithm=SHA256",
            30,
            6,
            "SHA-1",
        )
        .expect("uri params win");
        assert!((1..=15).contains(&rem));
        assert!(code_with_params("JBSWY3DPEHPK3PXP", 120, 6, "SHA512").is_ok());
        // A nonsense period is clamped to the 30 s default, not an error.
        assert!(code_with_params("JBSWY3DPEHPK3PXP", 3, 6, "SHA1").is_ok());
        assert!(code_with_params("JBSWY3DPEHPK3PXP", 7200, 6, "SHA1").is_ok());
        // MD5 is rejected, not silently treated as SHA-1.
        assert!(code_with_params("JBSWY3DPEHPK3PXP", 30, 6, "MD5").is_err());
    }

    #[test]
    fn rfc6238_sha256_and_sha512_vectors() {
        // RFC 6238 Appendix B, 8-digit codes.
        let sha256_b32 =
            "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQGEZA";
        let sha512_b32 = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQGEZDGNA";
        let mk = |algo: Algorithm, b32: &str| {
            TOTP::new(
                algo,
                8,
                1,
                30,
                Secret::Encoded(b32.to_string()).to_bytes().expect("base32"),
                None,
                "test".to_string(),
            )
            .expect("totp")
        };
        let t256 = mk(Algorithm::SHA256, sha256_b32);
        let t512 = mk(Algorithm::SHA512, sha512_b32);
        assert_eq!(t256.generate(59), "46119246");
        assert_eq!(t512.generate(59), "90693936");
        assert_eq!(t256.generate(1_111_111_109), "68084774");
        assert_eq!(t512.generate(1_111_111_109), "25091201");
        assert_eq!(t256.generate(1_234_567_890), "91819424");
        assert_eq!(t512.generate(1_234_567_890), "93441116");
        assert_eq!(t256.generate(2_000_000_000), "90698825");
        assert_eq!(t512.generate(2_000_000_000), "38618901");
    }

    #[test]
    fn code_with_params_clamps_and_rejects_hotp() {
        // Bare secret: caller params apply; out-of-range period
        // falls back to 30, digits outside 6-8 fall back to 6.
        let (code, remaining, _) =
            code_with_params("JBSWY3DPEHPK3PXP", 30, 6, "SHA-1").expect("code");
        assert_eq!(code.len(), 6);
        assert!((1..=30).contains(&remaining));
        let (code8, _, _) = code_with_params("JBSWY3DPEHPK3PXP", 30, 8, "SHA-1").expect("code8");
        assert_eq!(code8.len(), 8);
        let (code_bad_period, rem, _) =
            code_with_params("JBSWY3DPEHPK3PXP", 1, 6, "SHA-1").expect("clamped");
        assert_eq!(code_bad_period.len(), 6);
        assert!((1..=30).contains(&rem));
        // URI params win over caller params.
        let (uri_code, _, _) = code_with_params(
            "otpauth://totp/Example:alice?secret=JBSWY3DPEHPK3PXP&digits=8&period=60&algorithm=SHA256",
            30,
            6,
            "SHA-1",
        )
        .expect("uri code");
        assert_eq!(uri_code.len(), 8);
        // HOTP URIs are rejected, not silently treated as TOTP.
        assert!(code_with_params(
            "otpauth://hotp/Example:alice?secret=JBSWY3DPEHPK3PXP&counter=1",
            30,
            6,
            "SHA-1"
        )
        .is_err());
        // Unknown algorithm is REJECTED, not clamped to SHA-1
        // (a clamp would silently generate wrong codes); an
        // absent/empty value still means the SHA-1 default.
        assert!(parse_algorithm("MD5").is_err());
        assert!(parse_algorithm("SHA-384").is_err());
        assert_eq!(parse_algorithm("").unwrap(), Algorithm::SHA1);
        assert_eq!(parse_algorithm("SHA-1").unwrap(), Algorithm::SHA1);
        assert_eq!(parse_algorithm("sha256").unwrap(), Algorithm::SHA256);
        assert!(code_with_params(
            "otpauth://totp/Example:alice?secret=<redacted>&algorithm=MD5",
            30,
            6,
            "SHA-1"
        )
        .is_err());
        assert_eq!(clamp_period(0), 30);
        assert_eq!(clamp_period(300), 300);
        assert_eq!(clamp_period(301), 30);
        assert_eq!(clamp_digits(7), 7);
        assert_eq!(clamp_digits(9), 6);
    }

    #[test]
    fn steam_codes() {
        // Steam Guard vector (verified against the totp-rs steam
        // implementation in the sister codebase): this secret at
        // T=1511200518 yields FR8RV.
        let totp = TOTP::new_unchecked(
            Algorithm::Steam,
            5,
            1,
            30,
            Secret::Encoded("63BEDWCQZKTQWPESARIERL5DTTQFCJTK".to_string())
                .to_bytes()
                .expect("base32"),
            None,
            "Steam".to_string(),
        );
        assert_eq!(totp.generate(1_511_200_518), "FR8RV");
        // Through the public path: steam:// prefix and an
        // otpauth://steam URI both yield 5 chars from the Steam
        // alphabet (never digits-only codes).
        const STEAM_CHARS: &str = "23456789BCDFGHJKMNPQRTVWXY";
        let (code, _, step) =
            code_with_params("steam://63BEDWCQZKTQWPESARIERL5DTTQFCJTK", 30, 6, "SHA1")
                .expect("steam code");
        assert_eq!(step, 30);
        assert_eq!(code.len(), 5);
        assert!(code.chars().all(|c| STEAM_CHARS.contains(c)));
        let (code2, _, _) = code_with_params(
            "otpauth://steam/Steam?secret=63BEDWCQZKTQWPESARIERL5DTTQFCJTK",
            30,
            6,
            "SHA1",
        )
        .expect("steam uri code");
        assert_eq!(code, code2);
    }

    #[test]
    fn steam_base64_secret_decodes_to_the_same_bytes() {
        // Steam itself issues base64 shared secrets; the frontend
        // validator accepts them, so the backend must decode them
        // to the same bytes as the base32 form.
        use base64::Engine as _;
        let bytes = decode_secret(&sanitize_secret("63BEDWCQZKTQWPESARIERL5DTTQFCJTK"))
            .expect("base32 bytes");
        let b64 = base64::engine::general_purpose::STANDARD.encode(&bytes);
        assert_eq!(decode_steam_secret(&b64).expect("base64 steam"), bytes);
        // Unpadded base64 is tolerated too.
        let unpadded = b64.trim_end_matches('=');
        assert_eq!(decode_steam_secret(unpadded).expect("unpadded"), bytes);
        // And through the public path it yields a Steam code.
        let (code, _, _) = code_with_params(&format!("steam://{b64}"), 30, 6, "SHA1")
            .expect("steam base64 code");
        assert_eq!(code.len(), 5);
        // Garbage that is neither base32 nor base64 still fails.
        assert!(decode_steam_secret("!!!not-a-secret!!!").is_err());
    }

    #[test]
    fn confusable_secret_characters_are_mapped() {
        // 0→O, 1→L, 8→B at parse time: a secret typed with the
        // confusable characters produces the same code as the
        // canonical form.
        let (a, _, _) = code_with_params("JBSWY3DPEHPK3PXP", 30, 6, "SHA1").expect("a");
        let (b, _, _) = code_with_params("jbswy3dpehpk3pxp", 30, 6, "SHA1").expect("b");
        assert_eq!(a, b);
        let (c, _, _) = code_with_params("JBSWY3DPEHPK3PXP ", 30, 6, "SHA1").expect("c");
        assert_eq!(a, c);
        assert_eq!(sanitize_secret("0 1 8"), "OLB");
        // Garbage still fails — the sanitizer maps known
        // confusables only, it does not drop unknown characters.
        assert!(code_with_params("!!!not-base32!!!", 30, 6, "SHA1").is_err());
    }

    #[test]
    fn uri_params_are_validated_not_clamped() {
        // Fractional digits in a pasted URI: an error, not a
        // silent substitution.
        assert!(code_with_params(
            "otpauth://totp/X?secret=JBSWY3DPEHPK3PXP&digits=7.5",
            30,
            6,
            "SHA1"
        )
        .is_err());
        assert!(code_with_params(
            "otpauth://totp/X?secret=JBSWY3DPEHPK3PXP&digits=10",
            30,
            6,
            "SHA1"
        )
        .is_err());
        assert!(code_with_params(
            "otpauth://totp/X?secret=JBSWY3DPEHPK3PXP&period=0",
            30,
            6,
            "SHA1"
        )
        .is_err());
        // The HOTP message survives the trip through the URI path.
        let err = code_with_params(
            "otpauth://hotp/X?secret=JBSWY3DPEHPK3PXP&counter=1",
            30,
            6,
            "SHA1",
        )
        .expect_err("hotp");
        assert!(err.to_string().contains("HOTP"), "got: {err}");
    }

    #[test]
    fn garbage_secret_rejected() {
        assert!(code_with_params("!!!not-base32!!!", 30, 6, "SHA1").is_err());
        assert!(code_with_params("", 30, 6, "SHA1").is_err());
    }

    #[test]
    fn countdown_math() {
        assert_eq!(seconds_remaining_in(0, 30), 30);
        assert_eq!(seconds_remaining_in(29, 30), 1);
        assert_eq!(seconds_remaining_in(30, 30), 30);
        // A 60 s window counts down from 60, not 30.
        assert_eq!(seconds_remaining_in(0, 60), 60);
        assert_eq!(seconds_remaining_in(45, 60), 15);
    }
}
