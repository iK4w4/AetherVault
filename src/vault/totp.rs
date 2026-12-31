//! RFC 6238 TOTP engine, backed by `totp-rs`.
//!
//! Accepts either a bare base32 secret or a full `otpauth://totp/...`
//! URI (as scanned from a QR code elsewhere and pasted in). Codes are
//! generated locally, on demand, per frame — the secret never leaves
//! the encrypted vault. All codes are produced by `code_with_params`
//! (the `totp_code` command); the interface validates secret shape
//! with its own `isValidTotpSecret` before saving.

use totp_rs::{Algorithm, Secret, TOTP};
use zeroize::{Zeroize, Zeroizing};

/// Move the seed out of its guard into totp-rs (which owns a
/// plain Vec): no clone, and `generate_wiping` zeroes it
/// after use.
fn take_secret(mut secret: Zeroizing<Vec<u8>>) -> Vec<u8> {
    std::mem::take(&mut *secret)
}

fn generate_wiping(totp: &mut TOTP, now: u64) -> String {
    let code = totp.generate(now);
    totp.secret.zeroize();
    code
}

use crate::errors::{Result, VaultError};
use crate::logic::totp_input::{
    is_valid_base32_secret, looks_like_padded_base32, steam_padding_is_base64, valid_digits,
    valid_period, OtpUri,
};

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
/// hyphens, strip `=` padding (issuers that pad to whole groups
/// of 8 are common; the validator already accepted them), and
/// map the classic confusables 0→O, 1→L, 8→B the way peer
/// authenticators do — one mistyped character should not
/// silently produce wrong codes forever. Anything else outside
/// the base32 alphabet still fails decoding below.
pub fn sanitize_secret(raw: &str) -> Zeroizing<String> {
    // A BOM (U+FEFF) or zero-width space (U+200B) pasted in from
    // a web page is not `is_whitespace`, so it is dropped
    // explicitly — same rule as `logic::totp_input::clean_secret`,
    // which must stay in lockstep with this function. Both drop
    // the full invisible paste-mark set (`is_invisible_paste_mark`,
    // the same set the editor refuses in URLs): a soft hyphen,
    // bidi control or variation selector pasted into a secret
    // used to fail validation and never generate a code.
    let compact = Zeroizing::new(
        raw.chars()
            .filter(|c| {
                !c.is_whitespace()
                    && *c != '-'
                    && !crate::logic::validate::is_invisible_paste_mark(*c)
            })
            .collect::<String>(),
    );
    Zeroizing::new(
        compact
            .trim_end_matches('=')
            .chars()
            .map(|c| match c.to_ascii_uppercase() {
                '0' => 'O',
                '1' => 'L',
                '8' => 'B',
                other => other,
            })
            .collect(),
    )
}

fn decode_secret(cleaned: &str) -> Result<Zeroizing<Vec<u8>>> {
    // Canonical length only, the validator's exact rule
    // (`is_valid_base32_secret`): remainder 1/3/6 mod 8 cannot
    // encode whole bytes, and the base32 decoder silently
    // truncates those lengths instead of rejecting them — a
    // stored secret the editor would refuse still generated a
    // code, and a Steam base64 secret was misread this way.
    if matches!(cleaned.len() % 8, 1 | 3 | 6) {
        return Err(VaultError::InvalidTotpSecret(
            "not valid base32 (check for typos — the secret itself is never shown)".into(),
        ));
    }
    let mut encoded = Secret::Encoded(cleaned.to_string());
    let decoded = encoded.to_bytes();
    if let Secret::Encoded(value) = &mut encoded {
        value.zeroize();
    }
    let secret = Zeroizing::new(decoded.map_err(|_| {
        VaultError::InvalidTotpSecret(
            "not valid base32 (check for typos — the secret itself is never shown)".into(),
        )
    })?);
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
/// Base32 is tried first ONLY when the sanitised value has the
/// validator's canonical base32 shape (`is_valid_base32_secret`)
/// and the raw padding is not base64's (`steam_padding_is_base64`):
/// a genuine 20-byte shared secret is 27 base64 chars plus `=`,
/// remainder 3 mod 8, which the base32 decoder used to truncate
/// into 16 wrong bytes whenever the body happened to fit the
/// base32 alphabet (~27% of real secrets). Base64 is decoded
/// from the RAW value: `sanitize_secret` uppercases and remaps
/// characters, which would destroy it. Residual ambiguity — an
/// unpadded base64 value that is also canonical-length base32 —
/// is inherent; base32-first is the documented choice there,
/// and the validator reads it the same way.
fn decode_steam_secret(raw: &str) -> Result<Zeroizing<Vec<u8>>> {
    use base64::Engine as _;
    let compact = Zeroizing::new(
        raw.chars()
            .filter(|c| !c.is_whitespace())
            .collect::<String>(),
    );
    let cleaned = sanitize_secret(raw);
    let shape = Zeroizing::new(compact.replace('-', ""));
    if !steam_padding_is_base64(&shape) && is_valid_base32_secret(&cleaned) {
        if let Ok(secret) = decode_secret(&cleaned) {
            return Ok(secret);
        }
    }
    // Padded base32 that failed base32 decoding (bad length, too
    // short) must not fall through to base64: that silently
    // produced different bytes — and wrong Steam codes.
    if looks_like_padded_base32(&shape) {
        return Err(VaultError::InvalidTotpSecret(
            "not valid base32 (check for typos — the secret itself is never shown)".into(),
        ));
    }
    let engine = base64::engine::general_purpose::STANDARD;
    let decoded = engine.decode(compact.as_bytes()).or_else(|_| {
        // Tolerate missing padding, like the interface validator.
        let mut padded = Zeroizing::new(compact.as_str().to_owned());
        while !padded.len().is_multiple_of(4) {
            padded.push('=');
        }
        engine.decode(padded.as_bytes())
    });
    match decoded {
        Ok(bytes) if bytes.len() >= 10 => Ok(Zeroizing::new(bytes)),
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
    let (code, remaining, step, _) =
        code_with_params_sampled(secret_field, period, digits, algorithm)?;
    Ok((code, remaining, step))
}

/// `code_with_params` plus the clock sample the code was
/// generated at, so a caller caching the code can derive its
/// expiry from that same sample (`sampled_at + remaining`)
/// instead of adding the remaining seconds to a different
/// clock reading taken before or after generation — which
/// stretches or shrinks the cached code's life across a
/// window boundary.
pub fn code_with_params_sampled(
    secret_field: &str,
    period: u32,
    digits: u32,
    algorithm: &str,
) -> Result<(String, u64, u64, u64)> {
    let field = secret_field.trim();
    if field.is_empty() {
        return Err(VaultError::InvalidTotpSecret("empty secret".into()));
    }
    // Prefix check without copying the whole secret field.
    let is_steam = field
        .get(..8)
        .is_some_and(|p| p.eq_ignore_ascii_case("steam://"));
    let is_otpauth = field
        .get(..10)
        .is_some_and(|p| p.eq_ignore_ascii_case("otpauth://"));
    let mut totp = if is_steam {
        // Steam Guard: the whole remainder is the secret (base32,
        // or base64 as Steam itself issues it).
        let secret = take_secret(decode_steam_secret(&field["steam://".len()..])?);
        TOTP::new_unchecked(Algorithm::Steam, 5, 1, TOTP_PERIOD, secret)
    } else if is_otpauth {
        build_from_uri_with_params(field, period, digits, algorithm)?
    } else {
        let cleaned = sanitize_secret(field);
        let secret = take_secret(decode_secret(&cleaned)?);
        TOTP::new_unchecked(
            parse_algorithm(algorithm)?,
            clamp_digits(digits),
            1,
            clamp_period(period),
            secret,
        )
    };
    // One clock sample for the code, the countdown, and the
    // caller's cache expiry.
    let now = now_unix_secs();
    let code = generate_wiping(&mut totp, now);
    let remaining = seconds_remaining_in(now, totp.step);
    Ok((code, remaining, totp.step, now))
}

fn now_unix_secs() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

fn build_from_uri_with_params(
    uri: &str,
    period: u32,
    digits: u32,
    algorithm: &str,
) -> Result<TOTP> {
    // The one shared otpauth parser (logic::totp_input): host,
    // fragment, duplicate params, percent/case keys and the
    // no-label form all split exactly as validation sees them.
    let parsed = OtpUri::parse(uri)
        .ok_or_else(|| VaultError::InvalidTotpSecret("not an otpauth://totp URI".into()))?;
    if parsed.host == "hotp" {
        return Err(VaultError::InvalidTotpSecret(
            "HOTP (counter-based) URIs are not supported — only TOTP.".into(),
        ));
    }
    let secret_raw = parsed.get("secret").unwrap_or("");
    if secret_raw.trim().is_empty() {
        return Err(VaultError::InvalidTotpSecret("missing secret".into()));
    }
    if parsed.host == "steam" {
        let secret = take_secret(decode_steam_secret(secret_raw)?);
        return Ok(TOTP::new_unchecked(
            Algorithm::Steam,
            5,
            1,
            TOTP_PERIOD,
            secret,
        ));
    }
    if parsed.host != "totp" {
        return Err(VaultError::InvalidTotpSecret(
            "not an otpauth://totp URI".into(),
        ));
    }
    let cleaned = sanitize_secret(secret_raw);
    let secret = take_secret(decode_secret(&cleaned)?);
    // URI params win when present, but they are VALIDATED, not
    // silently clamped: a pasted URI saying digits=7.5 or
    // period=0 is broken input, and quietly substituting other
    // values would produce wrong codes with no explanation.
    // Absent params fall back to the caller's (clamped) values.
    let step = match parsed.get("period") {
        Some(p) => valid_period(p).map(u64::from).ok_or_else(|| {
            VaultError::InvalidTotpSecret(
                "the URI's period must be a whole number of seconds (1–86400)".into(),
            )
        })?,
        None => clamp_period(period),
    };
    let dig = match parsed.get("digits") {
        Some(d) => valid_digits(d).map(|v| v as usize).ok_or_else(|| {
            VaultError::InvalidTotpSecret(
                "the URI's digits must be a whole number from 6 to 8".into(),
            )
        })?,
        None => clamp_digits(digits),
    };
    let algo = match parsed.get("algorithm") {
        Some(a) => parse_algorithm(a)?,
        None => parse_algorithm(algorithm)?,
    };
    Ok(TOTP::new_unchecked(algo, dig, 1, step, secret))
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
    fn sanitize_secret_drops_full_invisible_paste_mark_set() {
        // Engine side of the validator's clean_secret: the same
        // full set, so a secret that validates also generates.
        assert_eq!(
            sanitize_secret("JBSW\u{00ad}Y3DPEHPK3PXP").as_str(),
            "JBSWY3DPEHPK3PXP"
        );
        assert_eq!(
            sanitize_secret("JBSW\u{202a}Y3DPEHPK3PXP").as_str(),
            "JBSWY3DPEHPK3PXP"
        );
        assert_eq!(
            sanitize_secret("JBSW\u{200c}Y3DPEHPK3PXP").as_str(),
            "JBSWY3DPEHPK3PXP"
        );
        assert_eq!(
            sanitize_secret("JBSW\u{fe0f}Y3DPEHPK3PXP").as_str(),
            "JBSWY3DPEHPK3PXP"
        );
        let (code, _, _) =
            code_with_params("JBSW\u{00ad}Y3DPEHPK3PXP", 30, 6, "SHA1").expect("code");
        assert_eq!(code.len(), 6);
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
        assert_eq!(
            code,
            code_with_params("JBSWY3DPEHPK3PXP", 30, 6, "SHA1")
                .expect("bare")
                .0
        );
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
        assert!(
            code_with_params("otpauth://totp/Example:alice?issuer=Example", 30, 6, "SHA1").is_err()
        );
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
        let sha256_b32 = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQGEZA";
        let sha512_b32 = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQGEZDGNA";
        let mk = |algo: Algorithm, b32: &str| {
            TOTP::new(
                algo,
                8,
                1,
                30,
                Secret::Encoded(b32.to_string()).to_bytes().expect("base32"),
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
        // Steam itself issues base64 shared secrets; the interface
        // validator accepts them, so the backend must decode them
        // to the same bytes as the base32 form.
        use base64::Engine as _;
        let bytes = decode_secret(&sanitize_secret("63BEDWCQZKTQWPESARIERL5DTTQFCJTK"))
            .expect("base32 bytes");
        let b64 = base64::engine::general_purpose::STANDARD.encode(&bytes);
        assert_eq!(*decode_steam_secret(&b64).expect("base64 steam"), *bytes);
        // Unpadded base64 is tolerated too.
        let unpadded = b64.trim_end_matches('=');
        assert_eq!(*decode_steam_secret(unpadded).expect("unpadded"), *bytes);
        // And through the public path it yields a Steam code.
        let (code, _, _) =
            code_with_params(&format!("steam://{b64}"), 30, 6, "SHA1").expect("steam base64 code");
        assert_eq!(code.len(), 5);
        // Garbage that is neither base32 nor base64 still fails.
        assert!(decode_steam_secret("!!!not-a-secret!!!").is_err());
    }

    #[test]
    fn steam_base64_with_base32_alphabet_body_is_not_truncated_as_base32() {
        // H1: a 20-byte Steam shared secret is 27 base64 chars
        // + `=`; when the body fits the base32 alphabet the old
        // base32-first decode truncated it to 16 wrong bytes.
        let shared = "AAECAwQFBgcICQoLDA0ODxAREhM=";
        let bytes = decode_steam_secret(shared).expect("base64 steam secret");
        assert_eq!(*bytes, (0u8..20).collect::<Vec<_>>());
        let totp = TOTP::new_unchecked(Algorithm::Steam, 5, 1, 30, take_secret(bytes));
        assert_eq!(totp.generate(1_511_200_518), "463TY");
        // `==` padding with a canonical-length base32 body is
        // base64 too (13 bytes), not base32.
        assert_eq!(
            *decode_steam_secret("AAECAwQFBgcICQoLDA==").expect("== steam secret"),
            (0u8..13).collect::<Vec<_>>()
        );
        // Round-trip: every 20-byte secret's base64 form decodes
        // back to itself (deterministic LCG sweep).
        use base64::Engine as _;
        let mut state = 0x853c_49e6_748f_ea9bu64;
        for _ in 0..200 {
            let secret: Vec<u8> = (0..20)
                .map(|_| {
                    state = state
                        .wrapping_mul(6364136223846793005)
                        .wrapping_add(1442695040888963407);
                    (state >> 33) as u8
                })
                .collect();
            let encoded = base64::engine::general_purpose::STANDARD.encode(&secret);
            assert_eq!(*decode_steam_secret(&encoded).expect("round trip"), secret);
        }
    }

    #[test]
    fn steam_otpauth_unencoded_plus_matches_percent_encoded_and_bare() {
        // H2: `+` in the otpauth query is a base64 character,
        // not a space.
        let shared = "9sJB2FDKpws8kgRQSK+jnOBRJmo=";
        let bare = code_with_params(&format!("steam://{shared}"), 30, 6, "SHA1")
            .expect("bare")
            .0;
        let unencoded = code_with_params(
            &format!("otpauth://steam/Steam?secret={shared}"),
            30,
            6,
            "SHA1",
        )
        .expect("unencoded +")
        .0;
        let encoded = code_with_params(
            "otpauth://steam/Steam?secret=9sJB2FDKpws8kgRQSK%2BjnOBRJmo=",
            30,
            6,
            "SHA1",
        )
        .expect("%2B")
        .0;
        assert_eq!(bare, unencoded);
        assert_eq!(bare, encoded);
    }

    #[test]
    fn validator_and_engine_agree_on_base32_lengths() {
        // remainder 1/3/6 mod 8 lengths validate nowhere
        // and generate nowhere; canonical lengths do both.
        for len in 16..=40usize {
            let secret = "A".repeat(len);
            assert_eq!(
                crate::logic::totp_input::is_valid(&secret),
                code_with_params(&secret, 30, 6, "SHA1").is_ok(),
                "length {len}"
            );
            let steam = format!("steam://{secret}");
            assert_eq!(
                crate::logic::totp_input::is_valid(&steam),
                code_with_params(&steam, 30, 6, "SHA1").is_ok(),
                "steam length {len}"
            );
        }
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
        assert_eq!(sanitize_secret("0 1 8").as_str(), "OLB");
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
    fn padded_base32_generates_the_same_code() {
        // Issuers that pad to whole groups of 8: sanitize strips
        // the padding instead of failing (or, for Steam, falling
        // through to a wrong base64 decode).
        let bare = code_with_params("JBSWY3DPEHPK3PXP", 30, 6, "SHA1").expect("bare");
        let padded = code_with_params("JBSWY3DPEHPK3PXP====", 30, 6, "SHA1").expect("padded");
        assert_eq!(bare.0, padded.0);
        assert_eq!(
            sanitize_secret("jbswy3dp-ehpk3pxp====").as_str(),
            "JBSWY3DPEHPK3PXP"
        );
        let steam_bare =
            code_with_params("steam://63BEDWCQZKTQWPESARIERL5DTTQFCJTK", 30, 6, "SHA1")
                .expect("steam bare");
        let steam_padded = code_with_params(
            "steam://63BEDWCQZKTQWPESARIERL5DTTQFCJTK====",
            30,
            6,
            "SHA1",
        )
        .expect("steam padded");
        assert_eq!(steam_bare.0, steam_padded.0);
        // Padded but invalid base32 (14-char body) is rejected,
        // not base64-decoded into different bytes.
        assert!(decode_steam_secret("JBSWY3DPEHPK3P==").is_err());
        assert!(code_with_params("steam://JBSWY3DPEHPK3P==", 30, 6, "SHA1").is_err());
    }

    #[test]
    fn uri_shapes_match_the_validator() {
        // No label, fragment, duplicate params (first wins),
        // percent-encoded / upper-case keys.
        let bare = code_with_params("JBSWY3DPEHPK3PXP", 30, 6, "SHA1").expect("bare");
        for uri in [
            "otpauth://totp?secret=JBSWY3DPEHPK3PXP",
            "otpauth://totp/X?secret=JBSWY3DPEHPK3PXP#frag",
            "otpauth://totp/X?secret=JBSWY3DPEHPK3PXP&secret=AAAAAAAAAAAAAAAA",
            "otpauth://totp/X?%73ECRET=JBSWY3DPEHPK3PXP",
        ] {
            assert_eq!(
                code_with_params(uri, 30, 6, "SHA1").expect(uri).0,
                bare.0,
                "{uri}"
            );
        }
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

    #[test]
    fn sampled_code_reports_its_generation_sample() {
        let (code, remaining, step, sampled_at) =
            code_with_params_sampled("JBSWY3DPEHPK3PXP", 30, 6, "SHA1").expect("code");
        assert_eq!(code.len(), 6);
        assert_eq!(step, 30);
        // valid-until derived from the sample lands exactly on
        // a window boundary.
        assert_eq!((sampled_at + remaining) % step, 0);
        assert_eq!(remaining, seconds_remaining_in(sampled_at, step));
    }
}
