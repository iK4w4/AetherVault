//! Decryption of password-protected (encrypted) Bitwarden JSON
//! exports — the one import format that needs real cryptography,
//! so it lives in Rust next to the rest of the crypto instead of
//! the TypeScript importers.
//!
//! Format (Bitwarden's "password protected" export):
//! `{ encrypted: true, kdfType: 0|1, kdfIterations, kdfMemory,
//!    kdfParallelism, salt, data: "<EncString>" }` where the
//! EncString is type 2: `2.<b64 iv>|<b64 ct>|<b64 mac>`
//! (AES-256-CBC + HMAC-SHA-256). The key is PBKDF2-SHA-256
//! (kdfType 0) or Argon2id (kdfType 1) over the export password
//! with the file's `salt`, then HKDF-expanded into separate
//! encryption and MAC keys ("enc" / "mac" info strings).
//!
//! KDF parameters from the file are bounds-checked BEFORE any
//! derivation: a hostile export asking for 2^31 PBKDF2 rounds
//! or a 64 GiB Argon2 would otherwise hang or OOM the app.

use aes::Aes256;
use base64::{engine::general_purpose::STANDARD, Engine as _};
use cbc::cipher::{block_padding::Pkcs7, BlockDecryptMut, KeyIvInit};
use cbc::Decryptor;
use hkdf::Hkdf;
use hmac::{Hmac, Mac};
use sha2::Sha256;
use subtle::ConstantTimeEq;
use zeroize::{Zeroize, Zeroizing};

use crate::crypto::KdfParams;
use crate::errors::{Result, VaultError};

type Aes256CbcDec = Decryptor<Aes256>;
type HmacSha256 = Hmac<Sha256>;

const MAX_PBKDF2_ITERATIONS: u32 = 2_000_000;

fn parse_enc_string(s: &str) -> Result<(Vec<u8>, Vec<u8>, Vec<u8>)> {
    let bad = || VaultError::Validation("Malformed encrypted export data.".to_string());
    let (ty, rest) = s.split_once('.').ok_or_else(bad)?;
    if ty != "2" {
        return Err(VaultError::Validation(format!(
            "Unsupported encrypted export type {ty} (expected 2)."
        )));
    }
    // Exactly iv|ct|mac: a fourth part used to be ignored, so a
    // malformed or smuggled-suffix EncString decrypted as if it
    // were well-formed.
    let parts: Vec<&str> = rest.split('|').collect();
    if parts.len() != 3 {
        return Err(bad());
    }
    let iv = STANDARD.decode(parts[0]).map_err(|_| bad())?;
    let ct = STANDARD.decode(parts[1]).map_err(|_| bad())?;
    let mac = STANDARD.decode(parts[2]).map_err(|_| bad())?;
    if iv.len() != 16 || mac.len() != 32 || ct.is_empty() || ct.len() % 16 != 0 {
        return Err(bad());
    }
    Ok((iv, ct, mac))
}

type StretchedKeys = (Zeroizing<[u8; 32]>, Zeroizing<[u8; 32]>);

fn stretch(kdf_key: &[u8; 32]) -> Result<StretchedKeys> {
    let hk = Hkdf::<Sha256>::from_prk(kdf_key)
        .map_err(|_| VaultError::KdfFailed("HKDF rejected the derived key".to_string()))?;
    let mut enc = Zeroizing::new([0u8; 32]);
    let mut mac = Zeroizing::new([0u8; 32]);
    hk.expand(b"enc", &mut *enc)
        .map_err(|_| VaultError::KdfFailed("HKDF expand (enc) failed".to_string()))?;
    hk.expand(b"mac", &mut *mac)
        .map_err(|_| VaultError::KdfFailed("HKDF expand (mac) failed".to_string()))?;
    Ok((enc, mac))
}

/// Why a Bitwarden decrypt failed — INTERNAL classification,
/// same stance as backup import: only the MAC/padding verdict
/// judged the password and may feed the unlock throttle;
/// structural failures (bad JSON, hostile KDF parameters,
/// malformed EncString) must not lock the owner out.
pub(crate) enum BwFailure {
    Credential(VaultError),
    Structural(VaultError),
}

impl From<VaultError> for BwFailure {
    /// Every engine error that is not the MAC/padding verdict
    /// is structural by construction.
    fn from(e: VaultError) -> Self {
        BwFailure::Structural(e)
    }
}

impl BwFailure {
    fn into_error(self) -> VaultError {
        match self {
            BwFailure::Credential(e) | BwFailure::Structural(e) => e,
        }
    }
}

fn wrong_password() -> VaultError {
    VaultError::Validation("Wrong export password, or the export file is damaged.".to_string())
}

fn decrypt_enc_string(
    enc_key: &[u8; 32],
    mac_key: &[u8; 32],
    parsed: (Vec<u8>, Vec<u8>, Vec<u8>),
) -> std::result::Result<Zeroizing<Vec<u8>>, BwFailure> {
    let (iv, ct, mac) = parsed;
    let mut h = HmacSha256::new_from_slice(mac_key)
        .map_err(|_| BwFailure::Structural(VaultError::DecryptionFailed))?;
    h.update(&iv);
    h.update(&ct);
    let computed = h.finalize().into_bytes();
    // Wrong password and tampered file are indistinguishable —
    // same deliberate no-oracle stance as the vault itself.
    if !bool::from(computed.as_slice().ct_eq(&mac)) {
        return Err(BwFailure::Credential(wrong_password()));
    }
    let mut buf = ct;
    let pt = Aes256CbcDec::new(enc_key.into(), iv.as_slice().into())
        .decrypt_padded_mut::<Pkcs7>(&mut buf)
        .map_err(|_| BwFailure::Credential(wrong_password()))?;
    let len = pt.len();
    buf.truncate(len);
    Ok(Zeroizing::new(buf))
}

/// Decrypt a password-protected Bitwarden JSON export and
/// return the plaintext JSON text for the normal importer.
/// Largest export this will parse. Real exports are a few MB
/// at most; the cap keeps a hostile or accidental giant paste
/// from being parsed and base64-decoded in full.
pub const MAX_EXPORT_BYTES: usize = 32 * 1024 * 1024;

pub fn decrypt_bitwarden_export(json_text: &str, password: &str) -> Result<String> {
    decrypt_bitwarden_export_classified(json_text, password).map_err(BwFailure::into_error)
}

pub(crate) fn decrypt_bitwarden_export_classified(
    json_text: &str,
    password: &str,
) -> std::result::Result<String, BwFailure> {
    decrypt_bitwarden_inner(json_text, password)
}

fn decrypt_bitwarden_inner(
    json_text: &str,
    password: &str,
) -> std::result::Result<String, BwFailure> {
    if json_text.len() > MAX_EXPORT_BYTES {
        return Err(BwFailure::Structural(VaultError::Validation(format!(
            "Export is {} bytes, over the {} byte limit.",
            json_text.len(),
            MAX_EXPORT_BYTES
        ))));
    }
    let v: serde_json::Value = serde_json::from_str(json_text)
        .map_err(|_| VaultError::Validation("The export is not valid JSON.".to_string()))?;
    if v.get("encrypted").and_then(|e| e.as_bool()) != Some(true) {
        return Err(BwFailure::Structural(VaultError::Validation(
            "This Bitwarden export is not password-protected.".to_string(),
        )));
    }
    let salt = v
        .get("salt")
        .and_then(|s| s.as_str())
        .ok_or_else(|| VaultError::Validation("Export is missing its salt.".to_string()))?;
    if salt.is_empty() {
        return Err(BwFailure::Structural(VaultError::Validation(
            "Export is missing its salt.".to_string(),
        )));
    }
    let data = v
        .get("data")
        .and_then(|s| s.as_str())
        .ok_or_else(|| VaultError::Validation("Export is missing its data.".to_string()))?;
    // Validate the EncString shape BEFORE deriving: malformed
    // data must not burn a full KDF on every attempt.
    let parsed_data = parse_enc_string(data).map_err(BwFailure::Structural)?;
    // A KDF field present in the wrong shape (a string "1", a
    // float, a bool) is structural damage, not a missing field:
    // defaulting it silently derived with the wrong KDF or
    // parameters, the MAC then failed, and a malformed file
    // counted as a wrong-password attempt against the throttle.
    // JSON null is Bitwarden's own "not applicable" (kdfMemory
    // on a PBKDF2 export) and still means missing.
    let kdf_field = |name: &str| -> std::result::Result<Option<u64>, BwFailure> {
        match v.get(name) {
            None | Some(serde_json::Value::Null) => Ok(None),
            Some(value) => value.as_u64().map(Some).ok_or_else(|| {
                BwFailure::Structural(VaultError::Validation(format!(
                    "Export field {name} is not a number — the file is malformed."
                )))
            }),
        }
    };
    let kdf_type = kdf_field("kdfType")?.unwrap_or(0);
    // KDF parameters are bounds-checked as u64 BEFORE any
    // `as u32` conversion: a value like 2^32 + 5 used to
    // truncate to 5 and sail past the bounds checks below
    // (and a hostile 2^32 + 64 MiB memory request became a
    // plausible-looking 64 MiB).
    // Every KDF parameter is shape-checked up front, whichever
    // KDF runs: a string kdfMemory on a PBKDF2 export is the
    // same malformed file as on an Argon2 one.
    let kdf_iterations = kdf_field("kdfIterations")?;
    let kdf_memory = kdf_field("kdfMemory")?;
    let kdf_parallelism = kdf_field("kdfParallelism")?;
    let raw_param = |name: &str| match name {
        "kdfIterations" => kdf_iterations,
        "kdfMemory" => kdf_memory,
        _ => kdf_parallelism,
    };
    let checked_u32 =
        |name: &str, value: u64, range: std::ops::RangeInclusive<u64>| -> Result<u32> {
            if !range.contains(&value) {
                return Err(VaultError::Validation(format!(
                    "Export asks for {value} ({name}), outside the supported range."
                )));
            }
            Ok(value as u32)
        };

    let kdf_key: Zeroizing<[u8; 32]> = match kdf_type {
        0 => {
            let iterations = checked_u32(
                "kdfIterations",
                raw_param("kdfIterations").unwrap_or(600_000),
                1..=MAX_PBKDF2_ITERATIONS as u64,
            )?;
            let mut key = Zeroizing::new([0u8; 32]);
            pbkdf2::pbkdf2::<HmacSha256>(
                password.as_bytes(),
                salt.as_bytes(),
                iterations,
                &mut *key,
            )
            .map_err(|_| VaultError::KdfFailed("PBKDF2 failed".to_string()))?;
            key
        }
        1 => {
            // Argon2id defaults are Bitwarden's own (64 MiB /
            // 3 iterations / 4 lanes) — NOT the PBKDF2 iteration
            // default: a missing kdfIterations here used to
            // become t=600_000 and be refused by the bounds
            // check with a misleading corruption message.
            let iterations = checked_u32(
                "kdfIterations",
                raw_param("kdfIterations").unwrap_or(3),
                1..=10,
            )?;
            let memory_mib =
                checked_u32("kdfMemory", raw_param("kdfMemory").unwrap_or(64), 1..=256)?;
            let parallelism = checked_u32(
                "kdfParallelism",
                raw_param("kdfParallelism").unwrap_or(4),
                1..=16,
            )?;
            let params = KdfParams {
                m_kib: memory_mib.saturating_mul(1024),
                t: iterations,
                p: parallelism,
            };
            // Map the bounds verdict to export wording:
            // check_bounds reports CorruptVault (right for a
            // vault header), which plain_error renders as "your
            // vault looks damaged" — wrong file, wrong guidance.
            params.check_bounds().map_err(|_| {
                VaultError::Validation(
                    "Export asks for key-derivation settings outside the supported range."
                        .to_string(),
                )
            })?;
            // derive_kek takes the vault's fixed 32-byte salt;
            // the export salt is an arbitrary string, so derive
            // here with the same Argon2id construction.
            let argon_params = argon2::Params::new(params.m_kib, params.t, params.p, Some(32))
                .map_err(|_| {
                    VaultError::Validation(
                        "Export asks for key-derivation settings outside the supported range."
                            .to_string(),
                    )
                })?;
            let argon = argon2::Argon2::new(
                argon2::Algorithm::Argon2id,
                argon2::Version::V0x13,
                argon_params,
            );
            let mut key = Zeroizing::new([0u8; 32]);
            argon
                .hash_password_into(password.as_bytes(), salt.as_bytes(), &mut *key)
                .map_err(|_| {
                    // E.g. a salt too short for Argon2id: the
                    // file is malformed, the password was never
                    // judged.
                    VaultError::Validation("Malformed encrypted export data.".to_string())
                })?;
            key
        }
        other => {
            return Err(BwFailure::Structural(VaultError::Validation(format!(
                "Unsupported export KDF type {other}."
            ))));
        }
    };

    let (enc_key, mac_key) = stretch(&kdf_key)?;
    let mut plain = decrypt_enc_string(&enc_key, &mac_key, parsed_data)?;
    // Move the plaintext out of its Zeroizing buffer instead
    // of cloning it (the clone left a second, un-wiped copy
    // of the whole decrypted export behind). it stays in
    // a Zeroizing buffer until the success return moves it
    // out, so every error path below wipes it; the parsed
    // sanity-check value (another full plaintext copy) is
    // wiped on every path too.
    let mut text = Zeroizing::new(String::from_utf8(std::mem::take(&mut *plain)).map_err(|e| {
        let mut bytes = e.into_bytes();
        bytes.zeroize();
        VaultError::Validation("Decrypted export is not valid text.".to_string())
    })?);
    // Sanity: the plaintext must be the export JSON object.
    let mut parsed: serde_json::Value = serde_json::from_str(&text)
        .map_err(|_| VaultError::Validation("Decrypted export is not valid JSON.".to_string()))?;
    let is_object = parsed.is_object();
    crate::vault::wipe_json_value(&mut parsed);
    if !is_object {
        return Err(BwFailure::Structural(VaultError::Validation(
            "Decrypted export has an unexpected shape.".to_string(),
        )));
    }
    Ok(std::mem::take(&mut *text))
}

#[cfg(test)]
mod tests {
    use super::*;
    use cbc::cipher::BlockEncryptMut;
    use cbc::Encryptor as CbcEnc;

    type Aes256CbcEnc = CbcEnc<Aes256>;

    fn make_export(password: &str, plaintext: &str, iterations: u32) -> String {
        let salt = "test@example.com";
        let mut kdf_key = [0u8; 32];
        pbkdf2::pbkdf2::<HmacSha256>(
            password.as_bytes(),
            salt.as_bytes(),
            iterations,
            &mut kdf_key,
        )
        .unwrap();
        let (enc_key, mac_key) = stretch(&kdf_key).unwrap();
        let iv = [7u8; 16];
        let mut buf = plaintext.as_bytes().to_vec();
        buf.resize(buf.len() + 16, 0);
        let ct_len = Aes256CbcEnc::new((&*enc_key).into(), (&iv).into())
            .encrypt_padded_mut::<Pkcs7>(&mut buf, plaintext.len())
            .unwrap()
            .len();
        buf.truncate(ct_len);
        let ct = buf;
        let mut h = HmacSha256::new_from_slice(&*mac_key).unwrap();
        h.update(&iv);
        h.update(&ct);
        let mac = h.finalize().into_bytes();
        let enc = format!(
            "2.{}|{}|{}",
            STANDARD.encode(iv),
            STANDARD.encode(&ct),
            STANDARD.encode(mac)
        );
        serde_json::json!({
            "encrypted": true,
            "kdfType": 0,
            "kdfIterations": iterations,
            "salt": salt,
            "data": enc,
        })
        .to_string()
    }

    #[test]
    fn pbkdf2_export_round_trips() {
        let export = make_export("export-pw", "{\"items\":[]}", 100_000);
        let out = decrypt_bitwarden_export(&export, "export-pw").unwrap();
        assert_eq!(out, "{\"items\":[]}");
    }

    #[test]
    fn non_object_plaintext_is_refused() {
        // the parsed sanity-check value and the
        // plaintext buffer are wiped, not dropped un-wiped.
        let export = make_export("export-pw", "[1,2,3]", 100_000);
        let err = decrypt_bitwarden_export(&export, "export-pw").unwrap_err();
        assert!(err.to_string().contains("unexpected shape"), "{err}");
        let export = make_export("export-pw", "not json at all", 100_000);
        let err = decrypt_bitwarden_export(&export, "export-pw").unwrap_err();
        assert!(err.to_string().contains("not valid JSON"), "{err}");
    }

    #[test]
    fn wrong_password_is_refused() {
        let export = make_export("export-pw", "{\"items\":[]}", 100_000);
        let err = decrypt_bitwarden_export(&export, "nope").unwrap_err();
        assert!(err.to_string().contains("Wrong export password"), "{err}");
    }

    #[test]
    fn hostile_iteration_count_is_refused_before_deriving() {
        let export = make_export("export-pw", "{}", 100_000);
        let mut v: serde_json::Value = serde_json::from_str(&export).unwrap();
        v["kdfIterations"] = serde_json::json!(u32::MAX);
        let err = decrypt_bitwarden_export(&v.to_string(), "export-pw").unwrap_err();
        assert!(
            err.to_string().contains("outside the supported range"),
            "{err}"
        );
    }

    fn make_argon_export(password: &str, plaintext: &str, include_iterations: bool) -> String {
        let salt = "test@example.com";
        let params = KdfParams {
            m_kib: 64 * 1024,
            t: 3,
            p: 4,
        };
        let argon_params = argon2::Params::new(params.m_kib, params.t, params.p, Some(32)).unwrap();
        let argon = argon2::Argon2::new(
            argon2::Algorithm::Argon2id,
            argon2::Version::V0x13,
            argon_params,
        );
        let mut kdf_key = [0u8; 32];
        argon
            .hash_password_into(password.as_bytes(), salt.as_bytes(), &mut kdf_key)
            .unwrap();
        let (enc_key, mac_key) = stretch(&kdf_key).unwrap();
        let iv = [9u8; 16];
        let mut buf = plaintext.as_bytes().to_vec();
        buf.resize(buf.len() + 16, 0);
        let ct_len = Aes256CbcEnc::new((&*enc_key).into(), (&iv).into())
            .encrypt_padded_mut::<Pkcs7>(&mut buf, plaintext.len())
            .unwrap()
            .len();
        buf.truncate(ct_len);
        let mut h = HmacSha256::new_from_slice(&*mac_key).unwrap();
        h.update(&iv);
        h.update(&buf);
        let mac = h.finalize().into_bytes();
        let enc = format!(
            "2.{}|{}|{}",
            STANDARD.encode(iv),
            STANDARD.encode(buf),
            STANDARD.encode(mac)
        );
        let mut doc = serde_json::json!({
            "encrypted": true,
            "kdfType": 1,
            "kdfMemory": 64,
            "kdfParallelism": 4,
            "salt": salt,
            "data": enc,
        });
        if include_iterations {
            doc["kdfIterations"] = serde_json::json!(3);
        }
        doc.to_string()
    }

    #[test]
    fn argon2_export_round_trips_with_and_without_iterations_field() {
        let export = make_argon_export("export-pw", "{\"items\":[]}", true);
        assert_eq!(
            decrypt_bitwarden_export(&export, "export-pw").unwrap(),
            "{\"items\":[]}"
        );
        // Missing kdfIterations must fall back to Bitwarden's
        // Argon2 default (t=3), not the PBKDF2 default.
        let export = make_argon_export("export-pw", "{\"items\":[]}", false);
        assert_eq!(
            decrypt_bitwarden_export(&export, "export-pw").unwrap(),
            "{\"items\":[]}"
        );
    }

    #[test]
    fn truncated_u64_kdf_params_are_refused_not_wrapped() {
        // 2^32 + 1 PBKDF2 iterations used to truncate to 1 and
        // pass the bounds check.
        let export = make_export("export-pw", "{}", 100_000);
        let mut v: serde_json::Value = serde_json::from_str(&export).unwrap();
        v["kdfIterations"] = serde_json::json!(4_294_967_297u64);
        let err = decrypt_bitwarden_export(&v.to_string(), "export-pw").unwrap_err();
        assert!(
            err.to_string().contains("outside the supported range"),
            "{err}"
        );
        // Same for Argon2 memory: 2^32 + 64 MiB truncated to 64.
        let export = make_argon_export("export-pw", "{}", true);
        let mut v: serde_json::Value = serde_json::from_str(&export).unwrap();
        v["kdfMemory"] = serde_json::json!(4_294_967_360u64);
        let err = decrypt_bitwarden_export(&v.to_string(), "export-pw").unwrap_err();
        assert!(
            err.to_string().contains("outside the supported range"),
            "{err}"
        );
    }

    #[test]
    fn oversized_export_is_refused_before_parsing() {
        let big = " ".repeat(MAX_EXPORT_BYTES + 1);
        let err = decrypt_bitwarden_export(&big, "x").unwrap_err();
        assert!(err.to_string().contains("over the"), "{err}");
    }

    #[test]
    fn unencrypted_input_is_refused() {
        let err = decrypt_bitwarden_export("{\"encrypted\":false}", "x").unwrap_err();
        assert!(err.to_string().contains("not password-protected"), "{err}");
    }
    #[test]
    fn failure_classification_and_bounds_wording() {
        let export = make_export("export-pw", "{}", 100_000);
        // Wrong password: credential verdict (feeds throttle).
        assert!(matches!(
            decrypt_bitwarden_export_classified(&export, "nope"),
            Err(BwFailure::Credential(_))
        ));
        // Malformed file: structural (never feeds throttle).
        assert!(matches!(
            decrypt_bitwarden_export_classified("{\"encrypted\":false}", "x"),
            Err(BwFailure::Structural(_))
        ));
        // Argon2 params inside the per-field ranges but over
        // the combined bounds (256 MiB x 10 passes): export
        // settings wording, never vault-corruption wording.
        let export = make_argon_export("export-pw", "{}", true);
        let mut v: serde_json::Value = serde_json::from_str(&export).unwrap();
        v["kdfMemory"] = serde_json::json!(256);
        v["kdfIterations"] = serde_json::json!(10);
        let err = decrypt_bitwarden_export(&v.to_string(), "export-pw").unwrap_err();
        assert!(
            err.to_string().contains("outside the supported range"),
            "{err}"
        );
        assert!(!matches!(err, VaultError::CorruptVault(_)), "{err}");
    }

    #[test]
    fn string_kdf_fields_are_structural_not_wrong_password() {
        // "1" as a string used to default to PBKDF2, derive the
        // wrong key, and count a malformed file as a
        // wrong-password attempt.
        for (field, value) in [
            ("kdfType", serde_json::json!("1")),
            ("kdfIterations", serde_json::json!("100000")),
            ("kdfMemory", serde_json::json!("64")),
            ("kdfParallelism", serde_json::json!(4.5)),
            ("kdfType", serde_json::json!(true)),
        ] {
            let export = make_export("export-pw", "{}", 100_000);
            let mut v: serde_json::Value = serde_json::from_str(&export).unwrap();
            v[field] = value;
            assert!(
                matches!(
                    decrypt_bitwarden_export_classified(&v.to_string(), "export-pw"),
                    Err(BwFailure::Structural(_))
                ),
                "{field}"
            );
        }
        // Null is Bitwarden's "not applicable" and still imports.
        let export = make_export("export-pw", "{\"items\":[]}", 100_000);
        let mut v: serde_json::Value = serde_json::from_str(&export).unwrap();
        v["kdfMemory"] = serde_json::Value::Null;
        v["kdfParallelism"] = serde_json::Value::Null;
        assert_eq!(
            decrypt_bitwarden_export(&v.to_string(), "export-pw").unwrap(),
            "{\"items\":[]}"
        );
    }

    #[test]
    fn enc_string_must_have_exactly_three_parts() {
        let export = make_export("export-pw", "{}", 100_000);
        let mut v: serde_json::Value = serde_json::from_str(&export).unwrap();
        let data = v["data"].as_str().unwrap().to_string();
        for bad_data in [
            format!("{data}|extra"),
            data.rsplit_once('|').unwrap().0.to_string(),
        ] {
            v["data"] = serde_json::json!(bad_data);
            assert!(
                matches!(
                    decrypt_bitwarden_export_classified(&v.to_string(), "export-pw"),
                    Err(BwFailure::Structural(_))
                ),
                "{bad_data}"
            );
        }
    }
}
