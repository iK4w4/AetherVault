//! Encrypted JSON backup.
//!
//! Current format (written by every export):
//!
//! ```json
//! {"app": "AetherVault", "format": "aev-backup-v2",
//!  "exportedAt": "<ISO-8601 UTC>", "salt": "<base64 32B>",
//!  "iv": "<base64 24B nonce>", "ciphertext": "<base64>",
//!  "kdf": {"mKib": 65536, "t": 3, "p": 4}}
//! ```
//!
//! v2 stores the Argon2id parameters in the file (bounds-checked
//! on import) and binds the salt into the AEAD's AAD
//! (`aethervault-export-v2` || salt). The v1 format — no stored
//! parameters, AAD `aethervault-export-v1`, parameters pinned to
//! `KdfParams::LEGACY` — imports forever.
//!
//! `exportedAt` sits outside the ciphertext, so on its own it
//! proves nothing: anyone can edit an old backup's date to
//! look new and resurrect entries the user deleted since.
//! New exports therefore also carry the same timestamp inside
//! the encrypted payload (`aevBackupExportedAt`, stripped on
//! import); import refuses a file whose outer date does not
//! match the authenticated inner one. Backups written before
//! this carry no inner copy and still import — their outer
//! date simply stays unproven, as it always was.
//! The payload is the interface's `VaultPayload` JSON (opaque here),
//! validated on import to be an object with an `entries` array.
//! No canary field is stored in the payload — the AEAD tag is the
//! integrity check; a wrong password and a corrupt file are
//! cryptographically indistinguishable, so both report the same
//! message: "Incorrect backup password or corrupted backup file."

use base64::{engine::general_purpose::STANDARD, Engine};
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

use crate::crypto;
use crate::errors::{Result, VaultError};

/// Largest backup document import will open. The vault
/// payload save cap is 10 MiB of JSON; the ciphertext is that
/// plus the AEAD tag, and base64 inflates it by 4/3, so a full
/// vault's own backup is ~13.4 MiB on disk. The cap must sit
/// above that or a large vault exports a backup it cannot
/// restore. 16 MiB leaves headroom for the JSON wrapper while
/// still bounding what a hostile file can make us allocate.
/// `service::MAX_BACKUP_BYTES` uses this same constant so the
/// two gates can never drift apart again.
pub const MAX_BACKUP_BYTES: usize = 16 * 1024 * 1024;
/// Largest decoded ciphertext: a 10 MiB payload plus tag, with
/// headroom. Anything bigger cannot be a backup of a vault this
/// app could have saved.
const MAX_CIPHERTEXT_BYTES: usize = 12 * 1024 * 1024;

pub const BACKUP_APP: &str = "AetherVault";
pub const BACKUP_FORMAT: &str = "aev-backup-v1";
pub const BACKUP_FORMAT_V2: &str = "aev-backup-v2";
const EXPORT_AAD: &[u8] = b"aethervault-export-v1";
const EXPORT_AAD_V2: &[u8] = b"aethervault-export-v2";
/// Payload key holding the authenticated copy of `exportedAt`
/// (see module docs). Stripped on import, never stored.
const EXPORTED_AT_KEY: &str = "aevBackupExportedAt";

#[derive(Serialize, Deserialize)]
struct BackupKdf {
    #[serde(rename = "mKib")]
    m_kib: u32,
    t: u32,
    p: u32,
}

#[derive(Serialize, Deserialize)]
struct BackupDoc {
    app: String,
    format: String,
    #[serde(rename = "exportedAt")]
    exported_at: String,
    salt: String,
    iv: String,
    ciphertext: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    kdf: Option<BackupKdf>,
}

/// ISO-8601 UTC timestamp (`2023-11-14T22:13:20Z`) from unix
/// seconds. Hand-rolled civil-from-days (Howard Hinnant's
/// algorithm) — no `chrono` in the dep tree.
pub fn iso8601_utc(unix_secs: i64) -> String {
    let days = unix_secs.div_euclid(86_400);
    let secs = unix_secs.rem_euclid(86_400);
    let (h, m, s) = (secs / 3600, (secs % 3600) / 60, secs % 60);
    // Civil from days, epoch 1970-01-01.
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let mo = if mp < 10 { mp + 3 } else { mp - 9 };
    let yr = if mo <= 2 { y + 1 } else { y };
    format!("{yr:04}-{mo:02}-{d:02}T{h:02}:{m:02}:{s:02}Z")
}

/// Encrypt the plaintext payload JSON under the backup password.
/// Returns the backup document as a JSON string.
pub fn export_backup(payload_json: &str, password: &str) -> Result<String> {
    // Derive from (and judge) the NFKC form, like the master
    // password: the same backup password typed in an equivalent
    // Unicode form must restore the backup. Import also tries
    // the raw form, so backups written before normalization
    // still open with their exact password — the backup is the
    // rescue path and must never be the thing normalization
    // breaks.
    let normalized = crypto::normalize_credential(password);
    let password: &str = &normalized;
    // Same floor as the master password: 8-character minimum,
    // no breached passwords. The backup file is self-contained
    // and attacked offline at Argon2id speed, so a common
    // password the vault would reject must not protect it.
    if password.chars().count() < 8 {
        return Err(VaultError::Validation(
            "Backup password must be at least 8 characters.".into(),
        ));
    }
    // No zxcvbn gate guards this path (unlike the master
    // password in the UI), so an all-whitespace password —
    // almost always pasted spaces by accident — must be
    // refused here, not left protecting an offline-attackable
    // backup file. Same for invisible paste marks: none is
    // whitespace, so `trim` misses them and eight zero-width
    // spaces would have protected the backup with a password
    // the user can see nothing of. Real content with
    // surrounding spaces still passes.
    if crate::logic::validate::has_no_visible_characters(password) {
        return Err(VaultError::Validation(
            "Backup password can't be only spaces or invisible characters — type a password with letters or numbers."
                .into(),
        ));
    }
    // Same floor as the master password (length, checked
    // above, + the common-password list). Strength judgment is
    // the interface zxcvbn gate's alone — see
    // `validate_master_password` for why there is one judge.
    let eval = crate::crypto::evaluate_strength(password);
    if eval.breached {
        return Err(VaultError::Validation(
            "That backup password is in a list of commonly breached passwords — pick a different one.".into(),
        ));
    }
    let params = crypto::KdfParams::DEFAULT;
    let salt = crypto::random_bytes::<{ crypto::SALT_LEN }>();
    let kek = crypto::derive_kek(password, &salt, &params)?;
    let exported_at = iso8601_utc(crate::vault::now_unix());
    // Authenticated copy of the export date inside the
    // payload (see module docs). Encrypt only what import
    // can restore: export used to report success for a
    // malformed payload, producing a backup that could
    // never be imported.
    let json = Zeroizing::new(
        match serde_json::from_str::<serde_json::Value>(payload_json) {
            Ok(serde_json::Value::Object(mut map))
                if matches!(map.get("entries"), Some(serde_json::Value::Array(_))) =>
            {
                map.insert(
                    EXPORTED_AT_KEY.to_string(),
                    serde_json::Value::String(exported_at.clone()),
                );
                let mut value = serde_json::Value::Object(map);
                let mut text = Zeroizing::new(
                    serde_json::to_string(&value).unwrap_or_else(|_| payload_json.to_string()),
                );
                crate::vault::wipe_json_value(&mut value);
                std::mem::take(&mut *text).into_bytes()
            }
            Ok(mut value) => {
                crate::vault::wipe_json_value(&mut value);
                return Err(VaultError::Validation(
                    "Vault data is malformed — no backup was created.".into(),
                ));
            }
            Err(_) => {
                return Err(VaultError::Validation(
                    "Vault data is malformed — no backup was created.".into(),
                ));
            }
        },
    );
    let mut aad = EXPORT_AAD_V2.to_vec();
    aad.extend_from_slice(&salt);
    let (nonce, ct) = crypto::encrypt(&kek, &json, &aad)?;
    let doc = BackupDoc {
        app: BACKUP_APP.to_string(),
        format: BACKUP_FORMAT_V2.to_string(),
        exported_at,
        salt: STANDARD.encode(salt),
        iv: STANDARD.encode(nonce),
        ciphertext: STANDARD.encode(ct),
        kdf: Some(BackupKdf {
            m_kib: params.m_kib,
            t: params.t,
            p: params.p,
        }),
    };
    serde_json::to_string_pretty(&doc).map_err(|e| VaultError::Serialization(e.to_string()))
}

/// Why a backup import failed — INTERNAL classification only.
/// The user always sees one message (wrong password and corrupt
/// file are indistinguishable at the AEAD layer, and the UI must
/// not become an oracle), but the unlock throttle needs to know
/// whether a password was actually judged: only the AEAD
/// decrypt step renders a credential verdict. Structural
/// failures (bad JSON, wrong app marker, bad lengths) must not
/// feed the lockout — five pasted wrong files are not five
/// password guesses.
pub(crate) enum ImportFailure {
    Credential,
    Structural,
}

/// Decrypt a backup document and return the payload JSON string.
/// Validates `app`/`format` and that the payload is an object with
/// an `entries` array. Wrong password and corrupt file share one
/// message (they are indistinguishable at the AEAD layer).
pub fn import_backup(backup_json: &str, password: &str) -> Result<String> {
    import_backup_classified(backup_json, password).map_err(|_| {
        VaultError::Validation("Incorrect backup password or corrupted backup file.".into())
    })
}

pub(crate) fn import_backup_classified(
    backup_json: &str,
    password: &str,
) -> std::result::Result<String, ImportFailure> {
    let wrong_or_corrupt = || ImportFailure::Structural;
    // Untrusted input: cap the sizes before any parse/decode/
    // decrypt allocates, or a pasted multi-hundred-MB backup
    // OOMs the process.
    if backup_json.len() > MAX_BACKUP_BYTES {
        return Err(wrong_or_corrupt());
    }
    let doc: BackupDoc = serde_json::from_str(backup_json).map_err(|_| wrong_or_corrupt())?;
    if doc.app != BACKUP_APP {
        return Err(wrong_or_corrupt());
    }
    // Format dispatch: v1 is pinned to the legacy parameters and
    // AAD forever; v2 reads its parameters from the file
    // (bounds-checked before deriving, so a hostile file cannot
    // force a huge allocation) and binds the salt into the AAD.
    // Every failure maps to the same message — no oracle.
    let is_v2 = match doc.format.as_str() {
        BACKUP_FORMAT => false,
        BACKUP_FORMAT_V2 => true,
        _ => return Err(wrong_or_corrupt()),
    };
    let salt_b = STANDARD.decode(&doc.salt).map_err(|_| wrong_or_corrupt())?;
    let nonce_b = STANDARD.decode(&doc.iv).map_err(|_| wrong_or_corrupt())?;
    let ct = STANDARD
        .decode(&doc.ciphertext)
        .map_err(|_| wrong_or_corrupt())?;
    if ct.len() > MAX_CIPHERTEXT_BYTES {
        return Err(wrong_or_corrupt());
    }
    if salt_b.len() != crypto::SALT_LEN || nonce_b.len() != crypto::NONCE_LEN {
        return Err(wrong_or_corrupt());
    }
    // Shorter than the Poly1305 tag: no password could ever
    // open this — it is a truncated/corrupt file, not a
    // credential verdict, and must not feed the throttle.
    if ct.len() < 16 {
        return Err(wrong_or_corrupt());
    }
    let mut salt = [0u8; crypto::SALT_LEN];
    salt.copy_from_slice(&salt_b);
    let mut nonce = [0u8; crypto::NONCE_LEN];
    nonce.copy_from_slice(&nonce_b);
    let (params, aad) = if is_v2 {
        let kdf = doc.kdf.as_ref().ok_or_else(wrong_or_corrupt)?;
        let params = crypto::KdfParams {
            m_kib: kdf.m_kib,
            t: kdf.t,
            p: kdf.p,
        };
        params.check_bounds().map_err(|_| wrong_or_corrupt())?;
        let mut aad = EXPORT_AAD_V2.to_vec();
        aad.extend_from_slice(&salt);
        (params, aad)
    } else {
        (crypto::KdfParams::LEGACY, EXPORT_AAD.to_vec())
    };
    // NFKC first (what new backups derive from); on an AEAD
    // failure with a password whose raw form differs, retry the
    // raw form — a backup written before normalization holds
    // that form and must still restore with its exact password.
    // The credential verdict is rendered only after every form
    // that could legitimately open the file has been judged.
    let normalized = crypto::normalize_credential(password);
    let try_form = |form: &str| -> std::result::Result<Zeroizing<Vec<u8>>, ImportFailure> {
        let kek = crypto::derive_kek(form, &salt, &params).map_err(|_| wrong_or_corrupt())?;
        crypto::decrypt(&kek, &nonce, &ct, &aad).map_err(|_| ImportFailure::Credential)
    };
    let pt = match try_form(&normalized) {
        Ok(pt) => pt,
        Err(ImportFailure::Credential) if normalized.as_str() != password => try_form(password)?,
        Err(e) => return Err(e),
    };
    let mut payload: serde_json::Value =
        serde_json::from_slice(&pt).map_err(|_| wrong_or_corrupt())?;
    // Authenticated export date (see module docs): when the
    // payload carries the inner copy, the outer `exportedAt`
    // must match it exactly — an edited outer date is a
    // tampered file, refused with the same plain message.
    // The key is stripped either way; it is never stored.
    // Older backups carry no inner copy and import as before.
    let mut exported_at_ok = true;
    if let Some(map) = payload.as_object_mut() {
        if let Some(inner) = map.remove(EXPORTED_AT_KEY) {
            exported_at_ok = inner.as_str() == Some(doc.exported_at.as_str());
            let mut inner = inner;
            crate::vault::wipe_json_value(&mut inner);
        }
    }
    if !exported_at_ok {
        crate::vault::wipe_json_value(&mut payload);
        return Err(wrong_or_corrupt());
    }
    // the parsed payload is a full plaintext copy — wipe it
    // on every path (bad shape, serialize failure, success)
    // instead of dropping it un-wiped. The returned string is
    // moved out of a Zeroizing buffer, never cloned.
    let result = if !payload.is_object()
        || !payload
            .get("entries")
            .map(|e| e.is_array())
            .unwrap_or(false)
    {
        Err(wrong_or_corrupt())
    } else {
        serde_json::to_string(&payload)
            .map(|text| {
                let mut text = Zeroizing::new(text);
                std::mem::take(&mut *text)
            })
            .map_err(|_| wrong_or_corrupt())
    };
    crate::vault::wipe_json_value(&mut payload);
    result
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn all_whitespace_backup_password_rejected() {
        // 8+ chars of nothing but spaces/tabs clears the
        // length floor but must not protect a backup: the
        // export has no zxcvbn gate, so the backend is the
        // only judge here.
        assert!(export_backup(r#"{"entries":[]}"#, "        ").is_err());
        assert!(export_backup(r#"{"entries":[]}"#, "\t \t \t \t").is_err());
        // Invisible paste marks are not whitespace, so `trim`
        // missed them: eight zero-width spaces would have
        // protected the backup with a password the user can
        // see nothing of.
        assert!(export_backup(
            r#"{"entries":[]}"#,
            "\u{200b}\u{200b}\u{200b}\u{200b}\u{200b}\u{200b}\u{200b}\u{200b}"
        )
        .is_err());
        assert!(
            export_backup(r#"{"entries":[]}"#, " \u{feff} \u{200b} \u{200c} \u{200b}").is_err()
        );
        // Real content with surrounding spaces still exports.
        assert!(export_backup(r#"{"entries":[]}"#, "  export passphrase 42!  ").is_ok());
    }

    #[test]
    fn iso8601_known_dates() {
        assert_eq!(iso8601_utc(0), "1970-01-01T00:00:00Z");
        assert_eq!(iso8601_utc(1_700_000_000), "2023-11-14T22:13:20Z");
        assert_eq!(iso8601_utc(1_791_000_000), "2026-10-03T04:00:00Z");
    }

    #[test]
    fn backup_round_trip_and_wrong_password() {
        let payload = r#"{"entries":[{"id":"1","category":"login","title":"Example","password":"hunter2-but-better-99!"}],"settings":{"theme":"light","zoom":1,"autoLockMinutes":5,"clipboardClearSeconds":20}}"#;
        let doc = export_backup(payload, "export passphrase 42!").expect("export");
        assert!(!doc.contains("hunter2"));
        let parsed: serde_json::Value = serde_json::from_str(&doc).expect("doc json");
        assert_eq!(parsed["app"], "AetherVault");
        assert_eq!(parsed["format"], "aev-backup-v2");
        assert_eq!(parsed["kdf"]["mKib"], 65_536);
        assert_eq!(parsed["kdf"]["t"], 3);
        assert_eq!(parsed["kdf"]["p"], 4);
        assert!(parsed["exportedAt"].as_str().unwrap().ends_with('Z'));
        let back = import_backup(&doc, "export passphrase 42!").expect("import");
        let back_v: serde_json::Value = serde_json::from_str(&back).expect("payload json");
        assert_eq!(back_v["entries"][0]["password"], "hunter2-but-better-99!");
        // Wrong password / corrupt file share one message.
        let err = import_backup(&doc, "wrong export passphrase").expect_err("wrong pw");
        assert_eq!(
            err.to_string(),
            "Incorrect backup password or corrupted backup file."
        );
        let err2 =
            import_backup("{\"app\":\"Other\"}", "export passphrase 42!").expect_err("bad doc");
        assert_eq!(
            err2.to_string(),
            "Incorrect backup password or corrupted backup file."
        );
        // Payload without an entries array is refused at
        // EXPORT: no unrestorable backup is ever produced.
        assert!(export_backup(r#"{"nope":true}"#, "export passphrase 42!").is_err());
        assert!(export_backup("not json", "export passphrase 42!").is_err());
    }

    #[test]
    fn edited_exported_at_is_refused_and_inner_copy_is_stripped() {
        let doc = export_backup(r#"{"entries":[]}"#, "export passphrase 42!").expect("export");
        // Round trip: the authenticated inner copy never
        // reaches the caller (it would otherwise be stored
        // in the vault payload's rest forever).
        let back = import_backup(&doc, "export passphrase 42!").expect("import");
        assert!(!back.contains(EXPORTED_AT_KEY), "{back}");
        // Editing the plaintext date to make an old backup
        // look new is tampering: refused, same plain message,
        // and structural (no password verdict was rendered
        // against a date check — the password was right).
        let mut v: serde_json::Value = serde_json::from_str(&doc).expect("doc json");
        v["exportedAt"] = serde_json::json!("2099-01-01T00:00:00Z");
        let tampered = serde_json::to_string(&v).expect("reserialize");
        assert!(matches!(
            import_backup_classified(&tampered, "export passphrase 42!"),
            Err(ImportFailure::Structural)
        ));
        let err = import_backup(&tampered, "export passphrase 42!").expect_err("tampered");
        assert_eq!(
            err.to_string(),
            "Incorrect backup password or corrupted backup file."
        );
        // A v2 backup written before the inner copy existed
        // (crafted here with the legacy AAD shape and no
        // inner key) still imports: compat is preserved,
        // its outer date just stays unproven.
        let salt = crypto::random_bytes::<{ crypto::SALT_LEN }>();
        let kek = crypto::derive_kek("export passphrase 42!", &salt, &crypto::KdfParams::DEFAULT)
            .expect("derive");
        let mut aad = EXPORT_AAD_V2.to_vec();
        aad.extend_from_slice(&salt);
        let (nonce, ct) = crypto::encrypt(&kek, br#"{"entries":[]}"#, &aad).expect("encrypt");
        let old = serde_json::json!({
            "app": BACKUP_APP,
            "format": BACKUP_FORMAT_V2,
            "exportedAt": "2020-01-01T00:00:00Z",
            "salt": STANDARD.encode(salt),
            "iv": STANDARD.encode(nonce),
            "ciphertext": STANDARD.encode(ct),
            "kdf": {"mKib": 65_536, "t": 3, "p": 4},
        });
        assert!(import_backup(&old.to_string(), "export passphrase 42!").is_ok());
    }

    /// Frozen fixture: a real aev-backup-v1 document produced by
    /// the 1.0.13 code (password "backup passphrase 42!"). It must
    /// import forever — v1 is pinned to the legacy KDF profile.
    const FIXTURE_V1: &str = r#"{
  "app": "AetherVault",
  "format": "aev-backup-v1",
  "exportedAt": "2026-11-27T15:40:56Z",
  "salt": "IYUwWD4zYaKdtC1eQ84xbY7f4uQ60NBHhaVIeX3M34g=",
  "iv": "9+ngCgxXuluieAvb+Z6Ou5styyAJLW7J",
  "ciphertext": "PqL5PWVNucDvtjPKIunz2wUGjbQA+LnPCjp1sBj/GOpKJF/LsD1xQZ2bYBYV7tMy8fjI/bPXIjs6/EaM34ThOKd/KzhPcgh6957qm4o/LNJyXUTaaADgOtB0httM3p41MmlgCnpHiK9SgAlYOyNTYreNEv9WyTo4cwbxB/6cswWqug1Fdn18AzNTlXdANIRblQl+JCGkzDewLpp5ujl4lQg1SquQ3kNaE1gRCI3IMT8R0D0V+DuCM3Xgusp3mrLrQh9JkCO/fqd139/A2emdAZZzMAWrDMYt7k7ZGmoHBE6I5uzdQY+ynKmE8GUkTqP6nCkWtMITaexW"
}"#;

    #[test]
    fn v1_fixture_still_imports() {
        let back = import_backup(FIXTURE_V1, "backup passphrase 42!").expect("v1 fixture");
        let v: serde_json::Value = serde_json::from_str(&back).expect("payload json");
        assert_eq!(v["entries"][0]["title"], "GitHub");
        assert_eq!(v["entries"][0]["password"], "s3cret-value");
        assert!(import_backup(FIXTURE_V1, "wrong passphrase").is_err());
    }

    #[test]
    fn backup_import_never_panics_on_mutated_input() {
        let doc = export_backup(r#"{"entries":[]}"#, "export passphrase 42!").expect("export");
        // Character flips across the whole document: parse,
        // base64 decode, bounds checks and decrypt must all fail
        // (or succeed) without ever panicking.
        let bytes = doc.as_bytes();
        for i in (0..bytes.len()).step_by(3) {
            let mut mutated = bytes.to_vec();
            mutated[i] ^= 0x20;
            let text = String::from_utf8_lossy(&mutated).into_owned();
            let _ = import_backup(&text, "export passphrase 42!");
        }
        for cut in [0usize, 1, 10, 50, bytes.len() / 2] {
            let _ = import_backup(&doc[..cut.min(doc.len())], "export passphrase 42!");
        }
    }

    #[test]
    fn v2_hostile_kdf_params_rejected_before_deriving() {
        let doc = export_backup(r#"{"entries":[]}"#, "export passphrase 42!").expect("export");
        let mut v: serde_json::Value = serde_json::from_str(&doc).expect("doc json");
        v["kdf"]["mKib"] = serde_json::json!(512 * 1024 * 1024);
        let hostile = serde_json::to_string(&v).expect("reserialize");
        let started = std::time::Instant::now();
        assert!(import_backup(&hostile, "export passphrase 42!").is_err());
        assert!(
            started.elapsed() < std::time::Duration::from_secs(2),
            "hostile params must be rejected before the KDF runs"
        );
    }
    #[test]
    fn short_ciphertext_is_structural_not_credential() {
        let doc = export_backup(r#"{"entries":[]}"#, "export passphrase 42!").expect("export");
        let mut v: serde_json::Value = serde_json::from_str(&doc).expect("doc json");
        v["ciphertext"] = serde_json::json!(STANDARD.encode([0u8; 8]));
        let truncated = serde_json::to_string(&v).expect("reserialize");
        assert!(matches!(
            import_backup_classified(&truncated, "export passphrase 42!"),
            Err(ImportFailure::Structural)
        ));
        // A full-length ciphertext with a wrong password IS a
        // credential verdict.
        assert!(matches!(
            import_backup_classified(&doc, "wrong export passphrase"),
            Err(ImportFailure::Credential)
        ));
    }

    #[test]
    fn nfkc_backup_forms_and_legacy_raw_backup_open() {
        let decomposed = "cafe\u{301} \u{ff11}\u{ff12}\u{ff13} passphrase!";
        let composed = "caf\u{e9} 123 passphrase!";
        let doc = export_backup(r#"{"entries":[]}"#, decomposed).expect("export");
        assert!(import_backup(&doc, composed).is_ok(), "composed restores");
        assert!(import_backup(&doc, decomposed).is_ok());
        // A pre-normalization backup derived from the RAW form:
        // exact form still restores it (the rescue path), and a
        // wrong non-NFKC guess is a credential verdict.
        let mut v: serde_json::Value = serde_json::from_str(&doc).expect("doc json");
        let salt_b = STANDARD.decode(v["salt"].as_str().unwrap()).unwrap();
        let mut salt = [0u8; crypto::SALT_LEN];
        salt.copy_from_slice(&salt_b);
        let params = crypto::KdfParams {
            m_kib: v["kdf"]["mKib"].as_u64().unwrap() as u32,
            t: v["kdf"]["t"].as_u64().unwrap() as u32,
            p: v["kdf"]["p"].as_u64().unwrap() as u32,
        };
        let kek = crypto::derive_kek(decomposed, &salt, &params).expect("kek");
        let mut aad = EXPORT_AAD_V2.to_vec();
        aad.extend_from_slice(&salt);
        let (nonce, ct) = crypto::encrypt(&kek, br#"{"entries":[]}"#, &aad).expect("encrypt");
        v["iv"] = serde_json::json!(STANDARD.encode(nonce));
        v["ciphertext"] = serde_json::json!(STANDARD.encode(ct));
        let legacy = serde_json::to_string(&v).expect("legacy doc");
        assert!(
            import_backup(&legacy, decomposed).is_ok(),
            "raw legacy opens"
        );
        assert!(matches!(
            import_backup_classified(&legacy, "cafe\u{301} wrong passphrase!"),
            Err(ImportFailure::Credential)
        ));
    }

    #[test]
    fn max_size_payload_backup_round_trips() {
        // a payload at the 10 MiB save cap base64s to
        // ~13.4 MiB — over the old 10 MiB import cap, so the
        // vault's own backup was unrestorable.
        const { assert!(MAX_BACKUP_BYTES > (10 * 1024 * 1024 + 16) * 4 / 3 + 4096) };
        let prefix = r#"{"entries":[{"id":"1","notes":""#;
        let suffix = r#""}]}"#;
        let filler = 10 * 1024 * 1024 - prefix.len() - suffix.len() - 64;
        let payload = format!("{prefix}{}{suffix}", "x".repeat(filler));
        assert!(payload.len() <= 10 * 1024 * 1024);
        let doc = export_backup(&payload, "export passphrase 42!").expect("export");
        assert!(
            doc.len() > 10 * 1024 * 1024,
            "test must pass the old cap: {}",
            doc.len()
        );
        assert!(doc.len() <= MAX_BACKUP_BYTES);
        let back = import_backup(&doc, "export passphrase 42!").expect("import");
        let v: serde_json::Value = serde_json::from_str(&back).expect("payload json");
        assert_eq!(v["entries"][0]["notes"].as_str().unwrap().len(), filler);
    }

    #[test]
    fn oversized_backup_is_structural_not_credential() {
        // Hostile-size sanity stays: over the cap is refused
        // before parse/KDF and never feeds the throttle.
        let huge = " ".repeat(MAX_BACKUP_BYTES + 1);
        assert!(matches!(
            import_backup_classified(&huge, "export passphrase 42!"),
            Err(ImportFailure::Structural)
        ));
    }
}
