//! Compatibility contract, both directions: files made by
//! AetherVault 1.1.0 open in 2.0.0, and a vault/backup written by
//! current code parses under the frozen 1.1.0 format expectations
//! (last test). Every fixture under tests/fixtures was produced by
//! the untouched 1.1.0 engine (the v2 vault and v1 backup are the
//! frozen fixtures shipped in 1.1.0's own test suite; the v3 vault,
//! its recovery key and the v2 backup were minted by 1.1.0's engine
//! code).

use std::path::{Path, PathBuf};

use aethervault::model::{Category, VaultPayload};
use aethervault::service::Service;

const V2_PASSWORD: &str = "correct horse battery staple 9!";
const V2_RECOVERY: &str = "AEV-2U9M-DRN5-4LHA-DK8U-836Y-ECTG";
const V3_PASSWORD: &str = "correct horse battery staple 9!";
const V2_BACKUP_PASSWORD: &str = "Backup Pass-2026!";
const V1_BACKUP_PASSWORD: &str = "backup passphrase 42!";

fn fixture(name: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures")
        .join(name)
}

fn read(name: &str) -> String {
    std::fs::read_to_string(fixture(name)).expect("fixture")
}

/// A fresh folder holding a copy of `vault` as vault.dat.
fn service_with(vault: &str, tag: &str) -> (Service, PathBuf) {
    let dir = std::env::temp_dir().join(format!("av2-compat-{tag}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let path = dir.join("vault.dat");
    std::fs::copy(fixture(vault), &path).unwrap();
    (Service::new(path), dir)
}

#[test]
fn v2_vault_opens_migrates_and_keeps_its_recovery_key() {
    let (svc, dir) = service_with("v2-vault.dat", "v2");
    let unlocked = svc.unlock_password(V2_PASSWORD).expect("v2 vault unlocks");
    assert!(
        unlocked.notice.is_some(),
        "the one-time migration notice is shown"
    );
    let payload = VaultPayload::from_json(&unlocked.payload);
    assert_eq!(payload.entries[0].title, "GitHub");
    assert_eq!(payload.entries[1].card_number, "4111111111111111");
    svc.lock();
    let bytes = std::fs::read(dir.join("vault.dat")).unwrap();
    assert_eq!(bytes[4], 3, "migrated to format v3 on disk");
    assert!(
        svc.unlock_recovery(V2_RECOVERY).is_ok(),
        "1.1.0 recovery key still unlocks"
    );
    svc.lock();
    assert!(svc.unlock_password(V2_PASSWORD).unwrap().notice.is_none());
    let _ = std::fs::remove_dir_all(dir);
}

#[test]
fn v2_vault_opens_with_recovery_key_before_migration() {
    let (svc, dir) = service_with("v2-vault.dat", "v2-recovery-first");
    let before = std::fs::read(dir.join("vault.dat")).unwrap();
    assert_eq!(before[4], 2, "fixture is still format v2 on disk");
    // The recovery key is the first credential this vault ever
    // sees in current code: no password unlock migrates it first.
    let unlocked = svc
        .unlock_recovery(V2_RECOVERY)
        .expect("v2 vault unlocks with its 1.1.0 recovery key");
    assert!(svc.unlocked_via_recovery());
    assert!(
        unlocked.notice.is_some(),
        "the one-time migration notice is shown"
    );
    let payload = VaultPayload::from_json(&unlocked.payload);
    assert_eq!(payload.entries[0].title, "GitHub");
    assert_eq!(payload.entries[1].card_number, "4111111111111111");
    svc.lock();
    let bytes = std::fs::read(dir.join("vault.dat")).unwrap();
    assert_eq!(bytes[4], 3, "migrated to format v3 on disk");
    // Both 1.1.0 credentials survive the recovery-first migration.
    assert!(svc.unlock_password(V2_PASSWORD).unwrap().notice.is_none());
    svc.lock();
    assert!(svc.unlock_recovery(V2_RECOVERY).is_ok());
    let _ = std::fs::remove_dir_all(dir);
}

#[test]
fn v3_vault_from_1_1_0_opens_with_password_and_recovery_key() {
    let (svc, dir) = service_with("v3-vault.dat", "v3");
    let unlocked = svc.unlock_password(V3_PASSWORD).expect("v3 vault unlocks");
    let payload = VaultPayload::from_json(&unlocked.payload);
    let expected: serde_json::Value = serde_json::from_str(&read("payload.json")).unwrap();
    // Every stored field reads back with the same meaning, and the
    // payload re-serialises to exactly what 1.1.0 wrote.
    assert_eq!(payload.to_json(), expected);
    let kinds: Vec<Category> = payload.entries.iter().map(|e| e.category).collect();
    assert!(
        kinds.contains(&Category::Login)
            && kinds.contains(&Category::Note)
            && kinds.contains(&Category::Card)
            && kinds.contains(&Category::Identity)
    );
    svc.lock();
    let key = read("v3-recovery-key.txt");
    let again = svc
        .unlock_recovery(key.trim())
        .expect("1.1.0 recovery key unlocks");
    assert!(svc.unlocked_via_recovery());
    assert_eq!(again.payload, unlocked.payload);
    let _ = std::fs::remove_dir_all(dir);
}

#[test]
fn backups_v1_and_v2_from_1_1_0_import() {
    let dir = std::env::temp_dir().join(format!("av2-compat-bk-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let svc = Service::new(dir.join("vault.dat"));
    let v1 = svc
        .import_backup(&read("v1.aevbackup"), V1_BACKUP_PASSWORD)
        .expect("v1 backup imports");
    assert_eq!(v1["entries"][0]["title"], "GitHub");
    assert_eq!(v1["entries"][0]["password"], "s3cret-value");
    let v2 = svc
        .import_backup(&read("v2.aevbackup"), V2_BACKUP_PASSWORD)
        .expect("v2 backup imports");
    let expected: serde_json::Value = serde_json::from_str(&read("payload.json")).unwrap();
    assert_eq!(VaultPayload::from_json(&v2).to_json(), expected);
    assert!(svc
        .import_backup(&read("v2.aevbackup"), "wrong password")
        .is_err());
    assert!(svc
        .import_backup(&read("v1.aevbackup"), "wrong password")
        .is_err());
    let _ = std::fs::remove_dir_all(dir);
}

#[test]
fn lost_primary_opens_from_the_backup_copy() {
    let (svc, dir) = service_with("v3-vault.dat", "bak");
    // One save rotates the 1.1.0 file into vault.dat.bak.
    let unlocked = svc.unlock_password(V3_PASSWORD).unwrap();
    svc.save(&unlocked.payload).unwrap();
    svc.lock();
    assert!(dir.join("vault.dat.bak").exists());
    std::fs::remove_file(dir.join("vault.dat")).unwrap();
    assert!(
        svc.vault_exists(),
        "a surviving backup counts as a vault, never as 'create new'"
    );
    assert!(svc.unlock_password(V3_PASSWORD).is_ok());
    let _ = std::fs::remove_dir_all(dir);
}

#[test]
fn tampered_header_reads_as_damaged_never_wrong_password() {
    let (svc, dir) = service_with("v3-vault.dat", "tamper");
    let path = dir.join("vault.dat");
    let mut bytes = std::fs::read(&path).unwrap();
    bytes[30] ^= 0x01;
    std::fs::write(&path, &bytes).unwrap();
    let err = svc
        .unlock_password(V3_PASSWORD)
        .err()
        .expect("must not unlock");
    let lower = err.to_lowercase();
    assert!(
        lower.contains("damaged") || lower.contains("corrupt") || lower.contains("tampered"),
        "{err}"
    );
    assert_eq!(
        svc.throttle_status().failed_attempts,
        0,
        "damage never feeds the throttle"
    );
    let _ = std::fs::remove_dir_all(dir);
}

// ---------------------------------------------------------------------------
// Write direction: a vault and a backup WRITTEN by current code must
// parse under the frozen 1.1.0 format expectations. The readers
// below are written from the 1.1.0 format spec (layout offsets, AAD
// strings, canary, stored-KDF bounds, backup document shape), not
// by calling the current reader — if the writer's layout, AADs or
// document shape drift, these fail even though the current reader
// would happily accept its own output. Only the crypto primitives
// (Argon2id derive, AEAD decrypt, header hash/MAC) are shared.
// ---------------------------------------------------------------------------

const WRITE_MASTER: &str = "Tr7!mango#Quiz9-roundtrip";
const WRITE_MASTER_NEW: &str = "Quiz9!mango#Tr7-rotated";
const WRITE_BACKUP: &str = "dragon-shadow-monkey-ninja-castle-river-7";

fn frozen_kdf_params(m_kib: u32, t: u32, p: u32) -> aethervault::crypto::KdfParams {
    // The bounds 1.1.0 enforces before deriving from stored params.
    assert!(
        (8 * 1024..=256 * 1024).contains(&m_kib)
            && (1..=10).contains(&t)
            && (1..=16).contains(&p)
            && m_kib >= 8 * p
            && u64::from(m_kib) * u64::from(t) <= 256 * 1024 * 3,
        "stored KDF params {m_kib}/{t}/{p} are outside 1.1.0 bounds"
    );
    aethervault::crypto::KdfParams { m_kib, t, p }
}

/// (params, salt, wrap nonce, wrapped MK, offset just past it)
type FrozenSlot = (
    aethervault::crypto::KdfParams,
    [u8; 32],
    [u8; 24],
    [u8; 48],
    usize,
);

/// One v3 key slot at `offset`: KDF id | m/t/p u32 LE | salt 32 |
/// wrap nonce 24 | wrapped master key 48.
fn frozen_slot(bytes: &[u8], offset: usize) -> FrozenSlot {
    assert_eq!(bytes[offset], 1, "slot KDF id is Argon2id");
    let u32le = |at: usize| u32::from_le_bytes(bytes[at..at + 4].try_into().unwrap());
    let params = frozen_kdf_params(u32le(offset + 1), u32le(offset + 5), u32le(offset + 9));
    let salt: [u8; 32] = bytes[offset + 13..offset + 45].try_into().unwrap();
    let nonce: [u8; 24] = bytes[offset + 45..offset + 69].try_into().unwrap();
    let wrapped: [u8; 48] = bytes[offset + 69..offset + 117].try_into().unwrap();
    (params, salt, nonce, wrapped, offset + 117)
}

fn frozen_unwrap(secret: &str, slot: &FrozenSlot, aad: &[u8]) -> aethervault::crypto::MasterKey {
    let kek = aethervault::crypto::derive_kek(secret, &slot.1, &slot.0)
        .expect("1.1.0 derive from stored params");
    aethervault::crypto::unwrap_master_key(&kek, &slot.2, &slot.3, aad).expect("1.1.0 slot unwrap")
}

/// Vault envelope, parsed by offsets as 1.1.0 parses it. Both
/// slots must unwrap (with the given credentials) to one master
/// key, the header hash and MAC must verify, and the payload
/// must decrypt under the 1.1.0 AAD and canary. Returns the
/// payload value.
fn frozen_parse_vault(bytes: &[u8], password: &str, recovery_key: &str) -> serde_json::Value {
    assert_eq!(&bytes[0..4], b"AVLT", "magic");
    assert_eq!(bytes[4], 3, "format version 3");
    let payload_nonce: [u8; 24] = bytes[5..29].try_into().unwrap();
    assert_eq!(bytes[29], 0b11, "password + recovery slots present");
    let generation = &bytes[30..46];
    let password_slot = frozen_slot(bytes, 46);
    let recovery_slot = frozen_slot(bytes, password_slot.4);
    let header_end = recovery_slot.4;
    let header_prefix = &bytes[..header_end];
    let header_hash: [u8; 32] = bytes[header_end..header_end + 32].try_into().unwrap();
    let header_mac: [u8; 32] = bytes[header_end + 32..header_end + 64].try_into().unwrap();
    let ciphertext = &bytes[header_end + 64..];
    assert!(ciphertext.len() > 16, "ciphertext carries a Poly1305 tag");
    assert_eq!(
        aethervault::crypto::header_hash(header_prefix),
        header_hash,
        "unkeyed header hash over every header byte before it"
    );

    let mk = frozen_unwrap(password, &password_slot, b"aethervault-slot-password-v2");
    let mk_recovery = frozen_unwrap(
        recovery_key,
        &recovery_slot,
        b"aethervault-slot-recovery-v2",
    );
    assert_eq!(mk.expose(), mk_recovery.expose(), "both slots wrap one MK");

    let mut mac_input = header_prefix.to_vec();
    mac_input.extend_from_slice(&header_hash);
    assert!(
        aethervault::crypto::header_mac_verify(mk.expose(), &mac_input, &header_mac),
        "header MAC over prefix || header hash"
    );

    let mut aad = b"aethervault-payload-v3".to_vec();
    aad.extend_from_slice(generation);
    let plain = aethervault::crypto::decrypt(mk.expose(), &payload_nonce, ciphertext, &aad)
        .expect("1.1.0 payload decrypt");
    let wrapped: serde_json::Value = serde_json::from_slice(&plain).expect("payload JSON");
    assert_eq!(wrapped["canary"], "aethervault-canary-v2");
    wrapped["payload"].clone()
}

#[test]
fn vault_and_backup_written_now_parse_under_frozen_1_1_0_expectations() {
    let dir = std::env::temp_dir().join(format!("av2-compat-write-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let svc = Service::new(dir.join("vault.dat"));

    // Write the 1.1.0 fixture payload through the current model,
    // so model serialisation is part of what is frozen-checked.
    let expected: serde_json::Value = serde_json::from_str(&read("payload.json")).unwrap();
    let payload = VaultPayload::from_json(&expected).to_json();
    assert_eq!(payload, expected);
    let recovery_key = svc.create(WRITE_MASTER, &payload).expect("create");
    svc.save(&payload).expect("save");
    let backup_doc = svc.export_backup(WRITE_BACKUP).expect("export backup");
    svc.lock();

    // --- Vault envelope, parsed by offsets as 1.1.0 parses it. ---
    let bytes = std::fs::read(dir.join("vault.dat")).unwrap();
    assert_eq!(
        frozen_parse_vault(&bytes, WRITE_MASTER, &recovery_key),
        expected,
        "payload is the 1.1.0 shape"
    );

    // --- Backup document, shape-checked as 1.1.0 checks it. ---
    let doc: serde_json::Value = serde_json::from_str(&backup_doc).expect("backup JSON");
    let mut keys: Vec<&str> = doc
        .as_object()
        .expect("backup is an object")
        .keys()
        .map(String::as_str)
        .collect();
    keys.sort_unstable();
    assert_eq!(
        keys,
        [
            "app",
            "ciphertext",
            "exportedAt",
            "format",
            "iv",
            "kdf",
            "salt"
        ],
        "backup document keys are exactly the 1.1.0 set"
    );
    assert_eq!(doc["app"], "AetherVault");
    assert_eq!(doc["format"], "aev-backup-v2");
    let exported_at = doc["exportedAt"].as_str().expect("exportedAt string");
    assert_eq!(exported_at.len(), 20, "ISO-8601 UTC: {exported_at}");
    assert!(exported_at.ends_with('Z'));
    let mut kdf_keys: Vec<&str> = doc["kdf"]
        .as_object()
        .expect("kdf object")
        .keys()
        .map(String::as_str)
        .collect();
    kdf_keys.sort_unstable();
    assert_eq!(kdf_keys, ["mKib", "p", "t"]);
    let params = frozen_kdf_params(
        doc["kdf"]["mKib"].as_u64().expect("mKib") as u32,
        doc["kdf"]["t"].as_u64().expect("t") as u32,
        doc["kdf"]["p"].as_u64().expect("p") as u32,
    );

    use base64::{engine::general_purpose::STANDARD, Engine};
    let salt = STANDARD.decode(doc["salt"].as_str().unwrap()).unwrap();
    let iv = STANDARD.decode(doc["iv"].as_str().unwrap()).unwrap();
    let ct = STANDARD
        .decode(doc["ciphertext"].as_str().unwrap())
        .unwrap();
    assert_eq!(salt.len(), 32, "backup salt is 32 bytes");
    assert_eq!(iv.len(), 24, "backup iv is the 24-byte nonce");
    let salt_arr: [u8; 32] = salt.clone().try_into().unwrap();
    let iv_arr: [u8; 24] = iv.try_into().unwrap();
    let kek = aethervault::crypto::derive_kek(WRITE_BACKUP, &salt_arr, &params)
        .expect("1.1.0 backup derive");
    let mut aad = b"aethervault-export-v2".to_vec();
    aad.extend_from_slice(&salt);
    let plain =
        aethervault::crypto::decrypt(&kek, &iv_arr, &ct, &aad).expect("1.1.0 backup decrypt");
    let mut restored: serde_json::Value = serde_json::from_slice(&plain).expect("backup payload");
    // The one deliberate addition since 1.1.0: an authenticated
    // copy of `exportedAt` inside the payload, so an edited
    // outer date is refused on import. It must match the outer
    // date exactly; 1.1.0 itself carries it as an unknown
    // top-level key (the payload `rest` rule), so a backup
    // written now still opens there.
    let inner = restored
        .as_object_mut()
        .expect("backup payload object")
        .remove("aevBackupExportedAt")
        .expect("authenticated exportedAt copy");
    assert_eq!(inner, exported_at, "inner exportedAt matches the outer");
    assert_eq!(restored, expected, "backup payload is the 1.1.0 shape");

    let _ = std::fs::remove_dir_all(dir);
}

#[test]
fn vault_after_password_change_and_recovery_rotation_parses_under_frozen_1_1_0_expectations() {
    let dir = std::env::temp_dir().join(format!("av2-compat-rotate-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let svc = Service::new(dir.join("vault.dat"));

    let expected: serde_json::Value = serde_json::from_str(&read("payload.json")).unwrap();
    let payload = VaultPayload::from_json(&expected).to_json();
    let old_recovery_key = svc.create(WRITE_MASTER, &payload).expect("create");
    svc.change_password(WRITE_MASTER, WRITE_MASTER_NEW)
        .expect("change password");
    let new_recovery_key = svc.regenerate_recovery_key().expect("rotate recovery key");
    svc.lock();

    // The re-wrapped envelope still parses under the frozen
    // 1.1.0 expectations, with the new credentials in both slots
    // and the payload untouched.
    let bytes = std::fs::read(dir.join("vault.dat")).unwrap();
    assert_eq!(
        frozen_parse_vault(&bytes, WRITE_MASTER_NEW, &new_recovery_key),
        expected,
        "payload is the 1.1.0 shape after change + rotate"
    );

    // The old credentials no longer open it; the new password does.
    assert!(svc.unlock_password(WRITE_MASTER).is_err());
    assert!(svc.unlock_recovery(&old_recovery_key).is_err());
    assert!(svc.unlock_password(WRITE_MASTER_NEW).is_ok());
    svc.lock();
    assert!(svc.unlock_recovery(&new_recovery_key).is_ok());
    let _ = std::fs::remove_dir_all(dir);
}
