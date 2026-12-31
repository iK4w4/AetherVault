//! Vault envelope, persistence, session, and key slots.
//!
//! On-disk envelope (`vault.dat`, in the data folder — beside
//! the executable for a portable copy).
//! Current format is version 3; version 2 files (written by
//! 1.0.13 and earlier) still parse and are migrated to v3 at the
//! first successful unlock.
//!
//! Version 3 layout:
//!
//! ```text
//! offset  size  field
//! 0       4     magic "AVLT"
//! 4       1     format version (= 3)
//! 5       24    payload nonce (XChaCha20-Poly1305, fresh per write)
//! 29      1     slot flags: bit0 = password slot present (always),
//!               bit1 = recovery slot present
//! 30      16    generation id (random, rotated on every payload
//!               write; bound into the payload AAD so header and
//!               payload from different writes cannot be mixed)
//! 46      ..    per slot: KDF id (1 = Argon2id) | m u32 LE |
//!               t u32 LE | p u32 LE | salt 32 | wrap nonce 24 |
//!               wrapped master key 48 — parameters are STORED
//!               per slot and bounds-checked before deriving
//! ..      32    header hash (unkeyed SHA-256 of every header byte
//!               before it — damage is reported before the KDF
//!               runs and never feeds the unlock throttle)
//! ..      32    header MAC (HMAC-SHA-256, key = HKDF-SHA-256 of
//!               the MK — verified after a slot unwraps, before
//!               the payload decrypts)
//! ..      ..    ciphertext || Poly1305 tag (JSON payload, key = MK,
//!               AAD = "aethervault-payload-v3" || generation id)
//! ```
//!
//! Version 2 layout (frozen): magic | version 2 | payload nonce
//! 24 | flags | per slot (salt 32 | wrap nonce 24 | wrapped 48,
//! KDF parameters = `KdfParams::LEGACY`) | ciphertext with AAD
//! "aethervault-payload-v2".
//!
//! Design notes:
//!
//! * The payload is the interface's `VaultPayload` JSON, treated as
//!   an opaque value — the entry schema has card/identity fields,
//!   `trashedAt`, `customFields`, …. Before encryption the payload
//!   is wrapped as
//!   `{"canary": "aethervault-canary-v2", "payload": <payload JSON>}`.
//! * The unlock throttle is persisted (`vault.throttle.json`
//!   sidecar — see `throttle.rs`), not in-memory only.
//! * Master-password floor: at least 8 characters and not in
//!   the embedded common-password list (see
//!   `validate_master_password`). Strength judgment beyond
//!   that is the interface zxcvbn gate's alone, so the meter
//!   and the gate can never contradict each other.
//! * The session caches the last plaintext payload JSON
//!   (`last_payload`, a `Zeroizing<String>`) so `export_backup`
//!   can encrypt it without the interface re-supplying it, plus
//!   the same payload parsed (`parsed_payload`). On lock the
//!   session is dropped: the master key and `last_payload`
//!   zeroize, and every string inside `parsed_payload` is
//!   overwritten before it is freed (see `Session`'s `Drop`), and
//!   the engine's transient full-payload values are wiped where
//!   they are made. Copies the UI holds while unlocked are not
//!   covered by that wipe.
//!
//! Writes are atomic: serialize → encrypt → write a per-target
//! temp in the same directory → flush + fsync → rename over
//! `vault.dat`. A crash leaves either the old or the new vault,
//! never a torn one (on Windows the rename itself is not forced
//! to disk — see `atomic_write`). Every ordinary save first
//! rotates the current vault into `vault.dat.bak` (one
//! generation back); credential changes and unlock-time
//! strengthening instead sync `.bak` to the new envelope, so a
//! rotated-out or weak slot never survives there. A corrupt
//! primary unlock falls back to the backup.

pub mod backup;
pub mod bwimport;
pub mod clipboard;
pub mod generator;
pub mod throttle;
pub mod totp;

use std::path::{Path, PathBuf};

use serde_json::Value;
use zeroize::{Zeroize, Zeroizing};

use crate::crypto::{self, KdfParams, MasterKey, KEY_LEN, NONCE_LEN, SALT_LEN, WRAPPED_KEY_LEN};
use crate::errors::{io_at, Result, VaultError};

pub use throttle::ThrottleStore;

pub const MAGIC: &[u8; 4] = b"AVLT";
/// The frozen pre-revamp format: still parsed, migrated on unlock.
pub const FORMAT_VERSION: u8 = 2;
/// The current format, written by every save.
pub const FORMAT_VERSION_V3: u8 = 3;
pub const PAYLOAD_AAD: &[u8] = b"aethervault-payload-v2";
pub const PAYLOAD_AAD_V3: &[u8] = b"aethervault-payload-v3";
/// Length of the v3 generation id.
pub const GENERATION_LEN: usize = 16;
pub const SLOT_PASSWORD_AAD: &[u8] = b"aethervault-slot-password-v2";
pub const SLOT_RECOVERY_AAD: &[u8] = b"aethervault-slot-recovery-v2";
/// Canary inside the encrypted payload: a second line of defence
/// that detects a payload decrypted under the wrong key even if the
/// format ever changes.
pub const CANARY: &str = "aethervault-canary-v2";

pub fn now_unix() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

/// The initial payload `create_vault` writes. The interface
/// immediately overwrites it with its own payload via
/// `save_vault` after onboarding.
pub fn default_payload() -> Value {
    serde_json::json!({
        "entries": [],
        "settings": {
            "theme": "light",
            "palette": "violet",
            "zoom": 1,
            "autoLockMinutes": 5,
            "clipboardClearSeconds": 20
        }
    })
}

/// Master-password floor: at least 8 characters, not only
/// whitespace, and not in the embedded common-password list.
/// That is ALL the backend judges. Strength judgment lives in ONE place — the
/// interface's zxcvbn gate, the same evaluation the strength
/// meter shows — after the revamp's first build shipped a
/// contradiction: the meter (zxcvbn) called a password
/// "Excellent" while this backend's separate Shannon estimate
/// rejected it as "too weak". Two judges always drift; the
/// floor here is set so it can never overrule a zxcvbn pass:
/// zxcvbn scores every common-list password 0, and the
/// interface requires a score of at least 2.
pub fn validate_master_password(pw: &str) -> Result<()> {
    // Judge the form that will actually be derived from
    // (NFKC): eight fullwidth characters are eight characters,
    // and a breached password typed fullwidth is still breached.
    let normalized = crypto::normalize_credential(pw);
    let pw: &str = &normalized;
    if pw.chars().count() < 8 {
        return Err(VaultError::Validation(
            "Master password must be at least 8 characters.".into(),
        ));
    }
    // All-whitespace is almost always an accident (pasted
    // spaces, a stuck spacebar), not a password: zxcvbn scores
    // it 0 and the UI gate would block it, but this backend is
    // the last line — and the backup export has no zxcvbn gate
    // at all — so refuse it here rather than letting eight
    // spaces protect a vault. The same goes for invisible
    // paste marks (zero-width space, BOM, …): none of them is
    // whitespace, so `trim` misses them and eight of them
    // cleared the floor while showing the user nothing they
    // could retype. A password with real content plus
    // surrounding spaces still passes; only a password with
    // nothing in it is rejected.
    if crate::logic::validate::has_no_visible_characters(pw) {
        return Err(VaultError::Validation(
            "Password can't be only spaces or invisible characters — type a password with letters or numbers.".into(),
        ));
    }
    // Argon2id does not save a password that is in every
    // wordlist: reject breached passwords outright.
    let eval = crate::crypto::evaluate_strength(pw);
    if eval.breached {
        return Err(VaultError::Validation(
            "That password is in a list of commonly breached passwords — pick a different one."
                .into(),
        ));
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// Key slots
// ---------------------------------------------------------------------------

#[derive(Clone)]
pub struct KeySlot {
    pub salt: [u8; SALT_LEN],
    pub wrap_nonce: [u8; NONCE_LEN],
    pub wrapped: [u8; WRAPPED_KEY_LEN],
    /// Argon2id parameters this slot's KEK was derived with.
    /// Stored in the v3 header; v2 slots read as `LEGACY`.
    pub params: KdfParams,
}

impl std::fmt::Debug for KeySlot {
    /// Manual Debug: the derived impl would print the salt and
    /// the wrapped master key bytes — wrapped key material must
    /// never reach a log line through a stray `{:?}`.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("KeySlot")
            .field("salt", &"[redacted]")
            .field("wrap_nonce", &"[redacted]")
            .field("wrapped", &"[redacted]")
            .field("params", &self.params)
            .finish()
    }
}

impl Drop for KeySlot {
    fn drop(&mut self) {
        // Wrapped key material is overwritten, not just freed —
        // including when a slot is replaced on password change or
        // recovery rotation.
        self.salt.zeroize();
        self.wrap_nonce.zeroize();
        self.wrapped.zeroize();
    }
}

impl KeySlot {
    /// Build a slot from a plaintext secret: fresh salt → Argon2id
    /// KEK → wrap the master key. Uses the current default KDF
    /// parameters.
    fn create(secret: &str, mk: &[u8; KEY_LEN], aad: &[u8]) -> Result<KeySlot> {
        Self::create_with_params(secret, mk, aad, KdfParams::DEFAULT)
    }

    fn create_with_params(
        secret: &str,
        mk: &[u8; KEY_LEN],
        aad: &[u8],
        params: KdfParams,
    ) -> Result<KeySlot> {
        let salt = crypto::random_bytes::<SALT_LEN>();
        // New slots always derive from the NFKC form, so the
        // same password typed in an equivalent form opens them.
        let normalized = crypto::normalize_credential(secret);
        let kek = crypto::derive_kek(&normalized, &salt, &params)?;
        let (wrap_nonce, wrapped) = crypto::wrap_master_key(&kek, mk, aad)?;
        Ok(KeySlot {
            salt,
            wrap_nonce,
            wrapped,
            params,
        })
    }

    fn unlock_form(&self, secret: &str, aad: &[u8]) -> Result<MasterKey> {
        let kek = crypto::derive_kek(secret, &self.salt, &self.params)?;
        crypto::unwrap_master_key(&kek, &self.wrap_nonce, &self.wrapped, aad)
            .map_err(|_| VaultError::InvalidCredentials)
    }

    /// Unlock, reporting whether only the RAW (pre-normalization)
    /// form matched. A slot written before NFKC derivation holds
    /// the raw form of a non-NFKC password: it must still open
    /// with that exact password, and the caller then re-wraps it
    /// to the normalized form. Trying normalized first means a
    /// current slot costs one derivation; the raw retry runs
    /// only when the typed form differs from its NFKC form, so
    /// ordinary wrong passwords never pay double.
    fn unlock_with_form(&self, secret: &str, aad: &[u8]) -> Result<(MasterKey, bool)> {
        let normalized = crypto::normalize_credential(secret);
        match self.unlock_form(&normalized, aad) {
            Ok(mk) => Ok((mk, false)),
            Err(e) => {
                if normalized.as_str() == secret {
                    Err(e)
                } else {
                    self.unlock_form(secret, aad).map(|mk| (mk, true))
                }
            }
        }
    }

    fn unlock(&self, secret: &str, aad: &[u8]) -> Result<MasterKey> {
        self.unlock_with_form(secret, aad).map(|(mk, _)| mk)
    }

    /// Pure probe: does this secret unwrap the slot? No session
    /// change, no throttle recording — for `verify_*` commands.
    fn probes(&self, secret: &str, aad: &[u8]) -> bool {
        self.unlock(secret, aad).is_ok()
    }

    fn same_slot(&self, other: &KeySlot) -> bool {
        self.salt == other.salt
            && self.wrap_nonce == other.wrap_nonce
            && self.wrapped == other.wrapped
            && self.params == other.params
    }
}

// ---------------------------------------------------------------------------
// Envelope read/write
// ---------------------------------------------------------------------------

struct Envelope {
    version: u8,
    /// v3 generation id; all-zero for v2 envelopes.
    generation: [u8; GENERATION_LEN],
    payload_nonce: [u8; NONCE_LEN],
    password_slot: KeySlot,
    recovery_slot: Option<KeySlot>,
    ciphertext: Vec<u8>,
    /// v3 only: every header byte before the header-hash field,
    /// kept so the header MAC can be verified after a slot
    /// unwraps (the MAC input is prefix || header_hash).
    header_prefix: Vec<u8>,
    header_hash: Option<[u8; 32]>,
    header_mac: Option<[u8; 32]>,
}

/// The payload AAD for an envelope: v2 used a bare constant;
/// v3 binds the generation id so a payload from another write
/// of the same vault cannot be spliced under this header.
fn payload_aad(env: &Envelope) -> Vec<u8> {
    if env.version >= FORMAT_VERSION_V3 {
        let mut aad = PAYLOAD_AAD_V3.to_vec();
        aad.extend_from_slice(&env.generation);
        aad
    } else {
        PAYLOAD_AAD.to_vec()
    }
}

/// Verify the v3 header MAC. Runs after a slot has unwrapped
/// (the MAC key derives from the MK) and before the payload
/// decrypts: a mismatch means the credential was RIGHT and the
/// header was modified — corruption, never a wrong password.
fn verify_header_mac(env: &Envelope, mk: &MasterKey) -> Result<()> {
    if env.version < FORMAT_VERSION_V3 {
        return Ok(());
    }
    let (Some(hash), Some(mac)) = (env.header_hash, env.header_mac) else {
        return Err(VaultError::CorruptVault(
            "missing header authentication — the vault file may be corrupt or tampered; restore from backup".into(),
        ));
    };
    let mut mac_input = env.header_prefix.clone();
    mac_input.extend_from_slice(&hash);
    if crypto::header_mac_verify(mk.expose(), &mac_input, &mac) {
        Ok(())
    } else {
        Err(VaultError::CorruptVault(
            "header authentication failed — the vault file was modified after it was written; restore from backup".into(),
        ))
    }
}

/// Prove an on-disk envelope belongs to THIS session's master
/// key before a rewrap reuses its payload ciphertext. Without
/// the tie-in, a vault file swapped mid-session (another
/// vault's file copied over ours, a sync tool restoring a
/// foreign copy) would pair a slot wrapping our MK with a
/// payload encrypted under a different MK — a well-formed
/// file that can never decrypt, written silently. v3 proves
/// it with the header MAC; v2 has no MAC, so the payload
/// itself must decrypt under the session key.
const MAX_VAULT_BYTES: u64 = 64 * 1024 * 1024;

/// Read at most `max + 1` bytes, so a file that grows (or a
/// device whose metadata lies) cannot hang or OOM the process.
/// Callers treat an over-cap result as corrupt.
fn read_capped(path: &Path, max: u64) -> std::io::Result<Vec<u8>> {
    use std::io::Read;
    let file = std::fs::File::open(path)?;
    let mut bytes = Vec::new();
    file.take(max + 1).read_to_end(&mut bytes)?;
    Ok(bytes)
}

fn slot_same(a: &KeySlot, b: &KeySlot) -> bool {
    a.salt == b.salt
        && a.wrap_nonce == b.wrap_nonce
        && a.wrapped == b.wrapped
        && a.params.m_kib == b.params.m_kib
        && a.params.t == b.params.t
        && a.params.p == b.params.p
}

/// A damaged envelope that still provably belongs to this
/// session: its payload decrypts under the session key despite
/// a failed header MAC, or one of its slots is byte-identical
/// to a session slot. A foreign vault satisfies neither. Such
/// a primary is repaired by the next write instead of
/// dead-ending every save after a backup-fallback unlock.
fn envelope_belongs_but_damaged(
    env: &Envelope,
    mk: &MasterKey,
    password_slot: &KeySlot,
    recovery_slot: Option<&KeySlot>,
) -> bool {
    if verify_header_mac(env, mk).is_ok() && decrypt_payload_verify(env, mk).is_ok() {
        return false;
    }
    decrypt_payload_verify(env, mk).is_ok()
        || slot_same(&env.password_slot, password_slot)
        || match (&env.recovery_slot, recovery_slot) {
            (Some(a), Some(b)) => slot_same(a, b),
            _ => false,
        }
}

fn assert_envelope_belongs_to(env: &Envelope, mk: &MasterKey) -> Result<()> {
    if env.version >= FORMAT_VERSION_V3 {
        return match verify_header_mac(env, mk) {
            Ok(()) => Ok(()),
            // MAC-damaged but payload-proven: belongs to this
            // key, and the next write repairs the header.
            Err(e) if decrypt_payload_verify(env, mk).is_ok() => {
                let _ = e;
                Ok(())
            }
            Err(e) => Err(e),
        };
    }
    decrypt_payload_verify(env, mk)
}

fn serialize_envelope(env: &Envelope, mk: &MasterKey) -> Result<Vec<u8>> {
    if env.version >= FORMAT_VERSION_V3 {
        return Ok(serialize_envelope_v3(env, mk));
    }
    // The v2 layout has nowhere to store KDF parameters: its
    // reader always derives with LEGACY. Writing a slot wrapped
    // under any other parameters as v2 would silently produce
    // a vault that credential can never open again (the
    // password-change-on-a-v2-session shape once DEFAULT rises
    // above LEGACY). Refuse instead of bricking the slot.
    let non_legacy = env.password_slot.params != KdfParams::LEGACY
        || env
            .recovery_slot
            .as_ref()
            .is_some_and(|slot| slot.params != KdfParams::LEGACY);
    if non_legacy {
        return Err(VaultError::Validation(
            "This vault file is in the old format and cannot store the new unlock settings, so nothing was saved. Lock AetherVault and unlock it again to upgrade the file, then try again."
                .into(),
        ));
    }
    // Frozen v2 writer: only used by sessions that unlocked a
    // v2 file whose migration write has not landed yet.
    let mut out = Vec::with_capacity(256 + env.ciphertext.len());
    out.extend_from_slice(MAGIC);
    out.push(FORMAT_VERSION);
    out.extend_from_slice(&env.payload_nonce);
    let mut flags = 0b0000_0001u8;
    if env.recovery_slot.is_some() {
        flags |= 0b0000_0010;
    }
    out.push(flags);
    let write_slot = |out: &mut Vec<u8>, s: &KeySlot| {
        out.extend_from_slice(&s.salt);
        out.extend_from_slice(&s.wrap_nonce);
        out.extend_from_slice(&s.wrapped);
    };
    write_slot(&mut out, &env.password_slot);
    if let Some(r) = &env.recovery_slot {
        write_slot(&mut out, r);
    }
    out.extend_from_slice(&env.ciphertext);
    Ok(out)
}

fn serialize_envelope_v3(env: &Envelope, mk: &MasterKey) -> Vec<u8> {
    let mut prefix = Vec::with_capacity(384);
    prefix.extend_from_slice(MAGIC);
    prefix.push(FORMAT_VERSION_V3);
    prefix.extend_from_slice(&env.payload_nonce);
    let mut flags = 0b0000_0001u8;
    if env.recovery_slot.is_some() {
        flags |= 0b0000_0010;
    }
    prefix.push(flags);
    prefix.extend_from_slice(&env.generation);
    let write_slot = |out: &mut Vec<u8>, s: &KeySlot| {
        out.push(1u8); // KDF id 1 = Argon2id (version 0x13)
        out.extend_from_slice(&s.params.m_kib.to_le_bytes());
        out.extend_from_slice(&s.params.t.to_le_bytes());
        out.extend_from_slice(&s.params.p.to_le_bytes());
        out.extend_from_slice(&s.salt);
        out.extend_from_slice(&s.wrap_nonce);
        out.extend_from_slice(&s.wrapped);
    };
    write_slot(&mut prefix, &env.password_slot);
    if let Some(r) = &env.recovery_slot {
        write_slot(&mut prefix, r);
    }
    let hash = crypto::header_hash(&prefix);
    let mut mac_input = prefix.clone();
    mac_input.extend_from_slice(&hash);
    let mac = crypto::header_mac(mk.expose(), &mac_input);
    let mut out = prefix;
    out.extend_from_slice(&hash);
    out.extend_from_slice(&mac);
    out.extend_from_slice(&env.ciphertext);
    out
}

fn parse_envelope(bytes: &[u8]) -> Result<Envelope> {
    parse_envelope_inner(bytes, true)
}

/// Salvage parse for credential probes against a damaged file
/// (erase of a corrupt vault): identical bounds checks, but
/// the unkeyed header hash is not verified — a flipped header
/// byte must not make a provable credential unprovable. The
/// slot unwrap itself (AEAD tag) is the proof; nothing from a
/// lenient parse is ever used to unlock or write.
fn parse_envelope_lenient(bytes: &[u8]) -> Result<Envelope> {
    parse_envelope_inner(bytes, false)
}

fn parse_envelope_inner(bytes: &[u8], verify_header_hash: bool) -> Result<Envelope> {
    let corrupt = |why: &str| VaultError::CorruptVault(why.to_string());
    if bytes.len() < 5 {
        return Err(corrupt("file too short"));
    }
    if &bytes[0..4] != MAGIC {
        return Err(corrupt("bad magic — not an AetherVault file"));
    }
    match bytes[4] {
        FORMAT_VERSION => parse_envelope_v2(bytes),
        FORMAT_VERSION_V3 => parse_envelope_v3(bytes, verify_header_hash),
        _ => Err(corrupt("unsupported format version")),
    }
}

struct Cursor<'a> {
    bytes: &'a [u8],
    cur: usize,
}

impl<'a> Cursor<'a> {
    fn new(bytes: &'a [u8], start: usize) -> Self {
        Self { bytes, cur: start }
    }
    fn take(&mut self, n: usize) -> Result<&'a [u8]> {
        if self.bytes.len() < self.cur + n {
            return Err(VaultError::CorruptVault("truncated header".into()));
        }
        let v = &self.bytes[self.cur..self.cur + n];
        self.cur += n;
        Ok(v)
    }
    fn take_u32(&mut self) -> Result<u32> {
        let b = self.take(4)?;
        Ok(u32::from_le_bytes([b[0], b[1], b[2], b[3]]))
    }
    fn take_arr<const N: usize>(&mut self) -> Result<[u8; N]> {
        let v = self.take(N)?;
        let mut a = [0u8; N];
        a.copy_from_slice(v);
        Ok(a)
    }
}

fn check_flags(flags: u8) -> Result<()> {
    if flags & !0b11 != 0 {
        return Err(VaultError::CorruptVault(
            "unknown envelope flags — file may be from a newer version".into(),
        ));
    }
    // Bit 0 (password slot present) is documented as ALWAYS
    // set — the parser unconditionally reads a password slot
    // next, so a clear bit0 makes the rest of the header mean
    // something other than what the parser will read. Reject
    // instead of silently misparsing.
    if flags & 0b01 == 0 {
        return Err(VaultError::CorruptVault(
            "envelope flags say no password slot — the vault file is damaged".into(),
        ));
    }
    Ok(())
}

fn parse_envelope_v2(bytes: &[u8]) -> Result<Envelope> {
    let mut cur = Cursor::new(bytes, 5);
    let payload_nonce = cur.take_arr::<NONCE_LEN>()?;
    let flags = cur.take(1)?[0];
    check_flags(flags)?;
    let read_slot = |cur: &mut Cursor| -> Result<KeySlot> {
        Ok(KeySlot {
            salt: cur.take_arr::<SALT_LEN>()?,
            wrap_nonce: cur.take_arr::<NONCE_LEN>()?,
            wrapped: cur.take_arr::<WRAPPED_KEY_LEN>()?,
            params: KdfParams::LEGACY,
        })
    };
    let password_slot = read_slot(&mut cur)?;
    let recovery_slot = if flags & 0b10 != 0 {
        Some(read_slot(&mut cur)?)
    } else {
        None
    };
    if bytes.len() <= cur.cur {
        return Err(VaultError::CorruptVault("missing payload".into()));
    }
    Ok(Envelope {
        version: FORMAT_VERSION,
        generation: [0u8; GENERATION_LEN],
        payload_nonce,
        password_slot,
        recovery_slot,
        ciphertext: bytes[cur.cur..].to_vec(),
        header_prefix: Vec::new(),
        header_hash: None,
        header_mac: None,
    })
}

fn parse_envelope_v3(bytes: &[u8], verify_header_hash: bool) -> Result<Envelope> {
    let mut cur = Cursor::new(bytes, 5);
    let payload_nonce = cur.take_arr::<NONCE_LEN>()?;
    let flags = cur.take(1)?[0];
    check_flags(flags)?;
    let generation = cur.take_arr::<GENERATION_LEN>()?;
    let read_slot = |cur: &mut Cursor| -> Result<KeySlot> {
        let kdf_id = cur.take(1)?[0];
        if kdf_id != 1 {
            return Err(VaultError::CorruptVault(
                "unknown key-derivation id — file may be from a newer version".into(),
            ));
        }
        let params = KdfParams {
            m_kib: cur.take_u32()?,
            t: cur.take_u32()?,
            p: cur.take_u32()?,
        };
        // Bounds BEFORE any derivation runs: a hostile header
        // must not force a huge allocation pre-authentication.
        params.check_bounds()?;
        Ok(KeySlot {
            params,
            salt: cur.take_arr::<SALT_LEN>()?,
            wrap_nonce: cur.take_arr::<NONCE_LEN>()?,
            wrapped: cur.take_arr::<WRAPPED_KEY_LEN>()?,
        })
    };
    let password_slot = read_slot(&mut cur)?;
    let recovery_slot = if flags & 0b10 != 0 {
        Some(read_slot(&mut cur)?)
    } else {
        None
    };
    // Unkeyed header hash: damage anywhere in the header is
    // reported HERE — before the ~0.5 s KDF and before the
    // unlock throttle can record a "failure" the user never made.
    let hash_offset = cur.cur;
    let stored_hash = cur.take_arr::<32>()?;
    if verify_header_hash && crypto::header_hash(&bytes[..hash_offset]) != stored_hash {
        return Err(VaultError::CorruptVault(
            "the vault file is damaged — its header check failed; restore from backup".into(),
        ));
    }
    let header_mac = cur.take_arr::<32>()?;
    if bytes.len() <= cur.cur {
        return Err(VaultError::CorruptVault("missing payload".into()));
    }
    Ok(Envelope {
        version: FORMAT_VERSION_V3,
        generation,
        payload_nonce,
        password_slot,
        recovery_slot,
        ciphertext: bytes[cur.cur..].to_vec(),
        header_prefix: bytes[..hash_offset].to_vec(),
        header_hash: Some(stored_hash),
        header_mac: Some(header_mac),
    })
}

/// Wrap the opaque interface payload as
/// `{"canary": ..., "payload": ...}` and serialize to bytes.
/// Serialized by hand around the payload instead of cloning it
/// into a wrapper `Value`: the clone was a second full plaintext
/// payload dropped un-wiped on every save. The bytes are
/// identical to the old `json!` form (keys in canary/payload
/// order, no spaces), so the on-disk format is unchanged. The
/// returned buffer is `Zeroizing` — it is the full plaintext.
fn wrap_payload(payload: &Value) -> Result<Zeroizing<Vec<u8>>> {
    // Measure first, allocate once: growing from 64 bytes
    // reallocates, and freed earlier allocations held
    // plaintext Zeroizing cannot wipe.
    struct SizeWriter(usize);
    impl std::io::Write for SizeWriter {
        fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
            self.0 += buf.len();
            Ok(buf.len())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }
    let mut size = SizeWriter(0);
    serde_json::to_writer(&mut size, payload)
        .map_err(|e| VaultError::Serialization(e.to_string()))?;
    let mut out = Zeroizing::new(Vec::with_capacity(size.0 + 64));
    out.extend_from_slice(b"{\"canary\":\"");
    out.extend_from_slice(CANARY.as_bytes());
    out.extend_from_slice(b"\",\"payload\":");
    serde_json::to_writer(&mut *out, payload)
        .map_err(|e| VaultError::Serialization(e.to_string()))?;
    out.push(b'}');
    Ok(out)
}

/// `wrap_payload` for a payload the caller already serialized
/// (the save path serializes once for its size gate and the
/// session cache): byte-identical output, no second
/// serialization pass over the whole payload.
fn wrap_payload_serialized(payload_str: &str) -> Zeroizing<Vec<u8>> {
    let mut out = Zeroizing::new(Vec::with_capacity(payload_str.len() + 64));
    out.extend_from_slice(b"{\"canary\":\"");
    out.extend_from_slice(CANARY.as_bytes());
    out.extend_from_slice(b"\",\"payload\":");
    out.extend_from_slice(payload_str.as_bytes());
    out.push(b'}');
    out
}

/// Decrypt + unwrap a payload. Returns the payload JSON and its
/// canonical re-serialized string (cached in the session for
/// `export_backup`). Payload failures after a proven credential are
/// CORRUPTION, never wrong credentials.
///
/// the payload is MOVED out of the wrapper value (never
/// cloned) and the wrapper — canary and keys — is wiped before
/// it drops, on success and on every error path. Callers that
/// only verify must use `decrypt_payload_verify`, which also
/// wipes the payload itself instead of dropping it un-wiped.
fn decrypt_payload(env: &Envelope, mk: &MasterKey) -> Result<(Value, Zeroizing<String>)> {
    let (payload, payload_str) = decrypt_payload_inner(env, mk, true)?;
    Ok((payload, payload_str.expect("canonical string requested")))
}

/// With `canonical` false the payload is not re-serialized:
/// the verify-only path discarded that string, and building it
/// was a full extra serialization of the plaintext on every
/// landed-write check.
fn decrypt_payload_inner(
    env: &Envelope,
    mk: &MasterKey,
    canonical: bool,
) -> Result<(Value, Option<Zeroizing<String>>)> {
    let aad = payload_aad(env);
    // `crypto::decrypt` already returns a `Zeroizing` buffer —
    // no second wrap needed.
    let pt = crypto::decrypt(mk.expose(), &env.payload_nonce, &env.ciphertext, &aad).map_err(
        |_| {
            VaultError::CorruptVault(
                "payload decryption failed — the vault file may be corrupt or tampered; restore from backup"
                    .into(),
            )
        },
    )?;
    // AEAD-valid plaintext that isn't JSON is corruption by
    // this function's own contract (a proven credential +
    // an unparseable payload), not a serialization bug: the
    // unlock path must treat it as CorruptVault so the .bak
    // fallback and the restore guidance engage.
    let mut wrapped: Value = serde_json::from_slice(&pt).map_err(|e| {
        VaultError::CorruptVault(format!(
            "payload is not valid JSON ({e}) — the vault file may be corrupt; restore from backup"
        ))
    })?;
    // Every exit below wipes `wrapped` first. The payload is
    // taken out of it (leaving Null behind), so the wipe never
    // touches the value being returned.
    let result = (|| -> Result<(Value, Option<Zeroizing<String>>)> {
        if wrapped.get("canary").and_then(|c| c.as_str()) != Some(CANARY) {
            return Err(VaultError::CorruptVault(
                "payload canary mismatch — the vault file may be corrupt or tampered; restore from backup"
                    .into(),
            ));
        }
        let mut payload = wrapped
            .get_mut("payload")
            .map(Value::take)
            .ok_or_else(|| VaultError::CorruptVault("payload wrapper has no payload".into()))?;
        if !canonical {
            return Ok((payload, None));
        }
        match serde_json::to_string(&payload) {
            Ok(payload_str) => Ok((payload, Some(Zeroizing::new(payload_str)))),
            Err(e) => {
                wipe_json_value(&mut payload);
                Err(VaultError::Serialization(e.to_string()))
            }
        }
    })();
    wipe_json_value(&mut wrapped);
    result
}

/// Verify-only payload decrypt (landed-write checks, belongs-to
/// gate): proves the payload decrypts and parses, then wipes
/// the plaintext value and string instead of dropping a full
/// payload copy un-wiped several times per save.
fn decrypt_payload_verify(env: &Envelope, mk: &MasterKey) -> Result<()> {
    let (mut payload, _payload_str) = decrypt_payload_inner(env, mk, false)?;
    wipe_json_value(&mut payload);
    Ok(())
}

// ---------------------------------------------------------------------------
// Session
// ---------------------------------------------------------------------------

/// The live unlocked session. The master key lives in a `SecretBox`
/// (zeroized on drop); `last_payload` is the plaintext payload JSON
/// cached for `export_backup` (a `Zeroizing<String>`), and
/// `parsed_payload`'s strings are overwritten in `Drop`, so
/// locking (which drops the session) wipes both caches. Numbers
/// and booleans are not wiped, and neither are the copies the
/// UI holds while unlocked; the engine's own transient payload
/// values are wiped where they are made (see `decrypt_payload`).
pub struct Session {
    pub master_key: MasterKey,
    pub unlocked_via_recovery: bool,
    pub password_slot: KeySlot,
    pub recovery_slot: Option<KeySlot>,
    pub last_payload: Zeroizing<String>,
    /// The same payload, parsed once. `entry_field` runs per
    /// reveal/copy/TOTP request; re-parsing `last_payload`'s
    /// JSON on every call was wasted work. Kept in step with
    /// `last_payload` at every site that sets it (create,
    /// unlock, save) — those are the only writers.
    pub parsed_payload: Value,
    /// Set when the last `save()` failed to reach disk: the interface
    /// already applied the edit, so `last_payload` is stale and
    /// `export_backup` must refuse until the vault is re-synced.
    pub save_failed: bool,
    /// True when this session was unlocked from `vault.dat.bak`
    /// because the primary was corrupt. The first save of such
    /// a session must NOT rotate the primary into `.bak` —
    /// rotation would copy the corrupt bytes over the only
    /// good copy. Cleared by the first successful save.
    pub from_backup: bool,
    /// Envelope format this session writes (2 until a v2 file's
    /// migration write lands, then 3).
    pub version: u8,
    /// The generation id of the last envelope written (v3).
    pub generation: [u8; GENERATION_LEN],
    /// One-time plain-words note set when an unlock upgraded the
    /// file format or strengthened a weak slot; the unlock
    /// command surfaces it once and clears it.
    pub upgrade_note: Option<String>,
    /// Plain-words warning that `vault.dat.bak` is stale,
    /// missing, or could not be rotated, set by the write that
    /// discovered it. The primary save itself succeeded, so
    /// this cannot ride the save's error return (that would
    /// report a landed save as failed); the service exposes
    /// it for the UI to surface as a toast. Cleared by the
    /// next write that leaves a good backup behind.
    pub backup_warning: Option<String>,
    /// This session opened only via the raw, pre-NFKC form of
    /// the password: the slot on disk still holds that form and
    /// `post_unlock_upgrade` re-wraps it to the normalized form
    /// (deferred while the session came from the backup copy,
    /// like every other unlock upgrade).
    pub credential_legacy_form: bool,
}

/// Field specs the field-access commands accept. Direct
/// string properties of an entry, plus two indexed forms:
/// `custom:<field-id>` (a custom field's value) and
/// `history:<index>` (a password-history entry). Anything else
/// — above all the entry's full JSON — is refused, so a
/// compromised webview cannot use this as a generic payload
/// reader beyond what the detail view already shows.
const ENTRY_FIELD_ALLOWLIST: &[&str] = &[
    "password",
    "username",
    "url",
    "totpSecret",
    "cardholderName",
    "cardNumber",
    "cardExpiry",
    "cardCvv",
    "cardPin",
    "fullName",
    "email",
    "phone",
    "address",
    "idNumber",
    "notes",
];

/// Resolve one field of one entry out of a payload, by id.
/// Returns `None` for an unknown entry, an unknown or
/// disallowed field spec, or a non-string value.
pub fn entry_field_value(
    payload: &Value,
    entry_id: &str,
    field: &str,
) -> Option<Zeroizing<String>> {
    let entry = payload
        .get("entries")?
        .as_array()?
        .iter()
        .find(|e| e.get("id").and_then(Value::as_str) == Some(entry_id))?;
    let value = if let Some(custom_id) = field.strip_prefix("custom:") {
        entry
            .get("customFields")?
            .as_array()?
            .iter()
            .find(|f| f.get("id").and_then(Value::as_str) == Some(custom_id))?
            .get("value")?
    } else if let Some(index) = field.strip_prefix("history:") {
        let index: usize = index.parse().ok()?;
        entry
            .get("passwordHistory")?
            .as_array()?
            .get(index)?
            .get("password")?
    } else {
        if !ENTRY_FIELD_ALLOWLIST.contains(&field) {
            return None;
        }
        entry.get(field)?
    };
    value
        .as_str()
        .filter(|s| !s.is_empty())
        .map(|s| Zeroizing::new(s.to_string()))
}

impl Session {
    /// One field of one entry from the cached payload (see
    /// `entry_field_value`).
    pub fn entry_field(&self, entry_id: &str, field: &str) -> Option<Zeroizing<String>> {
        entry_field_value(&self.parsed_payload, entry_id, field)
    }
}

/// Overwrite every string inside a JSON value — values and object
/// keys — then collapse it to `Null`. A plain `Value` freed
/// without this leaves its strings readable in freed heap until
/// the allocator reuses it. Numbers/booleans carry no secret text
/// and are left as they are.
pub(crate) fn wipe_json_value(v: &mut Value) {
    match v {
        Value::String(s) => s.zeroize(),
        Value::Array(a) => a.iter_mut().for_each(wipe_json_value),
        Value::Object(o) => {
            for (mut key, mut value) in std::mem::take(o) {
                key.zeroize();
                wipe_json_value(&mut value);
            }
        }
        _ => {}
    }
    *v = Value::Null;
}

impl Drop for Session {
    fn drop(&mut self) {
        // Locking drops the session. The master key (SecretBox)
        // and last_payload (Zeroizing) wipe themselves; the
        // parsed cache and the slot material need this walk.
        wipe_json_value(&mut self.parsed_payload);
        for slot in std::iter::once(&mut self.password_slot).chain(self.recovery_slot.iter_mut()) {
            slot.salt.zeroize();
            slot.wrap_nonce.zeroize();
            slot.wrapped.zeroize();
        }
        self.generation.zeroize();
        if let Some(note) = &mut self.upgrade_note {
            note.zeroize();
        }
        if let Some(warning) = &mut self.backup_warning {
            warning.zeroize();
        }
    }
}

impl std::fmt::Debug for Session {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Session")
            .field("master_key", &self.master_key)
            .field("unlocked_via_recovery", &self.unlocked_via_recovery)
            .field("password_slot", &"[present]")
            .field("recovery_slot_present", &self.recovery_slot.is_some())
            .field("last_payload_len", &self.last_payload.len())
            .finish()
    }
}

// ---------------------------------------------------------------------------
// Store
// ---------------------------------------------------------------------------

/// Outcome of a slot probe against the on-disk envelope.
#[derive(Clone, Copy, PartialEq, Eq)]
enum ProbeOutcome {
    /// Secret unwraps the slot AND (v3) the header MAC
    /// verifies under the unwrapped key.
    Verified,
    /// The slot judged the secret and rejected it.
    Rejected,
    /// The secret unwrapped the slot (credential PROVEN) but
    /// the file is damaged past that point — v3 header MAC
    /// failure, or a salvage probe of an unparseable file.
    /// Not "verified" for unlock purposes, but enough to
    /// authorize erasing the damaged vault.
    ProvenButDamaged,
    /// No credential verdict was reached: unreadable file,
    /// missing slot, or damage that prevents even a salvage
    /// probe from judging the secret.
    NoVerdict,
}

/// Internal unlock-attempt failure: whether the credential
/// was already PROVEN before the failure (slot unwrapped,
/// then header MAC / payload failed). The distinction drives
/// the .bak fallback: a proven credential must never be
/// re-reported as "wrong password" because the backup copy
/// rejected it.
enum UnlockAttemptErr {
    Error(VaultError),
    CorruptAfterCredential(VaultError),
}

type AttemptResult = std::result::Result<Session, UnlockAttemptErr>;

impl From<VaultError> for UnlockAttemptErr {
    fn from(e: VaultError) -> Self {
        UnlockAttemptErr::Error(e)
    }
}

/// Outcome of checking a secret for erase authorization.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum EraseCredential {
    /// The secret provably belongs to this vault (possibly a
    /// damaged one — see `ProbeOutcome::ProvenButDamaged`).
    Proven,
    /// Every readable slot judged the secret and rejected it.
    Rejected,
    /// The password path is locked out and the recovery path
    /// did not prove the secret; it may still be the correct
    /// password.
    LockedOut,
    /// The vault is too damaged to judge the secret at all.
    Unprovable,
}

/// Outcome of `VaultStore::erase_everywhere` for the
/// beside-exe copy a managed install migrated from.
#[derive(Clone, PartialEq, Eq, Debug)]
pub enum BesideErase {
    /// No beside copy remains: it was erased with the same
    /// credential, or there never was one.
    Complete,
    /// A beside copy in this folder was kept because the
    /// credential did not prove it; an erase marker stops
    /// migration from restoring it.
    BesideKept(PathBuf),
}

/// What a persist does with `vault.dat.bak`.
#[derive(Clone, Copy, PartialEq, Eq)]
enum BackupMode {
    /// Ordinary save: rotate the current primary into `.bak`
    /// (one generation back) before writing.
    Rotate,
    /// Leave `.bak` exactly as it is (first save after a
    /// backup-fallback unlock: the primary is corrupt and the
    /// backup is the previous good generation).
    Keep,
    /// Credential rewrap: sync `.bak` to the NEW envelope
    /// before the primary moves; refuse the whole change if
    /// the old backup cannot be updated or removed.
    SyncBefore,
    /// Post-unlock upgrade: write the primary, then sync `.bak`
    /// to the new envelope so the weak/old-format envelope does
    /// not survive there; a stale backup is reported to
    /// the caller to warn about.
    SyncAfter,
}

/// What a persist left behind in `vault.dat.bak`. `Removed`
/// and `RotationFailed`/`Stale` must be surfaced to the user:
/// reporting plain success while the only backup copy was
/// deleted (or left a generation behind) is how a later
/// primary failure becomes unrecoverable without warning.
#[derive(Clone, PartialEq, Eq, Debug)]
enum BackupOutcome {
    /// The write landed but re-read verification failed
    /// twice. Wraps the backup outcome so a concurrent
    /// backup problem still warns too. Never an Err: the
    /// rename landed and callers must not diverge.
    Unverified(Box<BackupOutcome>),
    /// `.bak` deliberately untouched (repair save, or no
    /// primary existed to rotate).
    Kept,
    /// Previous primary rotated into `.bak`.
    Rotated,
    /// Rotation failed; `.bak` is older than one generation
    /// back (or absent). The primary write still landed.
    RotationFailed,
    /// `.bak` synced to the new envelope.
    Synced,
    /// `.bak` could not be synced and was removed instead:
    /// no stale backup remains, but there is no backup at all
    /// until the next save rotates one in.
    Removed,
    /// `.bak` could not be synced or removed; the stale copy
    /// is still on disk.
    Stale,
}

pub struct VaultStore {
    pub path: PathBuf,
    throttle: ThrottleStore,
    /// Serializes check → attempt → record for unlock/verify/create
    /// so concurrent guesses can't all pass the throttle check
    /// before any failure is recorded (and two concurrent creates
    /// can't both pass the exists-check).
    attempt_lock: std::sync::Mutex<()>,
}

impl VaultStore {
    pub fn new(path: PathBuf) -> Self {
        Self::with_lockout(path, throttle::DEFAULT_LOCKOUT_SECS)
    }

    /// Test seam: short lockout so tests never sleep 30 s.
    pub fn with_lockout(path: PathBuf, lockout_secs: u64) -> Self {
        let throttle = ThrottleStore::with_lockout(&path, lockout_secs);
        Self {
            path,
            throttle,
            attempt_lock: std::sync::Mutex::new(()),
        }
    }

    pub fn exists(&self) -> bool {
        // The backup counts: with the primary missing but an
        // intact .bak beside it, unlock falls back to the
        // backup — so the app must present the unlock screen,
        // not the create-a-vault screen.
        self.path.exists() || self.backup_path().exists()
    }

    /// `vault.dat.bak` — the previous good vault, one generation back.
    pub fn backup_path(&self) -> PathBuf {
        let mut s = self.path.clone().into_os_string();
        s.push(".bak");
        PathBuf::from(s)
    }

    pub fn throttle_path(&self) -> PathBuf {
        self.throttle.path().to_path_buf()
    }

    /// (failed_attempts, locked_until_unix) — effective values
    /// (expired lockout reads as 0/0). `locked_until_unix` is 0
    /// when not locked out.
    pub fn throttle_status(&self) -> (u32, i64) {
        let state = self.throttle.effective(now_unix());
        if state.is_locked_out(now_unix()) {
            (state.failed_attempts, state.locked_until_unix)
        } else {
            (state.failed_attempts, 0)
        }
    }

    fn read_envelope_from(&self, path: &Path) -> Result<Envelope> {
        if let Some(dir) = path.parent() {
            sweep_stale_temps(dir);
        }
        if !path.exists() {
            return Err(VaultError::VaultNotFound(path.display().to_string()));
        }
        // A bloated vault file must not OOM the process: a real
        // vault is far below this (entries are small JSON). The
        // cap is enforced while reading, not from metadata.
        let bytes = read_capped(path, MAX_VAULT_BYTES).map_err(|e| io_at(path, e))?;
        if bytes.len() as u64 > MAX_VAULT_BYTES {
            return Err(VaultError::CorruptVault(format!(
                "Vault file is over the {} byte limit.",
                MAX_VAULT_BYTES
            )));
        }
        parse_envelope(&bytes)
    }

    /// Same read, but also reports whether the envelope came
    /// from `vault.dat.bak` because the primary failed to parse.
    /// Mutation paths (password / recovery rotation) need this:
    /// building a new envelope on the backup generation is a
    /// legitimate repair, but persisting it must NOT rotate the
    /// corrupt primary over the good `.bak` (that would destroy
    /// the only other copy and silently roll the vault back).
    fn read_envelope_with_backup_flagged(&self) -> Result<(Envelope, bool)> {
        match self.read_envelope_from(&self.path) {
            Ok(env) => Ok((env, false)),
            // A corrupt primary falls back to the backup — and so
            // does a MISSING one: a deleted or AV-quarantined
            // vault.dat with an intact vault.dat.bak beside it
            // holds the same recoverable vault, and reporting
            // "no vault" would push the user toward creating a
            // fresh vault over it.
            // L2: a primary IO error (locked by a scanner,
            // transient media failure) falls back to the
            // backup exactly like corruption does — the backup
            // is the same vault, one generation back.
            Err(
                e @ (VaultError::CorruptVault(_)
                | VaultError::VaultNotFound(_)
                | VaultError::Io { .. }),
            ) => {
                let bak = self.backup_path();
                if !bak.exists() {
                    return Err(e);
                }
                match self.read_envelope_from(&bak) {
                    Ok(env) => Ok((env, true)),
                    Err(_) => Err(e),
                }
            }
            Err(e) => Err(e),
        }
    }

    /// Run `attempt` against the primary vault; on `CorruptVault`
    /// only — whether the envelope fails to parse OR the payload
    /// fails to decrypt — retry once against `vault.dat.bak`. Any
    /// other error, including a wrong password, is returned as-is:
    /// a corrupt primary is never allowed to mask, or be masked
    /// by, a credential failure. If the backup attempt reaches a
    /// credential verdict (`InvalidCredentials`), that verdict is
    /// passed through so the unlock throttle records it; any
    /// other backup failure reports the PRIMARY corruption error
    /// (it is the real problem).
    /// Unlock fallback, which also reports whether the session came
    /// from `vault.dat.bak` — the post-unlock upgrade write must
    /// not rotate a corrupt primary over that good backup.
    fn unlock_with_backup_flagged(
        &self,
        attempt: impl Fn(&Path) -> AttemptResult,
    ) -> Result<(Session, bool)> {
        match attempt(&self.path) {
            Ok(s) => Ok((s, false)),
            // Credential proven, then damage: try the backup,
            // but a backup credential rejection must NOT mask
            // the real problem. The password was right;
            // reporting InvalidCredentials would tell the owner
            // the opposite and feed the throttle a failure they
            // never made. Any backup failure reports the
            // primary damage.
            Err(UnlockAttemptErr::CorruptAfterCredential(e)) => {
                let bak = self.backup_path();
                if !bak.exists() {
                    return Err(e);
                }
                match attempt(&bak) {
                    Ok(s) => Ok((s, true)),
                    Err(_) => Err(e),
                }
            }
            // Corrupt, missing, or unreadable primary:
            // retry against the backup. The original error is
            // kept for reporting when the backup can't help.
            Err(UnlockAttemptErr::Error(
                e @ (VaultError::CorruptVault(_)
                | VaultError::VaultNotFound(_)
                | VaultError::Io { .. }),
            )) => {
                let bak = self.backup_path();
                if !bak.exists() {
                    return Err(e);
                }
                match attempt(&bak) {
                    Ok(s) => Ok((s, true)),
                    // A credential verdict from the backup is a
                    // real verdict: pass it through so the unlock
                    // throttle records the failure. Masking it as
                    // CorruptVault (as before) meant wrong guesses
                    // against the .bak were never counted and the
                    // lockout never engaged.
                    Err(UnlockAttemptErr::Error(VaultError::InvalidCredentials)) => {
                        Err(VaultError::InvalidCredentials)
                    }
                    Err(UnlockAttemptErr::CorruptAfterCredential(be)) => Err(be),
                    Err(_) => Err(e),
                }
            }
            Err(UnlockAttemptErr::Error(e)) => Err(e),
        }
    }

    /// After a successful unlock: migrate a v2 file to v3 and
    /// re-wrap the used slot if its stored KDF parameters are
    /// below the current floor (the libsodium `needs_rehash`
    /// pattern — the secret and the MK are both in hand, so it
    /// costs one extra derivation). A failed upgrade write never
    /// fails the unlock; it is retried at the next one.
    ///
    /// the upgrade persists through the backup-SYNC path,
    /// never the ordinary rotate path — rotating would copy the
    /// weak-slot (or v2) envelope into `vault.dat.bak`, where it
    /// would keep wrapping the same MK at the old cost and undo
    /// the strengthening the note announces. The backup is synced
    /// to the new envelope after the primary lands; if that sync
    /// fails and the old backup remains, the note says so and
    /// tells the user to delete it, instead of claiming a clean
    /// strengthening.
    fn post_unlock_upgrade(
        &self,
        session: &mut Session,
        secret: &str,
        aad: &[u8],
        from_backup: bool,
    ) {
        self.post_unlock_upgrade_with(session, secret, aad, from_backup, |secret, mk, aad| {
            KeySlot::create_with_params(secret, mk, aad, KdfParams::DEFAULT)
        });
    }

    /// `post_unlock_upgrade` with the slot creator injected, so
    /// tests can force the KDF-failure branch.
    fn post_unlock_upgrade_with(
        &self,
        session: &mut Session,
        secret: &str,
        aad: &[u8],
        from_backup: bool,
        create_slot: impl FnOnce(&str, &[u8; KEY_LEN], &[u8]) -> Result<KeySlot>,
    ) {
        // A backup-fallback unlock presents an older generation:
        // say so plainly, every time, instead of silently
        // rolling back. Combined with any upgrade note below.
        let fallback_warning = from_backup.then(|| {
            "Your main vault file could not be opened, so AetherVault opened the backup copy instead. Recent changes may be missing. Your next save repairs the main file.".to_string()
        });
        let format_upgrade = session.version < FORMAT_VERSION_V3;
        let slot_below_floor = if aad == SLOT_PASSWORD_AAD {
            session.password_slot.params.below_floor()
        } else {
            session
                .recovery_slot
                .as_ref()
                .map(|s| s.params.below_floor())
                .unwrap_or(false)
        };
        // A slot that only opened via the raw pre-NFKC form is
        // re-wrapped to the normalized form here, with the
        // secret in hand — same deferral and sync rules as a
        // below-floor slot.
        let legacy_form = session.credential_legacy_form && aad == SLOT_PASSWORD_AAD;
        if from_backup && (format_upgrade || slot_below_floor || legacy_form) {
            // Defer the upgrade entirely. Persisting it now
            // would rewrite BOTH files from the backup
            // generation: the corrupt primary (the only copy
            // that might still hold newer entries, recoverable
            // by hand) and the good `.bak` this session came
            // from — leaving two identical copies of the older
            // generation and no fallback if the new write is
            // itself damaged. The next ordinary save repairs
            // the primary via the keep-backup path, and the
            // upgrade runs at the following unlock, when a
            // healthy primary exists to rotate.
            crate::log::line("unlock upgrade deferred: session came from the backup copy");
            session.upgrade_note = fallback_warning.map(|warning| {
                format!(
                    "{warning} A vault upgrade is also waiting and will run after your next save and unlock."
                )
            });
            return;
        }
        if !format_upgrade && !slot_below_floor && !legacy_form {
            // A crash between the primary landing and the backup
            // sync can leave a weak/old-format envelope in
            // `.bak` with no upgrade trigger left. Heal it here.
            // The heal warning must survive: assigning the
            // fallback warning over it (the old shape) silently
            // dropped the "delete vault.dat.bak" instruction
            // exactly when the weak backup could not be healed.
            let heal_warning = if from_backup {
                None
            } else {
                self.heal_stale_backup(session)
            };
            session.upgrade_note = match (fallback_warning, heal_warning) {
                (Some(fallback), Some(heal)) => Some(format!("{fallback} {heal}")),
                (Some(fallback), None) => Some(fallback),
                (None, heal) => heal,
            };
            return;
        }
        // Parse the payload BEFORE mutating the session:
        // the old shape returned here after the slot/version had
        // already changed, with no rollback.
        let Ok(mut payload) = serde_json::from_str::<Value>(&session.last_payload) else {
            session.upgrade_note = fallback_warning;
            return;
        };
        // Snapshot everything the upgrade is about to mutate.
        // The session must only keep the new slot / format if
        // the write below actually lands: mutating first and
        // failing the write left the in-memory session holding
        // a slot the disk file doesn't have (for the recovery
        // slot, a key nobody has ever seen).
        let saved_password_slot = session.password_slot.clone();
        let saved_recovery_slot = session.recovery_slot.clone();
        let saved_version = session.version;
        let saved_generation = session.generation;
        // track whether the slot ACTUALLY changed. A failed
        // re-wrap used to fall through to the persist and still
        // announce "strengthened".
        let mut strengthened = false;
        if slot_below_floor || legacy_form {
            match create_slot(secret, session.master_key.expose(), aad) {
                Ok(new_slot) => {
                    if aad == SLOT_PASSWORD_AAD {
                        session.password_slot = new_slot;
                    } else {
                        session.recovery_slot = Some(new_slot);
                    }
                    strengthened = true;
                }
                Err(e) => {
                    crate::log::line(&format!(
                        "unlock slot strengthening failed, will retry next unlock: {e}"
                    ));
                }
            }
        }
        if !format_upgrade && !strengthened {
            // Nothing to persist: the weak slot stays for now
            // and the next unlock retries.
            wipe_json_value(&mut payload);
            session.upgrade_note = fallback_warning;
            return;
        }
        if format_upgrade {
            session.version = FORMAT_VERSION_V3;
            session.generation = crypto::random_bytes::<GENERATION_LEN>();
        }
        let written = self.persist_payload_sync_backup(session, &payload);
        // Transient full-payload copy: wipe it on both paths.
        wipe_json_value(&mut payload);
        let backup_outcome = match written {
            Ok(outcome) => outcome,
            Err(_) => {
                // Roll the session back to exactly what the disk
                // still holds; the upgrade is retried next unlock.
                session.password_slot = saved_password_slot;
                session.recovery_slot = saved_recovery_slot;
                session.version = saved_version;
                session.generation = saved_generation;
                session.upgrade_note = fallback_warning;
                return;
            }
        };
        // The primary was just rewritten (from the backup
        // generation when `from_backup`): it is healthy again,
        // so the next save may rotate it normally.
        session.from_backup = false;
        if strengthened {
            session.credential_legacy_form = false;
        }
        let mut note = if legacy_form && strengthened && !format_upgrade && !slot_below_floor {
            "Your master password was updated to its standard form, so typing it the same way on another keyboard still opens your vault.".to_string()
        } else if format_upgrade && strengthened {
            "Your vault file was upgraded to the current format, with stronger tamper protection, and your unlock protection was strengthened to the current settings. Older copies of AetherVault can no longer open it.".to_string()
        } else if format_upgrade {
            "Your vault file was upgraded to the current format, with stronger tamper protection. Older copies of AetherVault can no longer open it.".to_string()
        } else {
            "Your unlock protection was strengthened to the current settings.".to_string()
        };
        if slot_below_floor && !strengthened {
            note.push_str(
                " Your unlock protection could not be strengthened this time; AetherVault will try again at the next unlock.",
            );
        }
        // Unverified wraps the inner outcome: surface both,
        // never let a successful-looking upgrade note hide a
        // landed write that could not be read back.
        let backup_outcome = match backup_outcome {
            BackupOutcome::Unverified(inner) => {
                note.push_str(
                    " The new vault file could not be read back and verified. Export a backup before locking, and check the disk.",
                );
                *inner
            }
            other => other,
        };
        match backup_outcome {
            BackupOutcome::Stale => note.push_str(
                " But the backup copy (vault.dat.bak) could not be updated, so it may still hold the older, weaker protection. Delete vault.dat.bak from the vault folder yourself.",
            ),
            BackupOutcome::Removed => note.push_str(
                " But the backup copy (vault.dat.bak) could not be updated and was removed, so there is no backup copy until your next save.",
            ),
            _ => {}
        }
        session.upgrade_note = Some(match fallback_warning {
            Some(warning) => format!("{warning} {note}"),
            None => note,
        });
    }

    /// If `.bak` still holds an older-format or below-floor
    /// envelope while the primary is current, or its credential
    /// slots differ from the primary's (a crash-split rewrap),
    /// sync it to the
    /// primary bytes. Best-effort: returns the plain warning
    /// for the caller to surface when the sync fails (a weak
    /// backup copy undoes slot strengthening), instead of
    /// writing `session.upgrade_note` itself — the caller owns
    /// that field and must combine, never overwrite, warnings.
    fn heal_stale_backup(&self, session: &Session) -> Option<String> {
        self.heal_stale_backup_with(session, |bytes| self.sync_backup(bytes))
    }

    /// `heal_stale_backup` with the backup sync injected, so
    /// tests can force the sync-failure warning branch.
    fn heal_stale_backup_with(
        &self,
        session: &Session,
        sync: impl FnOnce(&[u8]) -> Result<BackupOutcome>,
    ) -> Option<String> {
        let bak = self.backup_path();
        let bak_env = self.read_envelope_from(&bak).ok()?;
        let stale = bak_env.version < session.version
            || (bak_env.password_slot.params.below_floor()
                && !session.password_slot.params.below_floor())
            || match (&bak_env.recovery_slot, &session.recovery_slot) {
                (Some(b), Some(s)) => b.params.below_floor() && !s.params.below_floor(),
                _ => false,
            };
        let bytes = read_capped(&self.path, MAX_VAULT_BYTES).ok()?;
        if bytes.len() as u64 > MAX_VAULT_BYTES {
            return None;
        }
        // Only sync bytes that provably belong to this session.
        let primary = parse_envelope(&bytes).ok()?;
        if assert_envelope_belongs_to(&primary, &session.master_key).is_err() {
            return None;
        }
        // Credential split: a password/recovery change syncs
        // `.bak` to the NEW envelope before the primary moves,
        // so a crash between the two leaves primary=old
        // credential, .bak=new credential — for recovery
        // rotation a key that was never shown. Steady state
        // has identical slots in both files (payload generation
        // may lag, slots may not), so differing slots in a
        // `.bak` that provably belongs to this master key mean
        // a split rewrap: the primary the user just unlocked
        // with a known credential is authoritative. A foreign
        // `.bak` is never touched on this ground.
        let split = assert_envelope_belongs_to(&bak_env, &session.master_key).is_ok()
            && (!bak_env.password_slot.same_slot(&primary.password_slot)
                || match (&bak_env.recovery_slot, &primary.recovery_slot) {
                    (Some(b), Some(p)) => !b.same_slot(p),
                    (None, None) => false,
                    _ => true,
                });
        if !stale && !split {
            return None;
        }
        // The stale branch alone never proved `.bak` is ours:
        // a foreign older-format vault at that path was
        // overwritten with this session's bytes. Only sync
        // over a backup that provably belongs to this key
        // (damaged-but-proven included); leave a foreign
        // file untouched and say so.
        let bak_belongs = assert_envelope_belongs_to(&bak_env, &session.master_key).is_ok()
            || envelope_belongs_but_damaged(
                &bak_env,
                &session.master_key,
                &session.password_slot,
                session.recovery_slot.as_ref(),
            );
        if !bak_belongs {
            return Some(
                "The backup file (vault.dat.bak) does not belong to this vault, so it was left untouched. Move it away yourself, then save again to make a fresh backup."
                    .to_string(),
            );
        }
        match sync(&bytes) {
            Ok(BackupOutcome::Synced) => None,
            // Removed is not healed: the weak copy is gone,
            // but so is the backup. Say which happened.
            Ok(_) => Some(
                "The backup copy (vault.dat.bak) held older protection or a different password or recovery key and could not be updated, so it was removed. There is no backup copy until your next save."
                    .to_string(),
            ),
            Err(_) => Some(
                "The backup copy (vault.dat.bak) still holds older protection or a different password or recovery key and could not be updated. Delete vault.dat.bak from the vault folder yourself."
                    .to_string(),
            ),
        }
    }

    /// Fresh (temp, scratch) names for one rotation attempt.
    /// Hidden `.*.tmp` names so `sweep_stale_temps` cleans up
    /// if the rotation is interrupted. The suffix is 64 random
    /// bits — a predictable name would let a pre-planted
    /// symlink receive the vault bytes.
    fn rotation_temp_names(dir: &Path) -> (PathBuf, PathBuf) {
        let rand = crate::crypto::random_bytes::<8>();
        let suffix: String = rand.iter().map(|b| format!("{b:02x}")).collect();
        (
            dir.join(format!(
                ".vault.dat.bak.{}.{suffix}.tmp",
                std::process::id()
            )),
            dir.join(format!(
                ".vault.dat.bak.old.{}.{suffix}.tmp",
                std::process::id()
            )),
        )
    }

    /// One rotation attempt with caller-supplied temp names.
    /// Never a moment with zero backups on disk: the current
    /// .bak moves ASIDE to a scratch name, the new copy moves
    /// in, and only then is the scratch deleted. If the
    /// move-in fails, the scratch moves back. Every handle is
    /// dropped before any rename (MoveFileExW opens the
    /// replacement with share mode 0 — a still-open writer
    /// handle fails its sharing check on every retry).
    fn rotate_backup_attempt(&self, tmp: &Path, bak: &Path, scratch: &Path) -> std::io::Result<()> {
        // Capped, create_new copy: never follow a planted
        // symlink at the temp name, never read unbounded, and
        // keep Unix permissions restrictive. The fsync runs
        // through the WRITE handle (FlushFileBuffers on
        // Windows requires write access; a read-only handle's
        // sync silently did nothing there).
        {
            use std::io::Read;
            let mut src = std::fs::File::open(&self.path)?;
            let mut opts = std::fs::OpenOptions::new();
            opts.write(true).create_new(true);
            #[cfg(unix)]
            {
                use std::os::unix::fs::OpenOptionsExt;
                opts.mode(0o600);
            }
            let mut dst = opts.open(tmp)?;
            let copied = std::io::copy(
                &mut std::io::Read::by_ref(&mut src).take(MAX_VAULT_BYTES + 1),
                &mut dst,
            )?;
            if copied > MAX_VAULT_BYTES {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidData,
                    "vault file over the size limit",
                ));
            }
            dst.sync_all()?;
            // dst and src drop here, before any rename.
        }
        let had_bak = bak.exists();
        if had_bak {
            crate::platform::files::rename_write_through(bak, scratch)?;
        }
        match crate::platform::files::rename_write_through(tmp, bak) {
            Ok(()) => {
                if had_bak {
                    let _ = std::fs::remove_file(scratch);
                }
                Ok(())
            }
            Err(e) => {
                if had_bak {
                    let _ = crate::platform::files::rename_write_through(scratch, bak);
                }
                Err(e)
            }
        }
    }

    /// Rotate the current vault into `vault.dat.bak` (fsynced)
    /// before the new vault is written. NEVER fails the save:
    /// on failure (locked/read-only .bak on Windows) the write
    /// carries on with the previous backup intact — but the
    /// failure is REPORTED (`false`) so the caller can warn
    /// that the backup is stale instead of staying silent.
    fn rotate_backup(&self) -> bool {
        // The PRIMARY specifically: exists() also counts a
        // lone .bak, and there is nothing to rotate then.
        if !self.path.exists() {
            return true;
        }
        let bak = self.backup_path();
        let dir = self
            .path
            .parent()
            .map(|d| d.to_path_buf())
            .unwrap_or_else(|| PathBuf::from("."));
        let mut rotated = false;
        for attempt_no in 0..2 {
            if attempt_no > 0 {
                std::thread::sleep(std::time::Duration::from_millis(100));
            }
            // UNIQUE temp names per attempt: the old shape
            // retried with the same names, so a first attempt
            // that stranded its temp (create_new) or its
            // scratch (rename target exists on Windows) made
            // the retry fail deterministically — the retry
            // could never succeed exactly when it was needed.
            let (tmp, scratch) = Self::rotation_temp_names(&dir);
            match self.rotate_backup_attempt(&tmp, &bak, &scratch) {
                Ok(()) => {
                    rotated = true;
                }
                Err(e) => {
                    crate::log::line(&format!(
                        "backup rotation attempt {} failed: {e}",
                        attempt_no + 1
                    ));
                }
            }
            let _ = std::fs::remove_file(&tmp);
            // The scratch may hold the ONLY backup copy (the
            // old .bak moved aside and both the move-in and
            // the in-attempt restore failed). Reconcile before
            // any retry: scratch is deleted only once a .bak
            // is confirmed on disk; with no .bak it moves back.
            reconcile_backup(&bak, &scratch);
            if rotated {
                break;
            }
        }
        if !rotated {
            crate::log::line("backup rotation failed; previous backup kept if present");
        }
        // Best-effort directory fsync so the renames themselves
        // are durable where the OS supports it (Unix; Windows
        // renames above are already write-through).
        #[cfg(unix)]
        {
            if let Ok(d) = std::fs::File::open(&dir) {
                let _ = d.sync_all();
            }
        }
        rotated
    }

    /// Persist a fully-built envelope: rotate backup, atomic write.
    #[cfg(test)]
    fn persist_envelope(&self, env: &Envelope, mk: &MasterKey) -> Result<()> {
        self.persist_envelope_inner(env, mk, BackupMode::Rotate)
            .map(|_| ())
    }

    /// Sync `vault.dat.bak` to `bytes` (the new envelope), or
    /// remove it if the sync cannot land. Err only when the old
    /// backup is still on disk afterwards — the one outcome a
    /// credential change must never report as success.
    fn sync_backup(&self, bytes: &[u8]) -> Result<BackupOutcome> {
        let bak = self.backup_path();
        if atomic_write(&bak, bytes).is_ok() {
            return Ok(BackupOutcome::Synced);
        }
        // One retry before giving up on the backup: a scanner
        // holding the file for a moment must not cost the
        // backup copy (removal below is the fallback).
        std::thread::sleep(std::time::Duration::from_millis(100));
        if atomic_write(&bak, bytes).is_ok() {
            return Ok(BackupOutcome::Synced);
        }
        if std::fs::remove_file(&bak).is_ok() || !bak.exists() {
            crate::log::line(
                "backup copy could not be updated and was removed instead; no stale backup remains",
            );
            // Removed is NOT plain success: callers must warn
            // that there is no backup until the next save.
            return Ok(BackupOutcome::Removed);
        }
        Err(VaultError::Validation(
            "Nothing was changed: the backup copy (vault.dat.bak) could not be updated or removed, and finishing would leave the old credential working on that backup copy. Close any program using vault.dat.bak, or delete vault.dat.bak from the vault folder yourself, then try again."
                .into(),
        ))
    }

    /// Persist an envelope. Returns what happened to
    /// `vault.dat.bak` so callers can warn about a stale,
    /// removed, or un-rotated backup instead of claiming a
    /// clean result.
    fn persist_envelope_inner(
        &self,
        env: &Envelope,
        mk: &MasterKey,
        mode: BackupMode,
    ) -> Result<BackupOutcome> {
        if let Some(dir) = self.path.parent() {
            sweep_stale_temps(dir);
        }
        let bytes = serialize_envelope(env, mk)?;
        // Pre-write verification: parse and MAC-verify the exact
        // bytes about to land, in memory. Every deterministic
        // defect (bad serialization, wrong key binding) is
        // caught here, BEFORE the disk changes — so a failure
        // can never leave the file holding a credential the
        // caller was told failed (the rewrap callers swap their
        // in-memory slots only on Ok; a landed-but-failed write
        // would silently diverge disk from session, and for a
        // recovery rotation the unreported new key would be
        // lost for good).
        let parsed = parse_envelope(&bytes)?;
        verify_header_mac(&parsed, mk)?;
        // The header MAC does NOT cover the payload ciphertext:
        // a corrupted ciphertext (bad in-memory buffer, a
        // generation/AAD mix-up) passed the old MAC-only check
        // and landed as an undecryptable vault. Prove the
        // payload decrypts under this key before the disk
        // changes, and again on the re-read below. Verify-only
        // decrypt: the plaintext value is wiped, not dropped
        // un-wiped.
        decrypt_payload_verify(&parsed, mk)?;
        // never overwrite a vault.dat that does not belong
        // to this master key (swapped mid-session, foreign copy
        // synced over ours). A corrupt or missing primary is
        // repaired by the write — but never rotated into .bak,
        // which would destroy the good backup copy. This gate
        // runs BEFORE any backup sync, so a foreign primary is
        // refused with both files untouched.
        let rotate = self.check_primary_belongs(env, mk, mode == BackupMode::Rotate)?;
        let mut outcome = BackupOutcome::Kept;
        match mode {
            BackupMode::Rotate => {
                if rotate {
                    outcome = if self.rotate_backup() {
                        BackupOutcome::Rotated
                    } else {
                        BackupOutcome::RotationFailed
                    };
                }
            }
            // credential rewrap syncs the backup FIRST. If
            // the old backup cannot be updated or removed, the
            // change is refused before the primary moves —
            // nothing has changed, the old credential still
            // works everywhere, and the user is told exactly
            // what to fix. The old shape wrote the primary,
            // logged the backup failure, and reported success
            // while the old credential kept opening .bak.
            BackupMode::SyncBefore => outcome = self.sync_backup(&bytes)?,
            BackupMode::Keep | BackupMode::SyncAfter => {}
        }
        atomic_write(&self.path, &bytes)?;
        // Post-write verification: re-read what actually landed
        // and verify it the same way, with one retry for a torn
        // re-read (racing AV scan, flaky media).
        //
        // the rename has LANDED by now, and the exact bytes
        // were verified in memory before the write. A verify
        // failure here is therefore reported as success with a
        // log warning, never as "nothing changed": callers swap
        // in-memory slots / hand out the recovery key only on
        // Ok, and a spurious Err would silently diverge disk
        // from session — for a recovery rotation, the new key
        // would be lost for good while the old one is dead.
        let verified = verify_landed(|| {
            let written = self.read_envelope_from(&self.path)?;
            verify_header_mac(&written, mk)?;
            decrypt_payload_verify(&written, mk)
        });
        if mode == BackupMode::SyncAfter {
            // the strengthened/migrated envelope must also
            // replace the backup copy, or the weak envelope
            // survives there. The primary has landed, so a sync
            // failure is reported to the caller as a stale (or
            // removed) backup to warn about — never as plain
            // failure and never silently.
            let outcome = match self.sync_backup(&bytes) {
                Ok(outcome) => outcome,
                Err(_) => BackupOutcome::Stale,
            };
            return Ok(if verified {
                outcome
            } else {
                BackupOutcome::Unverified(Box::new(outcome))
            });
        }
        Ok(if verified {
            outcome
        } else {
            BackupOutcome::Unverified(Box::new(outcome))
        })
    }

    /// belongs-to gate for every write path. Returns whether
    /// the current primary may be rotated into `.bak`.
    fn check_primary_belongs(
        &self,
        reference: &Envelope,
        mk: &MasterKey,
        rotate: bool,
    ) -> Result<bool> {
        match self.read_envelope_from(&self.path) {
            Ok(env) => match assert_envelope_belongs_to(&env, mk) {
                // Belongs, but damaged: this write repairs it,
                // and the damaged bytes must not rotate over
                // the good backup.
                Ok(()) if envelope_belongs_but_damaged(
                    &env,
                    mk,
                    &reference.password_slot,
                    reference.recovery_slot.as_ref(),
                ) =>
                {
                    Ok(false)
                }
                Ok(()) => Ok(rotate),
                Err(_)
                    if envelope_belongs_but_damaged(
                        &env,
                        mk,
                        &reference.password_slot,
                        reference.recovery_slot.as_ref(),
                    ) =>
                {
                    Ok(false)
                }
                Err(_) => Err(VaultError::Validation(
                    "The vault file on disk doesn't match this vault, so nothing was saved. Lock AetherVault, check the vault file in the vault folder, then unlock again."
                        .into(),
                )),
            },
            // Missing or corrupt primary: this write repairs it.
            // Rotating either over the good .bak would destroy
            // the only other copy, so rotation is suppressed.
            Err(VaultError::VaultNotFound(_) | VaultError::CorruptVault(_)) => Ok(false),
            // Unreadable primary: it might be a foreign file we
            // cannot inspect. Preserve it and refuse.
            Err(e) => Err(e),
        }
    }

    /// Persist a credential rewrap (password change / recovery
    /// rotation). the old envelope must not survive in
    /// `.bak` — a rotated-out password or recovery key that
    /// still opens the backup copy was never really rotated.
    /// The backup is synced to the NEW envelope BEFORE the
    /// primary is written (`SyncBefore`): if the old backup
    /// cannot be updated or removed, the whole change is
    /// refused with a message the user sees and nothing has
    /// changed. If the primary write then fails, the
    /// backup already holds the new envelope while the primary
    /// still holds the old one — the caller reports the
    /// failure, the old credential still opens the primary,
    /// and retrying the change re-syncs both copies.
    fn persist_envelope_rewrap(&self, env: &Envelope, mk: &MasterKey) -> Result<BackupOutcome> {
        self.persist_envelope_inner(env, mk, BackupMode::SyncBefore)
    }

    /// Encrypt a payload under the session MK with a fresh nonce
    /// and persist it with the session's slots.
    fn persist_payload(&self, session: &mut Session, payload: &Value) -> Result<BackupOutcome> {
        self.persist_payload_inner(session, &wrap_payload(payload)?, BackupMode::Rotate)
    }

    /// Post-unlock upgrade persist: sync the backup to the
    /// new envelope after the primary lands; returns the
    /// backup outcome to warn about when it is not clean.
    fn persist_payload_sync_backup(
        &self,
        session: &mut Session,
        payload: &Value,
    ) -> Result<BackupOutcome> {
        self.persist_payload_inner(session, &wrap_payload(payload)?, BackupMode::SyncAfter)
    }

    /// `wrapped` is the canary-wrapped payload JSON, already
    /// serialized by the caller (see `wrap_payload` /
    /// `wrap_payload_serialized`) so the save path serializes
    /// the payload once, not once per consumer.
    fn persist_payload_inner(
        &self,
        session: &mut Session,
        wrapped: &[u8],
        mode: BackupMode,
    ) -> Result<BackupOutcome> {
        // v3 rotates the generation id on every payload write:
        // the payload AAD binds it, so a payload from any other
        // write of this vault can never be spliced under this
        // header (the .bak rollback-by-splice dies here).
        let generation = if session.version >= FORMAT_VERSION_V3 {
            crypto::random_bytes::<GENERATION_LEN>()
        } else {
            session.generation
        };
        let mut env = Envelope {
            version: session.version,
            generation,
            payload_nonce: [0u8; NONCE_LEN],
            password_slot: session.password_slot.clone(),
            recovery_slot: session.recovery_slot.clone(),
            ciphertext: Vec::new(),
            header_prefix: Vec::new(),
            header_hash: None,
            header_mac: None,
        };
        let aad = payload_aad(&env);
        let (payload_nonce, ciphertext) =
            crypto::encrypt(session.master_key.expose(), wrapped, &aad)?;
        env.payload_nonce = payload_nonce;
        env.ciphertext = ciphertext;
        let outcome = self.persist_envelope_inner(&env, &session.master_key, mode)?;
        session.generation = generation;
        Ok(outcome)
    }

    /// Record a backup outcome on the session for the UI to
    /// surface. A clean outcome clears any earlier warning.
    fn note_backup_outcome(session: &mut Session, outcome: BackupOutcome) {
        session.backup_warning = match outcome {
            BackupOutcome::Unverified(inner) => {
                Self::note_backup_outcome(session, *inner);
                const MSG: &str = "Your changes saved, but the vault file could not be verified by reading it back. Export a backup before closing, and check the disk.";
                Some(match session.backup_warning.take() {
                    Some(backup) => format!("{MSG} {backup}"),
                    None => MSG.to_string(),
                })
            }
            BackupOutcome::Rotated | BackupOutcome::Synced => None,
            BackupOutcome::Kept => session.backup_warning.take(),
            BackupOutcome::RotationFailed => Some(
                "Your changes saved, but the backup copy (vault.dat.bak) could not be updated, so it may be out of date. Check that no other program is using vault.dat.bak."
                    .to_string(),
            ),
            BackupOutcome::Removed => Some(
                "The backup copy (vault.dat.bak) could not be updated and was removed, so there is no backup copy until your next save."
                    .to_string(),
            ),
            BackupOutcome::Stale => Some(
                "The backup copy (vault.dat.bak) could not be updated, so it may still hold older data. Delete vault.dat.bak from the vault folder yourself."
                    .to_string(),
            ),
        };
        if let Some(warning) = &session.backup_warning {
            crate::log::line(&format!("backup warning: {warning}"));
        }
    }

    /// Sync `.bak` to the primary exactly as it stands,
    /// after proving the primary belongs to this session.
    /// Fresh create/restore uses this so the backup holds the
    /// FINAL payload: creation persists an empty vault first
    /// and the caller's first save then rotates that empty
    /// vault into `.bak`, so without this sync a primary
    /// failure right after setup/restore would "recover" an
    /// empty vault and lose everything just restored.
    pub(crate) fn sync_backup_to_primary(&self, session: &mut Session) {
        let outcome = (|| -> Result<BackupOutcome> {
            let bytes =
                read_capped(&self.path, MAX_VAULT_BYTES).map_err(|e| io_at(&self.path, e))?;
            if bytes.len() as u64 > MAX_VAULT_BYTES {
                return Err(VaultError::CorruptVault(
                    "Vault file is over the size limit.".into(),
                ));
            }
            let env = parse_envelope(&bytes)?;
            assert_envelope_belongs_to(&env, &session.master_key)?;
            // Header ownership is not payload health: never
            // copy a primary with corrupted ciphertext over
            // a good backup.
            decrypt_payload_verify(&env, &session.master_key)?;
            self.sync_backup(&bytes)
        })();
        match outcome {
            Ok(outcome) => Self::note_backup_outcome(session, outcome),
            Err(e) => {
                crate::log::line(&format!("backup sync to primary failed: {e}"));
                Self::note_backup_outcome(session, BackupOutcome::Stale);
            }
        }
    }

    /// Create a brand-new vault AND persist it. Returns the session
    /// plus the recovery key (shown exactly once, on the Emergency
    /// Recovery Sheet). Starts unlocked (`via_recovery = false`).
    pub fn create(&self, master_password: &str) -> Result<(Session, Zeroizing<String>)> {
        // Serialized: two concurrent creates must not both pass the
        // exists-check (the loser would orphan the winner's session
        // and show the user a recovery key for a vault that no
        // longer exists on disk).
        let _guard = self.attempt_lock.lock().unwrap_or_else(|e| e.into_inner());
        if self.exists() {
            return Err(VaultError::Validation(
                "A vault already exists in AetherVault's data folder.".into(),
            ));
        }
        // A previous vault erased or deleted wholesale can
        // leave its throttle sidecar behind (a lone `.bak`
        // counts as an existing vault above — it is
        // recoverable, so creation refuses and the unlock /
        // reset flow owns it): the new vault must not start
        // under the old one's escalated lockout.
        validate_master_password(master_password)?;
        let _ = std::fs::remove_file(self.backup_path());
        self.throttle.reset();
        let mk_bytes = Zeroizing::new(crypto::random_bytes::<KEY_LEN>());
        // Copy the master key straight into its heap box: copying
        // through a stack array first would leave a live key copy
        // in stack residue.
        let mut boxed = Box::new([0u8; KEY_LEN]);
        boxed.copy_from_slice(&mk_bytes[..]);
        let master_key = MasterKey(secrecy::SecretBox::new(boxed));
        let password_slot = KeySlot::create(master_password, &mk_bytes, SLOT_PASSWORD_AAD)?;
        let recovery_key = generator::generate_recovery_key();
        let recovery_slot = KeySlot::create(&recovery_key, &mk_bytes, SLOT_RECOVERY_AAD)?;
        let mut payload = default_payload();
        let payload_str = serde_json::to_string(&payload)
            .map_err(|e| VaultError::Serialization(e.to_string()))?;
        let mut session = Session {
            master_key,
            unlocked_via_recovery: false,
            password_slot,
            recovery_slot: Some(recovery_slot),
            last_payload: Zeroizing::new(payload_str),
            parsed_payload: payload.clone(),
            save_failed: false,
            from_backup: false,
            version: FORMAT_VERSION_V3,
            generation: [0u8; GENERATION_LEN],
            upgrade_note: None,
            backup_warning: None,
            credential_legacy_form: false,
        };
        // Persist with the fresh session; on failure the caller
        // gets the error and no session (nothing half-written —
        // atomic_write either lands the whole envelope or not).
        let persisted = self.persist_payload(&mut session, &payload);
        wipe_json_value(&mut payload);
        let persisted_outcome = persisted?;
        // A fresh vault starts with a backup copy of itself,
        // not with no backup until the second save. (The
        // service re-syncs after the caller's final payload
        // lands — see `sync_backup_to_primary`.)
        self.sync_backup_to_primary(&mut session);
        // An unverified landed create must stay surfaced:
        // the backup sync above would otherwise clear the
        // warning with its own Synced outcome.
        if matches!(persisted_outcome, BackupOutcome::Unverified(_)) {
            Self::note_backup_outcome(&mut session, persisted_outcome);
        }
        Ok((session, recovery_key))
    }

    /// Unlock with the master password. Throttled (5 failures →
    /// lockout, persisted in the sidecar); on a corrupt primary
    /// vault, retried once against `vault.dat.bak`. The whole
    /// check → attempt → record sequence runs under the attempt
    /// lock so concurrent guesses can't slip past the throttle.
    pub fn unlock_password(&self, password: &str) -> Result<Session> {
        let _guard = self.attempt_lock.lock().unwrap_or_else(|e| e.into_inner());
        let now = now_unix();
        self.throttle.check(now)?;
        let result =
            self.unlock_with_backup_flagged(|path| self.unlock_password_from(password, path));
        match &result {
            Ok(_) => self.throttle.reset(),
            Err(VaultError::InvalidCredentials) => self.throttle.record_failure(now),
            _ => {}
        }
        let (mut session, from_backup) = result?;
        session.from_backup = from_backup;
        self.post_unlock_upgrade(&mut session, password, SLOT_PASSWORD_AAD, from_backup);
        Ok(session)
    }

    fn unlock_password_from(&self, password: &str, path: &Path) -> AttemptResult {
        let env = self.read_envelope_from(path)?;
        let (mk, legacy_form) = env
            .password_slot
            .unlock_with_form(password, SLOT_PASSWORD_AAD)?;
        // Past the unwrap the credential is proven: MAC or
        // payload failure is damage, never a wrong password.
        verify_header_mac(&env, &mk).map_err(UnlockAttemptErr::CorruptAfterCredential)?;
        let (payload, payload_str) =
            decrypt_payload(&env, &mk).map_err(UnlockAttemptErr::CorruptAfterCredential)?;
        Ok(Session {
            master_key: mk,
            unlocked_via_recovery: false,
            password_slot: env.password_slot,
            recovery_slot: env.recovery_slot,
            last_payload: payload_str,
            parsed_payload: payload,
            save_failed: false,
            from_backup: false,
            version: env.version,
            generation: env.generation,
            upgrade_note: None,
            backup_warning: None,
            credential_legacy_form: legacy_form,
        })
    }

    /// Unlock with the recovery key. An active lockout does NOT
    /// refuse a recovery attempt, and recovery failures are NOT
    /// recorded in the throttle: the key carries 120 bits, so
    /// online guessing is hopeless either way — and recording
    /// them would let anyone who can reach this dialog keep the
    /// owner locked out of the PASSWORD path forever, five
    /// garbage keys per lockout expiry, at one Argon2 run each.
    /// The owner keeps a real way back in, and the password
    /// lockout stays a password-only affair. A successful
    /// recovery unlock still resets the throttle.
    pub fn unlock_recovery(&self, recovery_key: &str) -> Result<Session> {
        let _guard = self.attempt_lock.lock().unwrap_or_else(|e| e.into_inner());
        let normalized = generator::try_normalize_recovery_key(recovery_key)?;
        let result =
            self.unlock_with_backup_flagged(|path| self.unlock_recovery_from(&normalized, path));
        if result.is_ok() {
            self.throttle.reset();
        }
        let (mut session, from_backup) = result?;
        session.from_backup = from_backup;
        self.post_unlock_upgrade(&mut session, &normalized, SLOT_RECOVERY_AAD, from_backup);
        Ok(session)
    }

    fn unlock_recovery_from(&self, normalized: &str, path: &Path) -> AttemptResult {
        let env = self.read_envelope_from(path)?;
        let slot = env
            .recovery_slot
            .as_ref()
            .ok_or_else(|| VaultError::Validation("This vault has no recovery slot.".into()))?;
        let mk = slot.unlock(normalized, SLOT_RECOVERY_AAD)?;
        verify_header_mac(&env, &mk).map_err(UnlockAttemptErr::CorruptAfterCredential)?;
        let (payload, payload_str) =
            decrypt_payload(&env, &mk).map_err(UnlockAttemptErr::CorruptAfterCredential)?;
        Ok(Session {
            master_key: mk,
            unlocked_via_recovery: true,
            password_slot: env.password_slot,
            recovery_slot: env.recovery_slot,
            last_payload: payload_str,
            parsed_payload: payload,
            save_failed: false,
            from_backup: false,
            version: env.version,
            generation: env.generation,
            upgrade_note: None,
            backup_warning: None,
            credential_legacy_form: false,
        })
    }

    /// Probe one slot of an already-read envelope. A bare
    /// unwrap is NOT a full verification for v3: the header
    /// MAC must also verify, otherwise a "verified" password
    /// could still fail to unlock a tampered-header vault —
    /// and a verify dialog would have told the user the
    /// credential was fine. Unwrap-without-MAC is reported as
    /// `ProvenButDamaged`: enough for erase, not for unlock.
    fn probe_slot(env: &Envelope, slot: &KeySlot, secret: &str, aad: &[u8]) -> ProbeOutcome {
        let Ok(mk) = slot.unlock(secret, aad) else {
            return ProbeOutcome::Rejected;
        };
        match verify_header_mac(env, &mk) {
            Ok(()) => ProbeOutcome::Verified,
            Err(_) => ProbeOutcome::ProvenButDamaged,
        }
    }

    /// Probe `secret` against one slot kind, primary first.
    /// Semantics preserved from the original single-envelope
    /// probe: a parseable primary's verdict stands (a rejected
    /// old password does not get a second chance against the
    /// backup). The backup is consulted only when the primary
    /// cannot judge — unparseable, missing, unreadable,
    /// or lacking the slot. When neither copy parses, a
    /// salvage probe (lenient parse, unwrap only) can still
    /// prove the credential for erase; it never unlocks.
    fn probe_detailed(&self, secret: &str, recovery: bool) -> ProbeOutcome {
        let aad = if recovery {
            SLOT_RECOVERY_AAD
        } else {
            SLOT_PASSWORD_AAD
        };
        for path in [self.path.clone(), self.backup_path()] {
            if let Ok(env) = self.read_envelope_from(&path) {
                let slot = if recovery {
                    env.recovery_slot.as_ref()
                } else {
                    Some(&env.password_slot)
                };
                if let Some(slot) = slot {
                    return Self::probe_slot(&env, slot, secret, aad);
                }
                // Slot absent in this copy: the other copy may
                // still carry it.
            }
        }
        // Neither copy could judge: salvage-probe both.
        let mut judged = false;
        let mut unjudged_existing = false;
        for path in [self.path.clone(), self.backup_path()] {
            if !path.exists() {
                continue;
            }
            match self.salvage_probe(&path, secret, recovery, aad) {
                ProbeOutcome::ProvenButDamaged => return ProbeOutcome::ProvenButDamaged,
                ProbeOutcome::Rejected => judged = true,
                _ => unjudged_existing = true,
            }
        }
        if judged && !unjudged_existing {
            ProbeOutcome::Rejected
        } else {
            ProbeOutcome::NoVerdict
        }
    }

    /// Unwrap-only probe of a damaged file (lenient parse).
    fn salvage_probe(&self, path: &Path, secret: &str, recovery: bool, aad: &[u8]) -> ProbeOutcome {
        let Ok(bytes) = read_capped(path, MAX_VAULT_BYTES) else {
            return ProbeOutcome::NoVerdict;
        };
        if bytes.len() as u64 > MAX_VAULT_BYTES {
            return ProbeOutcome::NoVerdict;
        }
        let Ok(env) = parse_envelope_lenient(&bytes) else {
            return ProbeOutcome::NoVerdict;
        };
        let slot = if recovery {
            env.recovery_slot.as_ref()
        } else {
            Some(&env.password_slot)
        };
        match slot {
            Some(slot) if slot.probes(secret, aad) => ProbeOutcome::ProvenButDamaged,
            Some(_) => ProbeOutcome::Rejected,
            None => ProbeOutcome::NoVerdict,
        }
    }

    /// Pure probe for the password slot: no session change, no
    /// throttle recording. For v3 this is unwrap + header MAC,
    /// not unwrap alone.
    #[cfg(test)]
    pub(crate) fn verify_password(&self, password: &str) -> bool {
        matches!(self.probe_detailed(password, false), ProbeOutcome::Verified)
    }

    /// Throttled probe for the password slot. `verify_password` on
    /// its own is an unthrottled password oracle: any caller could
    /// guess through it forever and never trip the unlock lockout.
    /// This variant records failures in the same bucket as unlock,
    /// so the lock-screen reset dialog (which is built on this
    /// probe) can't be used to brute-force the master password.
    /// Only a real credential verdict is recorded: a probe
    /// against an unreadable or damaged vault reached no verdict
    /// on the password, and that must not lock the owner out.
    pub fn verify_password_throttled(&self, password: &str) -> bool {
        let _guard = self.attempt_lock.lock().unwrap_or_else(|e| e.into_inner());
        let now = now_unix();
        if self.throttle.check(now).is_err() {
            return false;
        }
        match self.probe_detailed(password, false) {
            ProbeOutcome::Verified => true,
            ProbeOutcome::Rejected => {
                self.throttle.record_failure(now);
                false
            }
            ProbeOutcome::ProvenButDamaged | ProbeOutcome::NoVerdict => false,
        }
    }

    /// Pure probe for the recovery slot (unwrap + v3 header
    /// MAC, like the password probe). A malformed key is
    /// simply "does not verify" (false), not an error.
    pub(crate) fn verify_recovery(&self, key: &str) -> bool {
        let Ok(normalized) = generator::try_normalize_recovery_key(key) else {
            return false;
        };
        matches!(
            self.probe_detailed(&normalized, true),
            ProbeOutcome::Verified
        )
    }

    /// Probe for the recovery slot. Deliberately NOT gated by
    /// the password lockout and never feeding it — aligned
    /// with `unlock_recovery` and erase: a correct
    /// recovery key must verify even during a password
    /// lockout, or the owner's way back in is refused by the
    /// very lockout it exists to bypass. Oracle note: this
    /// adds no guessing surface beyond `unlock_recovery`,
    /// which already accepts unlimited recovery attempts; the
    /// key carries 120 bits and each guess costs an Argon2id
    /// derivation, so online guessing is hopeless either way.
    /// (Name kept for call-site compatibility.)
    pub fn verify_recovery_throttled(&self, key: &str) -> bool {
        let _guard = self.attempt_lock.lock().unwrap_or_else(|e| e.into_inner());
        self.verify_recovery(key)
    }

    /// Authorize an erase: prove `secret` belongs to this
    /// vault, accepting either slot. Shape picks only the
    /// probe order. The password probe is throttle-gated and
    /// recorded (once, and only if neither slot proves the
    /// secret); the recovery probe follows `unlock_recovery`
    /// policy (bypasses the lockout, never feeds it). A
    /// damaged vault whose slot still unwraps is erasable
    /// with the correct credential; one too damaged to
    /// judge reports `Unprovable` instead of a false
    /// "wrong password".
    /// Master key this secret unwraps from this vault
    /// (password slot, else recovery slot; primary, else
    /// backup copy), for identity comparison in
    /// `erase_everywhere`. None when nothing unwraps.
    fn master_key_for_secret(&self, secret: &str) -> Option<MasterKey> {
        let normalized = generator::try_normalize_recovery_key(secret).ok();
        for path in [self.path.clone(), self.backup_path()] {
            let Ok(env) = self.read_envelope_from(&path) else {
                continue;
            };
            if let Ok(mk) = env.password_slot.unlock(secret, SLOT_PASSWORD_AAD) {
                return Some(mk);
            }
            if let (Some(slot), Some(key)) = (&env.recovery_slot, &normalized) {
                if let Ok(mk) = slot.unlock(key, SLOT_RECOVERY_AAD) {
                    return Some(mk);
                }
            }
        }
        None
    }

    fn same_master_key(&self, other: &VaultStore, secret: &str) -> bool {
        match (
            self.master_key_for_secret(secret),
            other.master_key_for_secret(secret),
        ) {
            (Some(a), Some(b)) => {
                let (a, b) = (a.expose(), b.expose());
                a.iter()
                    .zip(b.iter())
                    .fold(0u8, |acc, (x, y)| acc | (x ^ y))
                    == 0
            }
            _ => false,
        }
    }

    pub fn check_erase_credential(&self, secret: &str) -> EraseCredential {
        let _guard = self.attempt_lock.lock().unwrap_or_else(|e| e.into_inner());
        let now = now_unix();
        let normalized = generator::try_normalize_recovery_key(secret).ok();
        let mut password_outcome = None;
        let mut recovery_outcome = None;
        let mut locked_out = false;
        let probe_password =
            |store: &Self, outcome: &mut Option<ProbeOutcome>, locked: &mut bool| {
                if store.throttle.check(now).is_err() {
                    *locked = true;
                } else {
                    *outcome = Some(store.probe_detailed(secret, false));
                }
            };
        let probe_recovery = |store: &Self, outcome: &mut Option<ProbeOutcome>| {
            if let Some(key) = &normalized {
                *outcome = Some(store.probe_detailed(key, true));
            }
        };
        if normalized.is_some() {
            probe_recovery(self, &mut recovery_outcome);
            if !matches!(
                recovery_outcome,
                Some(ProbeOutcome::Verified | ProbeOutcome::ProvenButDamaged)
            ) {
                probe_password(self, &mut password_outcome, &mut locked_out);
            }
        } else {
            probe_password(self, &mut password_outcome, &mut locked_out);
            if !matches!(
                password_outcome,
                Some(ProbeOutcome::Verified | ProbeOutcome::ProvenButDamaged)
            ) {
                probe_recovery(self, &mut recovery_outcome);
            }
        }
        let proven = [password_outcome, recovery_outcome].iter().any(|o| {
            matches!(
                o,
                Some(ProbeOutcome::Verified | ProbeOutcome::ProvenButDamaged)
            )
        });
        if proven {
            return EraseCredential::Proven;
        }
        if password_outcome == Some(ProbeOutcome::Rejected) {
            self.throttle.record_failure(now);
        }
        if locked_out {
            EraseCredential::LockedOut
        } else if [password_outcome, recovery_outcome].contains(&Some(ProbeOutcome::NoVerdict))
            || (password_outcome.is_none() && recovery_outcome.is_none())
        {
            EraseCredential::Unprovable
        } else {
            EraseCredential::Rejected
        }
    }

    /// Ordinary-save guard, the `rewrap_base` rule applied to
    /// payload writes: if the healthy primary on disk is no
    /// longer the envelope this session unlocked or last wrote
    /// (generation, format version, or either credential slot
    /// differs — another copy saved, a sync rollback, a
    /// credential change elsewhere; a rewrap reuses the
    /// generation, so slots are checked too), refuse instead of
    /// silently overwriting that newer copy with this session's
    /// payload and slots. Locking and unlocking again re-syncs
    /// session and disk; nothing is merged automatically.
    ///
    /// The repair paths stay open: a missing or unparseable
    /// primary, and a damaged-but-ours primary, are still
    /// repaired by the save (rotation suppressed downstream).
    /// A foreign or unreadable primary is left to
    /// `check_primary_belongs`, which refuses it with its own
    /// message before any backup moves.
    fn check_disk_unchanged_for_save(&self, session: &Session) -> Result<()> {
        let Ok(env) = self.read_envelope_from(&self.path) else {
            return Ok(());
        };
        if envelope_belongs_but_damaged(
            &env,
            &session.master_key,
            &session.password_slot,
            session.recovery_slot.as_ref(),
        ) || assert_envelope_belongs_to(&env, &session.master_key).is_err()
        {
            return Ok(());
        }
        let slots_changed = !slot_same(&env.password_slot, &session.password_slot)
            || match (&env.recovery_slot, &session.recovery_slot) {
                (Some(disk), Some(session_slot)) => !slot_same(disk, session_slot),
                (None, None) => false,
                _ => true,
            };
        if env.generation != session.generation || env.version != session.version || slots_changed {
            crate::log::line(
                "save refused: vault file on disk changed since unlock (generation/version/slot mismatch)",
            );
            return Err(VaultError::Validation(
                "The vault file on disk has changed since you unlocked it, so your changes were not saved over it. Lock AetherVault and unlock it again to see the copy on disk, then re-apply your changes."
                    .into(),
            ));
        }
        Ok(())
    }

    /// Save the (interface-supplied) payload with a fresh payload
    /// nonce. Updates the session's cached plaintext payload.
    /// On a write failure the session is marked `save_failed` so
    /// `export_backup` refuses to hand out the stale on-disk
    /// payload as if it were current.
    pub fn save(&self, session: &mut Session, payload: &Value) -> Result<()> {
        // Serialize BEFORE the write: serializing after it
        // landed could report failure for a save that is
        // already on disk (and leave `save_failed` unset).
        let payload_str = match serde_json::to_string(payload) {
            Ok(text) => Zeroizing::new(text),
            Err(e) => {
                session.save_failed = true;
                return Err(VaultError::Serialization(e.to_string()));
            }
        };
        self.save_serialized(session, payload, payload_str)
    }

    /// `save` for a caller that already serialized the payload
    /// (the service, for its size gate): the same string feeds
    /// the wrap, the session cache and the gate, instead of the
    /// payload being serialized once per consumer. The caller
    /// must pass the serialization OF `payload`.
    pub(crate) fn save_serialized(
        &self,
        session: &mut Session,
        payload: &Value,
        payload_str: Zeroizing<String>,
    ) -> Result<()> {
        // Serialize against unlock/verify attempts: the store's
        // mutation invariant (no interleaved envelope rebuilds)
        // is enforced here, not left to callers.
        let _guard = self.attempt_lock.lock().unwrap_or_else(|e| e.into_inner());
        // First save after a backup-fallback unlock: write
        // WITHOUT rotating — the primary on disk is the corrupt
        // one, and rotating it would overwrite the good `.bak`
        // this session came from.
        let wrapped = wrap_payload_serialized(&payload_str);
        let result = match self.check_disk_unchanged_for_save(session) {
            Err(e) => Err(e),
            Ok(()) if session.from_backup => {
                self.persist_payload_inner(session, &wrapped, BackupMode::Keep)
            }
            Ok(()) => self.persist_payload_inner(session, &wrapped, BackupMode::Rotate),
        };
        let outcome = match result {
            Ok(outcome) => outcome,
            Err(e) => {
                session.save_failed = true;
                return Err(e);
            }
        };
        session.from_backup = false;
        session.save_failed = false;
        Self::note_backup_outcome(session, outcome);
        // The parsed cache is a clone of the caller's Value:
        // one engine-side copy, wiped when replaced (below)
        // and on session drop. It used to be re-parsed from
        // the serialized string, which cost a full JSON parse
        // of the plaintext per save and could only ever
        // reproduce this same value (the clone is measurably
        // cheaper than the parse, and exact by construction).
        session.last_payload = payload_str;
        // Wipe the replaced cache instead of just freeing it.
        wipe_json_value(&mut session.parsed_payload);
        session.parsed_payload = payload.clone();
        Ok(())
    }

    /// The envelope a credential rewrap builds on.
    ///
    /// The on-disk envelope is only reused verbatim (ciphertext,
    /// nonce, generation, other slot) when its generation is
    /// the session's generation — i.e. it is the envelope this
    /// session unlocked or last wrote. Two mismatch cases:
    ///
    /// * The primary is corrupt/missing and the envelope came
    ///   from `.bak`, an OLDER generation than the session's:
    ///   reusing it would silently roll the payload (and the
    ///   other slot) back to the backup generation. Instead the
    ///   envelope is rebuilt from the session's cached payload
    ///   and slots, freshly encrypted under a new generation —
    ///   the credential change also repairs the primary with
    ///   the current payload.
    /// * The primary is healthy but its generation is not the
    ///   session's (the file changed since unlock — sync
    ///   rollback, another copy): refuse. Adopting it would
    ///   roll the session back; overwriting it from the session
    ///   cache could discard a newer payload. Locking and
    ///   unlocking again re-syncs session and disk.
    fn rewrap_base(&self, session: &Session) -> Result<Envelope> {
        let (env, from_backup) = self.read_envelope_with_backup_flagged()?;
        let damaged_but_ours = envelope_belongs_but_damaged(
            &env,
            &session.master_key,
            &session.password_slot,
            session.recovery_slot.as_ref(),
        );
        if !damaged_but_ours {
            assert_envelope_belongs_to(&env, &session.master_key)?;
        }
        // Slot identity, not just generation: a credential
        // rewrap REUSES the generation, so a password/recovery
        // change made by another copy (or a sync rollback to a
        // pre-rotation envelope) matches on generation while
        // carrying different slots. Reusing that envelope
        // would silently resurrect the rotated-out credential
        // in the other slot — the exact failure the ordinary
        // save guard already refuses. (Version alone is not
        // identity: a stale session version with identical
        // generation+slots is the L1 case, and reusing the
        // envelope correctly re-syncs the session version.)
        let slots_identical = slot_same(&env.password_slot, &session.password_slot)
            && match (&env.recovery_slot, &session.recovery_slot) {
                (Some(disk), Some(session_slot)) => slot_same(disk, session_slot),
                (None, None) => true,
                _ => false,
            };
        let identity_matches = env.generation == session.generation && slots_identical;
        // A generation match whose payload no longer decrypts
        // (bit rot in the ciphertext) is also rebuilt from the
        // session below: reusing it would only fail the persist
        // pre-verification and dead-end the credential change.
        if identity_matches && decrypt_payload_verify(&env, &session.master_key).is_ok() {
            return Ok(Envelope {
                version: env.version,
                generation: env.generation,
                payload_nonce: env.payload_nonce,
                password_slot: env.password_slot,
                recovery_slot: env.recovery_slot,
                ciphertext: env.ciphertext,
                header_prefix: Vec::new(),
                header_hash: None,
                header_mac: None,
            });
        }
        if !from_backup && !damaged_but_ours && !identity_matches {
            return Err(VaultError::Validation(
                "The vault file on disk has changed since you unlocked it, so nothing was changed. Lock AetherVault and unlock it again, then try again."
                    .into(),
            ));
        }
        crate::log::line(
            "credential change with a damaged primary and an older backup generation; rebuilding from the session payload instead of rolling back",
        );
        let mut rebuilt = Envelope {
            version: FORMAT_VERSION_V3,
            generation: crypto::random_bytes::<GENERATION_LEN>(),
            payload_nonce: [0u8; NONCE_LEN],
            password_slot: session.password_slot.clone(),
            recovery_slot: session.recovery_slot.clone(),
            ciphertext: Vec::new(),
            header_prefix: Vec::new(),
            header_hash: None,
            header_mac: None,
        };
        let json = wrap_payload(&session.parsed_payload)?;
        let aad = payload_aad(&rebuilt);
        let (payload_nonce, ciphertext) =
            crypto::encrypt(session.master_key.expose(), &json, &aad)?;
        rebuilt.payload_nonce = payload_nonce;
        rebuilt.ciphertext = ciphertext;
        Ok(rebuilt)
    }

    /// Change the master password: re-wrap the SAME master key
    /// under a new KEK. The MK does not rotate (see the crypto
    /// module docs): the old password stops opening the new
    /// files, but an old vault copy plus the old password still
    /// unwraps the MK. Normally the payload ciphertext is
    /// reused verbatim; when the primary is damaged and only an
    /// older backup generation remains, the envelope is rebuilt
    /// from the session payload instead of rolling back (/// see `rewrap_base`). `current` is verified by unwrapping
    /// the password slot, unless `via_recovery` (allowed only
    /// when the session was unlocked via the recovery key). On
    /// success the session is no longer "via recovery".
    pub fn change_password(
        &self,
        session: &mut Session,
        current: &str,
        new_password: &str,
        via_recovery: bool,
    ) -> Result<()> {
        let _guard = self.attempt_lock.lock().unwrap_or_else(|e| e.into_inner());
        validate_master_password(new_password)?;
        if via_recovery {
            if !session.unlocked_via_recovery {
                return Err(VaultError::Validation(
                    "Password change via recovery requires unlocking with the recovery key first."
                        .into(),
                ));
            }
            // No current-password probe on this path, so no
            // guessing surface to gate: the recovery unlock
            // already proved the credential and bypasses the
            // password lockout by design.
        } else {
            // the current-password probe is a guessing
            // surface exactly like unlock — gate it on the
            // lockout and record failures in the same bucket,
            // or an unlocked session is an unlimited oracle
            // for the current password.
            let now = now_unix();
            self.throttle.check(now)?;
            if !session.password_slot.probes(current, SLOT_PASSWORD_AAD) {
                self.throttle.record_failure(now);
                return Err(VaultError::InvalidCredentials);
            }
            // Same password in an equivalent Unicode form is
            // still the same password.
            if crypto::normalize_credential(current).as_str()
                == crypto::normalize_credential(new_password).as_str()
            {
                return Err(VaultError::Validation(
                    "That's the same as your current password. Pick a different one.".into(),
                ));
            }
        }
        let new_slot =
            KeySlot::create(new_password, session.master_key.expose(), SLOT_PASSWORD_AAD)?;
        let mut new_env = self.rewrap_base(session)?;
        new_env.password_slot = new_slot;
        // Commit to disk FIRST; only then swap the in-memory slot,
        // so memory and disk never disagree after a failed write.
        // rewrap persist syncs .bak to the NEW envelope
        // before the primary moves, and refuses the whole change
        // (nothing changed, user told) if the old backup cannot
        // be updated or removed.
        let outcome = self.persist_envelope_rewrap(&new_env, &session.master_key)?;
        session.password_slot = new_env.password_slot;
        session.recovery_slot = new_env.recovery_slot;
        // L1: session format state follows the envelope that
        // actually landed, or the next save could downgrade it.
        session.version = new_env.version;
        session.generation = new_env.generation;
        session.from_backup = false;
        session.unlocked_via_recovery = false;
        session.credential_legacy_form = false;
        Self::note_backup_outcome(session, outcome);
        self.throttle.reset();
        Ok(())
    }

    /// Rotate the recovery key: returns the new key (shown once).
    /// Re-wraps the SAME master key under a new recovery KEK
    /// with a fresh salt; the MK does not rotate, so an old
    /// vault copy plus the old key still unwraps it (see the
    /// crypto module docs). The old key stops working on the
    /// new files as soon as the write lands. Generation rules
    /// as in `change_password` (see `rewrap_base`).
    pub fn rotate_recovery_key(&self, session: &mut Session) -> Result<Zeroizing<String>> {
        let _guard = self.attempt_lock.lock().unwrap_or_else(|e| e.into_inner());
        let recovery_key = generator::generate_recovery_key();
        let new_slot = KeySlot::create(
            &recovery_key,
            session.master_key.expose(),
            SLOT_RECOVERY_AAD,
        )?;
        let mut new_env = self.rewrap_base(session)?;
        new_env.recovery_slot = Some(new_slot);
        // .bak syncs to the new recovery slot before the
        // primary moves — the old key must stop working
        // everywhere, not just primary, and a backup that cannot
        // be updated refuses the rotation before anything
        // changes (so the unshown new key is never half-live).
        let outcome = self.persist_envelope_rewrap(&new_env, &session.master_key)?;
        session.password_slot = new_env.password_slot;
        session.recovery_slot = new_env.recovery_slot;
        session.version = new_env.version;
        session.generation = new_env.generation;
        session.from_backup = false;
        Self::note_backup_outcome(session, outcome);
        Ok(recovery_key)
    }

    /// Delete `vault.dat` + `vault.dat.bak` + the throttle
    /// sidecar + any stranded temp files. The temps hold
    /// complete vault copies; erase must mean erase, so the
    /// sweep here ignores the freshness window that protects
    /// in-flight writes elsewhere (there is no session left to
    /// be writing).
    pub fn erase(&self) -> Result<()> {
        let _ = std::fs::remove_file(&self.path);
        let _ = std::fs::remove_file(self.backup_path());
        self.throttle.reset();
        let mut remaining: Vec<String> = Vec::new();
        if self.path.exists() {
            remaining.push("vault.dat".to_string());
        }
        if self.backup_path().exists() {
            remaining.push("vault.dat.bak".to_string());
        }
        if self.throttle_path().exists() {
            remaining.push("vault.throttle.json".to_string());
        }
        if let Some(dir) = self.path.parent() {
            remaining.extend(sweep_temps_force(dir));
            // Export temps beside the vault (both shapes):
            // a stranded CSV temp is plaintext entries and a
            // stranded recovery-sheet temp is a live recovery
            // key — erase must not leave either behind.
            remaining.extend(crate::platform::files::sweep_export_temps_force(dir));
        }
        // The same stranded export temp in Downloads / Desktop /
        // Documents is the same plaintext: force-sweep those
        // too. Age-gating left a fresh temp (crash during
        // export, erase a minute later) behind while erase
        // reported success.
        remaining.extend(crate::platform::files::sweep_export_temps_known_folders_force());
        if remaining.is_empty() {
            Ok(())
        } else {
            // never report a successful erase while vault
            // copies remain on disk.
            Err(VaultError::Validation(format!(
                "AetherVault couldn't delete {} in {}, so the vault may not be fully erased. Close any program using those files and try again, or delete them yourself.",
                remaining.join(", "),
                self.path
                    .parent()
                    .map(|d| d.display().to_string())
                    .unwrap_or_else(|| "the vault folder".to_string())
            )))
        }
    }

    /// Erase this vault AND the beside-exe copy a managed
    /// install migrated from, so the erased vault cannot be
    /// migrated back to life on the next launch. The beside
    /// copy is deleted only when the same secret proves it
    /// (`check_erase_credential` on that copy): it may have
    /// diverged, had its password changed, or belong to a
    /// different vault entirely, and erase must not delete a
    /// vault the credential does not prove. An unproven copy
    /// is kept untouched and an erase marker is left in this
    /// vault's folder so migration never resurrects it; the
    /// caller must tell the user it was kept. Portable copies
    /// (same folder) and a missing beside copy are `Complete`.
    pub fn erase_everywhere(&self, secret: &str, exe_dir: &Path) -> Result<BesideErase> {
        let data_dir = self
            .path
            .parent()
            .map(|d| d.to_path_buf())
            .unwrap_or_else(|| PathBuf::from("."));
        if crate::install::same_dir(exe_dir, &data_dir) || !crate::install::vault_present(exe_dir) {
            self.erase()?;
            let _ = std::fs::remove_file(crate::install::erased_marker_path(&data_dir));
            return Ok(BesideErase::Complete);
        }
        let beside = VaultStore::new(exe_dir.join("vault.dat"));
        // Same password is NOT identity: a different vault
        // beside the exe can share the password. Delete the
        // beside copy only when the secret unwraps the SAME
        // master key from both vaults (a true migrated copy
        // keeps the MK across saves/password changes). If
        // either MK cannot be derived, keep the copy.
        let proven = beside.check_erase_credential(secret) == EraseCredential::Proven
            && self.same_master_key(&beside, secret);
        self.erase()?;
        if !proven {
            crate::install::mark_erased(&data_dir).map_err(|e| {
                VaultError::Validation(format!(
                    "Your vault was erased, but a copy beside the app in {} could not be proven with the same password or recovery key and was kept, and AetherVault could not mark it as erased ({e}). Delete vault.dat and vault.dat.bak in that folder yourself, or it may be restored on the next launch.",
                    exe_dir.display()
                ))
            })?;
            return Ok(BesideErase::BesideKept(exe_dir.to_path_buf()));
        }
        if let Err(e) = beside.erase() {
            // The main vault is gone; keep the beside copy
            // from being migrated back while the user deals
            // with whatever blocked its deletion.
            let _ = crate::install::mark_erased(&data_dir);
            return Err(e);
        }
        let _ = std::fs::remove_file(crate::install::erased_marker_path(&data_dir));
        Ok(BesideErase::Complete)
    }

    /// Import an encrypted backup through the unlock throttle:
    /// this is a password-guessing surface exactly like unlock
    /// (Argon2-priced, offline file), so failures record in the
    /// same bucket and an active lockout refuses the attempt.
    pub fn import_backup_throttled(
        &self,
        backup_json: &str,
        password: &str,
    ) -> Result<Zeroizing<String>> {
        let _guard = self.attempt_lock.lock().unwrap_or_else(|e| e.into_inner());
        let now = now_unix();
        self.throttle.check(now)?;
        // Only a credential verdict feeds the throttle: a
        // malformed file, a wrong app marker, a truncated paste
        // — none of those judged a password, and five of them
        // must not lock the owner out of unlocking. The user
        // still sees the single shared message either way.
        match backup::import_backup_classified(backup_json, password) {
            // Success proves only the BACKUP password, not
            // this vault's: resetting here let an attacker
            // alternate wrong unlock guesses with decrypting
            // their own known-password backup and never trip
            // the lockout. Failures still record (same
            // guessing surface); success leaves the bucket.
            Ok(payload) => Ok(Zeroizing::new(payload)),
            Err(backup::ImportFailure::Credential) => {
                self.throttle.record_failure(now);
                Err(VaultError::Validation(
                    "Incorrect backup password or corrupted backup file.".into(),
                ))
            }
            Err(backup::ImportFailure::Structural) => Err(VaultError::Validation(
                "Incorrect backup password or corrupted backup file.".into(),
            )),
        }
    }

    /// Decrypt a Bitwarden export through the same throttle
    /// as backup import: it is the same password-guessing
    /// surface, and leaving it ungated made it the way around
    /// the lockout. Only the MAC/padding verdict records a
    /// failure; success does NOT reset the bucket (it proves
    /// the export's password, not this vault's).
    pub fn decrypt_bitwarden_export_throttled(
        &self,
        json_text: &str,
        password: &str,
    ) -> Result<Zeroizing<String>> {
        let _guard = self.attempt_lock.lock().unwrap_or_else(|e| e.into_inner());
        let now = now_unix();
        self.throttle.check(now)?;
        match bwimport::decrypt_bitwarden_export_classified(json_text, password) {
            Ok(text) => Ok(Zeroizing::new(text)),
            Err(bwimport::BwFailure::Credential(e)) => {
                self.throttle.record_failure(now);
                Err(e)
            }
            Err(bwimport::BwFailure::Structural(e)) => Err(e),
        }
    }
}

/// Post-write verification of a landed rename: one retry
/// for a torn re-read, then success-with-warning. See
/// `persist_envelope_inner` for why a landed write never
/// reports failure.
fn verify_landed(mut verify: impl FnMut() -> Result<()>) -> bool {
    for attempt in 0..2 {
        if attempt > 0 {
            std::thread::sleep(std::time::Duration::from_millis(100));
        }
        match verify() {
            Ok(()) => return true,
            Err(e) => {
                crate::log::line(&format!("vault write verification failed: {e}"));
            }
        }
    }
    crate::log::line(
        "vault write landed but could not be verified on re-read; treating it as saved",
    );
    false
}

/// Delete stranded `.*.tmp` temp files left in `dir` by crashed
/// writes. Only this app's own temp shape is removed
/// (`.vault.*.tmp` — vault, backup and throttle temps); anything
/// else in the folder is left alone.
/// Remove ALL of this app's temp files in `dir`, regardless of
/// age. Only for `erase()`: no write can be in flight once the
/// session is gone, and the temps hold complete vault copies.
pub fn sweep_temps_force(dir: &Path) -> Vec<String> {
    let mut remaining = Vec::new();
    let Ok(entries) = std::fs::read_dir(dir) else {
        return remaining;
    };
    for entry in entries.flatten() {
        let name = entry.file_name();
        let Some(s) = name.to_str() else {
            continue;
        };
        if s.starts_with(".vault.") && s.ends_with(".tmp") {
            let _ = std::fs::remove_file(entry.path());
            // symlink_metadata, not exists(): a dangling link
            // left behind still counts as remaining.
            if std::fs::symlink_metadata(entry.path()).is_ok() {
                remaining.push(s.to_string());
            }
        }
    }
    remaining
}

/// Crash-mid-rotation reconciliation, run BEFORE any stale
/// sweep: rotation moves the old `.bak` aside to a scratch
/// name (`.vault.dat.bak.old.*.tmp`) and then moves the new
/// copy in. A crash between those renames leaves NO `.bak`
/// and the scratch holding the only backup copy — and the
/// scratch matches the stale-temp shape, so the sweep used
/// to delete the last backup. A stale scratch with no `.bak`
/// beside it moves back into place instead. A FRESH scratch
/// is left alone: a rotation may be in flight right now,
/// with `.bak` momentarily moved aside.
fn reconcile_crashed_rotation(dir: &Path) {
    let bak = dir.join("vault.dat.bak");
    if bak.exists() {
        return;
    }
    let Ok(entries) = std::fs::read_dir(dir) else {
        return;
    };
    let mut candidates: Vec<(std::time::SystemTime, PathBuf)> = Vec::new();
    for entry in entries.flatten() {
        let name = entry.file_name();
        let Some(name) = name.to_str() else { continue };
        if !(name.starts_with(".vault.dat.bak.old.") && name.ends_with(".tmp")) {
            continue;
        }
        let path = entry.path();
        let Ok(metadata) = std::fs::symlink_metadata(&path) else {
            continue;
        };
        if !metadata.file_type().is_file() {
            continue;
        }
        let Ok(modified) = metadata.modified() else {
            continue;
        };
        let stale = crate::platform::files::temp_is_stale(modified, std::time::SystemTime::now());
        if stale {
            candidates.push((modified, path));
        }
    }
    // Oldest first: with several stranded scratches the
    // earliest is the one a crash left; the rest are swept
    // as ordinary stale temps once a `.bak` exists again.
    candidates.sort();
    if let Some((_, scratch)) = candidates.into_iter().next() {
        if crate::platform::files::rename_write_through(&scratch, &bak).is_ok() {
            crate::log::line(
                "backup rotation crash recovered: scratch copy restored as vault.dat.bak",
            );
        }
    }
}

pub fn sweep_stale_temps(dir: &Path) {
    reconcile_crashed_rotation(dir);
    let Ok(entries) = std::fs::read_dir(dir) else {
        return;
    };
    for entry in entries.flatten() {
        let name = entry.file_name();
        let Some(s) = name.to_str() else {
            continue;
        };
        if s.starts_with(".vault.") && s.ends_with(".tmp") {
            // Never sweep a fresh temp: a write in flight right
            // now (this process's thread pool, or a second
            // instance) holds one, and deleting it between create
            // and rename silently loses that write — including
            // throttle sidecar writes, which swallowed the error
            // and dropped the recorded failure. Crash leftovers
            // are old by definition; 60 s is generous. Judged on
            // the link itself (symlink_metadata): entry.metadata
            // follows links, so a dangling link read as fresh
            // forever and was never swept, and a link to a fresh
            // file hid a stale temp name. A far-future stamp is
            // stale too (see temp_is_stale).
            let stale = std::fs::symlink_metadata(entry.path())
                .and_then(|m| m.modified())
                .map(|t| crate::platform::files::temp_is_stale(t, std::time::SystemTime::now()))
                .unwrap_or(false);
            if stale {
                let _ = std::fs::remove_file(entry.path());
            }
        }
    }
}

/// End-of-rotation reconciliation for `rotate_backup`'s
/// scratch copy of the previous `.bak`: delete the scratch
/// ONLY when a (new) `.bak` is confirmed on disk; when no
/// `.bak` exists the scratch is the only backup copy left,
/// so move it back into place instead of deleting it.
fn reconcile_backup(bak: &Path, scratch: &Path) {
    if !scratch.exists() {
        return;
    }
    if bak.exists() {
        let _ = std::fs::remove_file(scratch);
    } else {
        let _ = crate::platform::files::rename_write_through(scratch, bak);
    }
}

/// Atomic write: a unique temp in the same directory → write →
/// fsync the temp file (handle dropped before the rename) →
/// publish over the target → fsync the parent directory on
/// Unix. Same-directory rename is atomic on NTFS and POSIX
/// alike: a crash leaves the old or the new file, never a
/// torn one. On Windows the publish is
/// `MoveFileExW(REPLACE_EXISTING | WRITE_THROUGH)` (see
/// `platform::files::rename_write_through`), so the rename
/// itself is forced to disk — a power cut cannot resurrect
/// the previous file after the new one was reported saved.
/// The temp file's DATA is always fsynced before the rename,
/// on every platform.
pub fn atomic_write(path: &Path, bytes: &[u8]) -> Result<()> {
    let dir = path.parent().unwrap_or_else(|| Path::new("."));
    let stem = path.file_name().and_then(|n| n.to_str()).unwrap_or("write");
    let mut tmp = PathBuf::new();
    let mut file = None;
    for _ in 0..16 {
        let rand = crypto::random_bytes::<8>();
        let suffix: String = rand.iter().map(|b| format!("{b:02x}")).collect();
        let candidate = dir.join(format!(".{stem}.{}.{suffix}.tmp", std::process::id()));
        let mut opts = std::fs::OpenOptions::new();
        opts.write(true).create_new(true);
        // The temp becomes vault.dat itself after the rename:
        // on Unix it must not start life world-readable (the
        // payload is encrypted, but ciphertext + metadata are
        // the user's business). Windows uses folder ACLs.
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }
        match opts.open(&candidate) {
            Ok(f) => {
                tmp = candidate;
                file = Some(f);
                break;
            }
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => continue,
            Err(e) => return Err(io_at(&candidate, e)),
        }
    }
    let mut f = match file {
        Some(f) => f,
        None => {
            return Err(VaultError::Io {
                path: path.display().to_string(),
                source: std::io::Error::new(
                    std::io::ErrorKind::AlreadyExists,
                    "could not allocate a unique temp file after 16 attempts",
                ),
            })
        }
    };
    {
        use std::io::Write;
        if let Err(e) = f.write_all(bytes).and_then(|()| f.sync_all()) {
            let e = io_at(&tmp, e);
            let _ = std::fs::remove_file(&tmp);
            return Err(e);
        }
    }
    // Drop the writer handle BEFORE publishing:
    // MoveFileExW opens the replacement with share mode 0, so
    // a still-open handle fails the sharing check on every
    // retry (the ReplaceFileW lesson).
    drop(f);
    // Publish with retries: on Windows an antivirus scanner
    // can hold a brand-new file for a few milliseconds and
    // the first attempt fails with a sharing violation, even
    // though nothing is wrong.
    let mut rename_result = crate::platform::files::rename_write_through(&tmp, path);
    for _ in 0..10 {
        if rename_result.is_ok() {
            break;
        }
        std::thread::sleep(std::time::Duration::from_millis(50));
        rename_result = crate::platform::files::rename_write_through(&tmp, path);
    }
    if let Err(e) = rename_result {
        let _ = std::fs::remove_file(&tmp);
        return Err(io_at(path, e));
    }
    #[cfg(unix)]
    {
        if let Ok(d) = std::fs::File::open(dir) {
            let _ = d.sync_all();
        }
    }
    Ok(())
}

/// Folder containing the running executable.
pub fn exe_dir() -> PathBuf {
    crate::install::exe_dir()
}

/// Folder the vault lives in: beside the exe for a portable
/// copy, `%LOCALAPPDATA%\AetherVault` for a WinGet/Program
/// Files copy (see `install`).
pub fn data_dir() -> PathBuf {
    crate::install::data_dir()
}

pub fn vault_path() -> PathBuf {
    data_dir().join("vault.dat")
}

#[cfg(test)]
mod tests {
    use super::*;

    fn temp_store(name: &str) -> VaultStore {
        temp_store_with_lockout(name, 30)
    }

    fn temp_store_with_lockout(name: &str, lockout_secs: u64) -> VaultStore {
        let dir = std::env::temp_dir().join(format!(
            "aethervault-test-{}-store-{name}",
            std::process::id()
        ));
        let _ = std::fs::create_dir_all(&dir);
        let path = dir.join("vault.dat");
        let _ = std::fs::remove_file(&path);
        let _ = std::fs::remove_file(dir.join("vault.dat.bak"));
        let _ = std::fs::remove_file(dir.join("vault.throttle.json"));
        VaultStore::with_lockout(path, lockout_secs)
    }

    fn payload_with_title(title: &str) -> Value {
        serde_json::json!({
            "entries": [{"id": "1", "category": "login", "title": title, "password": "x"}],
            "settings": {"theme": "light", "zoom": 1, "autoLockMinutes": 5, "clipboardClearSeconds": 20}
        })
    }

    #[test]
    fn wipe_json_value_overwrites_strings_and_collapses_to_null() {
        let mut v = serde_json::json!({
            "entries": [{"title": "Secret Title", "password": "hunter2"}],
            "settings": {"theme": "dark"},
            "count": 3
        });
        wipe_json_value(&mut v);
        assert_eq!(v, Value::Null);
        assert!(!v.to_string().contains("hunter2"));
    }

    #[test]
    fn entry_field_value_resolves_allowlisted_indexed_and_refuses_rest() {
        let payload = serde_json::json!({
            "entries": [{
                "id": "e1",
                "category": "login",
                "title": "Site",
                "password": "pw-value",
                "username": "user-value",
                "customFields": [
                    { "id": "cf1", "label": "PIN", "value": "1234", "hidden": true }
                ],
                "passwordHistory": [
                    { "password": "old-pw", "changedAt": 1 }
                ]
            }],
            "settings": {}
        });
        let get = |field: &str| entry_field_value(&payload, "e1", field).map(|v| v.to_string());
        assert_eq!(get("password").as_deref(), Some("pw-value"));
        assert_eq!(get("username").as_deref(), Some("user-value"));
        assert_eq!(get("custom:cf1").as_deref(), Some("1234"));
        assert_eq!(get("history:0").as_deref(), Some("old-pw"));
        // Refusals: unknown entry, unknown field, off-list
        // property, out-of-range history, missing custom id.
        assert!(entry_field_value(&payload, "nope", "password").is_none());
        assert!(get("title").is_none());
        assert!(get("entries").is_none());
        assert!(get("history:5").is_none());
        assert!(get("custom:missing").is_none());
        assert!(get("cardCvv").is_none(), "absent field is None, not empty");
    }

    #[test]
    fn create_unlock_round_trip_and_short_password_rejected() {
        let store = temp_store("roundtrip");
        // Min 8 chars: 7 fails, 8 passes.
        assert!(store.create("short7!").is_err());
        let (mut session, recovery) = store
            .create("correct horse battery staple 9!")
            .expect("create");
        assert!(store.exists());
        assert_eq!(recovery.len(), 33);
        assert!(recovery.starts_with("AEV-"));
        let payload = payload_with_title("First");
        store.save(&mut session, &payload).expect("save");
        drop(session);
        let s = store
            .unlock_password("correct horse battery staple 9!")
            .expect("unlock");
        let back: Value = serde_json::from_str(&s.last_payload).expect("payload json");
        assert_eq!(back["entries"][0]["title"], "First");
    }

    #[test]
    fn breached_and_short_master_passwords_rejected() {
        let store = temp_store("weak-pw");
        // Breached (in the common-password list) — 8 chars, but rejected.
        assert!(store.create("password").is_err());
        // Under the 8-character floor.
        assert!(store.create("Ab1!xyz").is_err());
        // The backend floor is length + breached ONLY: strength
        // judgment is the interface zxcvbn gate's job (one judge,
        // so the meter and the gate can never contradict). A
        // patterned password the old Shannon gate rejected now
        // passes THIS floor — zxcvbn blocks it in the UI.
        // (Checked at the validator: a successful create would
        // write the vault file this test still needs.)
        assert!(validate_master_password("aaaaaaaa").is_ok());
        // All whitespace (8 spaces, tabs, mixed) is rejected
        // even though it clears the length floor — it is
        // almost always pasted spaces, not a password.
        assert!(validate_master_password("        ").is_err());
        assert!(validate_master_password("\t \t \t \t").is_err());
        // Invisible paste marks are not whitespace, so `trim`
        // missed them: eight zero-width spaces / a mix of spaces
        // and BOMs cleared the length floor while showing the
        // user nothing they could retype.
        assert!(validate_master_password(
            "\u{200b}\u{200b}\u{200b}\u{200b}\u{200b}\u{200b}\u{200b}\u{200b}"
        )
        .is_err());
        assert!(validate_master_password(" \u{feff} \u{200b} \u{200c} \u{200b}").is_err());
        // Visible content plus an invisible mark still passes.
        assert!(validate_master_password("aaaa\u{200b}aaaa").is_ok());
        // Real content with surrounding spaces still passes.
        assert!(validate_master_password("  aaaaaaaa  ").is_ok());
        // A strong passphrase still passes.
        assert!(store.create("correct horse battery staple 9!").is_ok());
    }

    #[test]
    fn nfkc_password_forms_open_and_legacy_raw_slot_upgrades() {
        // Created decomposed + fullwidth; the composed / ASCII
        // typing of the same password must open it.
        let store = temp_store("nfkc");
        let decomposed = "cafe\u{301} \u{ff11}\u{ff12}\u{ff13} passphrase!";
        let composed = "caf\u{e9} 123 passphrase!";
        let (session, _) = store.create(decomposed).expect("create");
        drop(session);
        let s = store.unlock_password(composed).expect("composed opens");
        assert!(!s.credential_legacy_form);
        drop(s);
        assert!(store.unlock_password(decomposed).is_ok());

        // A pre-normalization vault: slot derived from the RAW
        // decomposed form. Exact form opens it, the unlock
        // re-wraps to NFKC, and afterwards the composed form
        // opens primary and backup alike.
        let store = temp_store("nfkc-legacy");
        let (session, _) = store.create(composed).expect("create");
        let mut env = store.read_envelope_from(&store.path).expect("env");
        let salt = crypto::random_bytes::<SALT_LEN>();
        let kek = crypto::derive_kek(decomposed, &salt, &KdfParams::DEFAULT).expect("kek");
        let (wrap_nonce, wrapped) =
            crypto::wrap_master_key(&kek, session.master_key.expose(), SLOT_PASSWORD_AAD)
                .expect("wrap");
        env.password_slot = KeySlot {
            salt,
            wrap_nonce,
            wrapped,
            params: KdfParams::DEFAULT,
        };
        let bytes = serialize_envelope(&env, &session.master_key).expect("serialize");
        std::fs::write(&store.path, &bytes).expect("write primary");
        std::fs::write(store.backup_path(), &bytes).expect("write backup");
        drop(session);
        // Composed form does NOT open the raw slot yet.
        assert!(store.unlock_password(composed).is_err());
        let s = store.unlock_password(decomposed).expect("exact raw opens");
        assert!(!s.credential_legacy_form, "rewrap cleared the flag");
        assert!(s.upgrade_note.is_some(), "rewrap is announced");
        drop(s);
        assert!(store.unlock_password(composed).is_ok(), "primary upgraded");
        // Backup copy was synced to the normalized slot too.
        let bak_env = store.read_envelope_from(&store.backup_path()).expect("bak");
        assert!(bak_env
            .password_slot
            .unlock(composed, SLOT_PASSWORD_AAD)
            .is_ok());
    }

    #[test]
    fn wrong_password_rejected_and_tamper_detected() {
        let store = temp_store("tamper");
        let (session, _) = store
            .create("correct horse battery staple 9!")
            .expect("create");
        drop(session);
        assert!(store.unlock_password("wrong password here").is_err());
        // Flip a payload byte: AEAD tag must fail. (CorruptVault,
        // not InvalidCredentials — the credential was proven by
        // the slot unwrap, so this is corruption.)
        let mut bytes = std::fs::read(&store.path).expect("read");
        let last = bytes.len() - 1;
        bytes[last] ^= 0xFF;
        std::fs::write(&store.path, &bytes).expect("corrupt");
        // Fresh create leaves a backup copy; remove it so the
        // fallback cannot mask the primary's verdict.
        let _ = std::fs::remove_file(store.backup_path());
        let err = store.unlock_password("correct horse battery staple 9!");
        assert!(matches!(err, Err(VaultError::CorruptVault(_))));
    }

    #[test]
    fn recovery_key_unlock() {
        let store = temp_store("recovery");
        let (session, recovery) = store
            .create("correct horse battery staple 9!")
            .expect("create");
        drop(session);
        let s = store.unlock_recovery(&recovery).expect("recovery unlock");
        assert!(s.unlocked_via_recovery);
        // Sloppy form (lowercase, spaces) also works.
        drop(s);
        let messy = recovery.to_lowercase().replace('-', " ");
        assert!(store.unlock_recovery(&messy).is_ok());
        // A wrong key fails.
        assert!(store
            .unlock_recovery("AEV-AAAA-AAAA-AAAA-AAAA-AAAA-AAAA")
            .is_err());
    }

    #[test]
    fn password_change_rewrap_only() {
        let store = temp_store("changepw");
        let (mut session, recovery) = store
            .create("correct horse battery staple 9!")
            .expect("create");
        let payload = payload_with_title("Keep me");
        store.save(&mut session, &payload).expect("save");
        let before = std::fs::read(&store.path).expect("read before");
        store
            .change_password(
                &mut session,
                "correct horse battery staple 9!",
                "brand new passphrase 42!",
                false,
            )
            .expect("change");
        // Payload ciphertext untouched (same tail bytes), only the
        // header slots changed — re-wrap only, no re-encrypt.
        // Ciphertext starts at offset 344 in a v3 file with a
        // recovery slot present (4 + 1 + 24 + 1 + 16 generation +
        // 2×(1 + 12 + 32 + 24 + 48) slots + 32 hash + 32 MAC).
        let after = std::fs::read(&store.path).expect("read after");
        assert_eq!(before[344..], after[344..]);
        drop(session);
        assert!(store
            .unlock_password("correct horse battery staple 9!")
            .is_err());
        let s = store
            .unlock_password("brand new passphrase 42!")
            .expect("unlock new");
        let back: Value = serde_json::from_str(&s.last_payload).expect("payload");
        assert_eq!(back["entries"][0]["title"], "Keep me");
        drop(s);
        // Recovery key still works after a password change.
        assert!(store.unlock_recovery(&recovery).is_ok());
        // via_recovery change without a recovery session is refused.
        let mut s2 = store
            .unlock_password("brand new passphrase 42!")
            .expect("unlock2");
        let err = store.change_password(&mut s2, "", "another passphrase 43!", true);
        assert!(err.is_err());
    }

    #[test]
    fn regenerate_recovery_key_rotates() {
        let store = temp_store("regen");
        let (mut session, old_key) = store
            .create("correct horse battery staple 9!")
            .expect("create");
        let new_key = store.rotate_recovery_key(&mut session).expect("rotate");
        assert_ne!(new_key, old_key);
        drop(session);
        assert!(store.unlock_recovery(&old_key).is_err());
        assert!(store.unlock_recovery(&new_key).is_ok());
        // Password still works too.
        assert!(store
            .unlock_password("correct horse battery staple 9!")
            .is_ok());
    }

    #[test]
    fn bak_fallback_on_corrupt_primary() {
        let store = temp_store("bak");
        let (mut session, _) = store
            .create("correct horse battery staple 9!")
            .expect("create");
        store
            .save(&mut session, &payload_with_title("First"))
            .expect("save v1");
        let v1 = std::fs::read(&store.path).expect("read v1");
        store
            .save(&mut session, &payload_with_title("Second"))
            .expect("save v2");
        assert!(store.backup_path().exists());
        assert_eq!(std::fs::read(store.backup_path()).expect("read bak"), v1);
        let mut v2 = std::fs::read(&store.path).expect("read v2");
        let last = v2.len() - 1;
        v2[last] ^= 0xFF;
        std::fs::write(&store.path, &v2).expect("corrupt primary");
        let s = store
            .unlock_password("correct horse battery staple 9!")
            .expect("fallback unlock");
        let back: Value = serde_json::from_str(&s.last_payload).expect("payload");
        assert_eq!(back["entries"][0]["title"], "First");
    }

    #[test]
    fn wrong_password_against_backup_still_counts_for_throttle() {
        let store = temp_store_with_lockout("bak-throttle", 30);
        let (mut session, _) = store
            .create("correct horse battery staple 9!")
            .expect("create");
        store
            .save(&mut session, &payload_with_title("First"))
            .expect("save v1");
        store
            .save(&mut session, &payload_with_title("Second"))
            .expect("save v2");
        assert!(store.backup_path().exists());
        // Parse-level corruption of the primary (magic byte):
        // every unlock attempt now runs against vault.dat.bak.
        let mut bytes = std::fs::read(&store.path).expect("read primary");
        bytes[0] ^= 0xFF;
        std::fs::write(&store.path, &bytes).expect("corrupt primary");
        // A wrong guess against the backup is a credential
        // verdict — it must surface as InvalidCredentials (not be
        // masked as CorruptVault) and it must be recorded.
        for _ in 0..5 {
            let err = store
                .unlock_password("wrong password here")
                .expect_err("wrong pw");
            assert!(matches!(err, VaultError::InvalidCredentials), "got: {err}");
        }
        let (attempts, locked_until) = store.throttle_status();
        assert_eq!(attempts, 5);
        assert!(locked_until > now_unix());
        // Even the correct password is now refused by the throttle.
        let err = store
            .unlock_password("correct horse battery staple 9!")
            .expect_err("locked out");
        assert!(err.to_string().contains("try again in"));
    }

    #[test]
    fn atomic_write_leaves_no_stray_temps() {
        let store = temp_store("atomic");
        let (mut session, _) = store
            .create("correct horse battery staple 9!")
            .expect("create");
        store
            .save(&mut session, &payload_with_title("T"))
            .expect("save");
        let dir = store.path.parent().unwrap().to_path_buf();
        let strays: Vec<_> = std::fs::read_dir(&dir)
            .expect("readdir")
            .flatten()
            .filter(|e| {
                e.file_name()
                    .to_str()
                    .map(|n| n.starts_with('.') && n.ends_with(".tmp"))
                    .unwrap_or(false)
            })
            .collect();
        assert!(strays.is_empty(), "stray temps: {strays:?}");
    }

    #[test]
    fn throttle_five_fails_lock_out_and_status_shows_it() {
        let store = temp_store_with_lockout("throttle", 30);
        let (_session, _) = store
            .create("correct horse battery staple 9!")
            .expect("create");
        for _ in 0..5 {
            assert!(store.unlock_password("wrong password here").is_err());
        }
        let (attempts, locked_until) = store.throttle_status();
        assert_eq!(attempts, 5);
        assert!(locked_until > now_unix());
        // 6th attempt is refused by the throttle, not by Argon2.
        let err = store
            .unlock_password("correct horse battery staple 9!")
            .expect_err("locked");
        assert!(err.to_string().contains("try again in"));
        // Sidecar file exists on disk and survives a fresh store.
        assert!(store.throttle_path().exists());
        let fresh = VaultStore::with_lockout(store.path.clone(), 30);
        let (attempts2, locked_until2) = fresh.throttle_status();
        assert_eq!(attempts2, 5);
        assert_eq!(locked_until2, locked_until);
        // Expired lockout (sidecar rewritten with a past deadline)
        // reads as unlocked with a fresh count.
        std::fs::write(
            store.throttle_path(),
            format!(
                "{{\"failed_attempts\":5,\"locked_until_unix\":{}}}",
                now_unix() - 10
            ),
        )
        .expect("write expired sidecar");
        let (attempts3, locked_until3) = fresh.throttle_status();
        assert_eq!(attempts3, 0);
        assert_eq!(locked_until3, 0);
        // And the correct password works again.
        assert!(store
            .unlock_password("correct horse battery staple 9!")
            .is_ok());
        // Success reset the sidecar.
        assert!(!store.throttle_path().exists());
    }

    #[test]
    fn verify_probes_do_not_record_throttle() {
        let store = temp_store("verify");
        let (_s, recovery) = store
            .create("correct horse battery staple 9!")
            .expect("create");
        assert!(store.verify_password("correct horse battery staple 9!"));
        assert!(!store.verify_password("nope nope nope"));
        assert!(store.verify_recovery(&recovery));
        assert!(!store.verify_recovery("AEV-AAAA-AAAA-AAAA-AAAA-AAAA-AAAA"));
        assert!(!store.verify_recovery("garbage"));
        let (attempts, locked_until) = store.throttle_status();
        assert_eq!(attempts, 0);
        assert_eq!(locked_until, 0);
    }

    /// Frozen fixture: a real format-v2 vault written by the
    /// 1.0.13 code. Password "correct horse battery staple 9!",
    /// recovery key below. It must open forever.
    const FIXTURE_V2_B64: &str = "QVZMVAKcevR3okkSknSXNGWE8d0TzQ0AVVtl2hQDDb6O102A0rdSexdjddEF9uKefviCL542Ry8wi5u73Q7QLmkxyoabwFVBP05WhHnxxmOenyPL//Y9LYGbHg+gAyajrstatCy3ePvW8jrRVgJxIeMJBnHc4FBACGNYiF7e18WJqP8k2Is8wPxEuspafC7ZXbgtSehPi0uAIzG81DmT+12dSX4v/5ib1CJtVsOw7GlpTdnkIfUdvPuixKLOhp+X+/YeXQOehFm4OtoutS8oW5NooX5tT9lSmJxLbR8YykgKwi2+qeYxYGl7wNaphRzuBTVw2dr5zXLh71lmPpkXuJHlURuEXO1DPVON4zzwBzcpZa0u1RQCxQu5wpaAsCtDftl9fpgpIO427rFkejkUIowubxpjUMZR1WoVyWTbcI5R6mE1SSenlrHMJvfv+fEvr3bsRTo8qd/fp9C9yHOOMJ3/C93BB3O5/w/Gn5jY6NHbw5jde7/AEAbLMKsyj3Zb8VVak1CnUKEUqfzFgJIDcZAZJHnZ3UiJP5JeUx8OggU1T3BhH2cF0/Czlmzeltf14mU/IY6JApWB9vk/bhTCbHI8fJLBFxRVSuTVjXT5pgs4jILbcvVKDaRCLEfCyLpNvt8lshqjohrBG1mXlw25uOlaRhY1zgRXeOuH8lel3EEQllPpnLMXduZ3zXGggvuRLT0S9kVFji4eruAdcYOYi80dtLjSAM56ksc/FNAHXzgr/0XUF8hXQAWWe1Wqb/MDG/vyzXzejd22XrIp+3BZ0DzSg2P9uGpS2E4iKex3z+J1i7X7v/8YriB+7w57Ybq4sNeSO1RPN3W042KjX0jAtFqbEI8/0FWT0doIuoZOTiozV1vjwu6c50aeSsnAw8lvvTePGTIEwObeTZbTT73S78gisZnFkcMfLdXOTjP41YEcuLvs4tZDzHDEHoGD/zjtEpcdidI8XwHkYFWohQNXZvDK+P7c8g3XKDmxb7iOX7rstHDIY943Ps8DgUtr8E5WN4XZCDWVrDi/dRvk3tUNyl1bzFix99dhl3pB/aFy9gsc/+DMfTg2f8DxJYiaen2mMg+qolkRbyOJUyRt4GsOJPhdAr9diaa0869Ts/ZNEv1ee2QTjt24zt9WXBWSMnO436ZdTHGjO2hSuqUzmy4Bq9A7iFoeGMDtwqaVg5Z3nnlb4P0wZes08gy31tJ/gS5j/VAYldn1cHGJSYxnuCaxEQVSAXGy0i0LrTlX1DsZNKdfTqJ4RMuxvO+AHOF91OtDOqiVrVnHQzTxGEo=";
    const FIXTURE_V2_RECOVERY: &str = "AEV-2U9M-DRN5-4LHA-DK8U-836Y-ECTG";

    fn fixture_store(name: &str) -> VaultStore {
        use base64::{engine::general_purpose::STANDARD, Engine};
        let store = temp_store(name);
        let bytes = STANDARD.decode(FIXTURE_V2_B64).expect("fixture b64");
        assert_eq!(bytes[4], 2, "fixture must be a v2 file");
        std::fs::write(&store.path, &bytes).expect("write fixture");
        store
    }

    #[test]
    fn v2_fixture_opens_with_both_credentials_and_migrates() {
        let store = fixture_store("fixture-v2");
        let s = store
            .unlock_password("correct horse battery staple 9!")
            .expect("fixture unlock");
        let back: Value = serde_json::from_str(&s.last_payload).expect("payload");
        assert_eq!(back["entries"][0]["title"], "GitHub");
        assert_eq!(back["entries"][1]["cardNumber"], "4111111111111111");
        assert!(s.upgrade_note.is_some(), "migration must be reported");
        drop(s);
        // The file on disk is v3 now, and both credentials work.
        let bytes = std::fs::read(&store.path).expect("read migrated");
        assert_eq!(bytes[4], 3);
        assert!(store
            .unlock_password("correct horse battery staple 9!")
            .is_ok());
        assert!(store.unlock_recovery(FIXTURE_V2_RECOVERY).is_ok());
        // A second unlock has nothing left to upgrade.
        let s2 = store
            .unlock_password("correct horse battery staple 9!")
            .expect("second unlock");
        assert!(s2.upgrade_note.is_none());
    }

    #[test]
    fn v3_header_damage_is_corruption_not_wrong_password() {
        let store = temp_store("v3-header-damage");
        let (session, _) = store
            .create("correct horse battery staple 9!")
            .expect("create");
        drop(session);
        // Flip a byte in the payload nonce (offset 10): the
        // header hash catches it at parse time — CorruptVault,
        // and the throttle records NOTHING.
        let mut bytes = std::fs::read(&store.path).expect("read");
        bytes[10] ^= 0xFF;
        std::fs::write(&store.path, &bytes).expect("damage");
        // Fresh create leaves a backup copy; remove it so the
        // fallback cannot mask the primary's verdict.
        let _ = std::fs::remove_file(store.backup_path());
        let err = store
            .unlock_password("correct horse battery staple 9!")
            .expect_err("damaged header must fail");
        assert!(matches!(err, VaultError::CorruptVault(_)), "got: {err}");
        let (attempts, _) = store.throttle_status();
        assert_eq!(attempts, 0, "header damage must not feed the throttle");
    }

    #[test]
    fn v3_cross_generation_payload_splice_fails() {
        let store = temp_store("v3-splice");
        let (mut session, _) = store
            .create("correct horse battery staple 9!")
            .expect("create");
        store
            .save(&mut session, &payload_with_title("First"))
            .expect("save v1");
        store
            .save(&mut session, &payload_with_title("Second"))
            .expect("save v2");
        drop(session);
        // Splice: current header (slots + generation + MAC) with
        // the backup file's ciphertext. The generation bound into
        // the payload AAD no longer matches the backup payload, so
        // the old contents cannot be rolled back under the
        // current header — even across a password change, which
        // is exactly the case the bare v2 AAD allowed.
        let cur = std::fs::read(&store.path).expect("read cur");
        let bak = std::fs::read(store.backup_path()).expect("read bak");
        let mut spliced = cur[..344].to_vec();
        spliced.extend_from_slice(&bak[344..]);
        std::fs::write(&store.path, &spliced).expect("write splice");
        // Also remove the .bak so the fallback cannot mask the verdict.
        let _ = std::fs::remove_file(store.backup_path());
        let err = store
            .unlock_password("correct horse battery staple 9!")
            .expect_err("splice must fail");
        assert!(matches!(err, VaultError::CorruptVault(_)), "got: {err}");
    }

    #[test]
    fn v3_hostile_kdf_params_rejected_at_parse() {
        let store = temp_store("v3-hostile-params");
        let (session, _) = store
            .create("correct horse battery staple 9!")
            .expect("create");
        drop(session);
        // Password slot's m_kib lives at offset 47 in v3
        // (4+1+24+1+16 header, then kdf id at 46, m at 47..51).
        // Set it huge AND repair the unkeyed header hash (at
        // offset 280, after both 117-byte slots), so the parse
        // reaches the parameter bounds check itself: it must
        // reject before any derivation is attempted.
        let mut bytes = std::fs::read(&store.path).expect("read");
        bytes[47..51].copy_from_slice(&(512u32 * 1024 * 1024).to_le_bytes());
        let hash = crypto::header_hash(&bytes[..280]);
        bytes[280..312].copy_from_slice(&hash);
        std::fs::write(&store.path, &bytes).expect("tamper");
        // Fresh create leaves a backup copy; remove it so the
        // fallback cannot mask the primary's verdict.
        let _ = std::fs::remove_file(store.backup_path());
        let started = std::time::Instant::now();
        let err = store
            .unlock_password("correct horse battery staple 9!")
            .expect_err("hostile params must fail");
        assert!(matches!(err, VaultError::CorruptVault(_)), "got: {err}");
        assert!(started.elapsed() < std::time::Duration::from_secs(2));
    }

    #[test]
    fn envelope_parser_never_panics_on_mutated_input() {
        // Hand-rolled mutation harness (no fuzz crates): every
        // single-byte flip and every truncation of a real v3 file
        // must produce Ok or Err from the parser — never a panic.
        let store = temp_store("mutate");
        let (session, _) = store
            .create("correct horse battery staple 9!")
            .expect("create");
        drop(session);
        let original = std::fs::read(&store.path).expect("read");
        assert_eq!(original[4], 3);
        for i in 0..original.len() {
            let mut mutated = original.clone();
            mutated[i] ^= 0xFF;
            let _ = parse_envelope(&mutated);
            let _ = parse_envelope(&original[..i]);
        }
        // Random garbage of assorted lengths.
        for len in [0usize, 1, 4, 5, 29, 30, 100, 343, 344, 500] {
            let garbage: Vec<u8> = (0..len).map(|i| (i * 37 + 11) as u8).collect();
            let _ = parse_envelope(&garbage);
        }
    }

    #[test]
    fn missing_primary_unlocks_from_backup() {
        // vault.dat deleted (or quarantined) with an intact
        // .bak beside it: the vault is recoverable and unlock
        // must find it, not report "no vault".
        let store = temp_store("missing-primary");
        let (mut session, _) = store
            .create("correct horse battery staple 9!")
            .expect("create");
        store
            .save(&mut session, &payload_with_title("T"))
            .expect("save v1");
        store
            .save(&mut session, &payload_with_title("T2"))
            .expect("save v2");
        assert!(store.backup_path().exists());
        std::fs::remove_file(&store.path).expect("delete primary");
        assert!(store.exists(), "a lone .bak still counts as a vault");
        let session2 = store
            .unlock_password("correct horse battery staple 9!")
            .expect("unlock falls back to the backup");
        assert!(session2.from_backup);
        let note = session2.upgrade_note.clone().expect("fallback warning");
        assert!(note.contains("backup copy"), "got: {note}");
    }

    #[test]
    fn mac_damaged_primary_repairs_on_save_and_password_change() {
        // Flip a header-MAC byte (offset 312..344) in the
        // primary: unlock falls back to the older backup, and
        // the session must still be able to save and change
        // password — the damaged primary provably belongs to
        // this vault, so writes repair it instead of looping.
        let store = temp_store("mac-damaged-primary");
        let (mut session, _) = store
            .create("correct horse battery staple 9!")
            .expect("create");
        store
            .save(&mut session, &payload_with_title("Older"))
            .expect("save older");
        store
            .save(&mut session, &payload_with_title("Newer"))
            .expect("save newer");
        drop(session);
        let mut bytes = std::fs::read(&store.path).expect("read primary");
        bytes[320] ^= 0xFF;
        std::fs::write(&store.path, &bytes).expect("damage MAC");
        let mut session = store
            .unlock_password("correct horse battery staple 9!")
            .expect("unlock from backup");
        assert!(session.from_backup);
        store
            .save(&mut session, &payload_with_title("Repaired"))
            .expect("save repairs the damaged primary");
        store
            .change_password(
                &mut session,
                "correct horse battery staple 9!",
                "brand new password 77!",
                false,
            )
            .expect("password change after repair");
        drop(session);
        assert!(
            store.unlock_password("brand new password 77!").is_ok(),
            "new password opens the repaired vault"
        );
    }

    #[test]
    fn recovery_probe_failures_never_lock_out_the_password_path() {
        // The griefing vector: garbage recovery probes through
        // a verify dialog must not escalate the shared throttle
        // and lock the owner out of password unlock.
        let store = temp_store("recovery-probe-grief");
        let (_session, _key) = store
            .create("correct horse battery staple 9!")
            .expect("create");
        for _ in 0..8 {
            assert!(!store.verify_recovery_throttled("AEV-XXXX-XXXX-XXXX-XXXX-XXXX-XXXX"));
        }
        assert!(
            store
                .unlock_password("correct horse battery staple 9!")
                .is_ok(),
            "password unlock still works after failed recovery probes"
        );
    }

    #[test]
    fn rewrap_refuses_a_foreign_envelope_swapped_mid_session() {
        // Another vault's file copied over ours mid-session:
        // change_password must refuse rather than pair our
        // slot with a payload encrypted under a different MK.
        let store = temp_store("rewrap-foreign");
        let (mut session, _) = store
            .create("correct horse battery staple 9!")
            .expect("create");
        store
            .save(&mut session, &payload_with_title("Mine"))
            .expect("save");
        let other = temp_store("rewrap-foreign-other");
        let (mut other_session, _) = other
            .create("totally different password 42!")
            .expect("create other");
        other
            .save(&mut other_session, &payload_with_title("Theirs"))
            .expect("save other");
        std::fs::copy(&other.path, &store.path).expect("swap file");
        let result = store.change_password(
            &mut session,
            "correct horse battery staple 9!",
            "brand new password 77!",
            false,
        );
        assert!(result.is_err(), "rewrap over a foreign envelope must fail");
    }

    #[test]
    fn persist_verify_decrypts_payload_not_just_header_mac() {
        // The header MAC does not cover the ciphertext: an
        // envelope with a valid header but garbage ciphertext
        // must FAIL persist verification, not land silently.
        let store = temp_store("persist-decrypt-verify");
        let (session, _) = store
            .create("correct horse battery staple 9!")
            .expect("create");
        let mut env = store.read_envelope_from(&store.path).expect("read env");
        env.ciphertext = vec![0xAB; env.ciphertext.len()];
        let err = store
            .persist_envelope(&env, &session.master_key)
            .expect_err("undecryptable payload must fail verification");
        assert!(matches!(err, VaultError::CorruptVault(_)), "got: {err}");
    }

    #[test]
    fn probes_verify_the_v3_header_mac() {
        let store = temp_store("probe-mac");
        let (_s, recovery) = store
            .create("correct horse battery staple 9!")
            .expect("create");
        assert!(store.verify_password("correct horse battery staple 9!"));
        assert!(store.verify_recovery(&recovery));
        // Flip a byte in the stored header MAC (offset 312..344
        // in a two-slot v3 file; the unkeyed hash at 280..312
        // does not cover it, so the file still parses). The
        // secrets still unwrap their slots, but a probe must
        // not call them "verified" — unlock would fail.
        let mut bytes = std::fs::read(&store.path).expect("read");
        bytes[320] ^= 0xFF;
        std::fs::write(&store.path, &bytes).expect("tamper mac");
        assert!(!store.verify_password("correct horse battery staple 9!"));
        assert!(!store.verify_recovery(&recovery));
        // And a throttled probe against the tampered header
        // records NOTHING: no credential verdict was reached.
        assert!(!store.verify_password_throttled("correct horse battery staple 9!"));
        let (attempts, _) = store.throttle_status();
        assert_eq!(attempts, 0);
    }

    #[test]
    fn throttled_probe_records_credential_failures() {
        let store = temp_store_with_lockout("throttled-probe", 30);
        let (_s, _) = store
            .create("correct horse battery staple 9!")
            .expect("create");
        for _ in 0..5 {
            assert!(!store.verify_password_throttled("wrong password here"));
        }
        let (attempts, locked_until) = store.throttle_status();
        assert_eq!(attempts, 5);
        assert!(locked_until > now_unix());
        // While locked out, even the right password is refused.
        assert!(!store.verify_password_throttled("correct horse battery staple 9!"));
    }

    #[test]
    fn reconcile_backup_restores_or_cleans_up_scratch() {
        let dir =
            std::env::temp_dir().join(format!("aethervault-test-{}-reconcile", std::process::id()));
        let _ = std::fs::create_dir_all(&dir);
        let bak = dir.join("vault.dat.bak");
        let scratch = dir.join("scratch.tmp");
        // No .bak, scratch present: scratch is the only backup
        // copy — it must be RESTORED, never deleted.
        std::fs::write(&scratch, b"only-copy").expect("write scratch");
        let _ = std::fs::remove_file(&bak);
        reconcile_backup(&bak, &scratch);
        assert!(bak.exists());
        assert_eq!(std::fs::read(&bak).expect("read bak"), b"only-copy");
        assert!(!scratch.exists());
        // .bak confirmed present: scratch is a stale duplicate
        // and is removed.
        std::fs::write(&scratch, b"stale").expect("write scratch 2");
        reconcile_backup(&bak, &scratch);
        assert!(!scratch.exists());
        assert_eq!(std::fs::read(&bak).expect("read bak 2"), b"only-copy");
    }

    #[test]
    fn envelope_flags_without_password_bit_are_rejected() {
        let store = temp_store("flags-bit0");
        let (session, _) = store
            .create("correct horse battery staple 9!")
            .expect("create");
        drop(session);
        let mut bytes = std::fs::read(&store.path).expect("read");
        // Flags byte at offset 29: clear bit0, keep recovery
        // bit, and repair the unkeyed header hash (offset 280)
        // so the flags check itself is what fires.
        bytes[29] = 0b10;
        let hash = crypto::header_hash(&bytes[..280]);
        bytes[280..312].copy_from_slice(&hash);
        let err = match parse_envelope(&bytes) {
            Ok(_) => panic!("bit0 clear must be rejected"),
            Err(e) => e,
        };
        assert!(matches!(err, VaultError::CorruptVault(_)), "got: {err}");
    }

    #[test]
    fn entry_field_reads_the_cached_payload() {
        let store = temp_store("entry-field-cache");
        let (mut session, _) = store
            .create("correct horse battery staple 9!")
            .expect("create");
        let payload = serde_json::json!({
            "entries": [{"id": "e1", "category": "login", "title": "T", "password": "first-pw"}],
            "settings": {}
        });
        store.save(&mut session, &payload).expect("save 1");
        assert_eq!(
            session
                .entry_field("e1", "password")
                .map(|v| v.to_string())
                .as_deref(),
            Some("first-pw")
        );
        // After a second save the cache follows the new payload.
        let payload2 = serde_json::json!({
            "entries": [{"id": "e1", "category": "login", "title": "T", "password": "second-pw"}],
            "settings": {}
        });
        store.save(&mut session, &payload2).expect("save 2");
        assert_eq!(
            session
                .entry_field("e1", "password")
                .map(|v| v.to_string())
                .as_deref(),
            Some("second-pw")
        );
        drop(session);
        // And after a fresh unlock it reflects the disk payload.
        let s = store
            .unlock_password("correct horse battery staple 9!")
            .expect("unlock");
        assert_eq!(
            s.entry_field("e1", "password")
                .map(|v| v.to_string())
                .as_deref(),
            Some("second-pw")
        );
    }

    #[test]
    fn keyslot_debug_redacts_key_material() {
        let store = temp_store("keyslot-debug");
        let (session, _) = store
            .create("correct horse battery staple 9!")
            .expect("create");
        let dbg = format!("{:?}", session.password_slot);
        assert!(dbg.contains("[redacted]"), "got: {dbg}");
    }

    #[test]
    fn erase_removes_vault_backup_and_throttle() {
        let store = temp_store("erase");
        let (mut session, _) = store
            .create("correct horse battery staple 9!")
            .expect("create");
        store
            .save(&mut session, &payload_with_title("T"))
            .expect("save v1");
        store
            .save(&mut session, &payload_with_title("T2"))
            .expect("save v2");
        assert!(store.backup_path().exists());
        store.erase().expect("erase");
        assert!(!store.exists());
        assert!(!store.backup_path().exists());
        assert!(!store.throttle_path().exists());
    }
    #[test]
    fn erase_everywhere_removes_proven_beside_copy_and_keeps_unproven() {
        // True migrated copy (same master key): goes too, so
        // the next launch cannot resurrect the vault.
        let data = temp_store("erase-everywhere-data");
        data.create("correct horse battery staple 9!")
            .expect("create data");
        let beside = temp_store("erase-everywhere-beside");
        let beside_dir = beside.path.parent().unwrap().to_path_buf();
        std::fs::copy(&data.path, &beside.path).expect("copy vault beside");
        assert_eq!(
            data.erase_everywhere("correct horse battery staple 9!", &beside_dir)
                .expect("erase everywhere"),
            BesideErase::Complete
        );
        assert!(!data.exists(), "data vault erased");
        assert!(!beside.exists(), "beside copy erased, not resurrectable");

        // Same password, DIFFERENT vault: password match is
        // not identity — kept untouched.
        let data = temp_store("erase-samepw-data");
        data.create("correct horse battery staple 9!")
            .expect("create data");
        let beside = temp_store("erase-samepw-beside");
        beside
            .create("correct horse battery staple 9!")
            .expect("create beside");
        let beside_dir = beside.path.parent().unwrap().to_path_buf();
        assert_eq!(
            data.erase_everywhere("correct horse battery staple 9!", &beside_dir)
                .expect("erase with same-password beside"),
            BesideErase::BesideKept(beside_dir.clone())
        );
        assert!(!data.exists(), "data vault erased");
        assert!(
            beside.exists(),
            "different vault kept despite same password"
        );

        // Different credential: the beside copy is a
        // different vault as far as proof goes — kept
        // untouched, marked so migration cannot restore it.
        let data = temp_store("erase-kept-data");
        data.create("correct horse battery staple 9!")
            .expect("create data");
        let beside = temp_store("erase-kept-beside");
        beside
            .create("different passphrase entirely 7!")
            .expect("create beside");
        let beside_dir = beside.path.parent().unwrap().to_path_buf();
        let data_dir = data.path.parent().unwrap().to_path_buf();
        assert_eq!(
            data.erase_everywhere("correct horse battery staple 9!", &beside_dir)
                .expect("erase with kept beside"),
            BesideErase::BesideKept(beside_dir.clone())
        );
        assert!(!data.exists(), "data vault erased");
        assert!(beside.exists(), "unproven beside copy kept");
        assert_eq!(
            crate::install::migrate(&beside_dir, &data_dir),
            crate::install::Migration::ErasedBesideKept,
            "kept copy must not migrate back to life"
        );
        assert!(!data.exists(), "still erased after migration attempt");
    }

    #[test]
    fn default_payload_palette_is_violet() {
        assert_eq!(default_payload()["settings"]["palette"], "violet");
    }

    #[test]
    fn password_change_and_recovery_rotation_kill_old_credential_in_backup() {
        // .bak must not keep the rotated-out credential.
        let store = temp_store("m1-rewrap-bak");
        let (mut session, old_key) = store
            .create("correct horse battery staple 9!")
            .expect("create");
        store
            .save(&mut session, &payload_with_title("T"))
            .expect("save v1");
        store
            .save(&mut session, &payload_with_title("T2"))
            .expect("save v2");
        assert!(store.backup_path().exists());
        session.version = FORMAT_VERSION; // L1: stale session state
        store
            .change_password(
                &mut session,
                "correct horse battery staple 9!",
                "brand new passphrase 42!",
                false,
            )
            .expect("change");
        assert_eq!(session.version, FORMAT_VERSION_V3, "L1 version sync");
        assert_eq!(
            std::fs::read(&store.path).expect("primary"),
            std::fs::read(store.backup_path()).expect("bak"),
            ".bak synced to the new envelope"
        );
        let new_key = store.rotate_recovery_key(&mut session).expect("rotate");
        assert_eq!(
            std::fs::read(&store.path).expect("primary 2"),
            std::fs::read(store.backup_path()).expect("bak 2")
        );
        drop(session);
        // With the primary gone, only .bak remains: old
        // credentials must be dead there too.
        std::fs::remove_file(&store.path).expect("delete primary");
        assert!(store
            .unlock_password("correct horse battery staple 9!")
            .is_err());
        assert!(store.unlock_recovery(&old_key).is_err());
        assert!(store.unlock_password("brand new passphrase 42!").is_ok());
        assert!(store.unlock_recovery(&new_key).is_ok());
    }

    #[test]
    fn landed_write_verify_failure_is_success_with_warning() {
        // rename landed + bytes pre-verified => a failing
        // re-read must not report failure (callers would
        // diverge disk from session / lose the recovery key).
        let mut attempts = 0;
        let verified = verify_landed(|| {
            attempts += 1;
            Err(VaultError::CorruptVault("torn re-read".into()))
        });
        assert_eq!(attempts, 2, "one retry, then success-with-warning");
        assert!(!verified, "unverified outcome surfaces to the caller");
        assert!(verify_landed(|| Ok(())));
    }

    #[test]
    fn save_refuses_foreign_swapped_vault_and_preserves_both_files() {
        // Regression case.
        let store = temp_store("m3-foreign-save");
        let (mut session, _) = store
            .create("correct horse battery staple 9!")
            .expect("create");
        store
            .save(&mut session, &payload_with_title("Mine"))
            .expect("save");
        store
            .save(&mut session, &payload_with_title("Mine2"))
            .expect("save2");
        let bak_before = std::fs::read(store.backup_path()).expect("bak before");
        let other = temp_store("m3-foreign-save-other");
        let (mut other_session, _) = other
            .create("totally different password 42!")
            .expect("create other");
        other
            .save(&mut other_session, &payload_with_title("Theirs"))
            .expect("save other");
        std::fs::copy(&other.path, &store.path).expect("swap file");
        let swapped = std::fs::read(&store.path).expect("swapped bytes");
        let err = store
            .save(&mut session, &payload_with_title("Overwrite"))
            .expect_err("foreign vault must refuse save");
        assert!(
            err.to_string().contains("doesn't match this vault"),
            "{err}"
        );
        assert_eq!(std::fs::read(&store.path).expect("primary after"), swapped);
        assert_eq!(
            std::fs::read(store.backup_path()).expect("bak after"),
            bak_before,
            "backup preserved untouched"
        );
    }

    #[test]
    fn save_repairs_corrupt_primary_without_rotating_it_over_backup() {
        let store = temp_store("m3-repair-save");
        let (mut session, _) = store
            .create("correct horse battery staple 9!")
            .expect("create");
        store
            .save(&mut session, &payload_with_title("First"))
            .expect("save v1");
        store
            .save(&mut session, &payload_with_title("Second"))
            .expect("save v2");
        let bak_before = std::fs::read(store.backup_path()).expect("bak before");
        let mut bytes = std::fs::read(&store.path).expect("read primary");
        let last = bytes.len() - 1;
        bytes[last] ^= 0xFF;
        std::fs::write(&store.path, &bytes).expect("corrupt primary");
        store
            .save(&mut session, &payload_with_title("Repaired"))
            .expect("save repairs corrupt primary");
        assert_eq!(
            std::fs::read(store.backup_path()).expect("bak after"),
            bak_before,
            "corrupt primary never rotated over the good backup"
        );
        drop(session);
        let s = store
            .unlock_password("correct horse battery staple 9!")
            .expect("unlock repaired");
        let back: Value = serde_json::from_str(&s.last_payload).expect("payload");
        assert_eq!(back["entries"][0]["title"], "Repaired");
    }

    #[test]
    fn change_password_current_probe_is_throttle_gated_and_recorded() {
        // Regression case.
        let store = temp_store_with_lockout("m4-change-probe", 30);
        let (mut session, _) = store
            .create("correct horse battery staple 9!")
            .expect("create");
        for _ in 0..5 {
            assert!(store
                .change_password(
                    &mut session,
                    "wrong current password",
                    "brand new passphrase 42!",
                    false
                )
                .is_err());
        }
        let (attempts, locked_until) = store.throttle_status();
        assert_eq!(attempts, 5);
        assert!(locked_until > now_unix());
        // Even the correct current password is gated now.
        let err = store
            .change_password(
                &mut session,
                "correct horse battery staple 9!",
                "brand new passphrase 42!",
                false,
            )
            .expect_err("lockout gates the probe");
        assert!(err.to_string().contains("try again in"), "{err}");
    }

    #[test]
    fn verify_recovery_correct_key_not_refused_by_password_lockout() {
        // aligned with unlock_recovery / erase bypass.
        let store = temp_store_with_lockout("m4-verify-recovery", 30);
        let (_session, key) = store
            .create("correct horse battery staple 9!")
            .expect("create");
        for _ in 0..5 {
            assert!(store.unlock_password("wrong password here").is_err());
        }
        assert!(store.throttle_status().1 > now_unix(), "lockout active");
        assert!(
            store.verify_recovery_throttled(&key),
            "correct key verifies"
        );
        assert!(!store.verify_recovery_throttled("AEV-AAAA-AAAA-AAAA-AAAA-AAAA-AAAA"));
        assert!(
            store.throttle_status().1 > now_unix(),
            "recovery probes neither clear nor feed the lockout"
        );
    }

    #[test]
    fn corrupt_vault_erasable_with_correct_credential() {
        // header damage (hash check fails at parse) with
        // an intact slot: salvage probe proves the credential.
        let store = temp_store("m5-erase-corrupt");
        let (session, _) = store
            .create("correct horse battery staple 9!")
            .expect("create");
        drop(session);
        let _ = std::fs::remove_file(store.backup_path());
        let mut bytes = std::fs::read(&store.path).expect("read");
        bytes[10] ^= 0xFF;
        std::fs::write(&store.path, &bytes).expect("damage header");
        assert_eq!(
            store.check_erase_credential("correct horse battery staple 9!"),
            EraseCredential::Proven
        );
        store.erase().expect("erase corrupt vault");
        assert!(!store.exists());
        // Too damaged to judge: truncated file, no backup.
        let store = temp_store("m5-erase-unprovable");
        let (session, _) = store
            .create("correct horse battery staple 9!")
            .expect("create2");
        drop(session);
        let _ = std::fs::remove_file(store.backup_path());
        let bytes = std::fs::read(&store.path).expect("read2");
        std::fs::write(&store.path, &bytes[..60]).expect("truncate");
        assert_eq!(
            store.check_erase_credential("correct horse battery staple 9!"),
            EraseCredential::Unprovable
        );
    }

    #[test]
    fn erase_reports_failure_when_files_remain() {
        // vault.dat as a directory cannot be remove_file'd.
        let store = temp_store("m5-erase-remaining");
        let (session, _) = store
            .create("correct horse battery staple 9!")
            .expect("create");
        drop(session);
        std::fs::remove_file(&store.path).expect("remove file");
        std::fs::create_dir(&store.path).expect("mkdir vault.dat");
        let err = store
            .erase()
            .expect_err("erase must report remaining files");
        assert!(err.to_string().contains("couldn't delete"), "{err}");
        assert!(err.to_string().contains("vault.dat"), "{err}");
        let _ = std::fs::remove_dir(&store.path);
    }

    #[test]
    fn primary_payload_corrupt_plus_backup_wrong_creds_reports_damage() {
        // password proven on primary, payload damaged,
        // backup still holds the OLD password. The verdict is
        // damage — not wrong-password, and no throttle record.
        let store = temp_store("m6-damage-not-wrong-pw");
        let (mut session, _) = store
            .create("correct horse battery staple 9!")
            .expect("create");
        store
            .save(&mut session, &payload_with_title("T"))
            .expect("save v1");
        store
            .save(&mut session, &payload_with_title("T2"))
            .expect("save v2");
        let old_bak = std::fs::read(store.backup_path()).expect("old bak");
        store
            .change_password(
                &mut session,
                "correct horse battery staple 9!",
                "brand new passphrase 42!",
                false,
            )
            .expect("change");
        drop(session);
        std::fs::write(store.backup_path(), &old_bak).expect("restore old bak");
        let mut bytes = std::fs::read(&store.path).expect("read primary");
        let last = bytes.len() - 1;
        bytes[last] ^= 0xFF;
        std::fs::write(&store.path, &bytes).expect("corrupt payload");
        let err = store
            .unlock_password("brand new passphrase 42!")
            .expect_err("damaged primary must fail");
        assert!(matches!(err, VaultError::CorruptVault(_)), "got: {err}");
        assert_eq!(store.throttle_status().0, 0, "no throttle record");
    }

    #[test]
    fn primary_io_error_falls_back_to_backup() {
        // L2: vault.dat unreadable (a directory stands in for a
        // locked/unreadable file) with a good .bak beside it.
        let store = temp_store("l2-io-fallback");
        let (mut session, _) = store
            .create("correct horse battery staple 9!")
            .expect("create");
        store
            .save(&mut session, &payload_with_title("First"))
            .expect("save v1");
        store
            .save(&mut session, &payload_with_title("Second"))
            .expect("save v2");
        drop(session);
        std::fs::remove_file(&store.path).expect("remove primary");
        std::fs::create_dir(&store.path).expect("mkdir vault.dat");
        let s = store
            .unlock_password("correct horse battery staple 9!")
            .expect("unlock falls back on IO error");
        assert!(s.from_backup);
        let back: Value = serde_json::from_str(&s.last_payload).expect("payload");
        assert_eq!(back["entries"][0]["title"], "First");
        drop(s);
        let _ = std::fs::remove_dir(&store.path);
    }

    #[test]
    fn backup_import_success_preserves_throttle_and_short_ct_is_structural() {
        // L9.
        let store = temp_store_with_lockout("l9-import-reset", 30);
        let (_session, _) = store
            .create("correct horse battery staple 9!")
            .expect("create");
        let doc =
            backup::export_backup(r#"{"entries":[]}"#, "export passphrase 42!").expect("export");
        for _ in 0..4 {
            assert!(store.unlock_password("wrong password here").is_err());
        }
        assert_eq!(store.throttle_status().0, 4);
        // Truncated ciphertext: structural, no 5th failure.
        let mut v: Value = serde_json::from_str(&doc).expect("doc json");
        use base64::{engine::general_purpose::STANDARD, Engine};
        v["ciphertext"] = serde_json::json!(STANDARD.encode([0u8; 8]));
        assert!(store
            .import_backup_throttled(&v.to_string(), "export passphrase 42!")
            .is_err());
        assert_eq!(
            store.throttle_status().0,
            4,
            "structural failure not recorded"
        );
        // Successful import must NOT clear the bucket: it
        // proves the backup password, not the vault's.
        assert!(store
            .import_backup_throttled(&doc, "export passphrase 42!")
            .is_ok());
        assert_eq!(store.throttle_status().0, 4, "success preserves failures");
        // One more wrong unlock trips the lockout.
        assert!(store.unlock_password("wrong password here").is_err());
        assert!(store.throttle_status().1 > now_unix(), "lockout engaged");
    }

    fn make_bw_export(password: &str, plaintext: &str) -> String {
        use aes::Aes256;
        use base64::{engine::general_purpose::STANDARD, Engine};
        use cbc::cipher::{block_padding::Pkcs7, BlockEncryptMut, KeyIvInit};
        use hkdf::Hkdf;
        use hmac::{Hmac, Mac};
        use sha2::Sha256;
        type HmacSha256 = Hmac<Sha256>;
        let salt = "test@example.com";
        let mut kdf_key = [0u8; 32];
        pbkdf2::pbkdf2::<HmacSha256>(password.as_bytes(), salt.as_bytes(), 100_000, &mut kdf_key)
            .unwrap();
        let hk = Hkdf::<Sha256>::from_prk(&kdf_key).unwrap();
        let mut enc_key = [0u8; 32];
        let mut mac_key = [0u8; 32];
        hk.expand(b"enc", &mut enc_key).unwrap();
        hk.expand(b"mac", &mut mac_key).unwrap();
        let iv = [7u8; 16];
        let mut buf = plaintext.as_bytes().to_vec();
        buf.resize(buf.len() + 16, 0);
        let ct_len = cbc::Encryptor::<Aes256>::new((&enc_key).into(), (&iv).into())
            .encrypt_padded_mut::<Pkcs7>(&mut buf, plaintext.len())
            .unwrap()
            .len();
        buf.truncate(ct_len);
        let mut h = HmacSha256::new_from_slice(&mac_key).unwrap();
        h.update(&iv);
        h.update(&buf);
        let mac = h.finalize().into_bytes();
        serde_json::json!({
            "encrypted": true,
            "kdfType": 0,
            "kdfIterations": 100_000,
            "salt": salt,
            "data": format!(
                "2.{}|{}|{}",
                STANDARD.encode(iv),
                STANDARD.encode(&buf),
                STANDARD.encode(mac)
            ),
        })
        .to_string()
    }

    #[test]
    fn bitwarden_decrypt_is_throttle_gated_and_recorded() {
        // same bucket as backup import / unlock.
        let store = temp_store_with_lockout("m4-bw-throttle", 30);
        let (_session, _) = store
            .create("correct horse battery staple 9!")
            .expect("create");
        let export = make_bw_export("export-pw", "{\"items\":[]}");
        // Structural failures never record.
        for _ in 0..5 {
            assert!(store
                .decrypt_bitwarden_export_throttled("{\"encrypted\":false}", "x")
                .is_err());
        }
        assert_eq!(store.throttle_status().0, 0);
        // Wrong export password records; five lock the bucket.
        for _ in 0..5 {
            assert!(store
                .decrypt_bitwarden_export_throttled(&export, "nope")
                .is_err());
        }
        assert!(store.throttle_status().1 > now_unix());
        // Even the right export password is gated now.
        let err = store
            .decrypt_bitwarden_export_throttled(&export, "export-pw")
            .expect_err("lockout gates bitwarden decrypt");
        assert!(err.to_string().contains("try again in"), "{err}");
    }
    // ---- Regression tests ----

    fn weak_params() -> KdfParams {
        KdfParams {
            m_kib: 8 * 1024,
            t: 1,
            p: 1,
        }
    }

    #[test]
    fn slot_strengthening_syncs_backup_and_kills_weak_params() {
        // strengthening must not rotate the weak envelope
        // into .bak — neither file may keep the weak params.
        let store = temp_store("m1-strengthen-bak");
        let (mut session, _) = store
            .create("correct horse battery staple 9!")
            .expect("create");
        store
            .save(&mut session, &payload_with_title("T"))
            .expect("save");
        // Rewrite both copies with a below-floor password slot.
        let mut env = store.read_envelope_from(&store.path).expect("read env");
        env.password_slot = KeySlot::create_with_params(
            "correct horse battery staple 9!",
            session.master_key.expose(),
            SLOT_PASSWORD_AAD,
            weak_params(),
        )
        .expect("weak slot");
        assert!(env.password_slot.params.below_floor());
        let weak_bytes = serialize_envelope(&env, &session.master_key).expect("serialize");
        std::fs::write(&store.path, &weak_bytes).expect("write weak primary");
        std::fs::write(store.backup_path(), &weak_bytes).expect("write weak bak");
        drop(session);

        let session = store
            .unlock_password("correct horse battery staple 9!")
            .expect("unlock weak");
        let note = session.upgrade_note.clone().expect("strengthened note");
        assert!(note.contains("strengthened"), "{note}");
        assert!(!note.contains("vault.dat.bak"), "clean sync: {note}");
        assert_eq!(session.password_slot.params, KdfParams::DEFAULT);
        drop(session);
        for path in [store.path.clone(), store.backup_path()] {
            let env = store.read_envelope_from(&path).expect("read upgraded");
            assert_eq!(
                env.password_slot.params,
                KdfParams::DEFAULT,
                "weak params survive in {}",
                path.display()
            );
        }
        assert_eq!(
            std::fs::read(&store.path).expect("primary"),
            std::fs::read(store.backup_path()).expect("bak"),
            ".bak synced to the strengthened envelope"
        );
    }

    #[test]
    fn strengthening_with_unwritable_backup_warns_in_note() {
        // .bak cannot be synced or removed (a
        // directory stands in) — the primary still strengthens,
        // and the note must warn instead of claiming clean.
        let store = temp_store("m1-strengthen-bak-stale");
        let (mut session, _) = store
            .create("correct horse battery staple 9!")
            .expect("create");
        store
            .save(&mut session, &payload_with_title("T"))
            .expect("save");
        let mut env = store.read_envelope_from(&store.path).expect("read env");
        env.password_slot = KeySlot::create_with_params(
            "correct horse battery staple 9!",
            session.master_key.expose(),
            SLOT_PASSWORD_AAD,
            weak_params(),
        )
        .expect("weak slot");
        let weak_bytes = serialize_envelope(&env, &session.master_key).expect("serialize");
        std::fs::write(&store.path, &weak_bytes).expect("write weak primary");
        std::fs::remove_file(store.backup_path()).expect("remove bak");
        std::fs::create_dir(store.backup_path()).expect("bak as directory");
        drop(session);

        let session = store
            .unlock_password("correct horse battery staple 9!")
            .expect("unlock weak");
        let note = session.upgrade_note.clone().expect("note");
        assert!(note.contains("strengthened"), "{note}");
        assert!(note.contains("vault.dat.bak"), "stale bak warned: {note}");
        assert!(note.contains("Delete vault.dat.bak"), "{note}");
        drop(session);
        let env = store.read_envelope_from(&store.path).expect("primary");
        assert_eq!(env.password_slot.params, KdfParams::DEFAULT);
        let _ = std::fs::remove_dir(store.backup_path());
    }

    #[test]
    fn rewrap_backup_sync_failure_refuses_and_changes_nothing() {
        // .bak cannot be updated or removed — the change
        // is refused BEFORE anything moves, with a message
        // naming the backup, and the old credentials still work.
        let store = temp_store("m2-rewrap-bak-refuse");
        let (mut session, old_key) = store
            .create("correct horse battery staple 9!")
            .expect("create");
        store
            .save(&mut session, &payload_with_title("T"))
            .expect("save");
        std::fs::remove_file(store.backup_path()).expect("remove bak");
        std::fs::create_dir(store.backup_path()).expect("bak as directory");

        let err = store
            .change_password(
                &mut session,
                "correct horse battery staple 9!",
                "brand new passphrase 42!",
                false,
            )
            .expect_err("change must refuse");
        assert!(err.to_string().contains("Nothing was changed"), "{err}");
        assert!(err.to_string().contains("vault.dat.bak"), "{err}");

        let err = store
            .rotate_recovery_key(&mut session)
            .expect_err("rotation must refuse");
        assert!(err.to_string().contains("Nothing was changed"), "{err}");
        assert!(err.to_string().contains("vault.dat.bak"), "{err}");
        drop(session);

        // Old credentials untouched; the refused new password
        // does not work.
        assert!(store
            .unlock_password("correct horse battery staple 9!")
            .is_ok());
        assert!(store.unlock_recovery(&old_key).is_ok());
        assert!(store.unlock_password("brand new passphrase 42!").is_err());
        let _ = std::fs::remove_dir(store.backup_path());
    }

    #[test]
    fn credential_change_after_primary_corruption_keeps_session_payload() {
        // primary corrupt mid-session, .bak one generation
        // back — password change and recovery rotation must
        // keep the SESSION payload, never silently roll back.
        let store = temp_store("m3-corrupt-primary-rewrap");
        let (mut session, _old_key) = store
            .create("correct horse battery staple 9!")
            .expect("create");
        store
            .save(&mut session, &payload_with_title("A"))
            .expect("save A");
        store
            .save(&mut session, &payload_with_title("B"))
            .expect("save B");
        // Corrupt the primary header; .bak still holds A.
        let mut bytes = std::fs::read(&store.path).expect("read primary");
        bytes[10] ^= 0xFF;
        std::fs::write(&store.path, &bytes).expect("corrupt primary");

        store
            .change_password(
                &mut session,
                "correct horse battery staple 9!",
                "brand new passphrase 42!",
                false,
            )
            .expect("change over corrupt primary");
        drop(session);
        let session = store
            .unlock_password("brand new passphrase 42!")
            .expect("unlock new password");
        let back: Value = serde_json::from_str(&session.last_payload).expect("payload");
        assert_eq!(back["entries"][0]["title"], "B", "no rollback to A");
        drop(session);
        assert!(store
            .unlock_password("correct horse battery staple 9!")
            .is_err());

        // Same for recovery rotation, one generation further.
        let mut session = store
            .unlock_password("brand new passphrase 42!")
            .expect("unlock again");
        store
            .save(&mut session, &payload_with_title("C"))
            .expect("save C");
        let mut bytes = std::fs::read(&store.path).expect("read primary");
        bytes[10] ^= 0xFF;
        std::fs::write(&store.path, &bytes).expect("corrupt primary again");
        let new_key = store
            .rotate_recovery_key(&mut session)
            .expect("rotate over corrupt primary");
        drop(session);
        let session = store.unlock_recovery(&new_key).expect("unlock new key");
        let back: Value = serde_json::from_str(&session.last_payload).expect("payload");
        assert_eq!(back["entries"][0]["title"], "C", "no rollback to B");
    }

    #[test]
    fn credential_change_refuses_when_primary_changed_since_unlock() {
        // the file was rolled
        // back to the .bak generation behind the session.
        // Refuse with a clear message; nothing changes.
        let store = temp_store("m3-generation-mismatch");
        let (mut session, old_key) = store
            .create("correct horse battery staple 9!")
            .expect("create");
        store
            .save(&mut session, &payload_with_title("A"))
            .expect("save A");
        store
            .save(&mut session, &payload_with_title("B"))
            .expect("save B");
        std::fs::copy(store.backup_path(), &store.path).expect("roll primary back to A");

        let err = store
            .change_password(
                &mut session,
                "correct horse battery staple 9!",
                "brand new passphrase 42!",
                false,
            )
            .expect_err("change must refuse");
        assert!(
            err.to_string().contains("changed since you unlocked"),
            "{err}"
        );
        let err = store
            .rotate_recovery_key(&mut session)
            .expect_err("rotation must refuse");
        assert!(
            err.to_string().contains("changed since you unlocked"),
            "{err}"
        );
        drop(session);
        // Disk still holds A under the old credentials.
        let session = store
            .unlock_password("correct horse battery staple 9!")
            .expect("old password still works");
        let back: Value = serde_json::from_str(&session.last_payload).expect("payload");
        assert_eq!(back["entries"][0]["title"], "A");
        drop(session);
        assert!(store.unlock_recovery(&old_key).is_ok());
        assert!(store.unlock_password("brand new passphrase 42!").is_err());
    }

    #[test]
    fn save_refuses_when_disk_changed_since_unlock() {
        // Ordinary save, the rewrap_base rule: a healthy
        // primary that is no longer this session's envelope
        // (another session/copy saved, or a credential slot
        // rotated — a rewrap reuses the generation) must not
        // be silently overwritten by the stale session.
        let store = temp_store("save-generation-mismatch");
        let (mut session, _) = store
            .create("correct horse battery staple 9!")
            .expect("create");
        store
            .save(&mut session, &payload_with_title("A"))
            .expect("save A");
        store
            .save(&mut session, &payload_with_title("B"))
            .expect("save B");
        // Second session on generation B; the first then saves C.
        let mut stale = store
            .unlock_password("correct horse battery staple 9!")
            .expect("second unlock");
        store
            .save(&mut session, &payload_with_title("C"))
            .expect("save C");
        let disk_before = std::fs::read(&store.path).expect("disk before");
        let bak_before = std::fs::read(store.backup_path()).expect("bak before");
        let err = store
            .save(&mut stale, &payload_with_title("D-overwrites-C"))
            .expect_err("stale save must refuse");
        assert!(
            err.to_string().contains("changed since you unlocked"),
            "{err}"
        );
        assert!(stale.save_failed, "refused save marks save_failed");
        assert_eq!(
            std::fs::read(&store.path).expect("disk after"),
            disk_before,
            "newer disk copy untouched"
        );
        assert_eq!(
            std::fs::read(store.backup_path()).expect("bak after"),
            bak_before,
            "backup untouched"
        );
        drop(stale);
        // Slot-only change: password rotation reuses the
        // generation, so generation alone would miss it. A
        // session from before the rotation must not resurrect
        // the old slot by saving over it.
        let mut pre_rotation = store
            .unlock_password("correct horse battery staple 9!")
            .expect("unlock C");
        store
            .change_password(
                &mut session,
                "correct horse battery staple 9!",
                "brand new passphrase 42!",
                false,
            )
            .expect("rotate password");
        let err = store
            .save(&mut pre_rotation, &payload_with_title("resurrect-old-slot"))
            .expect_err("pre-rotation save must refuse");
        assert!(
            err.to_string().contains("changed since you unlocked"),
            "{err}"
        );
        drop(pre_rotation);
        drop(session);
        let session = store
            .unlock_password("brand new passphrase 42!")
            .expect("new password still opens the vault");
        let back: Value = serde_json::from_str(&session.last_payload).expect("payload");
        assert_eq!(back["entries"][0]["title"], "C", "disk payload kept");
    }

    #[test]
    fn heal_stale_backup_warning_survives_to_the_caller() {
        // Primary current, .bak weak: a failed heal sync must
        // produce the delete-the-backup warning for the caller
        // to surface (it used to be written into
        // `upgrade_note` and then overwritten by the caller).
        let store = temp_store("heal-stale-backup-warning");
        let (mut session, _) = store
            .create("correct horse battery staple 9!")
            .expect("create");
        store
            .save(&mut session, &payload_with_title("T"))
            .expect("save");
        let write_weak_bak = |store: &VaultStore, session: &Session| {
            let mut env = store.read_envelope_from(&store.path).expect("read env");
            env.password_slot = KeySlot::create_with_params(
                "correct horse battery staple 9!",
                session.master_key.expose(),
                SLOT_PASSWORD_AAD,
                weak_params(),
            )
            .expect("weak slot");
            std::fs::write(
                store.backup_path(),
                serialize_envelope(&env, &session.master_key).expect("serialize"),
            )
            .expect("write weak bak");
        };
        write_weak_bak(&store, &session);
        let warning = store
            .heal_stale_backup_with(&session, |_| {
                Err(VaultError::Validation("injected sync failure".into()))
            })
            .expect("failed heal must warn");
        assert!(warning.contains("Delete vault.dat.bak"), "{warning}");
        assert!(
            session.upgrade_note.is_none(),
            "heal returns the warning; it does not write the note itself"
        );
        // A heal that lands syncs the weak backup away and
        // warns about nothing — end to end through the
        // post-unlock caller that used to overwrite the note.
        store.post_unlock_upgrade(
            &mut session,
            "correct horse battery staple 9!",
            SLOT_PASSWORD_AAD,
            false,
        );
        assert!(session.upgrade_note.is_none(), "clean heal, no note");
        let bak_env = store
            .read_envelope_from(&store.backup_path())
            .expect("read healed bak");
        assert_eq!(bak_env.password_slot.params, KdfParams::DEFAULT);
    }

    #[test]
    fn credential_split_backup_heals_to_primary_at_unlock() {
        // Crash after .bak synced to the new recovery slot but
        // before the primary moved: primary=old key, .bak=new
        // (never shown) key. Unlocking the primary must heal
        // .bak back to the primary slots.
        let store = temp_store("credential-split");
        let (session, recovery) = store
            .create("correct horse battery staple 9!")
            .expect("create");
        let mut env = store.read_envelope_from(&store.path).expect("env");
        env.recovery_slot = Some(
            KeySlot::create(
                "AEV-XXXX-XXXX-XXXX-XXXX-XXXX-XXXX",
                session.master_key.expose(),
                SLOT_RECOVERY_AAD,
            )
            .expect("new recovery slot"),
        );
        std::fs::write(
            store.backup_path(),
            serialize_envelope(&env, &session.master_key).expect("serialize"),
        )
        .expect("write split bak");
        drop(session);
        let s = store
            .unlock_password("correct horse battery staple 9!")
            .expect("unlock primary");
        drop(s);
        let bak_env = store.read_envelope_from(&store.backup_path()).expect("bak");
        let primary = store.read_envelope_from(&store.path).expect("primary");
        assert!(bak_env
            .recovery_slot
            .as_ref()
            .unwrap()
            .same_slot(primary.recovery_slot.as_ref().unwrap()));
        // The known old recovery key opens the healed backup.
        assert!(bak_env
            .recovery_slot
            .as_ref()
            .unwrap()
            .unlock(&recovery, SLOT_RECOVERY_AAD)
            .is_ok());
    }

    #[test]
    fn post_unlock_upgrade_never_claims_false_strengthening() {
        // slot re-wrap fails — no strengthened note, no
        // session mutation; a format migration in the same
        // unlock still lands and is reported without the claim.
        let store = temp_store("l7-false-strengthened");
        let (mut session, _) = store
            .create("correct horse battery staple 9!")
            .expect("create");
        session.password_slot = KeySlot::create_with_params(
            "correct horse battery staple 9!",
            session.master_key.expose(),
            SLOT_PASSWORD_AAD,
            weak_params(),
        )
        .expect("weak slot");
        store.post_unlock_upgrade_with(
            &mut session,
            "correct horse battery staple 9!",
            SLOT_PASSWORD_AAD,
            false,
            |_, _, _| Err(VaultError::KdfFailed("injected".into())),
        );
        assert!(session.upgrade_note.is_none(), "no false note");
        assert_eq!(
            session.password_slot.params,
            weak_params(),
            "slot untouched"
        );

        // Payload that does not parse: return before mutation.
        session.last_payload = Zeroizing::new("not json".to_string());
        store.post_unlock_upgrade_with(
            &mut session,
            "correct horse battery staple 9!",
            SLOT_PASSWORD_AAD,
            false,
            |secret, mk, aad| KeySlot::create_with_params(secret, mk, aad, KdfParams::DEFAULT),
        );
        assert!(session.upgrade_note.is_none());
        assert_eq!(session.password_slot.params, weak_params(), "no mutation");

        // Format migration + failed strengthening: migration
        // note only, plus the honest retry sentence.
        session.last_payload =
            Zeroizing::new(serde_json::to_string(&default_payload()).expect("payload json"));
        session.version = FORMAT_VERSION;
        store.post_unlock_upgrade_with(
            &mut session,
            "correct horse battery staple 9!",
            SLOT_PASSWORD_AAD,
            false,
            |_, _, _| Err(VaultError::KdfFailed("injected".into())),
        );
        let note = session.upgrade_note.clone().expect("migration note");
        assert!(note.contains("upgraded to the current format"), "{note}");
        assert!(
            !note.contains("was strengthened to the current settings"),
            "no false claim: {note}"
        );
        assert!(note.contains("could not be strengthened"), "{note}");
        assert_eq!(session.version, FORMAT_VERSION_V3);
    }

    #[test]
    fn wrap_payload_bytes_unchanged_and_verify_decrypt() {
        // hand-serialized wrapper must be byte-identical
        // to the old json! form (format compat), and the
        // verify-only decrypt proves + wipes by construction.
        let payload = payload_with_title("T");
        let wrapped = wrap_payload(&payload).expect("wrap");
        let expected = serde_json::json!({ "canary": CANARY, "payload": payload });
        assert_eq!(
            &*wrapped,
            &serde_json::to_vec(&expected).expect("expected bytes")
        );

        let store = temp_store("m5-verify-decrypt");
        let (mut session, _) = store
            .create("correct horse battery staple 9!")
            .expect("create");
        store
            .save(&mut session, &payload_with_title("SecretTitle"))
            .expect("save");
        let env = store.read_envelope_from(&store.path).expect("read env");
        decrypt_payload_verify(&env, &session.master_key).expect("verify ok");
        let (mut payload, payload_str) =
            decrypt_payload(&env, &session.master_key).expect("decrypt");
        assert_eq!(payload["entries"][0]["title"], "SecretTitle");
        assert!(payload.get("canary").is_none(), "canary not in payload");
        assert!(payload_str.contains("SecretTitle"));
        wipe_json_value(&mut payload);
        assert!(payload.is_null());

        // Canary mismatch is corruption (and wipes the wrapper
        // on the error path by construction).
        let mut bad = Envelope {
            version: env.version,
            generation: env.generation,
            payload_nonce: [0u8; NONCE_LEN],
            password_slot: env.password_slot.clone(),
            recovery_slot: env.recovery_slot.clone(),
            ciphertext: Vec::new(),
            header_prefix: Vec::new(),
            header_hash: None,
            header_mac: None,
        };
        let aad = payload_aad(&bad);
        let (nonce, ct) = crypto::encrypt(
            session.master_key.expose(),
            br#"{"canary":"wrong","payload":{"entries":[]}}"#,
            &aad,
        )
        .expect("encrypt bad canary");
        bad.payload_nonce = nonce;
        bad.ciphertext = ct;
        assert!(matches!(
            decrypt_payload(&bad, &session.master_key),
            Err(VaultError::CorruptVault(_))
        ));
        assert!(decrypt_payload_verify(&bad, &session.master_key).is_err());
    }

    #[test]
    fn rotate_backup_copy_is_complete_and_leaves_no_scratch() {
        // the rotated .bak is the complete previous
        // primary (fsynced through a write handle), and no
        // temp/scratch files remain.
        let store = temp_store("m4-rotate-backup");
        let (mut session, _) = store
            .create("correct horse battery staple 9!")
            .expect("create");
        store
            .save(&mut session, &payload_with_title("A"))
            .expect("save A");
        let primary_a = std::fs::read(&store.path).expect("primary A");
        store
            .save(&mut session, &payload_with_title("B"))
            .expect("save B");
        assert_eq!(
            std::fs::read(store.backup_path()).expect("bak"),
            primary_a,
            ".bak is the complete previous generation"
        );
        let dir = store.path.parent().expect("dir");
        let leftovers: Vec<String> = std::fs::read_dir(dir)
            .expect("read dir")
            .flatten()
            .filter_map(|e| e.file_name().into_string().ok())
            .filter(|n| n.ends_with(".tmp"))
            .collect();
        assert!(leftovers.is_empty(), "temp leftovers: {leftovers:?}");
    }
    #[test]
    fn fresh_create_backup_holds_the_created_vault() {
        let store = temp_store("lanea-fresh-bak");
        let (session, _) = store
            .create("correct horse battery staple 9!")
            .expect("create");
        drop(session);
        assert_eq!(
            std::fs::read(&store.path).expect("primary"),
            std::fs::read(store.backup_path()).expect("bak"),
            "fresh vault starts with a backup copy of itself"
        );
        // And it actually unlocks when the primary is gone.
        std::fs::remove_file(&store.path).expect("remove primary");
        assert!(store
            .unlock_password("correct horse battery staple 9!")
            .is_ok());
    }

    #[test]
    fn unlock_upgrade_deferred_when_from_backup() {
        // Weak-slot backup + corrupt primary: the upgrade
        // must NOT rewrite both files from the backup
        // generation. Primary corrupt bytes and the good .bak
        // stay exactly as they were; the next save repairs.
        let store = temp_store("lanea-defer-upgrade");
        let (mut session, _) = store
            .create("correct horse battery staple 9!")
            .expect("create");
        store
            .save(&mut session, &payload_with_title("T"))
            .expect("save");
        let mut env = store.read_envelope_from(&store.path).expect("read env");
        env.password_slot = KeySlot::create_with_params(
            "correct horse battery staple 9!",
            session.master_key.expose(),
            SLOT_PASSWORD_AAD,
            weak_params(),
        )
        .expect("weak slot");
        let weak_bytes = serialize_envelope(&env, &session.master_key).expect("serialize");
        std::fs::write(store.backup_path(), &weak_bytes).expect("weak bak");
        drop(session);
        let corrupt = b"corrupt-primary-bytes".to_vec();
        std::fs::write(&store.path, &corrupt).expect("corrupt primary");

        let session = store
            .unlock_password("correct horse battery staple 9!")
            .expect("unlock from backup");
        assert!(session.from_backup, "still marked from_backup");
        assert_eq!(
            session.password_slot.params,
            weak_params(),
            "slot not strengthened yet"
        );
        let note = session.upgrade_note.clone().expect("note");
        assert!(note.contains("backup copy"), "{note}");
        assert!(note.contains("upgrade is also waiting"), "{note}");
        assert_eq!(
            std::fs::read(&store.path).expect("primary"),
            corrupt,
            "corrupt primary untouched by the deferred upgrade"
        );
        assert_eq!(
            std::fs::read(store.backup_path()).expect("bak"),
            weak_bytes,
            "good backup untouched"
        );
    }

    #[test]
    fn rewrap_refuses_when_disk_slots_changed_under_same_generation() {
        // Another copy rotated the recovery key: generation is
        // reused by rewraps, so only slot identity catches it.
        // Adopting that envelope would resurrect the old
        // recovery slot in this session's password change.
        let store = temp_store("lanea-rewrap-identity");
        let (mut session, _) = store
            .create("correct horse battery staple 9!")
            .expect("create");
        store
            .save(&mut session, &payload_with_title("T"))
            .expect("save");
        let mut other = store
            .unlock_password("correct horse battery staple 9!")
            .expect("other unlock");
        store.rotate_recovery_key(&mut other).expect("other rotate");
        drop(other);
        let err = store
            .change_password(
                &mut session,
                "correct horse battery staple 9!",
                "brand new passphrase 42!",
                false,
            )
            .expect_err("slot mismatch must refuse");
        assert!(
            err.to_string().contains("changed since you unlocked"),
            "{err}"
        );
    }

    #[test]
    fn v2_serializer_refuses_non_legacy_slots() {
        let store = temp_store("lanea-v2-serializer");
        let (session, _) = store
            .create("correct horse battery staple 9!")
            .expect("create");
        let mut env = store.read_envelope_from(&store.path).expect("read env");
        env.version = FORMAT_VERSION;
        env.password_slot.params = KdfParams {
            m_kib: 128 * 1024,
            t: 3,
            p: 4,
        };
        assert!(
            serialize_envelope(&env, &session.master_key).is_err(),
            "v2 cannot store non-LEGACY params; writing it would brick the slot"
        );
        env.password_slot.params = KdfParams::LEGACY;
        if let Some(slot) = &mut env.recovery_slot {
            slot.params = weak_params();
        }
        assert!(serialize_envelope(&env, &session.master_key).is_err());
        if let Some(slot) = &mut env.recovery_slot {
            slot.params = KdfParams::LEGACY;
        }
        assert!(serialize_envelope(&env, &session.master_key).is_ok());
    }

    #[test]
    fn crashed_rotation_scratch_reconciles_before_sweep() {
        let store = temp_store("lanea-scratch-reconcile");
        let dir = store.path.parent().expect("dir").to_path_buf();
        // Crash shape: no .bak, scratch holds the only backup.
        // Make it stale by backdating via a fresh write + the
        // reconcile's own age gate is 60 s, so simulate with
        // filetime through touch -d when available; otherwise
        // assert the fresh scratch is at least not swept.
        let scratch = dir.join(".vault.dat.bak.old.999999.0123456789abcdef.tmp");
        std::fs::write(&scratch, b"only backup copy").expect("scratch");
        let _ = std::fs::remove_file(store.backup_path());
        sweep_stale_temps(&dir);
        assert!(
            scratch.exists() || store.backup_path().exists(),
            "fresh scratch is never swept"
        );
        // Backdate it: now the sweep must restore it as .bak
        // instead of deleting the last backup.
        let backdated = std::process::Command::new("touch")
            .args(["-d", "2 minutes ago"])
            .arg(&scratch)
            .status()
            .map(|st| st.success())
            .unwrap_or(false);
        if backdated {
            sweep_stale_temps(&dir);
            assert_eq!(
                std::fs::read(store.backup_path()).expect("restored bak"),
                b"only backup copy"
            );
            assert!(!scratch.exists());
        }
        let _ = std::fs::remove_file(store.backup_path());
        let _ = std::fs::remove_file(&scratch);
    }

    #[test]
    fn erase_force_sweeps_export_temps_both_shapes() {
        let store = temp_store("lanea-erase-export-temps");
        let (session, _) = store
            .create("correct horse battery staple 9!")
            .expect("create");
        drop(session);
        let dir = store.path.parent().expect("dir").to_path_buf();
        let marked = dir.join(".aethervault-tmp-999999-0123456789abcdef-export.csv");
        let legacy = dir.join(".aethervault-recovery-key.txt.tmp-999999-0");
        let foreign = dir.join(".notes.tmp-999999-1");
        for f in [&marked, &legacy, &foreign] {
            std::fs::write(f, b"secret").expect("temp");
        }
        store.erase().expect("erase");
        assert!(!marked.exists(), "marked export temp erased");
        assert!(!legacy.exists(), "legacy export temp erased");
        assert!(foreign.exists(), "foreign file untouched");
        let _ = std::fs::remove_file(&foreign);
    }

    #[test]
    fn rotation_retry_with_unique_temps_succeeds_after_stranded_temp() {
        // First attempt's temp name is pre-planted (create_new
        // refuses); a retry reusing the same names could never
        // succeed. Fresh names per attempt fix it.
        let store = temp_store("lanea-rotation-retry");
        let (mut session, _) = store
            .create("correct horse battery staple 9!")
            .expect("create");
        store
            .save(&mut session, &payload_with_title("A"))
            .expect("save A");
        let primary_a = std::fs::read(&store.path).expect("primary A");
        let dir = store.path.parent().expect("dir").to_path_buf();
        let (tmp, scratch) = VaultStore::rotation_temp_names(&dir);
        std::fs::write(&tmp, b"planted").expect("plant temp");
        assert!(
            store
                .rotate_backup_attempt(&tmp, &store.backup_path(), &scratch)
                .is_err(),
            "planted temp refuses the attempt"
        );
        let _ = std::fs::remove_file(&tmp);
        assert!(store.rotate_backup(), "rotation succeeds on retry shape");
        assert_eq!(std::fs::read(store.backup_path()).expect("bak"), primary_a);
    }

    #[test]
    fn sync_backup_removed_outcome_warns_on_session() {
        // .bak is a directory: atomic sync cannot land, but
        // remove_file also fails on a directory, so this is
        // the Stale/Err shape. For Removed, make .bak a file
        // in a read-only... root bypasses permissions, so
        // exercise the outcome->warning mapping directly.
        let store = temp_store("lanea-removed-warning");
        let (mut session, _) = store
            .create("correct horse battery staple 9!")
            .expect("create");
        VaultStore::note_backup_outcome(&mut session, BackupOutcome::Removed);
        let warning = session.backup_warning.clone().expect("warning");
        assert!(warning.contains("no backup copy"), "{warning}");
        VaultStore::note_backup_outcome(&mut session, BackupOutcome::RotationFailed);
        assert!(session
            .backup_warning
            .as_deref()
            .is_some_and(|w| w.contains("out of date")));
        VaultStore::note_backup_outcome(&mut session, BackupOutcome::Rotated);
        assert!(session.backup_warning.is_none(), "clean outcome clears");
    }
}
