//! The vault service: the one surface the UI talks to.
//!
//! The session surface: the same gates in
//! the same order, so nothing the backend enforced is now trusted
//! to the UI. The live session sits behind a mutex; locking drops
//! it (the `SecretBox` master key zeroizes, the cached payload
//! JSON zeroizes, and the parsed payload cache has every string
//! overwritten in `Session`'s `Drop`).
//! Every call that runs Argon2id is meant to be called from a
//! worker thread (see `ui::jobs`), never from the UI thread.

use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Mutex, MutexGuard};
use std::time::Duration;

use serde_json::Value;
use zeroize::Zeroizing;

use crate::logic::strength;
use crate::model::VaultSettings;
use crate::vault::{backup, clipboard, generator, totp, Session, VaultStore};

/// What an unlock hands back: the payload and the one-time upgrade
/// notice (format migration or strengthened unlock settings).
pub struct Unlocked {
    pub payload: Value,
    pub notice: Option<String>,
}

/// The auto-lock timeout a payload's settings carry, parsed
/// with the settings layer's own rules (missing/junk = the
/// 5-minute default, explicit 0 = never, clamped). Only the
/// settings object is read — no other payload field is
/// copied to arm the clock.
fn auto_lock_minutes_of(payload: &Value) -> u32 {
    VaultSettings::from_json(payload.get("settings")).auto_lock_minutes
}

/// Throttle state for the lock screen's countdown.
#[derive(Debug, Clone, Copy, Default)]
pub struct ThrottleStatus {
    pub failed_attempts: u32,
    pub remaining_secs: i64,
}

/// Per-slot key-derivation settings, shown in Settings.
#[derive(Debug, Clone)]
pub struct SlotInfo {
    pub password_slot: String,
    pub recovery_slot: Option<String>,
    pub format_version: u8,
}

/// One TOTP reading.
#[derive(Debug, Clone)]
pub struct TotpReading {
    pub code: Zeroizing<String>,
    pub remaining_secs: u64,
    pub step: u64,
    pub steam: bool,
    /// When this code stops being current, derived from the
    /// same clock sample that generated it. The UI cache
    /// expires at this instant, not at "whenever it asked,
    /// plus the remaining seconds".
    pub valid_until_unix: u64,
}

/// Cache key for a TOTP reading: a truncated SHA-256 of the
/// secret and the parameters that shape the code. Keying the
/// UI cache on the entry id served the old code for the rest
/// of the window after the secret was edited; keying on the
/// secret itself would hold a plaintext copy in the view.
/// Only the hash is kept.
pub fn totp_cache_key(secret: &str, period: u32, digits: u32, algorithm: &str) -> u64 {
    use sha2::{Digest, Sha256};
    let mut h = Sha256::new();
    h.update(b"aethervault-totp-cache-v1");
    h.update((secret.len() as u64).to_le_bytes());
    h.update(secret.as_bytes());
    h.update(period.to_le_bytes());
    h.update(digits.to_le_bytes());
    h.update((algorithm.len() as u64).to_le_bytes());
    h.update(algorithm.as_bytes());
    let digest = h.finalize();
    u64::from_le_bytes(digest[..8].try_into().expect("8 bytes"))
}

pub type Outcome<T> = std::result::Result<T, String>;

/// Engine errors in plain words for the screen. The technical
/// wording stays in the log; the user gets what happened and
/// what to do next. `Validation` messages are written for the
/// user already, except the technical ones mapped below.
pub fn plain_error(e: &crate::errors::VaultError) -> String {
    use crate::errors::VaultError as E;
    match e {
        E::Io { .. } => "AetherVault couldn't read or save its file on this computer. Make sure the app's folder isn't read-only and no other program is using the file, then try again.".to_string(),
        E::VaultNotFound(_) => "Your vault couldn't be found on this computer. If you moved the app, put it back next to its vault file, or restore from a backup.".to_string(),
        // Keeps the word "damaged": the lock screen watches for
        // it to show the restore-from-backup guidance.
        E::CorruptVault(_) => "Your vault looks damaged and can't be opened. If you have a backup, restore from it.".to_string(),
        E::InvalidCredentials => "That master password or recovery key isn't right. Check it and try again.".to_string(),
        // No "nothing was changed" claims: these errors
        // can surface after a write landed, and telling the
        // user otherwise is how a changed password gets
        // forgotten. The engine treats landed-but-unverified
        // writes as success; anything reaching here is
        // genuinely uncertain, so the copy says to check.
        E::EncryptionFailed => "Something went wrong while locking your data. Try again, and check your vault opens before closing the app.".to_string(),
        E::DecryptionFailed => "That couldn't be opened. The password may be wrong, or the file may be damaged. Check the password and try again.".to_string(),
        E::KdfFailed(_) => "Something went wrong while checking that password. Try again.".to_string(),
        E::Serialization(_) => "Something went wrong while saving. Try again, and check your changes are there before closing the app.".to_string(),
        E::InvalidTotpSecret(msg) => plain_totp_error(msg),
        E::Clipboard(_) => "Couldn't copy that. Try again.".to_string(),
        E::Validation(msg) => plain_validation(msg),
    }
}

/// TOTP failures with the actual fix named, instead of
/// one generic "check for typos" for every cause.
fn plain_totp_error(msg: &str) -> String {
    if msg.contains("HOTP") {
        "That is a counter-based setup key, which AetherVault doesn't support. Use the time-based 2FA setup key from the site instead.".to_string()
    } else if msg.contains("missing secret") || msg.contains("empty secret") {
        "That 2FA setup key is missing the secret part. Copy the whole key from the site and try again.".to_string()
    } else if msg.contains("period") {
        "That 2FA setup key asks for a refresh time AetherVault can't use. Check the key, or enter the secret on its own.".to_string()
    } else if msg.contains("digits") {
        "That 2FA setup key asks for a code length AetherVault can't use (6 to 8 digits). Check the key, or enter the secret on its own.".to_string()
    } else if msg.contains("algorithm") {
        "That 2FA setup key uses a method AetherVault can't use. Check the key, or enter the secret on its own.".to_string()
    } else if msg.contains("only") && msg.contains("bytes") {
        "That 2FA setup key is too short to be a real one. Check you copied the whole key."
            .to_string()
    } else if msg.contains("otpauth") {
        "That doesn't look like a complete 2FA setup key. Copy the whole key from the site, or enter the secret on its own.".to_string()
    } else {
        "That 2FA setup key doesn't work. Check it for typos and try again.".to_string()
    }
}

fn plain_validation(msg: &str) -> String {
    let damaged_export = "That export file looks damaged, or it isn't the file AetherVault expected. Export it again and try once more.";
    if msg.contains("commonly breached passwords") {
        "That password has appeared in known data leaks, so it isn't safe to use. Pick a different one.".to_string()
    } else if msg.starts_with("Malformed encrypted export")
        || msg.starts_with("Unsupported encrypted export")
        || msg.starts_with("Export is missing")
        || msg.starts_with("Decrypted export")
        || msg == "The export is not valid JSON."
    {
        damaged_export.to_string()
    } else if msg.starts_with("Unsupported export KDF") || msg.starts_with("Export asks for") {
        "That export uses settings AetherVault can't open. Export it again with the standard settings and try once more.".to_string()
    } else if msg.starts_with("Export is ") && msg.contains("byte limit") {
        "That export file is too large to open.".to_string()
    } else if msg == "This Bitwarden export is not password-protected." {
        "That Bitwarden export isn't password-protected, so it can be imported directly. No password is needed.".to_string()
    } else if msg == "Incorrect backup password or corrupted backup file." {
        "That backup password isn't right, or the backup file is damaged. Check the password and try again.".to_string()
    } else if msg == "Wrong export password, or the export file is damaged." {
        "That export password isn't right, or the file is damaged. Check the password and try again.".to_string()
    } else if msg == "This vault has no recovery slot." {
        "This vault has no recovery key. Unlock with your master password instead.".to_string()
    } else if msg == "Enable at least one character class." {
        "Turn on at least one kind of character: letters, numbers, or symbols.".to_string()
    } else if msg == "Password length must be between 1 and 256." {
        "Choose a length between 1 and 256 characters.".to_string()
    } else if msg.starts_with("Password length is shorter") {
        "That length is too short for the kinds of characters you picked. Make it longer, or turn some kinds off.".to_string()
    } else if msg == "Passphrase must have between 1 and 20 words." {
        "Choose between 1 and 20 words.".to_string()
    } else if msg.starts_with("That recovery key looks incomplete") {
        "That recovery key looks incomplete. Check you copied the whole key, including the AEV at the start.".to_string()
    } else if msg.starts_with("Recovery key must be 24 characters") {
        "That recovery key isn't the right length. Check you copied the whole key.".to_string()
    } else if msg.starts_with("Recovery key contains characters outside") {
        "That recovery key contains characters that never appear in one. Check for typos: there is no letter I or O, and no 0 or 1.".to_string()
    } else {
        msg.to_string()
    }
}

pub struct Service {
    store: VaultStore,
    session: Mutex<Option<Session>>,
    /// Session epoch, bumped by every lock and erase. Unlock /
    /// create capture it before their (slow) store work and only
    /// install the resulting session if it is unchanged at the
    /// end — otherwise a lock or erase that landed mid-unlock
    /// would be silently undone by the install.
    epoch: AtomicU64,
}

const MAX_PAYLOAD_BYTES: usize = 10 * 1024 * 1024;
/// Same cap the backup importer enforces: it must stay
/// above the base64 size of a max-size payload (~13.4 MiB), or
/// a large vault's own backup is refused here before it is even
/// decrypted. One shared constant, so the gates cannot drift.
const MAX_BACKUP_BYTES: usize = backup::MAX_BACKUP_BYTES;
const _: () = assert!(
    MAX_BACKUP_BYTES > (MAX_PAYLOAD_BYTES + 16) * 4 / 3 + 4096,
    "backup import cap must fit base64 of a max-size payload"
);
const MAX_BW_EXPORT_BYTES: usize = 32 * 1024 * 1024;

impl Service {
    pub fn new(vault_path: PathBuf) -> Self {
        Self::with_store(VaultStore::new(vault_path))
    }

    pub fn with_store(store: VaultStore) -> Self {
        Self {
            store,
            session: Mutex::new(None),
            epoch: AtomicU64::new(0),
        }
    }

    fn guard(&self) -> MutexGuard<'_, Option<Session>> {
        self.session.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// Install a session and arm auto-lock from the payload
    /// that session carries, in the same step. Arming used to
    /// wait for the vault screen (`Vault::new`), so a fresh
    /// create/restore sat on the recovery-key card with
    /// MINUTES still at its process-start 0 (never) — and the
    /// card then suppressed auto-lock per frame on top. The
    /// watchdog takes the session guard to lock, so arming
    /// under it means it can never see a live session with a
    /// stale timeout or activity clock. `set_minutes` also
    /// notes activity, starting the idle clock at install.
    fn install(
        &self,
        session: Session,
        epoch_at_start: u64,
        auto_lock_minutes: u32,
    ) -> Outcome<()> {
        let mut guard = self.guard();
        if self.epoch.load(Ordering::SeqCst) != epoch_at_start {
            return Err(
                "Unlocking was cancelled because the vault was locked or erased. Try again."
                    .to_string(),
            );
        }
        crate::autolock::set_minutes(auto_lock_minutes);
        *guard = Some(session);
        Ok(())
    }

    pub fn vault_exists(&self) -> bool {
        self.store.exists()
    }

    pub fn is_unlocked(&self) -> bool {
        self.guard().is_some()
    }

    /// Take the pending backup warning (stale/removed/
    /// un-rotated `vault.dat.bak`), if the last write left
    /// one. The save itself succeeded, so this is a toast,
    /// not an error; taking it clears it.
    pub fn take_backup_warning(&self) -> Option<String> {
        self.guard()
            .as_mut()
            .and_then(|session| session.backup_warning.take())
    }

    pub fn unlocked_via_recovery(&self) -> bool {
        self.guard()
            .as_ref()
            .is_some_and(|s| s.unlocked_via_recovery)
    }

    /// Create a vault and write `payload` into it (the setup screen
    /// passes the empty payload, the restore flow the decrypted
    /// backup). If the payload write fails the half-made vault is
    /// erased again, exactly like 1.1.0's `createNewVault`.
    /// Returns the recovery key, shown once.
    pub fn create(&self, password: &str, payload: &Value) -> Outcome<Zeroizing<String>> {
        // The payload being written is the session's final
        // payload (empty for setup, the backup's for restore),
        // so its settings arm auto-lock at install — the
        // recovery-key card that follows is covered from the
        // first second, with the restored timeout, not a
        // default and not never.
        if let Some(problem) = strength::master_password_problem(password, "Master password") {
            return Err(problem);
        }
        let epoch_at_start = self.epoch.load(Ordering::SeqCst);
        let (session, recovery_key) = self.store.create(password).map_err(|e| plain_error(&e))?;
        crate::log::line("vault created");
        if let Err(e) = self.install(session, epoch_at_start, auto_lock_minutes_of(payload)) {
            // A lock/erase landed mid-create: the vault file is
            // already persisted but this caller would never see
            // the recovery key. Roll back like the save-failure
            // path below instead of orphaning the vault.
            self.lock();
            crate::log::line("vault create rolled back: locked during create");
            return Err(match self.store.erase() {
                Ok(()) => e,
                // the vault exists and its recovery key
                // was never shown. Say so plainly — the master
                // password still opens it, and a new recovery
                // key can be made in Settings.
                Err(_) => "Your vault was created, but setup was interrupted and it couldn't be removed. Unlock it with the master password you just chose, then make a new recovery key in Settings.".to_string(),
            });
        }
        if let Err(e) = self.save(payload) {
            self.lock();
            crate::log::line("vault create rolled back: first save failed");
            return Err(match self.store.erase() {
                Ok(()) => e,
                Err(_) => "Your vault was created, but setup didn't finish and it couldn't be removed. Unlock it with the master password you just chose, then make a new recovery key in Settings.".to_string(),
            });
        }
        // The backup copy must hold the FINAL payload (the
        // restored entries), not the empty vault creation
        // persisted first and this save rotated into `.bak`:
        // a primary failure right after a restore would
        // otherwise "recover" an empty vault.
        {
            let mut guard = self.guard();
            if let Some(session) = guard.as_mut() {
                self.store.sync_backup_to_primary(session);
            }
        }
        // Hold the new key like a rotated one: quit is refused
        // and it is re-presented after a lock until the user
        // confirms it is saved. This supersedes any held key
        // from a previous vault.
        crate::autolock::hold_recovery_key(&recovery_key);
        Ok(recovery_key)
    }

    fn payload_of(session: &Session) -> Outcome<Value> {
        // The session already holds the parsed payload; clone
        // it instead of re-parsing the whole plaintext JSON on
        // every unlock. The parse stays as the fallback for a
        // session whose cache is not an object, with the same
        // error as before.
        if session.parsed_payload.is_object() {
            return Ok(session.parsed_payload.clone());
        }
        serde_json::from_str(&session.last_payload)
            .map_err(|_| "Your vault opened, but what is inside looks damaged. Restore from a backup if you have one.".to_string())
    }

    pub fn unlock_password(&self, password: &str) -> Outcome<Unlocked> {
        let epoch_at_start = self.epoch.load(Ordering::SeqCst);
        let mut session = self.store.unlock_password(password).map_err(|e| {
            crate::log::line(&format!("unlock failed: {e}"));
            plain_error(&e)
        })?;
        crate::log::line("vault unlocked (password)");
        let payload = Self::payload_of(&session)?;
        let notice = session.upgrade_note.take();
        self.install(session, epoch_at_start, auto_lock_minutes_of(&payload))?;
        Ok(Unlocked { payload, notice })
    }

    pub fn unlock_recovery(&self, key: &str) -> Outcome<Unlocked> {
        let epoch_at_start = self.epoch.load(Ordering::SeqCst);
        let mut session = self.store.unlock_recovery(key).map_err(|e| {
            crate::log::line(&format!("recovery unlock failed: {e}"));
            plain_error(&e)
        })?;
        crate::log::line("vault unlocked (recovery key)");
        let payload = Self::payload_of(&session)?;
        let notice = session.upgrade_note.take();
        self.install(session, epoch_at_start, auto_lock_minutes_of(&payload))?;
        Ok(Unlocked { payload, notice })
    }

    pub fn throttle_status(&self) -> ThrottleStatus {
        let (failed_attempts, locked_until) = self.store.throttle_status();
        let now = crate::vault::now_unix();
        ThrottleStatus {
            failed_attempts,
            remaining_secs: (locked_until - now).max(0),
        }
    }

    pub fn slot_info(&self) -> Option<SlotInfo> {
        let guard = self.guard();
        let session = guard.as_ref()?;
        Some(SlotInfo {
            password_slot: session.password_slot.params.describe(),
            recovery_slot: session.recovery_slot.as_ref().map(|s| s.params.describe()),
            format_version: session.version,
        })
    }

    /// Throttled password probe (an unthrottled probe would be a
    /// password oracle around the unlock lockout).
    pub fn verify_password(&self, password: &str) -> bool {
        self.store.verify_password_throttled(password)
    }

    pub fn verify_recovery(&self, key: &str) -> bool {
        self.store.verify_recovery_throttled(key)
    }

    /// Mark the live session's last save as failed, unless a
    /// lock/erase (epoch move) already replaced it — marking
    /// a fresh session for a stale save's failure would block
    /// its backups for no reason.
    fn mark_save_failed(&self, epoch_at_start: u64) {
        // Guard first, then epoch: checking epoch before taking
        // the guard let a lock+unlock slip in between and mark
        // the fresh session for a stale save.
        let mut guard = self.guard();
        if self.epoch.load(Ordering::SeqCst) != epoch_at_start {
            return;
        }
        if let Some(session) = guard.as_mut() {
            session.save_failed = true;
        }
    }

    /// Persist the payload. Same shape and size gates as 1.1.0.
    /// A gate refusal is still a FAILED SAVE: the interface
    /// already applied the edit, so `save_failed` must be set
    /// or `export_backup` would hand out the stale on-disk
    /// payload as if it included the refused change.
    pub fn save(&self, payload: &Value) -> Outcome<()> {
        let epoch_at_start = self.epoch.load(Ordering::SeqCst);
        if !self.is_unlocked() {
            return Err("Vault is locked.".to_string());
        }
        if !payload.is_object() || !payload.get("entries").is_some_and(Value::is_array) {
            self.mark_save_failed(epoch_at_start);
            return Err("Those changes couldn't be saved. Try again.".to_string());
        }
        // Serialize ONCE, into a capped buffer: the length is
        // the size gate, and the same string is handed to the
        // store for the wrap and the session cache. (This used
        // to serialize to a counting writer for the gate, then
        // the store serialized again for the cache and a third
        // time for the wrap.) The cap keeps the refusal of an
        // over-size payload from allocating its full string.
        struct CappedWriter {
            buf: Vec<u8>,
            overflow: bool,
        }
        impl std::io::Write for CappedWriter {
            fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
                if self.buf.len() + buf.len() > MAX_PAYLOAD_BYTES {
                    self.overflow = true;
                    return Err(std::io::Error::new(
                        std::io::ErrorKind::WriteZero,
                        "payload over size cap",
                    ));
                }
                self.buf.extend_from_slice(buf);
                Ok(buf.len())
            }
            fn flush(&mut self) -> std::io::Result<()> {
                Ok(())
            }
        }
        let mut writer = CappedWriter {
            buf: Vec::new(),
            overflow: false,
        };
        if serde_json::to_writer(&mut writer, payload).is_err() {
            // Partial plaintext must not drop un-wiped.
            zeroize::Zeroize::zeroize(&mut writer.buf);
            self.mark_save_failed(epoch_at_start);
            return Err(if writer.overflow {
                "Your vault has grown too large to save. Remove some entries and try again."
                    .to_string()
            } else {
                "Those changes couldn't be saved. Try again.".to_string()
            });
        }
        // serde_json writes valid UTF-8 by construction.
        let payload_str = match String::from_utf8(writer.buf) {
            Ok(text) => zeroize::Zeroizing::new(text),
            Err(e) => {
                let mut buf = e.into_bytes();
                zeroize::Zeroize::zeroize(&mut buf);
                self.mark_save_failed(epoch_at_start);
                return Err("Those changes couldn't be saved. Try again.".to_string());
            }
        };
        let mut guard = self.guard();
        // Epoch recheck under the guard: a lock/erase + fresh
        // unlock during serialization must not receive this
        // stale payload into the new session.
        if self.epoch.load(Ordering::SeqCst) != epoch_at_start {
            return Err(
                "Those changes couldn't be saved because the vault was locked or replaced. Unlock it and try again."
                    .to_string(),
            );
        }
        let Some(session) = guard.as_mut() else {
            return Err("Vault is locked.".to_string());
        };
        self.store
            .save_serialized(session, payload, payload_str)
            .map_err(|e| {
                crate::log::line(&format!("vault save failed: {e}"));
                plain_error(&e)
            })
    }

    /// Drop the session and sweep the tracked clipboard secret.
    /// Shared by the Lock button, Ctrl+L, the tray and the window
    /// close path.
    pub fn lock(&self) {
        self.epoch.fetch_add(1, Ordering::SeqCst);
        *self.guard() = None;
        clipboard::clear_tracked_secret();
    }

    /// Lock only if `still_due` holds under the session guard
    /// (the auto-lock watchdog's race-free check). Returns whether
    /// a live session was dropped.
    pub fn lock_if(&self, still_due: impl FnOnce() -> bool) -> bool {
        let mut guard = self.guard();
        if !still_due() || guard.is_none() {
            return false;
        }
        self.epoch.fetch_add(1, Ordering::SeqCst);
        *guard = None;
        drop(guard);
        // Auto-lock sweeps the tracked clipboard secret exactly
        // like lock(): leaving it would keep a copied password
        // available after the vault locked.
        clipboard::clear_tracked_secret();
        true
    }

    pub fn change_password(&self, current: &str, new_password: &str) -> Outcome<()> {
        if let Some(problem) =
            strength::master_password_problem(new_password, "New master password")
        {
            return Err(problem);
        }
        let mut guard = self.guard();
        let Some(session) = guard.as_mut() else {
            return Err("Vault is locked.".to_string());
        };
        let via_recovery = session.unlocked_via_recovery;
        self.store
            .change_password(session, current, new_password, via_recovery)
            .map_err(|e| plain_error(&e))?;
        crate::log::line("master password changed");
        Ok(())
    }

    pub fn regenerate_recovery_key(&self) -> Outcome<Zeroizing<String>> {
        let mut guard = self.guard();
        let Some(session) = guard.as_mut() else {
            return Err("Vault is locked.".to_string());
        };
        let key = self
            .store
            .rotate_recovery_key(session)
            .map_err(|e| plain_error(&e))?;
        // Park the only copy BEFORE releasing the session guard:
        // rotation already invalidated the old key, and a lock
        // landing before the UI polls this result (hidden window,
        // auto-lock) must not destroy the new one. The hold is
        // re-presented on every unlock until acknowledged.
        crate::autolock::hold_recovery_key(&key);
        crate::log::line("recovery key rotated");
        Ok(key)
    }

    /// Encrypted backup of the payload as last saved. Refused after a
    /// failed save (the file on disk would be stale).
    pub fn export_backup(&self, password: &str) -> Outcome<String> {
        if let Some(problem) = strength::master_password_problem(password, "Backup password") {
            return Err(problem);
        }
        let payload = {
            let guard = self.guard();
            let Some(session) = guard.as_ref() else {
                return Err("Vault is locked.".to_string());
            };
            if session.save_failed {
                return Err("Your last change didn't save, so a backup now would miss it. Lock and unlock your vault, then try the backup again.".to_string());
            }
            Zeroizing::new(session.last_payload.to_string())
        };
        backup::export_backup(&payload, password).map_err(|e| plain_error(&e))
    }

    pub fn import_backup(&self, backup_json: &str, password: &str) -> Outcome<Value> {
        if backup_json.len() > MAX_BACKUP_BYTES {
            return Err("That backup file is too large to open.".to_string());
        }
        let payload_str = self
            .store
            .import_backup_throttled(backup_json, password)
            .map_err(|e| plain_error(&e))?;
        serde_json::from_str(payload_str.as_str()).map_err(|_| {
            "That backup opened, but what is inside is damaged, so it can't be restored."
                .to_string()
        })
    }

    /// Erase is irreversible, so the credential is verified in
    /// the engine (`check_erase_credential`), never trusted
    /// from the UI: either slot proves it, the password check
    /// is throttled, the recovery check bypasses the password
    /// lockout, and a damaged-but-provable vault is erasable.
    pub fn erase(&self, secret: &str) -> Outcome<()> {
        self.epoch.fetch_add(1, Ordering::SeqCst);
        match self.store.check_erase_credential(secret) {
            crate::vault::EraseCredential::Proven => {}
            crate::vault::EraseCredential::Rejected => {
                crate::log::line("erase refused: credential check failed");
                return Err(
                    "That password or recovery key doesn't match this vault, so nothing was erased."
                        .to_string(),
                );
            }
            crate::vault::EraseCredential::LockedOut => {
                crate::log::line("erase refused: password lockout active");
                return Err(
                    "Too many failed attempts, so AetherVault can't check that password yet. Wait for the lockout to end, or erase with your recovery key instead. Nothing was erased."
                        .to_string(),
                );
            }
            crate::vault::EraseCredential::Unprovable => {
                crate::log::line("erase refused: vault too damaged to check credential");
                let folder = self
                    .store
                    .path
                    .parent()
                    .map(|d| d.display().to_string())
                    .unwrap_or_else(|| "the vault folder".to_string());
                return Err(format!(
                    "Your vault looks damaged, so AetherVault can't check that password or recovery key, and nothing was erased. Restore from a backup if you have one. To start over instead, close AetherVault and delete vault.dat and vault.dat.bak in {folder} yourself."
                ));
            }
        }
        *self.guard() = None;
        clipboard::clear_tracked_secret();
        // Erase the beside-exe copy a managed install
        // migrated from as well, when the same credential
        // proves it — otherwise the next launch would
        // migrate the erased vault straight back. Only the
        // real app vault has a beside-exe copy; a store
        // pointed elsewhere (tests) erases only itself.
        let store_dir = self
            .store
            .path
            .parent()
            .map(|d| d.to_path_buf())
            .unwrap_or_else(|| PathBuf::from("."));
        let exe_dir = if crate::install::same_dir(&store_dir, &crate::vault::data_dir()) {
            crate::install::exe_dir()
        } else {
            store_dir
        };
        // a failed delete is a failed erase, reported as
        // such — never a silent success with copies remaining.
        let outcome = self.store.erase_everywhere(secret, &exe_dir).map_err(|e| {
            crate::log::line(&format!("vault erase incomplete: {e}"));
            plain_error(&e)
        })?;
        // The vault the held key opened no longer exists.
        crate::autolock::clear_recovery_hold();
        match outcome {
            crate::vault::BesideErase::Complete => {
                crate::log::line("vault erased");
                Ok(())
            }
            crate::vault::BesideErase::BesideKept(folder) => {
                crate::log::line("vault erased; unproven beside-app copy kept");
                // Success with a warning, not an error: the
                // vault IS erased, and an error would strand
                // the interface in the erased vault screen.
                // The shell shows this as a sticky notice.
                crate::install::set_notice(format!(
                    "Your vault was erased. A copy beside the app in {} was kept because it could not be proven with the same password or recovery key, and it will not be restored automatically. If you want it gone too, delete vault.dat and vault.dat.bak in that folder yourself.",
                    folder.display()
                ));
                Ok(())
            }
        }
    }

    /// TOTP for a raw secret (the editor's unsaved-entry preview).
    /// Session-gated like 1.1.0's `totp_code`.
    pub fn totp_for_secret(
        &self,
        secret: &str,
        period: u32,
        digits: u32,
        algorithm: &str,
    ) -> Outcome<TotpReading> {
        if !self.is_unlocked() {
            return Err("Vault is locked.".to_string());
        }
        let (code, remaining_secs, step, sampled_at) =
            totp::code_with_params_sampled(secret, period, digits, algorithm)
                .map_err(|e| plain_error(&e))?;
        Ok(TotpReading {
            code: Zeroizing::new(code),
            remaining_secs,
            step,
            steam: is_steam(secret),
            valid_until_unix: sampled_at + remaining_secs,
        })
    }

    /// TOTP for a saved entry, read from the session's own copy.
    pub fn totp_for_entry(&self, entry_id: &str) -> Outcome<TotpReading> {
        let secret = {
            let guard = self.guard();
            let Some(session) = guard.as_ref() else {
                return Err("Vault is locked.".to_string());
            };
            session
                .entry_field(entry_id, "totpSecret")
                .ok_or_else(|| "This entry has no 2FA setup key saved.".to_string())?
        };
        let (code, remaining_secs, step, sampled_at) =
            totp::code_with_params_sampled(&secret, 30, 6, "SHA1").map_err(|e| plain_error(&e))?;
        Ok(TotpReading {
            code: Zeroizing::new(code),
            remaining_secs,
            step,
            steam: is_steam(&secret),
            valid_until_unix: sampled_at + remaining_secs,
        })
    }

    /// The UI cache key for an entry's TOTP reading: a hash of
    /// its current secret (see `totp_cache_key`), so editing
    /// the secret changes the key and the stale code is never
    /// served. A locked vault or an entry without a secret
    /// keys on the entry id instead — the reading itself will
    /// be the error, cached only briefly.
    pub fn totp_cache_key_for_entry(&self, entry_id: &str) -> u64 {
        let secret = {
            let guard = self.guard();
            guard
                .as_ref()
                .and_then(|session| session.entry_field(entry_id, "totpSecret"))
        };
        match secret {
            Some(secret) => totp_cache_key(&secret, 30, 6, "SHA1"),
            None => totp_cache_key(&format!("no-secret:{entry_id}"), 30, 6, "SHA1"),
        }
    }

    /// Copy one field of one saved entry straight from the session's
    /// copy to the clipboard (allow-listed field specs only).
    pub fn copy_entry_field(&self, entry_id: &str, field: &str, ttl_secs: u64) -> Outcome<()> {
        let epoch_at_start = self.epoch.load(Ordering::SeqCst);
        let value = {
            let guard = self.guard();
            let Some(session) = guard.as_ref() else {
                return Err("Vault is locked.".to_string());
            };
            session
                .entry_field(entry_id, field)
                .ok_or_else(|| "That field is empty, so there is nothing to copy.".to_string())?
        };
        let result = clipboard::copy_secret(&value, Duration::from_secs(clamp_ttl(ttl_secs)))
            .map_err(|e| plain_error(&e));
        self.finish_copy(epoch_at_start, &value, result)
    }

    /// Auto-clearing copy of arbitrary text (selection, generated
    /// password, TOTP code). Session-gated.
    pub fn copy_secret(&self, text: &str, ttl_secs: u64) -> Outcome<()> {
        let epoch_at_start = self.epoch.load(Ordering::SeqCst);
        if !self.is_unlocked() {
            return Err("Vault is locked.".to_string());
        }
        let result = clipboard::copy_secret(text, Duration::from_secs(clamp_ttl(ttl_secs)))
            .map_err(|e| plain_error(&e));
        self.finish_copy(epoch_at_start, text, result)
    }

    /// Copy-after-lock guard. The session guard is deliberately
    /// NOT held across the clipboard write (clipboard I/O can
    /// stall for seconds behind another app, and a lock must
    /// not stall with it), so a lock/erase can land between
    /// the unlocked check / field extraction and the write
    /// landing — its tracked-secret sweep then runs before
    /// this copy is tracked and misses it, leaving the secret
    /// on the clipboard of a locked vault until the TTL.
    /// Recheck after the write: if the epoch moved (lock or
    /// erase, even followed by a fresh unlock) or the session
    /// is gone, sweep exactly this copy back off immediately
    /// and report locked instead of copied. A lock landing
    /// after this recheck is safe the other way: the copy is
    /// already tracked, so that lock's sweep clears it.
    fn finish_copy(&self, epoch_at_start: u64, text: &str, result: Outcome<()>) -> Outcome<()> {
        if self.epoch.load(Ordering::SeqCst) != epoch_at_start || !self.is_unlocked() {
            clipboard::clear_tracked_secret_if(text);
            crate::log::line("copy swept: vault locked while the copy was landing");
            return match result {
                Ok(()) => Err("Vault is locked.".to_string()),
                Err(e) => Err(e),
            };
        }
        result
    }

    /// Persistent copy: recovery keys ONLY, enforced here.
    pub fn copy_persistent(&self, text: &str) -> Outcome<()> {
        if generator::try_normalize_recovery_key(text).is_err() {
            return Err("Only the recovery key can be copied that way.".to_string());
        }
        clipboard::copy_persistent(text).map_err(|e| plain_error(&e))
    }

    /// The clipboard pill's Clear: sweep only the tracked
    /// clearable secret. An unconditional clear would wipe
    /// whatever replaced it — including a persistent recovery
    /// key copy or foreign content from another app.
    pub fn clear_tracked_clipboard(&self) {
        if self.is_unlocked() {
            clipboard::clear_tracked_secret();
        }
    }

    pub fn set_auto_lock_minutes(&self, minutes: u32) {
        crate::autolock::set_minutes(minutes.min(1440));
    }

    pub fn decrypt_bitwarden_export(
        &self,
        json_text: &str,
        password: &str,
    ) -> Outcome<Zeroizing<String>> {
        if json_text.len() > MAX_BW_EXPORT_BYTES {
            return Err("That export file is too large to open.".to_string());
        }
        // Throttled like backup import: same guessing
        // surface, same lockout bucket.
        // Keep the Zeroizing guard across the UI boundary:
        // taking the String out of it dropped the wipe.
        self.store
            .decrypt_bitwarden_export_throttled(json_text, password)
            .map_err(|e| plain_error(&e))
    }
}

/// 0 means the 20 s default; the top end is clamped so a bad value
/// can never pin a secret on the clipboard indefinitely.
pub fn clamp_ttl(ttl_secs: u64) -> u64 {
    if ttl_secs == 0 {
        20
    } else {
        ttl_secs.min(3600)
    }
}

fn is_steam(secret: &str) -> bool {
    // A full copy of a TOTP secret: wipe it on drop.
    let lower = Zeroizing::new(secret.trim().to_lowercase());
    lower.starts_with("steam://") || lower.starts_with("otpauth://steam")
}

#[cfg(test)]
mod tests {
    use super::*;

    fn temp_service(name: &str) -> (Service, PathBuf) {
        let dir = std::env::temp_dir().join(format!("av2-service-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("vault.dat");
        (Service::new(path.clone()), dir)
    }

    fn empty_payload() -> Value {
        serde_json::json!({"entries": [], "settings": {"theme": "light"}})
    }

    #[test]
    fn create_refuses_weak_master_password_before_touching_disk() {
        let (svc, dir) = temp_service("weak");
        let err = svc.create("password", &empty_payload()).unwrap_err();
        assert!(err.contains("too easy to guess"), "{err}");
        assert!(!svc.vault_exists());
        let err = svc.create("Ab1!xyz", &empty_payload()).unwrap_err();
        assert!(err.contains("at least 8 characters"), "{err}");
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn save_gates_shape_and_lock_state() {
        let (svc, dir) = temp_service("gates");
        assert_eq!(svc.save(&empty_payload()).unwrap_err(), "Vault is locked.");
        svc.create("Tr7!mango#Quiz9", &empty_payload()).unwrap();
        assert!(svc.save(&serde_json::json!({"entries": {}})).is_err());
        assert!(svc.save(&serde_json::json!([])).is_err());
        assert!(svc.save(&empty_payload()).is_ok());
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn lock_during_unlock_cancels_the_install() {
        let (svc, dir) = temp_service("epoch");
        svc.create("Tr7!mango#Quiz9", &empty_payload()).unwrap();
        svc.lock();
        let epoch = svc.epoch.load(Ordering::SeqCst);
        let session = svc.store.unlock_password("Tr7!mango#Quiz9").unwrap();
        svc.lock(); // lands while the "unlock" is in flight
        assert!(svc.install(session, epoch, 5).is_err());
        assert!(!svc.is_unlocked());
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn auto_lock_minutes_of_reads_payload_settings() {
        // Missing/junk settings arm the 5-minute default, an
        // explicit 0 still means never, oversize clamps.
        assert_eq!(auto_lock_minutes_of(&serde_json::json!({})), 5);
        assert_eq!(
            auto_lock_minutes_of(&serde_json::json!({"settings": {"autoLockMinutes": "junk"}})),
            5
        );
        assert_eq!(
            auto_lock_minutes_of(&serde_json::json!({"settings": {"autoLockMinutes": 0}})),
            0
        );
        assert_eq!(
            auto_lock_minutes_of(&serde_json::json!({"settings": {"autoLockMinutes": 99999}})),
            1440
        );
    }

    #[test]
    fn create_arms_auto_lock_before_the_vault_screen_opens() {
        // Regression: a fresh create/restore never armed
        // MINUTES until Vault::new, so the recovery-key card
        // sat with auto-lock at never (0) — and then
        // suppressed it per frame anyway. Install must arm
        // the payload's own timeout (7 here, the restored
        // setting) the moment the session lands.
        // MINUTES is a process global parallel tests also arm
        // (with the 5-minute default), so prove 7 was armed by
        // re-installing via unlock until it is observed: if
        // install never armed, 7 can never appear.
        let (svc, dir) = temp_service("arm-autolock");
        let payload = serde_json::json!({"entries": [], "settings": {"autoLockMinutes": 7}});
        crate::autolock::set_minutes(0);
        svc.create("Tr7!mango#Quiz9", &payload).unwrap();
        let mut armed = crate::autolock::minutes() == 7;
        for _ in 0..5 {
            if armed {
                break;
            }
            svc.lock();
            svc.unlock_password("Tr7!mango#Quiz9").unwrap();
            armed = crate::autolock::minutes() == 7;
        }
        assert!(armed, "create/unlock install must arm auto-lock minutes");
        crate::autolock::set_minutes(0);
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn copy_landing_after_lock_is_swept_and_reported_locked() {
        // Copy-after-lock race: the write lands after the
        // lock's tracked-secret sweep already ran. The
        // post-write recheck must sweep exactly that copy
        // back off and report locked, never "copied".
        let _g = clipboard::lock_tests();
        let (svc, dir) = temp_service("copy-after-lock");
        svc.create("Tr7!mango#Quiz9", &empty_payload()).unwrap();
        // Locked copies refuse before writing anything.
        svc.lock();
        assert_eq!(
            svc.copy_secret("locked-placeholder", 20).unwrap_err(),
            "Vault is locked."
        );
        assert_eq!(
            svc.copy_entry_field("1", "password", 20).unwrap_err(),
            "Vault is locked."
        );
        // Simulate the race deterministically: epoch captured
        // while unlocked, lock lands, then the copy write
        // lands (straight through the clipboard module, as
        // the racing write would), then the recheck runs.
        svc.unlock_password("Tr7!mango#Quiz9").unwrap();
        let epoch_at_start = svc.epoch.load(Ordering::SeqCst);
        svc.lock();
        clipboard::copy_secret("raced-placeholder", Duration::from_secs(60)).unwrap();
        let err = svc
            .finish_copy(epoch_at_start, "raced-placeholder", Ok(()))
            .unwrap_err();
        assert_eq!(err, "Vault is locked.");
        assert!(
            clipboard::read_clipboard_text().is_err(),
            "raced copy swept off the clipboard"
        );
        // A copy that lands with no lock in between passes
        // the recheck; the following lock sweeps it as usual.
        svc.unlock_password("Tr7!mango#Quiz9").unwrap();
        assert!(svc.copy_secret("normal-placeholder", 20).is_ok());
        svc.lock();
        assert!(clipboard::read_clipboard_text().is_err());
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn erase_requires_the_credential_and_accepts_either_slot() {
        let (svc, dir) = temp_service("erase");
        let key = svc.create("Tr7!mango#Quiz9", &empty_payload()).unwrap();
        assert!(svc.erase("not the password").is_err());
        assert!(svc.vault_exists());
        assert!(svc.erase(&key).is_ok());
        assert!(!svc.vault_exists());
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn erase_with_recovery_key_works_during_password_lockout() {
        let (svc, dir) = temp_service("erase-lockout");
        let key = svc.create("Tr7!mango#Quiz9", &empty_payload()).unwrap();
        svc.lock();
        for _ in 0..5 {
            assert!(!svc.verify_password("wrong password"));
        }
        assert!(svc.throttle_status().remaining_secs > 0);
        assert!(svc.erase(&key).is_ok());
        assert!(!svc.vault_exists());
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn persistent_copy_is_only_for_recovery_keys() {
        let (svc, dir) = temp_service("persist");
        assert!(svc.copy_persistent("hunter2").is_err());
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn ttl_clamp_matches_1_1_0() {
        assert_eq!(clamp_ttl(0), 20);
        assert_eq!(clamp_ttl(30), 30);
        assert_eq!(clamp_ttl(99_999), 3600);
    }

    #[test]
    fn export_refuses_weak_backup_password_and_locked_vault() {
        let (svc, dir) = temp_service("export");
        assert!(svc
            .export_backup("Tr7!mango#Quiz9")
            .unwrap_err()
            .contains("locked"));
        svc.create("Tr7!mango#Quiz9", &empty_payload()).unwrap();
        assert!(svc
            .export_backup("short")
            .unwrap_err()
            .contains("at least 8"));
        let doc = svc
            .export_backup("dragon-shadow-monkey-ninja-castle-river-7")
            .unwrap();
        let back = svc
            .import_backup(&doc, "dragon-shadow-monkey-ninja-castle-river-7")
            .unwrap();
        assert_eq!(back["settings"]["theme"], "light");
        let _ = std::fs::remove_dir_all(dir);
    }
    #[test]
    fn erase_corrupt_vault_with_correct_password_and_unprovable_copy() {
        // service surface.
        let (svc, dir) = temp_service("erase-corrupt");
        svc.create("Tr7!mango#Quiz9", &empty_payload()).unwrap();
        svc.lock();
        let path = dir.join("vault.dat");
        let _ = std::fs::remove_file(dir.join("vault.dat.bak"));
        let mut bytes = std::fs::read(&path).unwrap();
        bytes[10] ^= 0xFF; // header damage: parse fails, slot intact
        std::fs::write(&path, &bytes).unwrap();
        assert!(svc.erase("Tr7!mango#Quiz9").is_ok());
        assert!(!svc.vault_exists());
        // Too damaged to judge: clear plain error, file kept.
        let (svc, dir) = temp_service("erase-unprovable");
        svc.create("Tr7!mango#Quiz9", &empty_payload()).unwrap();
        svc.lock();
        let path = dir.join("vault.dat");
        let _ = std::fs::remove_file(dir.join("vault.dat.bak"));
        let bytes = std::fs::read(&path).unwrap();
        std::fs::write(&path, &bytes[..60]).unwrap();
        let err = svc.erase("Tr7!mango#Quiz9").unwrap_err();
        assert!(err.contains("damaged"), "{err}");
        assert!(err.contains("nothing was erased"), "{err}");
        assert!(path.exists());
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn backup_sync_failure_surfaces_and_changes_nothing() {
        // vault.dat.bak cannot be
        // updated or removed (a directory stands in), so the
        // password change / recovery rotation refuse with a
        // message naming the backup — never log-only success —
        // and the old credentials keep working.
        let (svc, dir) = temp_service("m2-bak-refuse");
        let key = svc.create("Tr7!mango#Quiz9", &empty_payload()).unwrap();
        svc.save(&empty_payload()).unwrap();
        let bak = dir.join("vault.dat.bak");
        let _ = std::fs::remove_file(&bak);
        std::fs::create_dir(&bak).unwrap();
        let err = svc
            .change_password("Tr7!mango#Quiz9", "brand new passphrase 42!")
            .unwrap_err();
        assert!(err.contains("Nothing was changed"), "{err}");
        assert!(err.contains("vault.dat.bak"), "{err}");
        let err = svc.regenerate_recovery_key().unwrap_err();
        assert!(err.contains("Nothing was changed"), "{err}");
        assert!(err.contains("vault.dat.bak"), "{err}");
        svc.lock();
        assert!(svc.unlock_password("Tr7!mango#Quiz9").is_ok());
        svc.lock();
        assert!(svc.unlock_recovery(&key).is_ok());
        let _ = std::fs::remove_dir(&bak);
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn plain_error_copy_never_claims_nothing_changed_and_guides_totp() {
        // copy + L6 TOTP guidance.
        for e in [
            crate::errors::VaultError::EncryptionFailed,
            crate::errors::VaultError::Serialization("x".into()),
        ] {
            assert!(!plain_error(&e).contains("Nothing was changed"));
        }
        let hotp = plain_error(&crate::errors::VaultError::InvalidTotpSecret(
            "HOTP (counter-based) URIs are not supported — only TOTP.".into(),
        ));
        assert!(hotp.contains("counter-based"), "{hotp}");
        let digits = plain_error(&crate::errors::VaultError::InvalidTotpSecret(
            "the URI's digits must be a whole number from 6 to 8".into(),
        ));
        assert!(digits.contains("6 to 8"), "{digits}");
    }
    #[test]
    fn shape_and_size_save_refusals_mark_save_failed() {
        let (svc, dir) = temp_service("lanea-save-failed-gates");
        svc.create("Tr7!mango#Quiz9", &empty_payload()).unwrap();
        // Shape refusal: the edit was applied in the UI but
        // never reached disk, so a backup now would be stale.
        assert!(svc.save(&serde_json::json!({"entries": {}})).is_err());
        let err = svc
            .export_backup("dragon-shadow-monkey-ninja-castle-river-7")
            .unwrap_err();
        assert!(err.contains("didn't save"), "{err}");
        // A good save clears the flag.
        svc.save(&empty_payload()).unwrap();
        assert!(svc
            .export_backup("dragon-shadow-monkey-ninja-castle-river-7")
            .is_ok());
        // Size refusal marks it too.
        let huge = serde_json::json!({
            "entries": [{"id": "1", "notes": "x".repeat(11 * 1024 * 1024)}]
        });
        assert!(svc.save(&huge).is_err());
        assert!(svc
            .export_backup("dragon-shadow-monkey-ninja-castle-river-7")
            .unwrap_err()
            .contains("didn't save"));
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn create_restore_backup_holds_final_payload_not_empty() {
        let (svc, dir) = temp_service("lanea-restore-bak");
        let payload = serde_json::json!({
            "entries": [{"id": "1", "category": "login", "title": "Restored", "password": "x"}],
            "settings": {"theme": "light"}
        });
        svc.create("Tr7!mango#Quiz9", &payload).unwrap();
        svc.lock();
        // Primary gone: the backup must recover the restored
        // entries, not the empty vault creation persisted.
        std::fs::remove_file(dir.join("vault.dat")).unwrap();
        let unlocked = svc.unlock_password("Tr7!mango#Quiz9").unwrap();
        assert_eq!(unlocked.payload["entries"][0]["title"], "Restored");
        let _ = std::fs::remove_dir_all(dir);
    }
}
