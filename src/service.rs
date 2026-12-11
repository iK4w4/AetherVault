//! The vault service: the one surface the UI talks to.
//!
//! This is 1.1.0's `commands.rs` without the IPC: the same gates in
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
use crate::vault::{backup, bwimport, clipboard, generator, totp, Session, VaultStore};

/// What an unlock hands back: the payload and the one-time upgrade
/// notice (format migration or strengthened unlock settings).
pub struct Unlocked {
    pub payload: Value,
    pub notice: Option<String>,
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
}

pub type Outcome<T> = std::result::Result<T, String>;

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
const MAX_BACKUP_BYTES: usize = 12 * 1024 * 1024;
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

    fn install(&self, session: Session, epoch_at_start: u64) -> Outcome<()> {
        let mut guard = self.guard();
        if self.epoch.load(Ordering::SeqCst) != epoch_at_start {
            return Err(
                "Unlock cancelled: the vault was locked or erased while unlocking.".to_string(),
            );
        }
        *guard = Some(session);
        Ok(())
    }

    pub fn vault_exists(&self) -> bool {
        self.store.exists()
    }

    pub fn is_unlocked(&self) -> bool {
        self.guard().is_some()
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
        if let Some(problem) = strength::master_password_problem(password, "Master password") {
            return Err(problem);
        }
        let epoch_at_start = self.epoch.load(Ordering::SeqCst);
        let (session, recovery_key) = self.store.create(password).map_err(|e| e.to_string())?;
        crate::log::line("vault created");
        if let Err(e) = self.install(session, epoch_at_start) {
            // A lock/erase landed mid-create: the vault file is
            // already persisted but this caller would never see
            // the recovery key. Roll back like the save-failure
            // path below instead of orphaning the vault.
            self.lock();
            self.store.erase();
            crate::log::line("vault create rolled back: locked during create");
            return Err(e);
        }
        // Arm the auto-lock clock like both unlock paths do.
        crate::autolock::note_activity();
        if let Err(e) = self.save(payload) {
            self.lock();
            self.store.erase();
            crate::log::line("vault create rolled back: first save failed");
            return Err(e);
        }
        Ok(Zeroizing::new(recovery_key))
    }

    fn payload_of(session: &Session) -> Outcome<Value> {
        serde_json::from_str(&session.last_payload)
            .map_err(|e| format!("Stored payload is not valid JSON: {e}"))
    }

    pub fn unlock_password(&self, password: &str) -> Outcome<Unlocked> {
        let epoch_at_start = self.epoch.load(Ordering::SeqCst);
        let mut session = self.store.unlock_password(password).map_err(|e| {
            crate::log::line(&format!("unlock failed: {e}"));
            e.to_string()
        })?;
        crate::log::line("vault unlocked (password)");
        crate::autolock::note_activity();
        let payload = Self::payload_of(&session)?;
        let notice = session.upgrade_note.take();
        self.install(session, epoch_at_start)?;
        Ok(Unlocked { payload, notice })
    }

    pub fn unlock_recovery(&self, key: &str) -> Outcome<Unlocked> {
        let epoch_at_start = self.epoch.load(Ordering::SeqCst);
        let mut session = self.store.unlock_recovery(key).map_err(|e| {
            crate::log::line(&format!("recovery unlock failed: {e}"));
            e.to_string()
        })?;
        crate::log::line("vault unlocked (recovery key)");
        crate::autolock::note_activity();
        let payload = Self::payload_of(&session)?;
        let notice = session.upgrade_note.take();
        self.install(session, epoch_at_start)?;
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

    /// Persist the payload. Same shape and size gates as 1.1.0.
    pub fn save(&self, payload: &Value) -> Outcome<()> {
        if !payload.is_object() || !payload.get("entries").is_some_and(Value::is_array) {
            return Err("Payload must be an object with an entries array.".to_string());
        }
        struct CountingWriter(usize);
        impl std::io::Write for CountingWriter {
            fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
                self.0 += buf.len();
                Ok(buf.len())
            }
            fn flush(&mut self) -> std::io::Result<()> {
                Ok(())
            }
        }
        let mut counter = CountingWriter(0);
        if let Err(e) = serde_json::to_writer(&mut counter, payload) {
            return Err(format!("Payload could not be processed: {e}"));
        }
        if counter.0 > MAX_PAYLOAD_BYTES {
            return Err("Payload is too large.".to_string());
        }
        let mut guard = self.guard();
        let Some(session) = guard.as_mut() else {
            return Err("Vault is locked.".to_string());
        };
        self.store.save(session, payload).map_err(|e| {
            crate::log::line(&format!("vault save failed: {e}"));
            e.to_string()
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
            .map_err(|e| e.to_string())?;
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
            .map_err(|e| e.to_string())?;
        crate::log::line("recovery key rotated");
        Ok(Zeroizing::new(key))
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
                return Err("The last save failed, so the vault on disk is out of date. Lock and unlock the vault to re-sync before exporting.".to_string());
            }
            Zeroizing::new(session.last_payload.to_string())
        };
        backup::export_backup(&payload, password).map_err(|e| e.to_string())
    }

    pub fn import_backup(&self, backup_json: &str, password: &str) -> Outcome<Value> {
        if backup_json.len() > MAX_BACKUP_BYTES {
            return Err("That backup file is too large.".to_string());
        }
        let payload_str = self
            .store
            .import_backup_throttled(backup_json, password)
            .map_err(|e| e.to_string())?;
        let payload_str = Zeroizing::new(payload_str);
        serde_json::from_str(&payload_str).map_err(|_| {
            "That backup decrypted, but its contents are damaged and cannot be imported."
                .to_string()
        })
    }

    /// Erase is irreversible, so the credential is verified HERE,
    /// never trusted from the UI. Shape picks only the order of
    /// the two checks; the other slot is the fallback. The
    /// password check is throttled; the recovery check follows
    /// `unlock_recovery`'s policy (120-bit key, bypasses the
    /// password lockout, failures never feed it), so a correct
    /// recovery key can still erase during a password lockout.
    pub fn erase(&self, secret: &str) -> Outcome<()> {
        self.epoch.fetch_add(1, Ordering::SeqCst);
        let by_recovery = || self.store.verify_recovery(secret);
        let by_password = || self.store.verify_password_throttled(secret);
        let checks: [&dyn Fn() -> bool; 2] =
            if generator::try_normalize_recovery_key(secret).is_ok() {
                [&by_recovery, &by_password]
            } else {
                [&by_password, &by_recovery]
            };
        if !checks.iter().any(|check| check()) {
            crate::log::line("erase refused: credential check failed");
            return Err(
                "That password or recovery key doesn't match this vault — erase cancelled."
                    .to_string(),
            );
        }
        *self.guard() = None;
        clipboard::clear_tracked_secret();
        self.store.erase();
        crate::log::line("vault erased");
        Ok(())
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
        let (code, remaining_secs, step) =
            totp::code_with_params(secret, period, digits, algorithm).map_err(|e| e.to_string())?;
        Ok(TotpReading {
            code: Zeroizing::new(code),
            remaining_secs,
            step,
            steam: is_steam(secret),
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
                .ok_or_else(|| "This entry has no 2FA secret.".to_string())?
        };
        let (code, remaining_secs, step) =
            totp::code_with_params(&secret, 30, 6, "SHA1").map_err(|e| e.to_string())?;
        Ok(TotpReading {
            code: Zeroizing::new(code),
            remaining_secs,
            step,
            steam: is_steam(&secret),
        })
    }

    /// Copy one field of one saved entry straight from the session's
    /// copy to the clipboard (allow-listed field specs only).
    pub fn copy_entry_field(&self, entry_id: &str, field: &str, ttl_secs: u64) -> Outcome<()> {
        let value = {
            let guard = self.guard();
            let Some(session) = guard.as_ref() else {
                return Err("Vault is locked.".to_string());
            };
            session
                .entry_field(entry_id, field)
                .ok_or_else(|| "That field is empty or no longer exists.".to_string())?
        };
        clipboard::copy_secret(&value, Duration::from_secs(clamp_ttl(ttl_secs)))
            .map_err(|e| e.to_string())
    }

    /// Auto-clearing copy of arbitrary text (selection, generated
    /// password, TOTP code). Session-gated.
    pub fn copy_secret(&self, text: &str, ttl_secs: u64) -> Outcome<()> {
        if !self.is_unlocked() {
            return Err("Vault is locked.".to_string());
        }
        clipboard::copy_secret(text, Duration::from_secs(clamp_ttl(ttl_secs)))
            .map_err(|e| e.to_string())
    }

    /// Persistent copy: recovery keys ONLY, enforced here.
    pub fn copy_persistent(&self, text: &str) -> Outcome<()> {
        if generator::try_normalize_recovery_key(text).is_err() {
            return Err(
                "Persistent copy is only for the recovery key. Use the regular copy for entry data."
                    .to_string(),
            );
        }
        clipboard::copy_persistent(text).map_err(|e| e.to_string())
    }

    /// The clipboard pill's Clear: works only while unlocked.
    pub fn clear_clipboard(&self) {
        if self.is_unlocked() {
            clipboard::clear_clipboard();
        }
    }

    pub fn set_auto_lock_minutes(&self, minutes: u32) {
        crate::autolock::set_minutes(minutes.min(1440));
    }

    pub fn decrypt_bitwarden_export(&self, json_text: &str, password: &str) -> Outcome<String> {
        if json_text.len() > MAX_BW_EXPORT_BYTES {
            return Err("That export file is too large.".to_string());
        }
        bwimport::decrypt_bitwarden_export(json_text, password).map_err(|e| e.to_string())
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
    let lower = secret.trim().to_lowercase();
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
        assert!(err.contains("too weak"), "{err}");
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
        assert!(svc.install(session, epoch).is_err());
        assert!(!svc.is_unlocked());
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
}
