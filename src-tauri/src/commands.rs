//! Tauri commands — the entire backend surface the WebView2
//! frontend invokes. Every command returns `Result<T, String>`
//! with user-readable messages; no master key, DEK, or KEK ever
//! crosses into the frontend (there is no such parameter
//! anywhere). The live session is held in a
//! `Mutex<Option<Session>>` in managed state; locking drops it
//! (the `SecretBox` master key and the cached payload zeroize).

use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Mutex;
use std::time::Duration;

use serde::Deserialize;
use tauri::State;
use zeroize::Zeroizing;

use crate::vault::{
    backup, bwimport, clipboard, generator, totp, vault_path, Session, VaultStore,
};

pub struct AppState {
    pub store: VaultStore,
    pub session: Mutex<Option<Session>>,
    /// Session epoch, bumped by every lock and erase. Unlock /
    /// create capture it before their (slow) store work and only
    /// install the resulting session if it is unchanged at the
    /// end — otherwise a lock or erase that landed mid-unlock
    /// would be silently undone by the install, resurrecting a
    /// session (and, after an erase, a vault) the user already
    /// destroyed.
    pub epoch: AtomicU64,
}

impl AppState {
    pub fn new() -> Self {
        Self {
            store: VaultStore::new(vault_path()),
            session: Mutex::new(None),
            epoch: AtomicU64::new(0),
        }
    }
}

impl Default for AppState {
    fn default() -> Self {
        Self::new()
    }
}

/// Install `session` only if no lock/erase bumped the epoch
/// since `epoch_at_start` was captured. The check runs under
/// the session mutex, so a lock that arrives after a successful
/// install still clears the session normally (lock_now blocks
/// on the same mutex, then drops it).
fn install_session(
    state: &State<'_, AppState>,
    session: Session,
    epoch_at_start: u64,
) -> Result<(), String> {
    let mut guard = lock_session(state);
    if state.epoch.load(Ordering::SeqCst) != epoch_at_start {
        return Err(
            "Unlock cancelled: the vault was locked or erased while unlocking."
                .to_string(),
        );
    }
    *guard = Some(session);
    Ok(())
}

fn lock_session<'a>(state: &'a State<'_, AppState>) -> std::sync::MutexGuard<'a, Option<Session>> {
    state.session.lock().unwrap_or_else(|e| e.into_inner())
}

fn err<T>(e: impl std::fmt::Display) -> Result<T, String> {
    Err(e.to_string())
}

#[tauri::command]
pub fn vault_exists(state: State<'_, AppState>) -> bool {
    state.store.exists()
}

#[tauri::command]
pub async fn create_vault(
    state: State<'_, AppState>,
    password: String,
) -> Result<serde_json::Value, String> {
    // Zeroizing at the command boundary: the owned IPC String
    // would otherwise linger in freed heap after the call.
    // (Tauri hands us a String, so this narrows the window
    // rather than eliminating it.)
    let password = Zeroizing::new(password);
    let epoch_at_start = state.epoch.load(Ordering::SeqCst);
    let (session, recovery_key) = state.store.create(&password).map_err(|e| e.to_string())?;
    crate::log::line("vault created");
    install_session(&state, session, epoch_at_start)?;
    // Arm the auto-lock clock like both unlock paths do:
    // autolock::due() treats a zero clock as "no clock" and
    // never fires, so a created-and-abandoned session would
    // otherwise stay unlocked until the frontend's first
    // activity ping happens to land.
    crate::autolock::note_activity();
    Ok(serde_json::json!({ "recovery_key": recovery_key }))
}

fn payload_of(session: &Session) -> Result<serde_json::Value, String> {
    serde_json::from_str(&session.last_payload)
        .map_err(|e| format!("Stored payload is not valid JSON: {e}"))
}

#[tauri::command]
pub async fn unlock_vault(
    state: State<'_, AppState>,
    password: String,
) -> Result<serde_json::Value, String> {
    let password = Zeroizing::new(password);
    let epoch_at_start = state.epoch.load(Ordering::SeqCst);
    let mut session = state.store.unlock_password(&password).map_err(|e| {
        crate::log::line(&format!("unlock failed: {e}"));
        e.to_string()
    })?;
    crate::log::line("vault unlocked (password)");
    crate::autolock::note_activity();
    let payload = payload_of(&session)?;
    // One-time note when the unlock upgraded the file format or
    // strengthened a weak slot; shown once by the lock screen.
    let notice = session.upgrade_note.take();
    install_session(&state, session, epoch_at_start)?;
    Ok(serde_json::json!({ "payload": payload, "notice": notice }))
}

#[tauri::command]
pub async fn unlock_with_recovery_key(
    state: State<'_, AppState>,
    key: String,
) -> Result<serde_json::Value, String> {
    let key = Zeroizing::new(key);
    let epoch_at_start = state.epoch.load(Ordering::SeqCst);
    let mut session = state.store.unlock_recovery(&key).map_err(|e| {
        crate::log::line(&format!("recovery unlock failed: {e}"));
        e.to_string()
    })?;
    crate::log::line("vault unlocked (recovery key)");
    crate::autolock::note_activity();
    let payload = payload_of(&session)?;
    let notice = session.upgrade_note.take();
    install_session(&state, session, epoch_at_start)?;
    Ok(serde_json::json!({ "payload": payload, "notice": notice }))
}

/// Unlock-throttle state for the lock screen's countdown:
/// `{failed_attempts, locked_until_unix, remaining_secs}`.
#[tauri::command]
pub async fn throttle_status(state: State<'_, AppState>) -> Result<serde_json::Value, String> {
    // Async: this reads the throttle sidecar from disk, and the
    // lock screen polls it — a sync command would run that read
    // on the UI thread every poll.
    let (failed_attempts, locked_until_unix) = state.store.throttle_status();
    let now = crate::vault::now_unix();
    let remaining_secs = if locked_until_unix > now {
        locked_until_unix - now
    } else {
        0
    };
    Ok(serde_json::json!({
        "failed_attempts": failed_attempts,
        "locked_until_unix": locked_until_unix,
        "remaining_secs": remaining_secs,
    }))
}

/// Per-slot KDF parameters of the live session, for Settings
/// (unlock strength is visible, not magic).
#[tauri::command]
pub fn vault_slot_info(state: State<'_, AppState>) -> Result<serde_json::Value, String> {
    let guard = lock_session(&state);
    let Some(session) = guard.as_ref() else {
        return err("Vault is locked.");
    };
    Ok(serde_json::json!({
        "password_slot": session.password_slot.params.describe(),
        "recovery_slot": session.recovery_slot.as_ref().map(|s| s.params.describe()),
        "format_version": session.version,
    }))
}

#[tauri::command]
pub async fn verify_master_password(
    state: State<'_, AppState>,
    password: String,
) -> Result<bool, String> {
    // Throttled: the unthrottled probe was a password oracle
    // that defeated the unlock lockout. (Result return: Tauri
    // requires async commands taking State to return one.)
    let password = Zeroizing::new(password);
    Ok(state.store.verify_password_throttled(&password))
}

#[tauri::command]
pub async fn verify_recovery_key(state: State<'_, AppState>, key: String) -> Result<bool, String> {
    let key = Zeroizing::new(key);
    Ok(state.store.verify_recovery_throttled(&key))
}

#[tauri::command]
pub async fn save_vault(state: State<'_, AppState>, payload: serde_json::Value) -> Result<(), String> {
    if !payload.is_object() || !payload.get("entries").map(|e| e.is_array()).unwrap_or(false) {
        return err("Payload must be an object with an entries array.");
    }
    // Untrusted size: a bloated payload must not OOM the process
    // during encryption. Measured with a counting writer — the
    // old check serialized the whole payload to a String purely
    // to count its bytes, on the app's most frequent write.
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
    // A serialization failure must fail the save, not pass the
    // size check by default (the old `is_ok() &&` shape treated
    // an unserializable payload as a small one).
    if let Err(e) = serde_json::to_writer(&mut counter, &payload) {
        return err(format!("Payload could not be processed: {e}"));
    }
    if counter.0 > 10 * 1024 * 1024 {
        return err("Payload is too large.");
    }
    let mut guard = lock_session(&state);
    let Some(session) = guard.as_mut() else {
        return err("Vault is locked.");
    };
    state.store.save(session, &payload).map_err(|e| {
        crate::log::line(&format!("vault save failed: {e}"));
        e.to_string()
    })
}

/// Configure the backend auto-lock watchdog (0 = never). The
/// frontend reports the setting; the watchdog thread does the
/// locking so a throttled webview can't stall it.
#[tauri::command]
pub fn set_auto_lock_minutes(minutes: u32) {
    // Clamp: an unbounded value from a buggy or compromised
    // webview would silently disable auto-lock in practice
    // (24 h cap — far above any sane setting). Clamp only, no
    // session gate: the frontend legitimately reports device
    // preferences before unlock.
    crate::autolock::set_minutes(minutes.min(1440));
}

/// Activity ping for the auto-lock watchdog (frontend sends it
/// throttled from its activity listeners). Deliberately NOT
/// session-gated: the watchdog only acts when a session is live,
/// and gating this would break the pre-unlock preference/clock
/// arming the frontend does around unlock. A stray ping while
/// locked only moves a timestamp nothing consumes until the
/// next session arms the clock at unlock.
#[tauri::command]
pub fn note_activity() {
    crate::autolock::note_activity();
}

#[tauri::command]
pub fn lock_vault(state: State<'_, AppState>) {
    lock_now(&state);
    crate::log::line("vault locked");
}

/// Drop the session and sweep the tracked clipboard secret,
/// in Rust, with no webview involvement. Shared by the
/// lock_vault command and the tray menu's Lock item — the
/// tray path must not depend on a frontend listener being
/// alive to actually lock (the same reason the auto-lock
/// watchdog lives in Rust).
pub fn lock_now(state: &AppState) {
    // Bump the epoch FIRST: an unlock/create still doing its
    // store work must not install a session after this lock.
    state.epoch.fetch_add(1, Ordering::SeqCst);
    // Dropping the session zeroizes the master key (SecretBox)
    // and the cached payload. The clipboard is swept
    // conditionally: only if it still holds the last copied
    // clearable secret (a reaper thread can't be trusted to
    // outlive the lock). Persistent copies — recovery keys —
    // are never touched here.
    *state.session.lock().unwrap_or_else(|e| e.into_inner()) = None;
    clipboard::clear_tracked_secret();
}

#[tauri::command]
pub async fn change_password(
    state: State<'_, AppState>,
    current: String,
    new_password: String,
    via_recovery: bool,
) -> Result<(), String> {
    let current = Zeroizing::new(current);
    let new_password = Zeroizing::new(new_password);
    let mut guard = lock_session(&state);
    let Some(session) = guard.as_mut() else {
        return err("Vault is locked.");
    };
    state
        .store
        .change_password(session, &current, &new_password, via_recovery)
        .map_err(|e| e.to_string())
}

#[tauri::command]
pub async fn regenerate_recovery_key(state: State<'_, AppState>) -> Result<String, String> {
    let mut guard = lock_session(&state);
    let Some(session) = guard.as_mut() else {
        return err("Vault is locked.");
    };
    state
        .store
        .rotate_recovery_key(session)
        .map_err(|e| e.to_string())
}

#[tauri::command]
pub async fn export_backup(state: State<'_, AppState>, password: String) -> Result<String, String> {
    let password = Zeroizing::new(password);
    // Clone the payload and DROP the session guard before the
    // export: it runs Argon2id and encryption, and holding the
    // mutex across it would stall every other command —
    // including Lock, which is a sync command on the UI thread —
    // for the whole derivation.
    let payload = {
        let guard = lock_session(&state);
        let Some(session) = guard.as_ref() else {
            return err("Vault is locked.");
        };
        if session.save_failed {
            return err("The last save failed, so the vault on disk is out of date. Lock and unlock the vault to re-sync before exporting.");
        }
        Zeroizing::new(session.last_payload.to_string())
    };
    backup::export_backup(&payload, &password).map_err(|e| e.to_string())
}

#[tauri::command]
pub async fn import_backup(
    state: State<'_, AppState>,
    backup_json: String,
    password: String,
) -> Result<serde_json::Value, String> {
    let password = Zeroizing::new(password);
    if backup_json.len() > 12 * 1024 * 1024 {
        return err("That backup file is too large.");
    }
    // Throttled through the store: a backup file is an offline
    // password-guessing surface exactly like the vault itself.
    let payload_str = state
        .store
        .import_backup_throttled(&backup_json, &password)
        .map_err(|e| e.to_string())?;
    // User-readable message, not the raw serde error: a payload
    // that decrypted but does not parse means the backup's
    // contents are damaged, and "expected value at line 1
    // column 1" tells the user nothing.
    serde_json::from_str(&payload_str).map_err(|_| {
        "That backup decrypted, but its contents are damaged and cannot be imported."
            .to_string()
    })
}

/// Erase is destructive and irreversible, so the BACKEND
/// verifies the credential — throttled, like every other
/// check — instead of trusting that the frontend showed a
/// prompt. A compromised or buggy webview must not be able to
/// wipe the vault with a bare invoke. The secret is routed by
/// shape first (recovery-key-shaped input verifies against
/// the recovery slot, anything else against the password
/// slot) — but shape is a guess: a master password that
/// happens to BE recovery-key-shaped would route wrong and
/// strand the user, so a failed first check falls back to
/// the other slot before refusing.
#[tauri::command]
pub async fn erase_vault(state: State<'_, AppState>, secret: String) -> Result<(), String> {
    // Bump the epoch up front: an unlock that started before
    // this erase must fail its install check instead of
    // resurrecting the vault being erased.
    state.epoch.fetch_add(1, Ordering::SeqCst);
    let secret = Zeroizing::new(secret);
    // Shape picks only the ORDER: the likely slot is checked
    // first (saves a KDF run on the common path), the other
    // slot is the fallback. Written as an ordered pair of
    // checks rather than two mirrored branches.
    let by_recovery = || state.store.verify_recovery_throttled(&secret);
    let by_password = || state.store.verify_password_throttled(&secret);
    let checks: [&dyn Fn() -> bool; 2] =
        if generator::try_normalize_recovery_key(&secret).is_ok() {
            [&by_recovery, &by_password]
        } else {
            [&by_password, &by_recovery]
        };
    let ok = checks.iter().any(|check| check());
    if !ok {
        crate::log::line("erase refused: credential check failed");
        return Err(
            "That password or recovery key doesn't match this vault — erase cancelled."
                .to_string(),
        );
    }
    *lock_session(&state) = None;
    // Same sweep as lock: a secret copied just before the
    // erase must not sit on the clipboard until its reaper
    // happens to fire.
    clipboard::clear_tracked_secret();
    state.store.erase();
    crate::log::line("vault erased");
    Ok(())
}

#[tauri::command]
pub fn totp_code(
    state: State<'_, AppState>,
    secret: String,
    period: u32,
    digits: u32,
    algorithm: String,
) -> Result<serde_json::Value, String> {
    // Session-gated: this command takes a raw TOTP secret from
    // the webview (the editor's unsaved-entry path), and an
    // ungated version would be a TOTP oracle for arbitrary
    // secrets to any script in the webview, locked or not.
    // Its only caller is the editor, which exists only while
    // unlocked.
    if lock_session(&state).is_none() {
        return err("Vault is locked.");
    }
    let secret = Zeroizing::new(secret);
    let (code, remaining_secs, step) =
        totp::code_with_params(&secret, period, digits, &algorithm)
            .map_err(|e| e.to_string())?;
    Ok(serde_json::json!({ "code": code, "remaining_secs": remaining_secs, "step": step }))
}

/// IPC minimization, phase 1: copy one field of one entry
/// straight from the Rust session cache to the clipboard. The
/// secret never crosses into the WebView for this action — the
/// frontend names the entry and the field, nothing more.
#[tauri::command]
pub async fn copy_entry_field(
    state: State<'_, AppState>,
    entry_id: String,
    field: String,
    ttl_secs: u64,
) -> Result<(), String> {
    // Resolve the value under the guard, then DROP it before
    // the clipboard write: clipboard I/O can block for seconds
    // when another app holds the clipboard, and holding the
    // session mutex across it stalls Lock the same way.
    let value = {
        let guard = lock_session(&state);
        let Some(session) = guard.as_ref() else {
            return err("Vault is locked.");
        };
        let Some(value) = session.entry_field(&entry_id, &field) else {
            return err("That field is empty or no longer exists.");
        };
        value
    };
    clipboard::copy_secret(&value, Duration::from_secs(clamp_ttl(ttl_secs)))
        .map_err(|e| e.to_string())
}

/// Reveal one field of one entry from the Rust session cache.
/// The value crosses into the WebView only at the moment the
/// user asks to see it, instead of the detail view holding
/// every secret of every entry from unlock time.
#[tauri::command]
pub async fn reveal_entry_field(
    state: State<'_, AppState>,
    entry_id: String,
    field: String,
) -> Result<String, String> {
    let guard = lock_session(&state);
    let Some(session) = guard.as_ref() else {
        return err("Vault is locked.");
    };
    let Some(value) = session.entry_field(&entry_id, &field) else {
        return err("That field is empty or no longer exists.");
    };
    Ok(value.to_string())
}

/// The current TOTP code for one entry, computed from the
/// stored secret in the Rust session cache. The raw secret
/// never crosses into the WebView; the response matches
/// `totp_code`'s shape plus a `steam` flag for display.
#[tauri::command]
pub fn totp_code_for_entry(
    state: State<'_, AppState>,
    entry_id: String,
) -> Result<serde_json::Value, String> {
    let guard = lock_session(&state);
    let Some(session) = guard.as_ref() else {
        return err("Vault is locked.");
    };
    let Some(secret) = session.entry_field(&entry_id, "totpSecret") else {
        return err("This entry has no 2FA secret.");
    };
    let lower = secret.trim().to_lowercase();
    let steam = lower.starts_with("steam://") || lower.starts_with("otpauth://steam");
    let (code, remaining_secs, step) =
        totp::code_with_params(&secret, 30, 6, "SHA1").map_err(|e| e.to_string())?;
    Ok(serde_json::json!({
        "code": code,
        "remaining_secs": remaining_secs,
        "step": step,
        "steam": steam,
    }))
}

#[derive(Debug, Deserialize)]
pub struct GeneratePasswordOpts {
    pub length: u32,
    pub uppercase: bool,
    pub lowercase: bool,
    pub digits: bool,
    pub symbols: bool,
    pub exclude_ambiguous: bool,
}

#[tauri::command]
pub fn generate_password(opts: GeneratePasswordOpts) -> Result<serde_json::Value, String> {
    let random_opts = generator::RandomOptions {
        length: opts.length as usize,
        lowercase: opts.lowercase,
        uppercase: opts.uppercase,
        digits: opts.digits,
        symbols: opts.symbols,
        unambiguous_only: opts.exclude_ambiguous,
    };
    let password = generator::generate_random(&random_opts).map_err(|e| e.to_string())?;
    let entropy_bits = generator::random_entropy_bits(&random_opts);
    Ok(serde_json::json!({ "password": password, "entropy_bits": entropy_bits }))
}

#[derive(Debug, Deserialize)]
pub struct GeneratePassphraseOpts {
    pub word_count: u32,
    pub separator: String,
    pub capitalize: bool,
    pub include_number: bool,
}

#[tauri::command]
pub fn generate_passphrase(opts: GeneratePassphraseOpts) -> Result<serde_json::Value, String> {
    // All styling happens HERE, in the backend: the old split,
    // where the frontend re-styled the words and added its own
    // number, meant the reported entropy never matched what the
    // user actually got (the TS number step also reused one
    // random u32 with raw % for both the word pick and the value).
    let gen_opts = generator::PassphraseOptions {
        words: opts.word_count as usize,
        separator: if opts.separator.is_empty() {
            "-".to_string()
        } else {
            opts.separator.chars().take(3).collect()
        },
        capitalize: opts.capitalize,
        append_digit: opts.include_number,
    };
    let passphrase = generator::generate_passphrase(&gen_opts).map_err(|e| e.to_string())?;
    let entropy_bits = generator::passphrase_entropy_bits(&gen_opts);
    Ok(serde_json::json!({ "passphrase": passphrase, "entropy_bits": entropy_bits }))
}

/// The clipboard TTL boundary: 0 means the 20 s default, and
/// the top end is clamped — an unbounded ttl_secs from a buggy
/// or compromised webview would otherwise pin a secret on the
/// clipboard effectively forever, defeating the auto-clear.
fn clamp_ttl(ttl_secs: u64) -> u64 {
    if ttl_secs == 0 {
        20
    } else {
        ttl_secs.min(3600)
    }
}

#[tauri::command]
pub async fn copy_secret(
    state: State<'_, AppState>,
    text: String,
    ttl_secs: u64,
) -> Result<(), String> {
    if lock_session(&state).is_none() {
        return err("Vault is locked.");
    }
    let text = Zeroizing::new(text);
    clipboard::copy_secret(&text, Duration::from_secs(clamp_ttl(ttl_secs)))
        .map_err(|e| e.to_string())
}

/// Decrypt a password-protected Bitwarden JSON export with the
/// export password; returns the plaintext JSON for the normal
/// importer. The password never leaves this call.
#[tauri::command]
pub async fn decrypt_bitwarden_export(
    json_text: String,
    password: String,
) -> Result<String, String> {
    let password = Zeroizing::new(password);
    if json_text.len() > 32 * 1024 * 1024 {
        return err("That export file is too large.");
    }
    bwimport::decrypt_bitwarden_export(&json_text, &password).map_err(|e| e.to_string())
}

/// Persistent copy for the recovery key ONLY (no TTL, no
/// lock/exit sweep, stays in Windows clipboard history until
/// something else is copied). The restriction is enforced here,
/// not by convention: the text must parse as a recovery key.
/// Anything else — entry data above all — is refused, so no
/// future call site can quietly route a secret into a copy
/// that never clears.
#[tauri::command]
pub async fn copy_persistent(text: String) -> Result<(), String> {
    let text = Zeroizing::new(text);
    if generator::try_normalize_recovery_key(&text).is_err() {
        return Err(
            "Persistent copy is only for the recovery key. Use the regular copy for entry data."
                .to_string(),
        );
    }
    clipboard::copy_persistent(&text).map_err(|e| e.to_string())
}

#[tauri::command]
pub async fn clear_clipboard(state: State<'_, AppState>) -> Result<(), String> {
    // Session-gated: the unconditional vault-level clear wipes
    // WHATEVER the clipboard holds, so an ungated version let
    // any script in the webview destroy clipboard content the
    // app never put there, even while locked. While a session
    // is live the explicit "Clear now" action keeps its
    // documented behavior (it also clears a persistent
    // recovery-key copy); while locked it is a no-op.
    if lock_session(&state).is_none() {
        return Ok(());
    }
    clipboard::clear_clipboard();
    Ok(())
}

/// Read the current clipboard text — backs the context menu's
/// Paste action. Reads only; never tracks, never clears.
#[tauri::command]
pub async fn read_clipboard() -> Result<String, String> {
    clipboard::read_clipboard_text().map_err(|e| e.to_string())
}
