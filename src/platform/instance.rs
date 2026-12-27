//! Single instance: a second launch brings the running window back
//! (from the tray too) instead of opening a twin whose saves would
//! overwrite the first instance's entries.
//!
//! Two guards, because each covers a hole in the other:
//!
//! * A named mutex (`Local\AetherVault-<folder hash>`, Windows):
//!   the same-session guard. `Local\` is per logon session, so
//!   the same portable folder launched from a second session
//!   (RDP, fast user switching) would NOT see it.
//! * A lock file (`.aethervault.lock` in the data folder) held via
//!   an OS file lock for the life of the process: the
//!   cross-session guard. The OS releases the lock when the
//!   process dies, however it dies, so a crash never leaves a
//!   stale lock blocking the next launch — the file itself
//!   staying behind is harmless. A read-only folder cannot
//!   create it; then the mutex alone guards (logged), exactly
//!   the old behaviour.
//!
//! One instance per vault folder either way: two portable
//! copies in different folders (two different vaults) can
//! still run side by side.

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Mutex;

/// Hash of the exe's directory, shared by the mutex name and
/// the tray window class/title so every per-folder name
/// agrees on which copy is "this" copy.
#[cfg(windows)]
pub(crate) fn folder_hash() -> u64 {
    let dir = crate::vault::data_dir().to_string_lossy().into_owned();
    #[cfg(windows)]
    let dir = dir.to_lowercase();
    dir.bytes().fold(0xcbf29ce484222325u64, |h, b| {
        (h ^ u64::from(b)).wrapping_mul(0x100000001b3)
    })
}

#[cfg(windows)]
fn mutex_name() -> Vec<u16> {
    format!("Local\\AetherVault-{:016x}", folder_hash())
        .encode_utf16()
        .chain(Some(0))
        .collect()
}

/// This process already holds the instance claim (mutex
/// and/or lock file): repeat `try_acquire` calls succeed
/// instead of colliding with our own claim.
static CLAIMED: AtomicBool = AtomicBool::new(false);
/// This process created (owns) the named mutex. Tracked
/// separately from `CLAIMED`: a first attempt can own the
/// mutex yet fail the lock file (another session's copy),
/// and the update-retry loop must then retry only the lock
/// file, not collide with its own mutex forever.
#[cfg(windows)]
static MUTEX_OURS: AtomicBool = AtomicBool::new(false);
/// The held lock file. Dropping it would release the OS
/// lock, so it lives in a static for the process lifetime.
static LOCK_FILE: Mutex<Option<std::fs::File>> = Mutex::new(None);

enum LockClaim {
    Acquired,
    /// Another process holds the OS lock.
    Held,
    /// The lock file could not be created/locked for a
    /// reason other than contention (read-only folder,
    /// filesystem without locking): continue unguarded by
    /// this guard rather than refusing to start.
    Unavailable,
}

fn claim_lock_file_at(path: &std::path::Path, slot: &Mutex<Option<std::fs::File>>) -> LockClaim {
    if let Some(parent) = path.parent() {
        let _ = std::fs::create_dir_all(parent);
    }
    {
        let guard = slot.lock().unwrap_or_else(|e| e.into_inner());
        if guard.is_some() {
            return LockClaim::Acquired;
        }
    }
    let file = match std::fs::OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(false)
        .open(path)
    {
        Ok(file) => file,
        Err(e) => {
            crate::log::line(&format!(
                "single-instance lock file unavailable ({e}); continuing without it"
            ));
            return LockClaim::Unavailable;
        }
    };
    match file.try_lock() {
        Ok(()) => {
            // Diagnostic only: which pid holds it. Written
            // after the lock lands, never read for decisions
            // (pid reuse makes file contents untrustworthy).
            use std::io::Write;
            let mut file = file;
            let _ = file.set_len(0);
            let _ = writeln!(file, "{}", std::process::id());
            let mut guard = slot.lock().unwrap_or_else(|e| e.into_inner());
            *guard = Some(file);
            LockClaim::Acquired
        }
        Err(std::fs::TryLockError::WouldBlock) => LockClaim::Held,
        Err(std::fs::TryLockError::Error(e)) => {
            crate::log::line(&format!(
                "single-instance lock file could not be locked ({e}); continuing without it"
            ));
            LockClaim::Unavailable
        }
    }
}

fn claim_lock_file() -> LockClaim {
    claim_lock_file_at(
        &crate::vault::data_dir().join(".aethervault.lock"),
        &LOCK_FILE,
    )
}

/// Claim the instance without touching the running copy: no
/// tray poke. The freshly updated copy retries this while the
/// old copy closes. `true` means this process is now the
/// only instance.
pub fn try_acquire() -> bool {
    if CLAIMED.load(Ordering::SeqCst) {
        return true;
    }
    #[cfg(windows)]
    {
        if !MUTEX_OURS.load(Ordering::SeqCst) {
            use windows_sys::Win32::Foundation::{CloseHandle, GetLastError, ERROR_ALREADY_EXISTS};
            use windows_sys::Win32::System::Threading::CreateMutexW;
            let name = mutex_name();
            // SAFETY: NUL-terminated name. On success the handle
            // is kept open for the life of the process (it IS
            // the instance lock); on ALREADY_EXISTS the
            // duplicate handle is closed at once so waiting
            // here never keeps the mutex alive after the old
            // copy exits.
            let handle = unsafe { CreateMutexW(std::ptr::null(), 0, name.as_ptr()) };
            if handle.is_null() {
                crate::log::line(&format!(
                    "single-instance mutex failed (error {}); relying on the lock file",
                    unsafe { GetLastError() }
                ));
            } else if unsafe { GetLastError() } == ERROR_ALREADY_EXISTS {
                // SAFETY: a handle CreateMutexW just returned.
                unsafe { CloseHandle(handle) };
                return false;
            } else {
                MUTEX_OURS.store(true, Ordering::SeqCst);
            }
        }
    }
    match claim_lock_file() {
        LockClaim::Held => false,
        LockClaim::Acquired | LockClaim::Unavailable => {
            CLAIMED.store(true, Ordering::SeqCst);
            true
        }
    }
}

/// Returns `true` when this process is the only instance. When
/// it is not, the running copy has been poked via its tray
/// window to show itself. `_window_title` is kept for call-site
/// compatibility but deliberately unused: the old fallback
/// searched for ANY window carrying the app title and could
/// foreground a foreign app's window; the hashed tray
/// class/title identifies this folder's copy exactly, and
/// when it cannot be found (tray thread down, or the running
/// copy is in another session) the second launch simply
/// exits.
pub fn acquire(_window_title: &str) -> bool {
    if try_acquire() {
        return true;
    }
    #[cfg(windows)]
    {
        use windows_sys::Win32::UI::WindowsAndMessaging::{FindWindowW, PostMessageW};
        let class: Vec<u16> = super::tray::tray_class()
            .encode_utf16()
            .chain(Some(0))
            .collect();
        let title: Vec<u16> = super::tray::tray_title()
            .encode_utf16()
            .chain(Some(0))
            .collect();
        // SAFETY: NUL-terminated class/title; the poke carries
        // no payload and is handled by the tray thread.
        unsafe {
            let tray = FindWindowW(class.as_ptr(), title.as_ptr());
            if !tray.is_null() {
                PostMessageW(tray, super::tray::WM_TRAY_POKE, 0, 0);
            } else {
                crate::log::line("single-instance: running copy's tray window not found; exiting");
            }
        }
    }
    false
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn lock_file_excludes_a_second_claim_until_released() {
        let dir =
            std::env::temp_dir().join(format!("aethervault-instance-lock-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join(".aethervault.lock");
        let first: Mutex<Option<std::fs::File>> = Mutex::new(None);
        let second: Mutex<Option<std::fs::File>> = Mutex::new(None);
        assert!(matches!(
            claim_lock_file_at(&path, &first),
            LockClaim::Acquired
        ));
        // Same slot again: already ours.
        assert!(matches!(
            claim_lock_file_at(&path, &first),
            LockClaim::Acquired
        ));
        // A second claim (the other session's copy) is held
        // out while the first lives...
        assert!(matches!(
            claim_lock_file_at(&path, &second),
            LockClaim::Held
        ));
        // ...and succeeds once the holder releases (process
        // exit does this via the OS, crash included).
        *first.lock().unwrap() = None;
        assert!(matches!(
            claim_lock_file_at(&path, &second),
            LockClaim::Acquired
        ));
        // A lock file in a missing folder creates the folder
        // (a managed install's data folder starts missing)...
        let missing = dir.join("no-such-dir").join(".aethervault.lock");
        let third: Mutex<Option<std::fs::File>> = Mutex::new(None);
        assert!(matches!(
            claim_lock_file_at(&missing, &third),
            LockClaim::Acquired
        ));
        // ...but a folder that cannot be created (a file sits
        // there) is Unavailable, not a refusal to start.
        let blocker = dir.join("blocker");
        std::fs::write(&blocker, b"x").unwrap();
        let blocked = blocker.join(".aethervault.lock");
        let fourth: Mutex<Option<std::fs::File>> = Mutex::new(None);
        assert!(matches!(
            claim_lock_file_at(&blocked, &fourth),
            LockClaim::Unavailable
        ));
        let _ = std::fs::remove_dir_all(&dir);
    }
}
