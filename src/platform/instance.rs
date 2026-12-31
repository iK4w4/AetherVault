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
//! still run side by side. A managed (WinGet/Program Files)
//! copy can touch two folders — its data folder and a
//! beside-exe vault it migrates or falls back to — so it
//! claims BOTH folders (see `claim_dir`): claiming only the
//! data folder would let a portable twin in the exe folder
//! open the same beside-exe vault whenever migration failed
//! or had not happened yet, and the two would diverge.
//!
//! The lock file is never followed through a symlink and
//! never truncated or written: a planted link named
//! `.aethervault.lock` pointing at the vault (or anything
//! else) must not turn the instance claim into a file
//! truncation. A symlinked or hard-linked lock file is
//! refused and the mutex alone guards (logged).

use std::path::{Path, PathBuf};
use std::sync::Mutex;

/// Hash of a vault folder, shared by the mutex name and the
/// tray window class/title so every per-folder name agrees
/// on which copy is "this" copy.
#[cfg(windows)]
pub(crate) fn folder_hash_for(dir: &Path) -> u64 {
    let dir = dir.to_string_lossy().into_owned().to_lowercase();
    dir.bytes().fold(0xcbf29ce484222325u64, |h, b| {
        (h ^ u64::from(b)).wrapping_mul(0x100000001b3)
    })
}

#[cfg(windows)]
pub(crate) fn folder_hash() -> u64 {
    folder_hash_for(&crate::vault::data_dir())
}

#[cfg(windows)]
fn mutex_name(dir: &Path) -> Vec<u16> {
    format!("Local\\AetherVault-{:016x}", folder_hash_for(dir))
        .encode_utf16()
        .chain(Some(0))
        .collect()
}

/// Folders whose named mutex this process already owns.
/// Tracked per folder: a first attempt can own one folder's
/// mutex yet fail its lock file (another session's copy),
/// and the retry must then retry only the lock file, not
/// collide with its own mutex forever.
#[cfg(windows)]
static MUTEX_DIRS: Mutex<Vec<PathBuf>> = Mutex::new(Vec::new());
/// The held lock files, one per claimed folder. Dropping
/// one would release its OS lock, so they live in a static
/// for the process lifetime.
static LOCK_FILES: Mutex<Vec<(PathBuf, std::fs::File)>> = Mutex::new(Vec::new());

enum LockClaim {
    Acquired,
    /// Another process holds the OS lock.
    Held,
    /// The lock file could not be created/locked for a
    /// reason other than contention (read-only folder,
    /// filesystem without locking, planted link): continue
    /// unguarded by this guard rather than refusing to start.
    Unavailable,
}

enum LockOpen {
    Acquired(std::fs::File),
    Held,
    Unavailable,
}

fn open_lock_file(path: &Path) -> LockOpen {
    if let Some(parent) = path.parent() {
        let _ = std::fs::create_dir_all(parent);
    }
    // Never follow a planted link: opening through it and
    // locking (let alone truncating) would act on whatever
    // file it points at. Refuse and let the mutex guard.
    match std::fs::symlink_metadata(path) {
        Ok(md) if md.file_type().is_symlink() || !md.file_type().is_file() => {
            crate::log::line(
                "single-instance lock file is a link or not a file; continuing without it",
            );
            return LockOpen::Unavailable;
        }
        _ => {}
    }
    // Windows: share_mode(0) while the claim lives, so the
    // held lock file cannot be renamed/deleted/replaced
    // under us (a renamed lock let a second session create
    // and lock a fresh file at the same path, and both
    // copies ran). A second claimant's open then fails with
    // ERROR_SHARING_VIOLATION (32) = Held, not Unavailable.
    let mut opts = std::fs::OpenOptions::new();
    opts.write(true).create(true).truncate(false);
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;
        opts.share_mode(0);
    }
    let file = match opts.open(path) {
        Ok(file) => file,
        Err(e) => {
            #[cfg(windows)]
            if e.raw_os_error() == Some(32) {
                return LockOpen::Held;
            }
            crate::log::line(&format!(
                "single-instance lock file unavailable ({e}); continuing without it"
            ));
            return LockOpen::Unavailable;
        }
    };
    // A hard link to another file (the vault itself, say)
    // has no symlink to spot: locking it would lock that
    // file's bytes, and any write through it would corrupt
    // the target. The lock file is never written either
    // way; a link count above one still refuses it.
    #[cfg(unix)]
    let links = file
        .metadata()
        .map(|md| {
            use std::os::unix::fs::MetadataExt;
            md.nlink()
        })
        .unwrap_or(1);
    #[cfg(windows)]
    let links = windows_link_count(&file);
    #[cfg(not(any(unix, windows)))]
    let links = 1;
    if links > 1 {
        crate::log::line(
            "single-instance lock file is hard-linked to another file; continuing without it",
        );
        return LockOpen::Unavailable;
    }
    match file.try_lock() {
        Ok(()) => LockOpen::Acquired(file),
        Err(std::fs::TryLockError::WouldBlock) => LockOpen::Held,
        Err(std::fs::TryLockError::Error(e)) => {
            crate::log::line(&format!(
                "single-instance lock file could not be locked ({e}); continuing without it"
            ));
            LockOpen::Unavailable
        }
    }
}

/// Hard-link count of an open file on Windows.
/// `MetadataExt::number_of_links` is still unstable, so ask
/// kernel32 directly; any failure reads as one link (the
/// lock file is never written either way).
#[cfg(windows)]
fn windows_link_count(file: &std::fs::File) -> u64 {
    use std::os::windows::io::AsRawHandle;
    #[repr(C)]
    struct ByHandleFileInformation {
        file_attributes: u32,
        creation_time: [u32; 2],
        last_access_time: [u32; 2],
        last_write_time: [u32; 2],
        volume_serial_number: u32,
        file_size_high: u32,
        file_size_low: u32,
        number_of_links: u32,
        file_index_high: u32,
        file_index_low: u32,
    }
    extern "system" {
        fn GetFileInformationByHandle(
            handle: *mut std::ffi::c_void,
            info: *mut ByHandleFileInformation,
        ) -> i32;
    }
    let mut info = ByHandleFileInformation {
        file_attributes: 0,
        creation_time: [0; 2],
        last_access_time: [0; 2],
        last_write_time: [0; 2],
        volume_serial_number: 0,
        file_size_high: 0,
        file_size_low: 0,
        number_of_links: 1,
        file_index_high: 0,
        file_index_low: 0,
    };
    // SAFETY: the handle is the open lock file's, valid for
    // the call; `info` is a correctly laid-out out-param.
    let ok = unsafe { GetFileInformationByHandle(file.as_raw_handle(), &mut info) };
    if ok == 0 {
        1
    } else {
        u64::from(info.number_of_links)
    }
}

fn claim_lock_file_at(path: &Path, slot: &Mutex<Vec<(PathBuf, std::fs::File)>>) -> LockClaim {
    let dir = path.parent().unwrap_or_else(|| Path::new("."));
    {
        let guard = slot.lock().unwrap_or_else(|e| e.into_inner());
        if guard
            .iter()
            .any(|(held, _)| crate::install::same_dir(held, dir))
        {
            return LockClaim::Acquired;
        }
    }
    match open_lock_file(path) {
        LockOpen::Acquired(file) => {
            let mut guard = slot.lock().unwrap_or_else(|e| e.into_inner());
            guard.push((dir.to_path_buf(), file));
            LockClaim::Acquired
        }
        LockOpen::Held => LockClaim::Held,
        LockOpen::Unavailable => LockClaim::Unavailable,
    }
}

/// Claim one vault folder (mutex + lock file) without
/// touching the running copy: no tray poke. Repeat claims
/// of a folder this process already holds succeed instead
/// of colliding with our own claim, including through a
/// symlinked/junctioned alias of the same folder. `true`
/// means this process is now the only instance for `dir`.
pub fn claim_dir(dir: &Path) -> bool {
    #[cfg(windows)]
    {
        let already = {
            let guard = MUTEX_DIRS.lock().unwrap_or_else(|e| e.into_inner());
            guard.iter().any(|held| crate::install::same_dir(held, dir))
        };
        if !already {
            use windows_sys::Win32::Foundation::{CloseHandle, GetLastError, ERROR_ALREADY_EXISTS};
            use windows_sys::Win32::System::Threading::CreateMutexW;
            let name = mutex_name(dir);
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
                MUTEX_DIRS
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .push(dir.to_path_buf());
            }
        }
    }
    match claim_lock_file_at(&dir.join(".aethervault.lock"), &LOCK_FILES) {
        LockClaim::Held => false,
        LockClaim::Acquired | LockClaim::Unavailable => true,
    }
}

/// Claim the current data folder without touching the
/// running copy: no tray poke. The freshly updated copy
/// retries this while the old copy closes.
pub fn try_acquire() -> bool {
    claim_dir(&crate::vault::data_dir())
}

/// Poke the running copy that owns `dir` via its tray
/// window so it shows itself. The class/title format must
/// match `platform::tray::tray_names` for that folder's
/// hash; when the window cannot be found (tray thread down,
/// or the running copy is in another session) nothing
/// happens and the caller exits.
pub fn poke_dir(dir: &Path) {
    #[cfg(windows)]
    {
        use windows_sys::Win32::UI::WindowsAndMessaging::{FindWindowW, PostMessageW};
        let hash = folder_hash_for(dir);
        let class: Vec<u16> = format!("AetherVaultTrayWindow-{hash:016x}")
            .encode_utf16()
            .chain(Some(0))
            .collect();
        let title: Vec<u16> = format!("AetherVault Tray {hash:016x}")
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
    #[cfg(not(windows))]
    {
        let _ = dir;
    }
}

/// Returns `true` when this process is the only instance for
/// the current data folder. When it is not, the running
/// copy has been poked via its tray window to show itself.
/// `_window_title` is kept for call-site compatibility but
/// deliberately unused: the old fallback searched for ANY
/// window carrying the app title and could foreground a
/// foreign app's window; the hashed tray class/title
/// identifies this folder's copy exactly.
pub fn acquire(_window_title: &str) -> bool {
    if try_acquire() {
        return true;
    }
    poke_dir(&crate::vault::data_dir());
    false
}

#[cfg(test)]
mod tests {
    use super::*;

    type Slot = Mutex<Vec<(PathBuf, std::fs::File)>>;

    #[test]
    fn lock_file_excludes_a_second_claim_until_released() {
        let dir =
            std::env::temp_dir().join(format!("aethervault-instance-lock-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join(".aethervault.lock");
        let first: Slot = Mutex::new(Vec::new());
        let second: Slot = Mutex::new(Vec::new());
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
        first.lock().unwrap().clear();
        assert!(matches!(
            claim_lock_file_at(&path, &second),
            LockClaim::Acquired
        ));
        // One process can hold two folders at once (a managed
        // copy claims its data folder and the exe folder):
        // the second folder's claim is its own lock, and a
        // twin claiming either folder is held out.
        let other = dir.join("other");
        std::fs::create_dir_all(&other).unwrap();
        assert!(matches!(
            claim_lock_file_at(&other.join(".aethervault.lock"), &second),
            LockClaim::Acquired
        ));
        let twin: Slot = Mutex::new(Vec::new());
        assert!(matches!(
            claim_lock_file_at(&other.join(".aethervault.lock"), &twin),
            LockClaim::Held
        ));
        // A lock file in a missing folder creates the folder
        // (a managed install's data folder starts missing)...
        let missing = dir.join("no-such-dir").join(".aethervault.lock");
        let third: Slot = Mutex::new(Vec::new());
        assert!(matches!(
            claim_lock_file_at(&missing, &third),
            LockClaim::Acquired
        ));
        // ...but a folder that cannot be created (a file sits
        // there) is Unavailable, not a refusal to start.
        let blocker = dir.join("blocker");
        std::fs::write(&blocker, b"x").unwrap();
        let blocked = blocker.join(".aethervault.lock");
        let fourth: Slot = Mutex::new(Vec::new());
        assert!(matches!(
            claim_lock_file_at(&blocked, &fourth),
            LockClaim::Unavailable
        ));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[cfg(unix)]
    #[test]
    fn planted_link_lock_file_never_truncates_its_target() {
        let dir =
            std::env::temp_dir().join(format!("aethervault-instance-link-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        // Symlink: refused, target byte-for-byte intact. The
        // old claim opened through the link and truncated
        // the target to write its pid.
        let victim = dir.join("vault.dat");
        std::fs::write(&victim, b"vault-bytes").unwrap();
        std::os::unix::fs::symlink(&victim, dir.join(".aethervault.lock")).unwrap();
        let slot: Slot = Mutex::new(Vec::new());
        assert!(matches!(
            claim_lock_file_at(&dir.join(".aethervault.lock"), &slot),
            LockClaim::Unavailable
        ));
        assert_eq!(std::fs::read(&victim).unwrap(), b"vault-bytes");
        // Hard link: no symlink to spot, link count gives it
        // away; also refused, target intact.
        std::fs::remove_file(dir.join(".aethervault.lock")).unwrap();
        std::fs::hard_link(&victim, dir.join(".aethervault.lock")).unwrap();
        assert!(matches!(
            claim_lock_file_at(&dir.join(".aethervault.lock"), &slot),
            LockClaim::Unavailable
        ));
        assert_eq!(std::fs::read(&victim).unwrap(), b"vault-bytes");
        // A plain lock file is claimed and left unwritten.
        std::fs::remove_file(dir.join(".aethervault.lock")).unwrap();
        assert!(matches!(
            claim_lock_file_at(&dir.join(".aethervault.lock"), &slot),
            LockClaim::Acquired
        ));
        assert_eq!(
            std::fs::read(dir.join(".aethervault.lock")).unwrap(),
            b"",
            "lock file content is never written"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }
}
