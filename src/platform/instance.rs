//! Single instance: a second launch brings the running window back
//! (from the tray too) instead of opening a twin whose saves would
//! overwrite the first instance's entries.

/// Returns `true` when this process is the only instance. When it
/// is not, the running window has already been shown and focused.
#[cfg(windows)]
pub fn acquire(window_title: &str) -> bool {
    use windows_sys::Win32::Foundation::{GetLastError, ERROR_ALREADY_EXISTS};
    use windows_sys::Win32::System::Threading::CreateMutexW;
    use windows_sys::Win32::UI::WindowsAndMessaging::{
        FindWindowW, SetForegroundWindow, ShowWindow, SW_RESTORE, SW_SHOW,
    };
    // One instance per vault folder: the name carries a hash of the
    // exe's directory, so two portable copies in different folders
    // (two different vaults) can still run side by side.
    let dir = crate::vault::exe_dir().to_string_lossy().to_lowercase();
    let hash = dir.bytes().fold(0xcbf29ce484222325u64, |h, b| {
        (h ^ u64::from(b)).wrapping_mul(0x100000001b3)
    });
    let name: Vec<u16> = format!("Local\\AetherVault-{hash:016x}")
        .encode_utf16()
        .chain(Some(0))
        .collect();
    // SAFETY: NUL-terminated name; the handle is intentionally kept
    // open for the life of the process (it IS the instance lock).
    let handle = unsafe { CreateMutexW(std::ptr::null(), 0, name.as_ptr()) };
    if handle.is_null() || unsafe { GetLastError() } != ERROR_ALREADY_EXISTS {
        return true;
    }
    let title: Vec<u16> = window_title.encode_utf16().chain(Some(0)).collect();
    // SAFETY: plain Win32 window calls on a handle FindWindowW returned.
    unsafe {
        let hwnd = FindWindowW(std::ptr::null(), title.as_ptr());
        if !hwnd.is_null() {
            ShowWindow(hwnd, SW_SHOW);
            ShowWindow(hwnd, SW_RESTORE);
            SetForegroundWindow(hwnd);
        }
    }
    false
}

#[cfg(not(windows))]
pub fn acquire(_window_title: &str) -> bool {
    true
}
