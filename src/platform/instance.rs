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
        FindWindowW, IsIconic, PostMessageW, SetForegroundWindow, ShowWindow, SW_RESTORE, SW_SHOW,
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
    if handle.is_null() {
        crate::log::line(&format!(
            "single-instance mutex failed (error {}); continuing unguarded",
            unsafe { GetLastError() }
        ));
        return true;
    }
    if unsafe { GetLastError() } != ERROR_ALREADY_EXISTS {
        return true;
    }
    // Poke the running instance's tray window, found by its
    // unique class + title: it re-shows the app window from
    // inside that process. Searching by the bare app title
    // could find (and foreground) some other app's window.
    let class: Vec<u16> = super::tray::TRAY_CLASS
        .encode_utf16()
        .chain(Some(0))
        .collect();
    let tray_title: Vec<u16> = super::tray::TRAY_TITLE
        .encode_utf16()
        .chain(Some(0))
        .collect();
    // SAFETY: NUL-terminated class/title; the poke carries no
    // payload and is handled by the tray thread.
    unsafe {
        let tray = FindWindowW(class.as_ptr(), tray_title.as_ptr());
        if !tray.is_null() {
            PostMessageW(tray, super::tray::WM_TRAY_POKE, 0, 0);
            return false;
        }
    }
    // Tray thread not up (or died): fall back to the app window
    // by title so the second launch still surfaces something.
    crate::log::line("single-instance: tray window not found; title fallback");
    let title: Vec<u16> = window_title.encode_utf16().chain(Some(0)).collect();
    // SAFETY: plain Win32 window calls on a handle FindWindowW returned.
    unsafe {
        let hwnd = FindWindowW(std::ptr::null(), title.as_ptr());
        if !hwnd.is_null() {
            ShowWindow(hwnd, SW_SHOW);
            // Restore only if minimised; SW_RESTORE would
            // un-maximise a maximised window.
            if IsIconic(hwnd) != 0 {
                ShowWindow(hwnd, SW_RESTORE);
            }
            SetForegroundWindow(hwnd);
        }
    }
    false
}

#[cfg(not(windows))]
pub fn acquire(_window_title: &str) -> bool {
    true
}
