//! Open a web page in the user's browser (the credit links and an
//! entry's website). Only http(s) URLs are ever passed here.

pub fn url(url: &str) -> Result<(), String> {
    let lower = url.to_ascii_lowercase();
    if !(lower.starts_with("https://") || lower.starts_with("http://")) {
        return Err("That link can't be opened. Only normal web links work.".to_string());
    }
    open_impl(url)
}

#[cfg(windows)]
fn open_impl(url: &str) -> Result<(), String> {
    use windows_sys::Win32::UI::Shell::ShellExecuteW;
    use windows_sys::Win32::UI::WindowsAndMessaging::SW_SHOWNORMAL;
    let wide: Vec<u16> = url.encode_utf16().chain(Some(0)).collect();
    let verb: Vec<u16> = "open".encode_utf16().chain(Some(0)).collect();
    // SAFETY: both strings are NUL-terminated UTF-16 buffers that
    // outlive the call; null window/params/directory are allowed.
    let code = unsafe {
        ShellExecuteW(
            std::ptr::null_mut(),
            verb.as_ptr(),
            wide.as_ptr(),
            std::ptr::null(),
            std::ptr::null(),
            SW_SHOWNORMAL,
        )
    };
    if code as isize > 32 {
        Ok(())
    } else {
        Err("Couldn't open that link.".to_string())
    }
}

#[cfg(not(windows))]
fn open_impl(url: &str) -> Result<(), String> {
    std::process::Command::new("xdg-open")
        .arg(url)
        .spawn()
        .map(|_| ())
        .map_err(|_| "Couldn't open that link.".to_string())
}
