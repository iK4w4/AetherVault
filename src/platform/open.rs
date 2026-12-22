//! Open a web page in the user's browser (the credit links and an
//! entry's website). Only http(s) URLs are ever passed here.

pub fn url(url: &str) -> Result<(), String> {
    // Reject anything that could break out of the quoted
    // handler argument ShellExecuteW builds, or smuggle a
    // second token: whitespace, quotes, NUL and other control
    // characters never belong in a URL (they must be
    // percent-encoded). This is the last gate before the OS,
    // whatever produced the string.
    if url
        .chars()
        .any(|c| c.is_whitespace() || c.is_control() || matches!(c, '"' | '\'' | '`' | '\\'))
    {
        return Err("That link can't be opened. Only normal web links work.".to_string());
    }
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_dangerous_characters_and_schemes() {
        for bad in [
            "https://example.com/a b",
            "https://example.com/\"x\"",
            "https://example.com/'x'",
            "https://example.com/\u{0}",
            "https://example.com/\n",
            "https://example.com\\@evil.example",
            " https://example.com",
            "javascript:alert(1)",
            "file:///etc/passwd",
            "",
        ] {
            assert!(url(bad).is_err(), "{bad:?} must be rejected");
        }
    }
}
