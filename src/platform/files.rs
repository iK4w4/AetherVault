//! Native Open / Save As dialogs and the size-capped file reads the
//! import and restore flows need.

use std::path::{Path, PathBuf};

/// Read guard: a mis-picked huge file must not be loaded whole.
pub const MAX_READ_BYTES: u64 = 32 * 1024 * 1024;

pub fn read_text(path: &Path) -> Result<String, String> {
    let meta =
        std::fs::metadata(path).map_err(|_| "Couldn't read that file. Try picking it again.".to_string())?;
    if meta.len() > MAX_READ_BYTES {
        return Err("That file is too large to open (over 32 MB).".to_string());
    }
    let bytes = std::fs::read(path).map_err(|_| "Couldn't read that file. Try picking it again.".to_string())?;
    String::from_utf8(bytes).map_err(|_| "That file isn't a text export AetherVault can read. Pick the export file from your other app.".to_string())
}

/// A filter: display name and extensions without dots.
pub struct Filter<'a> {
    pub name: &'a str,
    pub extensions: &'a [&'a str],
}

pub fn open(title: &str, filter: &Filter) -> Option<PathBuf> {
    dialog(title, filter, None)
}

pub fn save(title: &str, filter: &Filter, default_name: &str) -> Option<PathBuf> {
    dialog(title, filter, Some(default_name))
}

#[cfg(windows)]
fn dialog(title: &str, filter: &Filter, save_name: Option<&str>) -> Option<PathBuf> {
    use windows_sys::Win32::UI::Controls::Dialogs::{
        GetOpenFileNameW, GetSaveFileNameW, OFN_EXPLORER, OFN_FILEMUSTEXIST, OFN_NOCHANGEDIR,
        OFN_OVERWRITEPROMPT, OFN_PATHMUSTEXIST, OPENFILENAMEW,
    };
    use windows_sys::Win32::UI::WindowsAndMessaging::GetForegroundWindow;
    let wide = |s: &str| s.encode_utf16().collect::<Vec<u16>>();
    let pattern = filter
        .extensions
        .iter()
        .map(|e| format!("*.{e}"))
        .collect::<Vec<_>>()
        .join(";");
    let mut filter_buf = wide(&format!("{} ({pattern})", filter.name));
    filter_buf.push(0);
    filter_buf.extend(wide(&pattern));
    filter_buf.extend([0, 0]);
    let mut file_buf = vec![0u16; 1024];
    if let Some(name) = save_name {
        for (i, c) in wide(name).into_iter().take(1000).enumerate() {
            file_buf[i] = c;
        }
    }
    let mut title_buf = wide(title);
    title_buf.push(0);
    let mut def_ext = wide(filter.extensions.first().copied().unwrap_or(""));
    def_ext.push(0);
    // SAFETY: OPENFILENAMEW is plain data; every pointer stored in it
    // refers to a buffer that lives until after the call returns.
    let mut ofn: OPENFILENAMEW = unsafe { std::mem::zeroed() };
    ofn.lStructSize = std::mem::size_of::<OPENFILENAMEW>() as u32;
    ofn.hwndOwner = unsafe { GetForegroundWindow() };
    ofn.lpstrFilter = filter_buf.as_ptr();
    ofn.lpstrFile = file_buf.as_mut_ptr();
    ofn.nMaxFile = file_buf.len() as u32;
    ofn.lpstrTitle = title_buf.as_ptr();
    ofn.lpstrDefExt = def_ext.as_ptr();
    ofn.Flags = OFN_EXPLORER | OFN_NOCHANGEDIR | OFN_PATHMUSTEXIST;
    let ok = if save_name.is_some() {
        ofn.Flags |= OFN_OVERWRITEPROMPT;
        unsafe { GetSaveFileNameW(&mut ofn) }
    } else {
        ofn.Flags |= OFN_FILEMUSTEXIST;
        unsafe { GetOpenFileNameW(&mut ofn) }
    };
    if ok == 0 {
        return None;
    }
    let len = file_buf
        .iter()
        .position(|c| *c == 0)
        .unwrap_or(file_buf.len());
    Some(PathBuf::from(String::from_utf16_lossy(&file_buf[..len])))
}

/// Development fallback on other systems: the desktop's own picker
/// through `zenity` when it is installed.
#[cfg(not(windows))]
fn dialog(title: &str, filter: &Filter, save_name: Option<&str>) -> Option<PathBuf> {
    let pattern = filter
        .extensions
        .iter()
        .map(|e| format!("*.{e}"))
        .collect::<Vec<_>>()
        .join(" ");
    let mut cmd = std::process::Command::new("zenity");
    cmd.arg("--file-selection")
        .arg(format!("--title={title}"))
        .arg(format!("--file-filter={} | {pattern}", filter.name));
    if let Some(name) = save_name {
        cmd.arg("--save")
            .arg("--confirm-overwrite")
            .arg(format!("--filename={name}"));
    }
    let out = cmd.output().ok()?;
    let path = String::from_utf8_lossy(&out.stdout).trim().to_string();
    (out.status.success() && !path.is_empty()).then(|| PathBuf::from(path))
}
