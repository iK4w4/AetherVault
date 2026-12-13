//! Native Open / Save As dialogs and the size-capped file reads the
//! import and restore flows need.

use std::io::{Read, Write};
use std::path::{Path, PathBuf};

/// Read guard: a mis-picked huge file must not be loaded whole.
pub const MAX_READ_BYTES: u64 = 32 * 1024 * 1024;

pub fn read_text(path: &Path) -> Result<String, String> {
    let file = std::fs::File::open(path)
        .map_err(|_| "Couldn't read that file. Try picking it again.".to_string())?;
    // Cap WHILE reading, not from metadata alone: the file can
    // grow (or be a pipe/device whose metadata lies) between a
    // size check and the read.
    let mut bytes = Vec::new();
    file.take(MAX_READ_BYTES + 1)
        .read_to_end(&mut bytes)
        .map_err(|_| "Couldn't read that file. Try picking it again.".to_string())?;
    if bytes.len() as u64 > MAX_READ_BYTES {
        return Err("That file is too large to open (over 32 MB).".to_string());
    }
    decode_text(bytes)
}

/// Decode an export file: UTF-8 (BOM stripped — Windows editors
/// and several exporters prepend one, and a BOM would break the
/// JSON/CSV parsers downstream), or UTF-16LE/BE when its BOM
/// says so (Notepad's "Unicode" save).
fn decode_text(bytes: Vec<u8>) -> Result<String, String> {
    let err = || {
        "That file isn't a text export AetherVault can read. Pick the export file from your other app."
            .to_string()
    };
    if let Some(rest) = bytes.strip_prefix(&[0xEF, 0xBB, 0xBF]) {
        return String::from_utf8(rest.to_vec()).map_err(|_| err());
    }
    for (bom, little_endian) in [([0xFF, 0xFE], true), ([0xFE, 0xFF], false)] {
        if let Some(rest) = bytes.strip_prefix(&bom) {
            if rest.len() % 2 != 0 {
                return Err(err());
            }
            let units: Vec<u16> = rest
                .as_chunks::<2>()
                .0
                .iter()
                .map(|c| {
                    if little_endian {
                        u16::from_le_bytes(*c)
                    } else {
                        u16::from_be_bytes(*c)
                    }
                })
                .collect();
            return String::from_utf16(&units).map_err(|_| err());
        }
    }
    String::from_utf8(bytes).map_err(|_| err())
}

/// Write `bytes` to `path` atomically: a temp file in the same
/// directory, flushed and fsynced, then renamed over the
/// destination, so a crash or power cut mid-write leaves either
/// the old file or the new one — never a torn half. The temp
/// file is created with restrictive permissions on Unix (0600);
/// the rename carries them to the destination.
pub fn write_atomic(path: &Path, bytes: &[u8]) -> std::io::Result<()> {
    use std::sync::atomic::{AtomicU64, Ordering};
    static COUNTER: AtomicU64 = AtomicU64::new(0);

    let file_name = path.file_name().ok_or_else(|| {
        std::io::Error::new(std::io::ErrorKind::InvalidInput, "path has no file name")
    })?;
    let dir = match path.parent() {
        Some(parent) if !parent.as_os_str().is_empty() => parent.to_path_buf(),
        _ => PathBuf::from("."),
    };

    // Unique temp name beside the destination (same filesystem,
    // so the rename is atomic); create_new so two writers can
    // never share a temp file.
    let mut temp_path = PathBuf::new();
    let mut temp = None;
    for _ in 0..16 {
        let n = COUNTER.fetch_add(1, Ordering::SeqCst);
        temp_path = dir.join(format!(
            ".{}.tmp-{}-{n}",
            file_name.to_string_lossy(),
            std::process::id()
        ));
        let mut opts = std::fs::OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }
        match opts.open(&temp_path) {
            Ok(f) => {
                temp = Some(f);
                break;
            }
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => continue,
            Err(e) => return Err(e),
        }
    }
    let mut temp = temp.ok_or_else(|| {
        std::io::Error::new(
            std::io::ErrorKind::AlreadyExists,
            "could not create a unique temp file",
        )
    })?;

    let write_result = (|| -> std::io::Result<()> {
        temp.write_all(bytes)?;
        temp.sync_all()?;
        drop(temp);
        std::fs::rename(&temp_path, path)?;
        // Make the rename itself durable (Unix; Windows rename
        // has no directory-fsync equivalent to call here).
        #[cfg(unix)]
        {
            if let Ok(dir_file) = std::fs::File::open(&dir) {
                let _ = dir_file.sync_all();
            }
        }
        Ok(())
    })();
    if write_result.is_err() {
        let _ = std::fs::remove_file(&temp_path);
    }
    write_result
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
        GetOpenFileNameW, GetSaveFileNameW, OFN_DONTADDTORECENT, OFN_EXPLORER, OFN_FILEMUSTEXIST,
        OFN_NOCHANGEDIR, OFN_OVERWRITEPROMPT, OFN_PATHMUSTEXIST, OPENFILENAMEW,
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
    // Long-path sized: with longPathAware in the manifest, a
    // picked path can far exceed the old 1024-unit buffer, and
    // GetOpenFileNameW would fail instead of returning it.
    let mut file_buf = vec![0u16; 32768];
    if let Some(name) = save_name {
        for (i, c) in wide(name).into_iter().take(32767).enumerate() {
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
    // DONTADDTORECENT: vault/backup/export paths must not land
    // in Windows Recent Items / Jump Lists.
    ofn.Flags = OFN_EXPLORER | OFN_NOCHANGEDIR | OFN_PATHMUSTEXIST | OFN_DONTADDTORECENT;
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

#[cfg(test)]
mod tests {
    use super::*;

    fn temp_dir(tag: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "aethervault-files-test-{tag}-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn write_atomic_creates_and_overwrites_without_leftovers() {
        let dir = temp_dir("atomic");
        let path = dir.join("vault.dat");
        write_atomic(&path, b"first").unwrap();
        assert_eq!(std::fs::read(&path).unwrap(), b"first");
        write_atomic(&path, b"second-longer").unwrap();
        assert_eq!(std::fs::read(&path).unwrap(), b"second-longer");
        // No temp files left beside the destination.
        let names: Vec<_> = std::fs::read_dir(&dir)
            .unwrap()
            .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
            .collect();
        assert_eq!(names, ["vault.dat"]);
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(&path).unwrap().permissions().mode();
            assert_eq!(mode & 0o777, 0o600);
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn read_text_strips_boms_and_decodes_utf16() {
        let dir = temp_dir("bom");
        let utf8 = dir.join("a.json");
        std::fs::write(&utf8, b"\xEF\xBB\xBF{\"a\":1}").unwrap();
        assert_eq!(read_text(&utf8).unwrap(), "{\"a\":1}");

        let utf16 = dir.join("b.json");
        let mut bytes = vec![0xFF, 0xFE];
        for unit in "{\"b\":2}".encode_utf16() {
            bytes.extend_from_slice(&unit.to_le_bytes());
        }
        std::fs::write(&utf16, bytes).unwrap();
        assert_eq!(read_text(&utf16).unwrap(), "{\"b\":2}");

        let plain = dir.join("c.json");
        std::fs::write(&plain, b"plain").unwrap();
        assert_eq!(read_text(&plain).unwrap(), "plain");
        let _ = std::fs::remove_dir_all(&dir);
    }
}
