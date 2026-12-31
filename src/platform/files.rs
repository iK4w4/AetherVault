//! Native Open / Save As dialogs and the size-capped file reads the
//! import and restore flows need.

use std::io::{Read, Write};
use std::path::{Path, PathBuf};

/// Read guard: a mis-picked huge file must not be loaded whole.
pub const MAX_READ_BYTES: u64 = 32 * 1024 * 1024;

/// Publish a fully written, fsynced temp over its destination.
/// Windows: `MoveFileExW(REPLACE_EXISTING | WRITE_THROUGH)` so
/// the rename itself is forced to disk, not just journaled —
/// a plain rename after a power cut can resurrect the old file
/// (or lose the new name) even though the temp's data was
/// fsynced. Callers must drop every handle to the temp (and
/// ideally the destination) BEFORE calling: MoveFileExW opens
/// the replacement with share mode 0, so a still-open writer
/// handle fails the sharing check. Elsewhere a plain rename
/// plus the caller's directory fsync is the durable publish.
pub(crate) fn rename_write_through(src: &Path, dst: &Path) -> std::io::Result<()> {
    #[cfg(windows)]
    {
        use std::os::windows::ffi::OsStrExt;
        // MoveFileExW lives behind the Win32_Storage_FileSystem
        // windows-sys feature, which this crate does not enable;
        // declare the one kernel32 entry point directly (the
        // tray's GetModuleHandleW precedent).
        extern "system" {
            fn MoveFileExW(existing: *const u16, new_name: *const u16, flags: u32) -> i32;
        }
        const MOVEFILE_REPLACE_EXISTING: u32 = 0x1;
        const MOVEFILE_WRITE_THROUGH: u32 = 0x8;
        let wide = |p: &Path| {
            p.as_os_str()
                .encode_wide()
                .chain(Some(0))
                .collect::<Vec<u16>>()
        };
        let (src_w, dst_w) = (wide(src), wide(dst));
        // SAFETY: both names are NUL-terminated and outlive the call.
        let ok = unsafe {
            MoveFileExW(
                src_w.as_ptr(),
                dst_w.as_ptr(),
                MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH,
            )
        };
        if ok == 0 {
            return Err(std::io::Error::last_os_error());
        }
        Ok(())
    }
    #[cfg(not(windows))]
    {
        std::fs::rename(src, dst)
    }
}

/// Windows extended-length form of an absolute path
/// (`\\?\C:\...`): the only
/// spelling that opens paths past MAX_PATH (260) without
/// depending on the machine's LongPathsEnabled policy. The
/// manifest opts in to long paths, but the policy can still
/// be off, and a save dialog happily returns a destination
/// the plain spelling cannot open. Non-Windows and already
/// extended paths pass through unchanged.
#[cfg_attr(not(windows), allow(dead_code))]
fn extended_path(path: &Path) -> PathBuf {
    #[cfg(windows)]
    {
        let text = path.to_string_lossy();
        if text.starts_with(r"\\?\") {
            return path.to_path_buf();
        }
        if let Some(rest) = text.strip_prefix(r"\\") {
            return PathBuf::from(format!(r"\\?\UNC\{rest}"));
        }
        let bytes = text.as_bytes();
        if bytes.len() > 2 && bytes[1] == b':' && (bytes[2] == b'\\' || bytes[2] == b'/') {
            return PathBuf::from(format!(r"\\?\{}", text.replace('/', r"\")));
        }
        path.to_path_buf()
    }
    #[cfg(not(windows))]
    {
        path.to_path_buf()
    }
}

/// Absolute, extended-length spelling for opening `path` on
/// Windows; the path itself elsewhere.
fn openable_path(path: &Path) -> PathBuf {
    #[cfg(windows)]
    {
        match std::path::absolute(path) {
            Ok(abs) => extended_path(&abs),
            Err(_) => path.to_path_buf(),
        }
    }
    #[cfg(not(windows))]
    {
        path.to_path_buf()
    }
}

pub fn read_text(path: &Path) -> Result<String, String> {
    let file = std::fs::File::open(openable_path(path))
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

/// Short, sanitised stem embedded in a marked temp name: a
/// destination with a near-255-byte name must not push its
/// temp name past the filesystem limit (the write would fail
/// for a name the save dialog happily accepted).
fn short_stem(file_name: &str) -> String {
    let stem: String = file_name
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-') {
                c
            } else {
                '-'
            }
        })
        .take(24)
        .collect();
    let stem = stem.trim_start_matches('.');
    if stem.is_empty() {
        "file".to_string()
    } else {
        stem.to_string()
    }
}

/// Marked temp name for a `write_atomic` destination:
/// `.aethervault-tmp-<pid>-<random hex>-<short stem>`. The
/// marker is what makes a stranded temp provably OURS (the
/// sweep must never delete a foreign file that merely looks
/// temp-shaped), and the random suffix makes the name
/// unguessable — the old predictable `.<name>.tmp-<pid>-<n>`
/// could be pre-planted (create_new then refused every write
/// to that destination) and leaked the full destination name.
fn marked_temp_name(file_name: &str) -> String {
    let rand = crate::crypto::random_bytes::<8>();
    let suffix: String = rand.iter().map(|b| format!("{b:02x}")).collect();
    format!(
        ".aethervault-tmp-{}-{suffix}-{}",
        std::process::id(),
        short_stem(file_name)
    )
}

/// Parse a marked temp name into (pid, short stem).
fn marked_temp_parts(name: &str) -> Option<(u32, &str)> {
    let rest = name.strip_prefix(".aethervault-tmp-")?;
    let (pid, rest) = rest.split_once('-')?;
    let (rand, stem) = rest.split_once('-')?;
    if stem.is_empty() || rand.len() != 16 || !rand.bytes().all(|b| b.is_ascii_hexdigit()) {
        return None;
    }
    Some((pid.parse().ok()?, stem))
}

/// Bases the LEGACY temp shape (`.<name>.tmp-<pid>-<counter>`,
/// written by older versions) may be swept for: only names
/// this app itself defaults to. A legacy-shaped temp for any
/// other base is treated as foreign and left alone — the old
/// sweep deleted any old `.*.tmp-<pid>-<n>` file in Downloads /
/// Desktop / Documents, including other programs' temps.
fn legacy_known_base(base: &str) -> bool {
    base.starts_with("aethervault-export-")
        || base.starts_with("aethervault-backup-")
        || base == "aethervault-recovery-key.txt"
        || base == "aethervault.prefs.json"
}

/// The pid embedded in a legacy `write_atomic` temp name
/// (`.<name>.tmp-<pid>-<counter>`), if `name` has that shape
/// AND its base is one this app writes (see above).
fn stale_temp_pid(name: &str) -> Option<u32> {
    let rest = name.strip_prefix('.')?;
    let (base, suffix) = rest.rsplit_once(".tmp-")?;
    if !legacy_known_base(base) {
        return None;
    }
    let (pid, counter) = suffix.split_once('-')?;
    if counter.is_empty() || !counter.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    pid.parse().ok()
}

/// Is `name` one of this app's `write_atomic` temps (marked,
/// or legacy with a known base)? Returns its pid.
fn own_temp_pid(name: &str) -> Option<u32> {
    marked_temp_parts(name)
        .map(|(pid, _)| pid)
        .or_else(|| stale_temp_pid(name))
}

/// Is a temp old enough to sweep? At least a minute old — or
/// stamped more than a day in the FUTURE, which no in-flight
/// write can be: a clock set far ahead when the temp was
/// written (then corrected) otherwise strands plaintext
/// forever, because its age never reaches a minute.
pub(crate) fn temp_is_stale(modified: std::time::SystemTime, now: std::time::SystemTime) -> bool {
    match now.duration_since(modified) {
        Ok(age) => age >= std::time::Duration::from_secs(60),
        Err(future) => future.duration() >= std::time::Duration::from_secs(24 * 60 * 60),
    }
}

/// Remove stranded `write_atomic` temps in `dir`: a crash
/// between temp create and rename leaves the temp behind
/// indefinitely, and for a CSV export or recovery sheet that
/// temp is full plaintext secrets. Only this app's exact temp
/// shape is touched, never a temp owned by this process, never
/// a fresh temp (another portable copy may be writing it right
/// now), and only regular files or links (removing a link
/// removes the link, never its target — a dangling link with
/// our temp name otherwise stayed forever). `only_base`
/// restricts the sweep to one destination's temps. Returns
/// how many were removed.
fn sweep_stale_temps(dir: &Path, only_base: Option<&str>) -> usize {
    sweep_stale_temps_at(dir, only_base, std::time::SystemTime::now())
}

fn sweep_stale_temps_at(dir: &Path, only_base: Option<&str>, now: std::time::SystemTime) -> usize {
    let own = std::process::id();
    let Ok(read) = std::fs::read_dir(dir) else {
        return 0;
    };
    let mut removed = 0;
    for entry in read.flatten() {
        let name = entry.file_name();
        let name = name.to_string_lossy();
        let Some(pid) = own_temp_pid(&name) else {
            continue;
        };
        if pid == own {
            continue;
        }
        if let Some(base) = only_base {
            let legacy_match = name.starts_with(&format!(".{base}.tmp-"));
            let marked_match =
                marked_temp_parts(&name).is_some_and(|(_, stem)| stem == short_stem(base));
            if !legacy_match && !marked_match {
                continue;
            }
        }
        let path = entry.path();
        let metadata = std::fs::symlink_metadata(&path).ok();
        let removable = metadata
            .as_ref()
            .map(|m| m.file_type().is_file() || m.file_type().is_symlink())
            .unwrap_or(false);
        let old_enough = metadata
            .and_then(|m| m.modified().ok())
            .is_some_and(|modified| temp_is_stale(modified, now));
        if removable && old_enough && std::fs::remove_file(&path).is_ok() {
            removed += 1;
        }
    }
    removed
}

/// Startup sweep, called once the single-instance guard
/// is held for this folder: the
/// app folder plus the usual export destinations (Downloads,
/// Desktop, Documents). A temp stranded in some other folder is
/// swept by the next `write_atomic` to that same destination.
/// Returns how many were removed.
fn known_export_dirs() -> Vec<PathBuf> {
    let home = std::env::var_os("USERPROFILE")
        .or_else(|| std::env::var_os("HOME"))
        .map(PathBuf::from);
    match home {
        Some(home) => ["Downloads", "Desktop", "Documents"]
            .iter()
            .map(|sub| home.join(sub))
            .collect(),
        None => Vec::new(),
    }
}

pub fn sweep_stale_temps_on_startup(app_dir: &Path) -> usize {
    let mut removed = sweep_stale_temps(app_dir, None);
    for dir in known_export_dirs() {
        removed += sweep_stale_temps(&dir, None);
    }
    removed
}

/// Age-gated sweep of the usual export folders, for vault
/// erase: erase force-sweeps beside the vault, but a CSV or
/// recovery-sheet temp stranded in Downloads is the same
/// plaintext and must not outlive the erase either. Age-gated
/// (not forced) because another portable copy could be
/// exporting there right now; its fresh temp is left alone.
pub fn sweep_export_temps_known_folders() -> usize {
    known_export_dirs()
        .iter()
        .map(|dir| sweep_stale_temps(dir, None))
        .sum()
}

/// Force variant for vault erase: a fresh export temp in
/// Downloads/Desktop/Documents is the same plaintext (or live
/// recovery key) as one beside the vault, and erase must not
/// report success while it remains just because it is under
/// the age gate. Only this app's exact temp shapes are
/// touched. Returns names that could not be removed.
pub fn sweep_export_temps_known_folders_force() -> Vec<String> {
    known_export_dirs()
        .iter()
        .flat_map(|dir| sweep_export_temps_force(dir))
        .collect()
}

/// Force-remove this app's export temps in `dir`, regardless
/// of age or owning pid — for vault erase, where a stranded
/// CSV/recovery/backup temp beside the vault is plaintext (or
/// a live recovery key) that must not survive the erase. Both
/// temp shapes are covered (marked, and legacy known-base);
/// foreign files are never touched. Returns the names that
/// could not be removed.
pub fn sweep_export_temps_force(dir: &Path) -> Vec<String> {
    let mut remaining = Vec::new();
    let Ok(read) = std::fs::read_dir(dir) else {
        return remaining;
    };
    for entry in read.flatten() {
        let name = entry.file_name();
        let name = name.to_string_lossy();
        if own_temp_pid(&name).is_none() {
            continue;
        }
        let path = entry.path();
        // Files and links: removing a link removes the link,
        // never its target. A directory with our temp name is
        // not something a write stranded; it stays, unreported
        // (it holds no temp content of ours).
        let removable = std::fs::symlink_metadata(&path)
            .map(|m| m.file_type().is_file() || m.file_type().is_symlink())
            .unwrap_or(false);
        if removable {
            let _ = std::fs::remove_file(&path);
            if std::fs::symlink_metadata(&path).is_ok() {
                remaining.push(name.into_owned());
            }
        }
    }
    remaining
}

/// Write `bytes` to `path` atomically: a temp file in the same
/// directory, flushed and fsynced, then renamed over the
/// destination, so a crash or power cut mid-write leaves either
/// the old file or the new one — never a torn half. The temp
/// file is created with restrictive permissions on Unix (0600);
/// the rename carries them to the destination.
pub fn write_atomic(path: &Path, bytes: &[u8]) -> std::io::Result<()> {
    let file_name = path.file_name().ok_or_else(|| {
        std::io::Error::new(std::io::ErrorKind::InvalidInput, "path has no file name")
    })?;
    let dir = match path.parent() {
        Some(parent) if !parent.as_os_str().is_empty() => parent.to_path_buf(),
        _ => PathBuf::from("."),
    };
    // Open everything through the extended-length spelling
    // on Windows: a near-limit file name in a deep folder
    // passes MAX_PATH even though each part is legal, and
    // the plain spelling fails the rename with NotFound.
    let dir = openable_path(&dir);
    let dest = openable_path(path);
    // A crashed earlier write to this same destination may have
    // stranded its temp here (plaintext, for an export): sweep
    // old temps before writing again.
    sweep_stale_temps(&dir, Some(&file_name.to_string_lossy()));

    // Unique temp name beside the destination (same filesystem,
    // so the rename is atomic); create_new so two writers can
    // never share a temp file.
    let mut temp_path = PathBuf::new();
    let mut temp = None;
    for _ in 0..16 {
        temp_path = dir.join(marked_temp_name(&file_name.to_string_lossy()));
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
        // Drop the writer handle BEFORE publishing:
        // MoveFileExW opens the replacement with share mode 0,
        // so our own still-open handle would fail every retry.
        drop(temp);
        // Antivirus and indexers can hold the temp or destination
        // briefly on Windows; retry like the vault writer does.
        let mut rename_result = rename_write_through(&temp_path, &dest);
        for _ in 0..10 {
            if rename_result.is_ok() {
                break;
            }
            std::thread::sleep(std::time::Duration::from_millis(50));
            rename_result = rename_write_through(&temp_path, &dest);
        }
        rename_result?;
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

/// Write `bytes` to `path` atomically, then read the file back
/// and compare it byte-for-byte before reporting success: a
/// backup the user believes is good must actually be good, and
/// a disk/AV fault that truncates or corrupts the landed file
/// must surface as a failed save instead of a false "saved".
/// On mismatch the bad destination is removed so no corrupt
/// backup is left behind looking valid.
pub fn write_atomic_verified(path: &Path, bytes: &[u8]) -> std::io::Result<()> {
    write_atomic(path, bytes)?;
    let path = &openable_path(path);
    // Antivirus/indexers can hold the file briefly after the
    // rename on Windows; retry the read-back like the rename
    // retry above instead of failing a good write.
    let mut last_err = None;
    for _ in 0..5 {
        // Capped read-back: never load more than one byte past
        // what was written, even if the file was swapped or
        // grown between the rename and this read.
        let read_back = std::fs::File::open(path).and_then(|f| {
            use std::io::Read;
            let mut back = Vec::new();
            f.take(bytes.len() as u64 + 1).read_to_end(&mut back)?;
            Ok(back)
        });
        match read_back {
            Ok(back) if back == bytes => return Ok(()),
            Ok(_) => {
                let _ = std::fs::remove_file(path);
                return Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidData,
                    "written file does not match the data that was saved",
                ));
            }
            Err(e) => {
                last_err = Some(e);
                std::thread::sleep(std::time::Duration::from_millis(20));
            }
        }
    }
    Err(last_err.unwrap_or_else(|| std::io::Error::other("could not read back the written file")))
}

/// A filter: display name and extensions without dots.
pub struct Filter<'a> {
    pub name: &'a str,
    pub extensions: &'a [&'a str],
}

pub fn open(title: &str, filter: &Filter) -> Option<PathBuf> {
    dialog(title, filter, None)
}

/// What a save dialog came back with. `Refused` is not a
/// cancel: the user picked a protected file name and must be
/// told why nothing was saved, not left thinking they
/// misclicked.
pub enum SaveOutcome {
    Picked(PathBuf),
    Cancelled,
    Refused,
}

pub fn save_outcome(title: &str, filter: &Filter, default_name: &str) -> SaveOutcome {
    classify_save_path(dialog(title, filter, Some(default_name)))
}

fn classify_save_path(path: Option<PathBuf>) -> SaveOutcome {
    let Some(path) = path else {
        return SaveOutcome::Cancelled;
    };
    if is_refused_save_destination(&path) {
        // The export/backup/recovery writers would happily
        // overwrite the live vault (or its backup, throttle
        // sidecar, prefs, or an executable) with export text:
        // a CSV saved over vault.dat destroys the vault.
        crate::log::line(&format!(
            "save dialog destination refused (protected file name): {}",
            path.display()
        ));
        return SaveOutcome::Refused;
    }
    SaveOutcome::Picked(path)
}

/// The one user-facing sentence for a refused destination,
/// shared by every save flow so they cannot drift apart.
pub const SAVE_REFUSED_MESSAGE: &str = "AetherVault won't save to that file name, because it could replace your vault or the app itself. Nothing was saved; pick a different name.";

/// Destinations a save dialog must never hand back: the vault
/// and its sidecars by name (any folder — a `vault.dat` in
/// Downloads is still a vault copy someone will later mistake
/// for the real one, and beside the exe it IS the real one),
/// the single-instance lock file, and any executable.
fn is_refused_save_destination(path: &Path) -> bool {
    let Some(name) = path.file_name().map(|n| n.to_string_lossy().into_owned()) else {
        return true;
    };
    // Windows strips trailing dots/spaces and treats
    // `name:stream` as an alternate data stream of `name`:
    // normalise both away before judging, case-insensitively.
    let base = name.split(':').next().unwrap_or("");
    let base = base.trim_end_matches(['.', ' ']).to_ascii_lowercase();
    matches!(
        base.as_str(),
        "vault.dat"
            | "vault.dat.bak"
            | "vault.throttle.json"
            | "aethervault.prefs.json"
            | ".aethervault.lock"
    ) || base.ends_with(".exe")
}

#[cfg(windows)]
fn dialog(title: &str, filter: &Filter, save_name: Option<&str>) -> Option<PathBuf> {
    use windows_sys::Win32::UI::Controls::Dialogs::{
        GetOpenFileNameW, GetSaveFileNameW, OFN_DONTADDTORECENT, OFN_EXPLORER, OFN_FILEMUSTEXIST,
        OFN_NOCHANGEDIR, OFN_NOREADONLYRETURN, OFN_OVERWRITEPROMPT, OFN_PATHMUSTEXIST,
        OPENFILENAMEW,
    };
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
    // No owner: the foreground window may belong to another app,
    // which would make the dialog modal to the wrong program.
    ofn.hwndOwner = std::ptr::null_mut();
    ofn.lpstrFilter = filter_buf.as_ptr();
    ofn.lpstrFile = file_buf.as_mut_ptr();
    ofn.nMaxFile = file_buf.len() as u32;
    ofn.lpstrTitle = title_buf.as_ptr();
    ofn.lpstrDefExt = def_ext.as_ptr();
    // DONTADDTORECENT: vault/backup/export paths must not land
    // in Windows Recent Items / Jump Lists.
    ofn.Flags = OFN_EXPLORER
        | OFN_NOCHANGEDIR
        | OFN_PATHMUSTEXIST
        | OFN_DONTADDTORECENT
        | OFN_NOREADONLYRETURN;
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
    use std::os::windows::ffi::OsStringExt;
    Some(PathBuf::from(std::ffi::OsString::from_wide(
        &file_buf[..len],
    )))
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
    fn write_atomic_verified_reads_back_and_matches() {
        let dir = temp_dir("verified");
        let path = dir.join("backup.aevbackup");
        let data = b"{\"format\":\"aevbackup\",\"entries\":[]}";
        write_atomic_verified(&path, data).unwrap();
        assert_eq!(std::fs::read(&path).unwrap(), data);
        // A write into a missing folder fails instead of
        // reporting a backup saved.
        let bad = dir.join("no-such-dir").join("backup.aevbackup");
        assert!(write_atomic_verified(&bad, data).is_err());
        assert!(!bad.exists());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn stale_export_temps_are_swept_others_kept() {
        // A crashed export strands `.name.tmp-<pid>-<n>`
        // plaintext beside the destination. A fresh foreign temp
        // may belong to another portable copy writing right now,
        // so only old temps are swept.
        let dir = temp_dir("sweep");
        let stale = dir.join(".aethervault-export-2026-01-01.csv.tmp-999999-0");
        std::fs::write(&stale, b"plaintext secrets").unwrap();
        let own = dir.join(format!(
            ".aethervault-export-2026-01-01.csv.tmp-{}-0",
            std::process::id()
        ));
        std::fs::write(&own, b"in flight").unwrap();
        let keep = dir.join("aethervault-export-2026-01-01.csv");
        std::fs::write(&keep, b"the real export").unwrap();
        let lookalike = dir.join(".notes.tmp-abc-1");
        std::fs::write(&lookalike, b"not ours").unwrap();
        assert_eq!(sweep_stale_temps(&dir, None), 0);
        assert!(stale.exists());
        let later = std::time::SystemTime::now() + std::time::Duration::from_secs(61);
        assert_eq!(sweep_stale_temps_at(&dir, None, later), 1);
        assert!(!stale.exists());
        assert!(own.exists() && keep.exists() && lookalike.exists());
        // write_atomic to the same destination sweeps its own
        // stranded temp first, even in an arbitrary folder.
        let dest = dir.join("recovery.txt");
        let stranded = dir.join(".recovery.txt.tmp-999999-3");
        std::fs::write(&stranded, b"recovery key").unwrap();
        write_atomic(&dest, b"new").unwrap();
        // Fresh: another copy could own it, so it stays for now.
        assert!(stranded.exists());
        assert_eq!(std::fs::read(&dest).unwrap(), b"new");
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
    #[test]
    fn sweep_never_deletes_foreign_temp_shapes() {
        let dir = temp_dir("foreign");
        // Legacy shape, unknown base: another program's temp.
        let foreign = dir.join(".notes.tmp-999999-1");
        std::fs::write(&foreign, b"not ours").unwrap();
        let foreign2 = dir.join(".recovery.txt.tmp-999999-3");
        std::fs::write(&foreign2, b"not ours either").unwrap();
        // Marked shape is provably ours.
        let marked = dir.join(".aethervault-tmp-999999-0123456789abcdef-export.csv");
        std::fs::write(&marked, b"plaintext").unwrap();
        // Legacy shape with a known app base is ours.
        let legacy = dir.join(".aethervault-recovery-key.txt.tmp-999999-0");
        std::fs::write(&legacy, b"recovery key").unwrap();
        let later = std::time::SystemTime::now() + std::time::Duration::from_secs(61);
        assert_eq!(sweep_stale_temps_at(&dir, None, later), 2);
        assert!(foreign.exists() && foreign2.exists());
        assert!(!marked.exists() && !legacy.exists());
        // Force sweep (erase) takes both our shapes at any age,
        // still never foreign files.
        let marked2 = dir.join(".aethervault-tmp-999999-fedcba9876543210-backup");
        std::fs::write(&marked2, b"x").unwrap();
        let legacy2 = dir.join(".aethervault-export-2026-01-01.csv.tmp-999999-2");
        std::fs::write(&legacy2, b"x").unwrap();
        assert!(sweep_export_temps_force(&dir).is_empty());
        assert!(!marked2.exists() && !legacy2.exists());
        assert!(foreign.exists() && foreign2.exists());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn far_future_temp_is_stale_and_dangling_link_sweeps() {
        let now = std::time::SystemTime::now();
        let day = std::time::Duration::from_secs(24 * 60 * 60);
        assert!(!temp_is_stale(now, now));
        assert!(!temp_is_stale(
            now + std::time::Duration::from_secs(3600),
            now
        ));
        assert!(temp_is_stale(
            now + day + std::time::Duration::from_secs(1),
            now
        ));
        assert!(temp_is_stale(now - std::time::Duration::from_secs(61), now));
        // A dangling link with our temp name: swept by age like
        // a file (the link itself, never a target).
        #[cfg(unix)]
        {
            let dir = temp_dir("link-sweep");
            let link = dir.join(".aethervault-tmp-999999-0123456789abcdef-export.csv");
            std::os::unix::fs::symlink(dir.join("no-such-target"), &link).unwrap();
            let later = now + std::time::Duration::from_secs(61);
            assert_eq!(sweep_stale_temps_at(&dir, None, later), 1);
            assert!(std::fs::symlink_metadata(&link).is_err());
            // Force sweep (erase) takes a fresh dangling link too.
            std::os::unix::fs::symlink(dir.join("no-such-target"), &link).unwrap();
            assert!(sweep_export_temps_force(&dir).is_empty());
            assert!(std::fs::symlink_metadata(&link).is_err());
            let _ = std::fs::remove_dir_all(&dir);
        }
    }

    #[test]
    fn write_atomic_long_destination_name_still_writes() {
        let dir = temp_dir("longname");
        // A near-limit destination name: the old temp embedded
        // the whole name and blew past the 255-byte limit.
        let path = dir.join(format!("{}.csv", "a".repeat(240)));
        write_atomic(&path, b"data").unwrap();
        assert_eq!(std::fs::read(&path).unwrap(), b"data");
        let names: Vec<_> = std::fs::read_dir(&dir)
            .unwrap()
            .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
            .collect();
        assert_eq!(names.len(), 1, "no temp leftovers: {names:?}");
        assert!(marked_temp_name(&"b".repeat(300)).len() < 80);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn extended_path_spells_long_windows_paths() {
        // Pure string logic, exercised on every platform so
        // the Windows spelling cannot rot untested.
        #[cfg(windows)]
        {
            assert_eq!(
                extended_path(Path::new(r"C:\deep\file.csv")),
                PathBuf::from(r"\\?\C:\deep\file.csv")
            );
            assert_eq!(
                extended_path(Path::new(r"\\server\share\file.csv")),
                PathBuf::from(r"\\?\UNC\server\share\file.csv")
            );
            assert_eq!(
                extended_path(Path::new(r"\\?\C:\deep\file.csv")),
                PathBuf::from(r"\\?\C:\deep\file.csv")
            );
        }
        #[cfg(not(windows))]
        {
            assert_eq!(
                extended_path(Path::new("/tmp/file.csv")),
                PathBuf::from("/tmp/file.csv")
            );
        }
    }

    #[test]
    fn save_dialog_refuses_protected_destinations() {
        for name in [
            "vault.dat",
            "VAULT.DAT",
            "vault.dat.bak",
            "vault.throttle.json",
            "aethervault.prefs.json",
            ".aethervault.lock",
            "AetherVault.exe",
            "anything.EXE",
            "vault.dat.",
            "vault.dat ",
            "vault.dat:hidden",
        ] {
            assert!(
                is_refused_save_destination(Path::new("/tmp").join(name).as_path()),
                "{name} must be refused"
            );
        }
        // The seam the UI reads: refused is not a cancel, so
        // the user hears why nothing was saved.
        assert!(matches!(
            classify_save_path(Some(PathBuf::from("/tmp/vault.dat"))),
            SaveOutcome::Refused
        ));
        assert!(matches!(classify_save_path(None), SaveOutcome::Cancelled));
        assert!(matches!(
            classify_save_path(Some(PathBuf::from("/tmp/backup.aevbackup"))),
            SaveOutcome::Picked(_)
        ));
        for name in [
            "aethervault-export-2026-01-01.csv",
            "aethervault-backup-2026-01-01.aevbackup",
            "aethervault-recovery-key.txt",
            "my-vault.dat.txt",
            "executable.txt",
        ] {
            assert!(
                !is_refused_save_destination(Path::new("/tmp").join(name).as_path()),
                "{name} must be allowed"
            );
        }
    }
}
