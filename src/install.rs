//! Where this copy lives, and where its data may live.
//!
//! A portable copy keeps everything beside the exe, as always.
//! A copy installed by WinGet (portable packages land in
//! `%LOCALAPPDATA%\Microsoft\WinGet\Packages\<id>_...` for user
//! scope, `%ProgramFiles%\WinGet\Packages\...` for machine
//! scope) or placed in Program Files must not keep the vault
//! beside the exe: WinGet owns that folder, replaces the exe
//! on upgrade, and removes the folder on uninstall. Those
//! copies keep vault, prefs, log, and lock in
//! `%LOCALAPPDATA%\AetherVault` instead, and never replace
//! their own exe — WinGet (or a fresh download) does that.
//!
//! Migration is copy-only: an existing beside-exe vault is
//! copied to the data folder, verified byte for byte, and the
//! original is left exactly where it was. Nothing is ever
//! overwritten, and the copy is all-or-nothing: if any file
//! cannot be copied, the files this run created are removed
//! again and this run falls back to the beside-exe vault, so
//! a half-migrated set (vault without its backup, throttle,
//! or prefs) never becomes the live copy. When both folders
//! hold a vault and the beside-exe one looks newer, the data
//! folder still wins but the user is told plainly — never a
//! silent choice between two vaults. Erasing the vault also
//! erases the beside-exe copy when the same credential proves
//! it (see `vault::VaultStore::erase_everywhere`); a copy that
//! cannot be proven is kept, and an erase marker in the data
//! folder stops it from being migrated back to life.

use std::path::{Path, PathBuf};
use std::sync::Mutex;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum InstallKind {
    /// Plain portable copy: data beside the exe, self-update on.
    Portable,
    /// Installed by WinGet into its Packages folder.
    WinGet,
    /// In Program Files (or WindowsApps): not writable in
    /// normal use, and not this app's folder to manage.
    Installed,
}

impl InstallKind {
    pub fn managed(self) -> bool {
        self != InstallKind::Portable
    }
}

/// Classify an exe path. Pure string work (both separators,
/// any case) so it is testable on any platform.
pub fn classify_path(path: &str) -> InstallKind {
    let parts: Vec<String> = path
        .split(['\\', '/'])
        .filter(|p| !p.is_empty())
        .map(|p| p.to_ascii_lowercase())
        .collect();
    let has_triple = |a: &str, b: &str, c: &str| {
        parts
            .windows(3)
            .any(|w| w[0] == a && w[1] == b && w[2] == c)
    };
    // Program Files only counts at the drive root (or the
    // share root on a UNC path): a portable copy in a folder
    // the user happened to name "Program Files" deeper in
    // their own tree is still portable.
    let unc = path.starts_with("\\\\") || path.starts_with("//");
    let root_idx = if unc { 2 } else { 1 };
    let at_program_files = parts
        .get(root_idx)
        .is_some_and(|p| p == "program files" || p == "program files (x86)");
    // User scope: ...\Microsoft\WinGet\Packages\<id>_...
    // and the alias WinGet puts in ...\Microsoft\WinGet\Links.
    // Machine scope: <drive>:\Program Files\WinGet\Packages\...
    // A custom portable root still ends in the package folder
    // WinGet creates, named
    // <PackageIdentifier>_Microsoft.Winget.Source_<hash>; the
    // full source marker is required so a look-alike folder
    // ("ik4w4.aethervault_winget_backup") stays portable, as
    // does any plain "winget\packages" folder pair the user
    // made themselves.
    let package_folder = parts.iter().any(|p| {
        p.strip_prefix("ik4w4.aethervault_")
            .is_some_and(|rest| rest.starts_with("microsoft.winget."))
    });
    if has_triple("microsoft", "winget", "packages")
        || has_triple("microsoft", "winget", "links")
        || (at_program_files
            && parts.get(root_idx + 1).is_some_and(|p| p == "winget")
            && parts
                .get(root_idx + 2)
                .is_some_and(|p| p == "packages" || p == "links"))
        || package_folder
    {
        return InstallKind::WinGet;
    }
    if at_program_files {
        return InstallKind::Installed;
    }
    InstallKind::Portable
}

pub fn classify_exe(exe: &Path) -> InstallKind {
    classify_path(&exe.to_string_lossy())
}

pub fn current_kind() -> InstallKind {
    std::env::current_exe()
        .map(|exe| classify_exe(&exe))
        .unwrap_or(InstallKind::Portable)
}

/// Data folder for a kind. Pure: the caller supplies the
/// environment values. Managed copies prefer
/// `%LOCALAPPDATA%\AetherVault`, then
/// `%USERPROFILE%\Documents\AetherVault`; with neither known
/// they fall back beside the exe rather than nowhere.
pub fn data_dir_for(
    kind: InstallKind,
    exe_dir: &Path,
    local_app_data: Option<&Path>,
    user_profile: Option<&Path>,
) -> PathBuf {
    if !kind.managed() {
        return exe_dir.to_path_buf();
    }
    if let Some(local) = local_app_data.filter(|p| !p.as_os_str().is_empty()) {
        return local.join("AetherVault");
    }
    if let Some(profile) = user_profile.filter(|p| !p.as_os_str().is_empty()) {
        return profile.join("Documents").join("AetherVault");
    }
    exe_dir.to_path_buf()
}

pub fn exe_dir() -> PathBuf {
    std::env::current_exe()
        .ok()
        .and_then(|p| p.parent().map(|d| d.to_path_buf()))
        .unwrap_or_else(|| PathBuf::from("."))
}

/// The folder vault/prefs/log/lock live in for this copy.
/// Resolved once; `prepare_data_dir` may pin it back beside
/// the exe for this run if migration cannot be completed.
pub fn data_dir() -> PathBuf {
    if let Some(dir) = pinned_dir() {
        return dir;
    }
    #[cfg(windows)]
    {
        let local = std::env::var_os("LOCALAPPDATA").map(PathBuf::from);
        let profile = std::env::var_os("USERPROFILE").map(PathBuf::from);
        data_dir_for(
            current_kind(),
            &exe_dir(),
            local.as_deref(),
            profile.as_deref(),
        )
    }
    #[cfg(not(windows))]
    {
        exe_dir()
    }
}

/// Two folders are the same folder: equal as written, or
/// equal once symlinks/junctions/8.3 aliases are resolved.
/// String equality alone would treat a junctioned data folder
/// as a different folder from the exe folder it points at,
/// and migration/erase/locking would then act on one folder
/// while believing there are two.
pub fn same_dir(a: &Path, b: &Path) -> bool {
    if a == b {
        return true;
    }
    match (std::fs::canonicalize(a), std::fs::canonicalize(b)) {
        (Ok(x), Ok(y)) => x == y,
        _ => false,
    }
}

/// Marker left in the data folder when the vault was erased
/// but a beside-exe copy could not be proven with the same
/// credential and was kept. While it stands and no data
/// vault exists, migration must not bring that copy back.
pub const ERASED_MARKER: &str = "vault.erased";

pub fn erased_marker_path(data_dir: &Path) -> PathBuf {
    data_dir.join(ERASED_MARKER)
}

pub fn mark_erased(data_dir: &Path) -> std::io::Result<()> {
    std::fs::create_dir_all(data_dir)?;
    std::fs::write(
        erased_marker_path(data_dir),
        "The AetherVault vault in this folder was erased. A vault copy beside the app was kept because it could not be proven with the same password or recovery key, and it will not be restored automatically. Delete this file only if you want that copy migrated here again.\n",
    )
}

/// A usable vault file (primary or backup) sits in `dir`.
pub fn vault_present(dir: &Path) -> bool {
    dir.join("vault.dat").is_file() || dir.join("vault.dat.bak").is_file()
}

static PINNED_DIR: Mutex<Option<PathBuf>> = Mutex::new(None);
static DATA_NOTICE: Mutex<Option<String>> = Mutex::new(None);

fn pinned_dir() -> Option<PathBuf> {
    PINNED_DIR.lock().unwrap_or_else(|e| e.into_inner()).clone()
}

/// One plain notice about migration, shown once by the shell.
pub fn take_data_notice() -> Option<String> {
    DATA_NOTICE.lock().unwrap_or_else(|e| e.into_inner()).take()
}

pub(crate) fn set_notice(notice: String) {
    let mut slot = DATA_NOTICE.lock().unwrap_or_else(|e| e.into_inner());
    if slot.is_none() {
        *slot = Some(notice);
    }
}

#[derive(Debug, PartialEq, Eq)]
pub enum Migration {
    /// Portable copy, or data already beside the exe.
    NotNeeded,
    /// Copied these files; originals kept.
    Copied(Vec<&'static str>),
    /// Data folder already has a vault; beside-exe files kept
    /// untouched and not used.
    AlreadyThere,
    /// The vault was erased and a beside-exe copy was kept
    /// unproven; it must not be migrated back to life.
    ErasedBesideKept,
    /// Copy failed; caller must keep using the beside-exe vault.
    Failed,
}

/// Copy one file without ever overwriting: write a temp in
/// the destination folder, verify it matches the source byte
/// for byte, then publish it with a hard link, which fails
/// if the destination appeared in the meantime on every
/// platform (a plain rename would silently replace it on
/// Unix). Filesystems without hard links fall back to a
/// rename guarded by a fresh existence check. A destination
/// that exists but is not a regular file (a folder or a
/// broken link squatting on the name) is an error, never a
/// silent skip: skipping `vault.dat.bak` that way would
/// migrate a vault with no backup and say nothing.
fn copy_never_overwrite(src: &Path, dst: &Path) -> std::io::Result<bool> {
    match std::fs::symlink_metadata(dst) {
        Ok(_) if dst.is_file() => return Ok(false),
        Ok(_) => {
            return Err(std::io::Error::new(
                std::io::ErrorKind::AlreadyExists,
                "destination exists and is not a file",
            ))
        }
        Err(_) => {}
    }
    let dir = dst.parent().unwrap_or_else(|| Path::new("."));
    // The `.vault.*.tmp` shape is deliberate: the startup and
    // erase temp sweeps already remove stranded files of
    // exactly that shape, so a crash mid-copy cannot leave a
    // vault copy behind under a name nothing cleans up.
    let tmp = dir.join(format!(
        ".vault.migrate-{}-{}.tmp",
        std::process::id(),
        dst.file_name().unwrap_or_default().to_string_lossy()
    ));
    let _ = std::fs::remove_file(&tmp);
    let result = (|| -> std::io::Result<()> {
        let mut input = std::fs::File::open(src)?;
        let mut opts = std::fs::OpenOptions::new();
        opts.write(true).create_new(true);
        // The temp becomes the vault file itself: on Unix it
        // must not start life world-readable.
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }
        let mut output = opts.open(&tmp)?;
        std::io::copy(&mut input, &mut output)?;
        output.sync_all()?;
        drop(output);
        // Verify before it becomes the vault: same bytes,
        // compared in chunks (a vault can be tens of MiB).
        if !files_match(src, &tmp)? {
            return Err(std::io::Error::other("copied file does not match"));
        }
        match std::fs::hard_link(&tmp, dst) {
            Ok(()) => {
                let _ = std::fs::remove_file(&tmp);
                Ok(())
            }
            Err(_) if dst.exists() => Err(std::io::Error::new(
                std::io::ErrorKind::AlreadyExists,
                "destination appeared",
            )),
            // No hard links here (FAT/exFAT): rename, with
            // the existence check just made above as the
            // no-overwrite guard.
            Err(_) => std::fs::rename(&tmp, dst),
        }
    })();
    if result.is_err() {
        let _ = std::fs::remove_file(&tmp);
    }
    result.map(|()| true)
}

fn files_match(a: &Path, b: &Path) -> std::io::Result<bool> {
    use std::io::Read;
    let mut fa = std::fs::File::open(a)?;
    let mut fb = std::fs::File::open(b)?;
    if fa.metadata()?.len() != fb.metadata()?.len() {
        return Ok(false);
    }
    let mut ba = [0u8; 64 * 1024];
    let mut bb = [0u8; 64 * 1024];
    loop {
        let na = fa.read(&mut ba)?;
        let nb = fb.read(&mut bb)?;
        if na != nb || ba[..na] != bb[..nb] {
            return Ok(false);
        }
        if na == 0 {
            return Ok(true);
        }
    }
}

/// Both folders hold a vault and the beside-exe copy looks
/// newer than (or as new as) the data-folder copy while
/// differing from it: the user may have been using the
/// beside-exe copy (a portable twin) and would silently be
/// shown the stale data-folder vault. An identical copy, or
/// a plainly older migration original, is the normal state
/// after migration and does not warn.
pub fn both_vaults_risk(exe_dir: &Path, data_dir: &Path) -> bool {
    if same_dir(exe_dir, data_dir) || !vault_present(exe_dir) || !vault_present(data_dir) {
        return false;
    }
    let identical =
        |a: &Path, b: &Path| a.is_file() && b.is_file() && files_match(a, b).unwrap_or(false);
    let beside_dat = exe_dir.join("vault.dat");
    let beside_bak = exe_dir.join("vault.dat.bak");
    let data_dat = data_dir.join("vault.dat");
    let data_bak = data_dir.join("vault.dat.bak");
    // The beside copy is accounted for when every beside
    // vault file matches a data-folder vault file.
    let accounted = (!beside_dat.is_file()
        || identical(&beside_dat, &data_dat)
        || identical(&beside_dat, &data_bak))
        && (!beside_bak.is_file()
            || identical(&beside_bak, &data_bak)
            || identical(&beside_bak, &data_dat));
    if accounted {
        return false;
    }
    let newest = |dir: &Path| {
        ["vault.dat", "vault.dat.bak"]
            .into_iter()
            .filter_map(|name| std::fs::metadata(dir.join(name)).ok()?.modified().ok())
            .max()
    };
    match (newest(exe_dir), newest(data_dir)) {
        (Some(beside), Some(data)) => beside >= data,
        // Cannot tell which is newer: warn rather than choose
        // silently between two different vaults.
        _ => true,
    }
}

/// Migration core, pure over two folders for tests.
/// All-or-nothing: ancillary files copy first and the vault
/// itself last, and any failure removes exactly the files
/// this run created, so the beside-exe set stays the live
/// copy whole. A file already in the data folder (prefs or
/// throttle from an earlier run) is kept, not overwritten.
pub fn migrate(exe_dir: &Path, data_dir: &Path) -> Migration {
    if same_dir(exe_dir, data_dir) {
        return Migration::NotNeeded;
    }
    // A folder or broken link squatting on a vault name in
    // the data folder is not a vault: fall back beside the
    // exe instead of presenting it as a damaged vault.
    for name in ["vault.dat", "vault.dat.bak"] {
        let dst = data_dir.join(name);
        if std::fs::symlink_metadata(&dst).is_ok() && !dst.is_file() {
            return Migration::Failed;
        }
    }
    if vault_present(data_dir) {
        return Migration::AlreadyThere;
    }
    if erased_marker_path(data_dir).is_file() && vault_present(exe_dir) {
        return Migration::ErasedBesideKept;
    }
    // Files that move with the vault (the log starts fresh
    // in the data folder; the lock file is recreated there).
    // Copy order: prefs, throttle, backup, vault last (the
    // commit point).
    const COPY_ORDER: [&str; 4] = [
        "aethervault.prefs.json",
        "vault.throttle.json",
        "vault.dat.bak",
        "vault.dat",
    ];
    let present: Vec<&'static str> = COPY_ORDER
        .into_iter()
        .filter(|name| exe_dir.join(name).is_file())
        .collect();
    if present.is_empty() {
        return Migration::NotNeeded;
    }
    if std::fs::create_dir_all(data_dir).is_err() {
        return Migration::Failed;
    }
    let mut copied: Vec<&'static str> = Vec::new();
    for name in present {
        match copy_never_overwrite(&exe_dir.join(name), &data_dir.join(name)) {
            Ok(true) => copied.push(name),
            Ok(false) => {}
            Err(_) => {
                for done in &copied {
                    let _ = std::fs::remove_file(data_dir.join(done));
                }
                return Migration::Failed;
            }
        }
    }
    if copied.is_empty() {
        // Only ancillary files were present and the data
        // folder already had its own: nothing to migrate.
        Migration::NotNeeded
    } else {
        Migration::Copied(copied)
    }
}

/// Run once at startup, after the single-instance claim:
/// create the data folder and copy a beside-exe vault into
/// it when this is a managed install. On failure the data
/// folder is pinned beside the exe for this run — the
/// existing vault opens exactly as before.
pub fn prepare_data_dir() {
    let exe = exe_dir();
    let data = data_dir();
    if same_dir(&exe, &data) {
        return;
    }
    match migrate(&exe, &data) {
        Migration::Copied(files) => {
            let _ = std::fs::create_dir_all(&data);
            crate::log::line(&format!(
                "managed install: copied {} beside-exe file(s) to the data folder; originals kept",
                files.len()
            ));
            set_notice(format!(
                "Your vault now lives in {} so WinGet updates cannot touch it. The old copy beside the app was kept, not deleted.",
                data.display()
            ));
        }
        Migration::AlreadyThere => {
            let _ = std::fs::create_dir_all(&data);
            // A live data vault supersedes an old erase
            // marker: a later erase writes a fresh one if a
            // beside-exe copy has to be kept again.
            let _ = std::fs::remove_file(erased_marker_path(&data));
            if both_vaults_risk(&exe, &data) {
                crate::log::line(
                    "managed install: vault copies in both the data folder and beside the app; the beside-app copy looks newer and was left untouched",
                );
                set_notice(format!(
                    "Two vault copies were found. AetherVault is using the one in {}. The copy beside the app in {} looks newer and was left untouched, so changes here will not update it. Check which copy you want before deleting either one.",
                    data.display(),
                    exe.display()
                ));
            }
        }
        Migration::ErasedBesideKept => {
            let _ = std::fs::create_dir_all(&data);
            crate::log::line("managed install: erased vault not restored from the beside-app copy");
            set_notice(format!(
                "Your erased vault was not restored. A copy beside the app in {} was kept when you erased, because it could not be proven with the same password or recovery key. Create a new vault here, or close AetherVault and move that copy into {} yourself if you want it back.",
                exe.display(),
                data.display()
            ));
        }
        Migration::NotNeeded => {
            if std::fs::create_dir_all(&data).is_err() {
                pin_beside_exe(&exe);
            }
        }
        Migration::Failed => {
            pin_beside_exe(&exe);
            crate::log::line(
                "managed install: vault copy to the data folder failed; using the beside-exe vault this run",
            );
            set_notice(
                "Your vault could not be copied to its new folder, so this run uses the vault beside the app. Your vault beside the app was not changed or deleted."
                    .into(),
            );
        }
    }
}

fn pin_beside_exe(exe: &Path) {
    *PINNED_DIR.lock().unwrap_or_else(|e| e.into_inner()) = Some(exe.to_path_buf());
}

/// Why this copy must not replace its own exe, or None for a
/// portable copy. Check-only updates stay available either way.
pub fn self_update_block_reason(exe: &Path) -> Option<String> {
    match classify_exe(exe) {
        InstallKind::Portable => None,
        InstallKind::WinGet => Some(
            "This copy was installed with WinGet, so AetherVault will not replace itself. Close AetherVault, then run: winget upgrade --id iK4w4.AetherVault --exact"
                .into(),
        ),
        InstallKind::Installed => Some(
            "This copy is in Program Files, so AetherVault will not replace itself. Install the newer version with WinGet (winget install --id iK4w4.AetherVault --exact) or download it from the release page."
                .into(),
        ),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn winget_user_and_machine_paths_are_managed() {
        for path in [
            r"C:\Users\me\AppData\Local\Microsoft\WinGet\Packages\iK4w4.AetherVault_Microsoft.Winget.Source_8wekyb3d8bbwe\AetherVault.exe",
            r"C:\Program Files\WinGet\Packages\iK4w4.AetherVault_Microsoft.Winget.Source_8wekyb3d8bbwe\AetherVault.exe",
            r"C:\Program Files (x86)\WinGet\Packages\iK4w4.AetherVault_x\AetherVault.exe",
            // Custom portable root: package folder name still marks it.
            r"D:\Tools\iK4w4.AetherVault_Microsoft.Winget.Source_8wekyb3d8bbwe\AetherVault.exe",
            "c:/users/me/appdata/local/microsoft/winget/packages/x/AetherVault.exe",
        ] {
            assert_eq!(classify_path(path), InstallKind::WinGet, "{path}");
        }
    }

    #[test]
    fn program_files_is_installed_and_plain_folders_are_portable() {
        assert_eq!(
            classify_path(r"C:\Program Files\AetherVault\AetherVault.exe"),
            InstallKind::Installed
        );
        assert_eq!(
            classify_path(r"C:\Program Files (x86)\AetherVault\AetherVault.exe"),
            InstallKind::Installed
        );
        for path in [
            r"C:\Users\me\Downloads\AetherVault.exe",
            r"D:\Apps\AetherVault\AetherVault.exe",
            // Look-alike folder names must not trigger managed mode.
            r"D:\WinGet\AetherVault.exe",
            r"D:\Packages\AetherVault.exe",
            r"D:\My Program Files Backup\AetherVault.exe",
        ] {
            assert_eq!(classify_path(path), InstallKind::Portable, "{path}");
        }
    }

    #[test]
    fn data_dir_rules() {
        let exe = Path::new(r"C:\Program Files\WinGet\Packages\x");
        let local = Path::new(r"C:\Users\me\AppData\Local");
        let profile = Path::new(r"C:\Users\me");
        assert_eq!(
            data_dir_for(InstallKind::Portable, exe, Some(local), Some(profile)),
            exe
        );
        assert_eq!(
            data_dir_for(InstallKind::WinGet, exe, Some(local), Some(profile)),
            local.join("AetherVault")
        );
        assert_eq!(
            data_dir_for(InstallKind::Installed, exe, None, Some(profile)),
            profile.join("Documents").join("AetherVault")
        );
        assert_eq!(
            data_dir_for(InstallKind::WinGet, exe, None, None),
            exe,
            "no known home: beside the exe beats nowhere"
        );
        assert_eq!(
            data_dir_for(InstallKind::WinGet, exe, Some(Path::new("")), Some(profile)),
            profile.join("Documents").join("AetherVault")
        );
    }

    #[test]
    fn self_update_guard_messages() {
        assert_eq!(
            self_update_block_reason(Path::new(r"D:\Apps\AetherVault.exe")),
            None
        );
        let winget = self_update_block_reason(Path::new(
            r"C:\Users\me\AppData\Local\Microsoft\WinGet\Packages\x\AetherVault.exe",
        ))
        .unwrap();
        assert!(
            winget.contains("winget upgrade --id iK4w4.AetherVault"),
            "{winget}"
        );
        let installed =
            self_update_block_reason(Path::new(r"C:\Program Files\AetherVault\AetherVault.exe"))
                .unwrap();
        assert!(installed.contains("Program Files"), "{installed}");
    }

    fn scratch(tag: &str) -> (PathBuf, PathBuf) {
        let base = std::env::temp_dir().join(format!(
            "aethervault-install-test-{}-{tag}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&base);
        let exe = base.join("exe");
        let data = base.join("data");
        std::fs::create_dir_all(&exe).unwrap();
        (exe, data)
    }

    #[test]
    fn migration_copies_and_keeps_originals() {
        let (exe, data) = scratch("copy");
        std::fs::write(exe.join("vault.dat"), b"vault-bytes").unwrap();
        std::fs::write(exe.join("vault.dat.bak"), b"bak-bytes").unwrap();
        std::fs::write(exe.join("aethervault.prefs.json"), b"{}").unwrap();
        let result = migrate(&exe, &data);
        assert!(
            matches!(result, Migration::Copied(ref f) if f.len() == 3),
            "{result:?}"
        );
        assert_eq!(
            std::fs::read(data.join("vault.dat")).unwrap(),
            b"vault-bytes"
        );
        assert_eq!(
            std::fs::read(exe.join("vault.dat")).unwrap(),
            b"vault-bytes"
        );
        // Second run: data vault wins, nothing recopied/overwritten.
        std::fs::write(exe.join("vault.dat"), b"stale-other").unwrap();
        assert_eq!(migrate(&exe, &data), Migration::AlreadyThere);
        assert_eq!(
            std::fs::read(data.join("vault.dat")).unwrap(),
            b"vault-bytes"
        );
    }

    #[test]
    fn migration_never_overwrites_and_handles_empty() {
        let (exe, data) = scratch("empty");
        assert_eq!(migrate(&exe, &data), Migration::NotNeeded);
        assert_eq!(migrate(&exe, &exe), Migration::NotNeeded);
        // Only a .bak beside the exe still migrates (recoverable vault).
        std::fs::write(exe.join("vault.dat.bak"), b"only-bak").unwrap();
        assert!(matches!(migrate(&exe, &data), Migration::Copied(_)));
        assert_eq!(
            std::fs::read(data.join("vault.dat.bak")).unwrap(),
            b"only-bak"
        );
    }

    #[test]
    fn migration_failure_leaves_originals_and_no_partial_vault() {
        let (exe, data) = scratch("fail");
        std::fs::write(exe.join("vault.dat"), b"vault-bytes").unwrap();
        // Data path blocked by a file: create_dir_all fails.
        std::fs::write(&data, b"blocker").unwrap();
        assert_eq!(migrate(&exe, &data), Migration::Failed);
        assert_eq!(
            std::fs::read(exe.join("vault.dat")).unwrap(),
            b"vault-bytes"
        );
    }

    #[test]
    fn winget_links_alias_is_managed_and_look_alikes_are_portable() {
        // The alias WinGet launches through.
        assert_eq!(
            classify_path(r"C:\Users\me\AppData\Local\Microsoft\WinGet\Links\AetherVault.exe"),
            InstallKind::WinGet
        );
        assert_eq!(
            classify_path(r"C:\Program Files\WinGet\Links\AetherVault.exe"),
            InstallKind::WinGet
        );
        for path in [
            // Folder pairs a user can make themselves.
            r"D:\winget\packages\AetherVault.exe",
            r"D:\winget\links\AetherVault.exe",
            r"D:\Microsoft\Packages\AetherVault.exe",
            // Package-folder look-alikes without the source marker.
            r"D:\ik4w4.aethervault_winget_backup\AetherVault.exe",
            r"D:\iK4w4.AetherVault_MyWinget\AetherVault.exe",
            // "Program Files" that is not at the drive root.
            r"C:\Users\me\Program Files\AetherVault.exe",
            r"D:\Apps\Program Files (x86)\AetherVault.exe",
            r"C:\Users\me\WindowsApps\AetherVault.exe",
        ] {
            assert_eq!(classify_path(path), InstallKind::Portable, "{path}");
        }
        // Real roots still classify, UNC share root included.
        assert_eq!(
            classify_path(r"\\server\share\Program Files\AetherVault\AetherVault.exe"),
            InstallKind::Installed
        );
        assert_eq!(
            classify_path(
                r"D:\Tools\Packages\iK4w4.AetherVault_Microsoft.Winget.Source_8wekyb3d8bbwe\AetherVault.exe"
            ),
            InstallKind::WinGet
        );
    }

    #[test]
    fn partial_migration_rolls_back_and_fails() {
        let (exe, data) = scratch("partial");
        std::fs::write(exe.join("vault.dat"), b"vault-bytes").unwrap();
        std::fs::write(exe.join("vault.dat.bak"), b"bak-bytes").unwrap();
        std::fs::write(exe.join("vault.throttle.json"), b"{}").unwrap();
        std::fs::write(exe.join("aethervault.prefs.json"), b"{}").unwrap();
        // A folder squatting on the backup name: the backup
        // copy cannot land, so nothing may land — a vault
        // without its backup/throttle/prefs must not become
        // the live copy while the whole set sits beside the exe.
        std::fs::create_dir_all(data.join("vault.dat.bak")).unwrap();
        assert_eq!(migrate(&exe, &data), Migration::Failed);
        assert!(!data.join("vault.dat").exists(), "no partial vault");
        assert!(!data.join("vault.throttle.json").exists());
        assert!(!data.join("aethervault.prefs.json").exists());
        assert_eq!(
            std::fs::read(exe.join("vault.dat")).unwrap(),
            b"vault-bytes",
            "originals untouched"
        );
        // A folder squatting on the vault name itself also
        // fails over to the beside-exe vault, not "already
        // there" with a damaged-vault screen.
        let (exe, data) = scratch("squat");
        std::fs::write(exe.join("vault.dat"), b"vault-bytes").unwrap();
        std::fs::create_dir_all(data.join("vault.dat")).unwrap();
        assert_eq!(migrate(&exe, &data), Migration::Failed);
    }

    #[test]
    fn erased_marker_blocks_resurrection() {
        let (exe, data) = scratch("erased");
        std::fs::write(exe.join("vault.dat"), b"kept-copy").unwrap();
        mark_erased(&data).unwrap();
        assert_eq!(migrate(&exe, &data), Migration::ErasedBesideKept);
        assert!(!data.join("vault.dat").exists(), "not migrated back");
        // No beside copy: the marker alone changes nothing.
        std::fs::remove_file(exe.join("vault.dat")).unwrap();
        assert_eq!(migrate(&exe, &data), Migration::NotNeeded);
    }

    #[test]
    fn both_vaults_risk_only_when_beside_looks_newer_and_differs() {
        let (exe, data) = scratch("both");
        std::fs::create_dir_all(&data).unwrap();
        // Migration original, older than the data copy: normal.
        std::fs::write(exe.join("vault.dat"), b"old").unwrap();
        std::thread::sleep(std::time::Duration::from_millis(20));
        std::fs::write(data.join("vault.dat"), b"newer-data").unwrap();
        assert!(!both_vaults_risk(&exe, &data));
        // Beside copy used again afterwards (newer, different):
        // choosing the data copy silently would hide it.
        std::thread::sleep(std::time::Duration::from_millis(20));
        std::fs::write(exe.join("vault.dat"), b"portable-edit").unwrap();
        assert!(both_vaults_risk(&exe, &data));
        // Identical bytes are accounted for at any age.
        std::fs::write(exe.join("vault.dat"), b"newer-data").unwrap();
        assert!(!both_vaults_risk(&exe, &data));
        // Only one vault: no risk.
        std::fs::remove_file(exe.join("vault.dat")).unwrap();
        assert!(!both_vaults_risk(&exe, &data));
    }
}
