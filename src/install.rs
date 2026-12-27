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
//! overwritten; if the copy cannot be made, this run falls
//! back to the beside-exe vault so nothing is lost.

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
    let has_pair = |a: &str, b: &str| parts.windows(2).any(|w| w[0] == a && w[1] == b);
    // User scope: ...\Microsoft\WinGet\Packages\<id>_...
    // Machine scope: ...\WinGet\Packages\<id>_...
    // A custom portable root still ends in the package folder
    // WinGet creates, named <PackageIdentifier>_Microsoft.Winget...
    if has_pair("winget", "packages")
        || parts
            .iter()
            .any(|p| p.starts_with("ik4w4.aethervault_") && p.contains("winget"))
    {
        return InstallKind::WinGet;
    }
    if parts
        .iter()
        .any(|p| p == "program files" || p == "program files (x86)" || p == "windowsapps")
    {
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

static PINNED_DIR: Mutex<Option<PathBuf>> = Mutex::new(None);
static DATA_NOTICE: Mutex<Option<String>> = Mutex::new(None);

fn pinned_dir() -> Option<PathBuf> {
    PINNED_DIR.lock().unwrap_or_else(|e| e.into_inner()).clone()
}

/// One plain notice about migration, shown once by the shell.
pub fn take_data_notice() -> Option<String> {
    DATA_NOTICE.lock().unwrap_or_else(|e| e.into_inner()).take()
}

fn set_notice(notice: String) {
    let mut slot = DATA_NOTICE.lock().unwrap_or_else(|e| e.into_inner());
    if slot.is_none() {
        *slot = Some(notice);
    }
}

/// Files that move with the vault. The log starts fresh in
/// the data folder; the lock file is recreated there.
const MIGRATED_FILES: [&str; 4] = [
    "vault.dat",
    "vault.dat.bak",
    "vault.throttle.json",
    "aethervault.prefs.json",
];

#[derive(Debug, PartialEq, Eq)]
pub enum Migration {
    /// Portable copy, or data already beside the exe.
    NotNeeded,
    /// Copied these files; originals kept.
    Copied(Vec<&'static str>),
    /// Data folder already has a vault; beside-exe files kept
    /// untouched and not used.
    AlreadyThere,
    /// Copy failed; caller must keep using the beside-exe vault.
    Failed,
}

/// Copy one file without ever overwriting: write a temp in
/// the destination folder, verify it matches the source byte
/// for byte, then rename into place (rename refuses to
/// replace an existing file on Windows; the existence check
/// before it covers other platforms for this single-instance
/// caller).
fn copy_never_overwrite(src: &Path, dst: &Path) -> std::io::Result<bool> {
    if dst.exists() {
        return Ok(false);
    }
    let dir = dst.parent().unwrap_or_else(|| Path::new("."));
    let tmp = dir.join(format!(
        ".aethervault-migrate-{}-{}",
        std::process::id(),
        dst.file_name().unwrap_or_default().to_string_lossy()
    ));
    let _ = std::fs::remove_file(&tmp);
    let result = (|| -> std::io::Result<()> {
        let mut input = std::fs::File::open(src)?;
        let mut output = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&tmp)?;
        std::io::copy(&mut input, &mut output)?;
        output.sync_all()?;
        drop(output);
        // Verify before it becomes the vault: same bytes,
        // compared in chunks (a vault can be tens of MiB).
        if !files_match(src, &tmp)? {
            return Err(std::io::Error::other("copied file does not match"));
        }
        if dst.exists() {
            return Err(std::io::Error::new(
                std::io::ErrorKind::AlreadyExists,
                "destination appeared",
            ));
        }
        std::fs::rename(&tmp, dst)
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

/// Migration core, pure over two folders for tests.
pub fn migrate(exe_dir: &Path, data_dir: &Path) -> Migration {
    if exe_dir == data_dir {
        return Migration::NotNeeded;
    }
    if data_dir.join("vault.dat").exists() || data_dir.join("vault.dat.bak").exists() {
        return Migration::AlreadyThere;
    }
    let present: Vec<&'static str> = MIGRATED_FILES
        .into_iter()
        .filter(|name| exe_dir.join(name).is_file())
        .collect();
    if present.is_empty() {
        return Migration::NotNeeded;
    }
    if std::fs::create_dir_all(data_dir).is_err() {
        return Migration::Failed;
    }
    let mut copied = Vec::new();
    for name in present {
        match copy_never_overwrite(&exe_dir.join(name), &data_dir.join(name)) {
            Ok(true) => copied.push(name),
            Ok(false) => {}
            Err(_) => {
                // A half-copied set must not become the vault:
                // remove only files this run just created, so
                // the beside-exe originals stay the live copy.
                // (vault.dat itself is copied first, so a later
                // failure still leaves a verified vault; only a
                // vault.dat failure is fatal.)
                if name == "vault.dat" || (name == "vault.dat.bak" && copied.is_empty()) {
                    for done in &copied {
                        let _ = std::fs::remove_file(data_dir.join(done));
                    }
                    return Migration::Failed;
                }
            }
        }
    }
    if copied.is_empty() {
        Migration::AlreadyThere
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
    if exe == data {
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
                "Your vault could not be copied to its new folder, so this run uses the vault beside the app. Nothing was changed or deleted."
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
}
