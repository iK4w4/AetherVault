<p align="center">
  <img src="assets/icon.png" width="120" alt="AetherVault icon">
</p>

<h1 align="center">AetherVault</h1>

<p align="center">
  An offline password manager for Windows. One portable exe, no
  installer, no account, no cloud. Your vault never leaves your
  machine.
</p>

<p align="center">
  <a href="https://github.com/iK4w4/AetherVault/releases"><img src="https://img.shields.io/github/v/release/iK4w4/AetherVault" alt="Release"></a>
  <img src="https://img.shields.io/badge/platform-Windows_10_%2F_11-333" alt="Platform">
  <img src="https://img.shields.io/badge/built_with-Rust-007ec6" alt="Built with Rust">
  <img src="https://img.shields.io/badge/download_size-11.3_MB-brightgreen" alt="Download size">
  <img src="https://img.shields.io/badge/license-MIT-333" alt="License">
  <a href="https://github.com/iK4w4/AetherVault/actions/workflows/ci.yml"><img src="https://github.com/iK4w4/AetherVault/actions/workflows/ci.yml/badge.svg" alt="CI"></a>
</p>

<p align="center">
  <a href="https://www.youtube.com/@iK4w4"><img src="https://img.shields.io/badge/YouTube-@iK4w4-FF0000?logo=youtube&logoColor=white" alt="YouTube"></a>
  <a href="https://t.me/iK4w4"><img src="https://img.shields.io/badge/Telegram-@iK4w4-26A5E4?logo=telegram&logoColor=white" alt="Telegram"></a>
  <a href="https://t.me/AskKawaBot"><img src="https://img.shields.io/badge/Telegram_Bot-@AskKawaBot-26A5E4?logo=telegram&logoColor=white" alt="Telegram Bot"></a>
</p>

## Screenshots

<p align="center">
  <img src="screenshots/vault.png" alt="The vault, with entries, TOTP codes, and details">
</p>

<p align="center">
  <img src="screenshots/password-generator.png" alt="Password generator">
</p>

<p align="center">
  <img src="screenshots/health-audit.png" alt="Health audit, with weak and reused passwords and missing 2FA">
</p>

## Download

Download `AetherVault.exe` from the
[Releases](https://github.com/iK4w4/AetherVault/releases) page and
run it. Windows 10 or 11, no installer, no admin rights. It draws
with OpenGL, so it needs a normal Windows graphics driver; a
virtual machine on the Microsoft Basic Display Adapter may not be
able to open it.

On first run you create a master password. A recovery key is shown
once — write it down somewhere safe. There is no cloud copy and no
password reset: if you lose both the master password and the
recovery key, the vault cannot be opened.

## Features

| | |
|---|---|
| **Encryption** | Argon2id (64 MiB, 3 rounds) and XChaCha20-Poly1305, with a fresh nonce on every write. The vault header is authenticated, so a tampered or damaged file is reported as damaged, not as a wrong password |
| **Unlock protection** | Failed attempts are counted. Five failures trigger a lockout that grows each time |
| **TOTP codes** | Authenticator codes (6, 7, or 8 digits) and Steam Guard codes |
| **Generator** | Random passwords and passphrases from the full 7,776-word EFF list, generated offline |
| **Health audit** | Finds weak, reused, and duplicate passwords, insecure http:// sites, and missing 2FA. Findings can be muted per entry |
| **Clipboard** | Copied entry secrets clear themselves after a delay you set. The master password and recovery key are copied without auto-clear so you can paste them where you need them; clear them from Windows clipboard history (Win+V) when done |
| **Imports** | Bitwarden (including encrypted exports), 1Password, Proton, LastPass, KeePassXC, Chrome, Firefox, Safari / Apple Passwords, Dashlane, and generic CSV |
| **Backups** | Encrypted backup export and import (`.aevbackup`), plus a recovery key |
| **Appearance** | 17 color palettes, each in light and dark, plus interface zoom (80–150%) |
| **System tray** | Hide to tray, lock, and quit from the tray menu |
| **Portable** | One exe. Saves are atomic with a backup copy, and if the main vault file is lost, the app can open the backup copy instead |
| **Offline** | No account, no cloud, no tracking, no network calls |

## Where your data lives

Everything sits next to the exe:

```
AetherVault.exe
vault.dat         your encrypted vault
```

Keep the exe in a folder you can write to, and back up `vault.dat`.
Closing the window quits the app; **Hide to Tray** in the sidebar
keeps it in the system tray instead.

## Security

- Everything is encrypted on your machine. Keys stay in memory and
  are wiped when the vault locks, along with the session's cached
  copy of the decrypted vault. Copies made while the vault is open
  (what is on screen, short-lived buffers) are not guaranteed wiped.
- The app makes no network requests. Fonts are bundled and nothing
  is sent anywhere.
- One native program: no browser engine, no WebView, no scripts,
  and no networking code. Only run builds from this repository,
  and check the download against the fingerprint in
  [SECURITY.md](SECURITY.md).

See [SECURITY.md](SECURITY.md) for reporting a vulnerability and
verifying a download.

## Build from source

You need Rust 1.100.0, pinned in `rust-toolchain.toml`; rustup
installs it for you. On Windows:

```powershell
cargo build --release --locked
```

Output: `target\release\AetherVault.exe`. Cross-building from Linux
and running the tests: see [BUILD.md](BUILD.md).

## Credits

Made by **iK4w4** —
[GitHub](https://github.com/iK4w4) ·
[YouTube](https://www.youtube.com/@iK4w4) ·
Telegram [@AskKawaBot](https://t.me/AskKawaBot)

Third-party fonts and libraries: see [THIRD-PARTY.md](THIRD-PARTY.md).

## License

MIT — see [LICENSE](LICENSE). Bundled third-party components keep
their own licenses.
