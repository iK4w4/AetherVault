<p align="center">
  <img src="assets/icon.png" width="120" alt="AetherVault icon">
</p>

<h1 align="center">AetherVault</h1>

<p align="center">
  A local-first password manager for Windows — one portable exe, no installer.<br>
  No account, no cloud, no telemetry. Your vault never leaves your machine.
</p>

<p align="center">
  <a href="https://github.com/iK4w4/AetherVault/releases/latest"><img src="https://img.shields.io/github/v/release/iK4w4/AetherVault" alt="Release"></a>
  <img src="https://img.shields.io/badge/platform-Windows_10_%2F_11-333" alt="Platform">
  <img src="https://img.shields.io/badge/built_with-Rust-007ec6" alt="Built with">
  <img src="https://img.shields.io/badge/download_size-~12.0_MB-brightgreen" alt="Download size">
  <img src="https://img.shields.io/badge/license-MIT-333" alt="License">
  <a href="https://github.com/iK4w4/AetherVault/actions/workflows/ci.yml"><img src="https://github.com/iK4w4/AetherVault/actions/workflows/ci.yml/badge.svg" alt="CI"></a>
</p>

<p align="center">
  <a href="https://t.me/iK4w4"><img src="https://img.shields.io/badge/Telegram-@iK4w4-26A5E4?logo=telegram&logoColor=white" alt="Telegram"></a>
  <a href="https://t.me/AskKawaBot"><img src="https://img.shields.io/badge/Telegram_Bot-@AskKawaBot-26A5E4?logo=telegram&logoColor=white" alt="Telegram Bot"></a>
</p>

## Screenshots

![Vault](screenshots/vault.png)
*Your vault — entries, TOTP codes, and details in one place.*

![Password Generator](screenshots/password-generator.png)
*Password generator with honest entropy.*

![Health Audit](screenshots/health-audit.png)
*Health audit — vault score, weak and reused passwords, missing 2FA.*

## Download

Get `AetherVault.exe` from the
[latest release](https://github.com/iK4w4/AetherVault/releases/latest)
and run it. One file, no installer, no admin rights. It draws
with OpenGL, so it needs a normal Windows 10/11 graphics driver;
a virtual machine on the Microsoft Basic Display Adapter may not
be able to open it.

> There is no cloud copy and no password reset. If you lose both
> your master password and your recovery key, the vault cannot be
> opened — back up `vault.dat` and keep the recovery key somewhere
> safe.

## Features

| | |
|---|---|
| **Encryption** | Argon2id (64 MiB, 3 rounds) + XChaCha20-Poly1305, fresh nonce on every write; the vault header is authenticated, so a tampered or damaged file is reported as damaged — not as a wrong password |
| **Unlock protection** | Failed attempts are counted — 5 failures trigger a lockout that grows each time |
| **TOTP codes** | Authenticator codes (6, 7, or 8 digits) and Steam Guard codes, computed in Rust |
| **Generator** | Random passwords and passphrases (from the full 7,776-word EFF list), made fully offline |
| **Health audit** | Finds weak, reused, and duplicate passwords, insecure http:// sites, and missing 2FA across the vault; findings can be muted per entry |
| **Clipboard** | Copied entry secrets and the master password clear themselves after a delay you set and stay out of clipboard history and cloud sync. Only the recovery key is copied as a persistent copy (no auto-clear, kept out of cloud sync) so you can paste it where you need it — clear it from Windows clipboard history (Win+V) when done |
| **Imports** | Bitwarden (incl. encrypted exports), 1Password, Proton, LastPass, KeePassXC, Chrome, Firefox, Safari / Apple Passwords, Dashlane, and generic CSV |
| **Backups** | Encrypted backup export and import (`.aevbackup`), plus a recovery key |
| **Appearance** | 17 color palettes (Classic plus 16), each in light and dark, plus interface zoom (80–150%) |
| **System tray** | Hide to tray, lock, and quit from the tray menu |
| **Updates** | GitHub update check on startup, on by default (turn it off in Settings, Security); release notes first, install only on your click, download checked against the SHA-256 published with the GitHub release, previous version kept for automatic rollback until the new version unlocks your vault, vault file never touched |
| **Portable** | One exe — atomic saves with a backup copy protect against interrupted writes, and if the main vault file is lost, the app can open the backup copy instead |

The interface is neumorphic and fully custom: no browser chrome,
custom right-click menu, switches, sliders, and dropdowns.

## How to use

1. Run `AetherVault.exe`.
2. Create a master password. The recovery key is shown once —
   write it down somewhere safe.
3. Your vault file (`vault.dat`) lives next to the exe. Keep the
   exe in a folder you can write to, and back up `vault.dat`.
4. Closing the window quits the app. **Hide to Tray** in the
   sidebar keeps it in the system tray instead.

## Security

- Everything is encrypted on your machine. Keys stay in Rust
  memory and are zeroized when the vault locks; the session's
  cached copy of the decrypted vault has its strings overwritten
  at the same time. Copies made while the vault is open (what
  is on screen, short-lived buffers) are not guaranteed wiped.
- The only network request is the update check, which is on
  by default: at startup it asks GitHub for the latest
  release, and downloads it only after you click Install
  update. The requests identify the app and its version
  (`User-Agent: AetherVault/<version>`); nothing about your
  vault is ever sent. Turn the startup check off in Settings,
  Security and the app makes no network requests at all.
- The in-app updater checks the download's SHA-256 against
  the digest GitHub publishes with the release. That proves
  the download matches the release metadata; the trust root
  is the GitHub account and repository, so a compromised
  account could publish a release whose checksum matches a
  bad download. There is no separate signing key.
- One native program: no browser engine, no WebView, no scripts.
  Only run builds from this repository, and check the download
  against the fingerprint in [SECURITY.md](SECURITY.md).

See [SECURITY.md](SECURITY.md) for reporting a vulnerability and
verifying a download.

## Build from source

You need Rust 1.100.0 (pinned in `rust-toolchain.toml`; rustup
installs it for you). On Windows:

```sh
cargo build --locked --release    # -> target/release/AetherVault.exe
```

Cross-building from Linux and running the tests: see [BUILD.md](BUILD.md).
What changed in each release: [CHANGELOG.md](CHANGELOG.md).

## Credits

Made by **iK4w4** —
[GitHub](https://github.com/iK4w4) ·
[Telegram](https://t.me/iK4w4) ·
Support: [@AskKawaBot](https://t.me/AskKawaBot)

Third-party fonts and libraries: see [THIRD-PARTY.md](THIRD-PARTY.md).

## License

MIT — see [LICENSE](LICENSE). Bundled third-party components keep
their own licenses.
