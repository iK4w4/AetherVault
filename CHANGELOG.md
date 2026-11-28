# Changelog

All notable changes to AetherVault are documented here.
The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and the project uses [Semantic Versioning](https://semver.org/).

## [1.1.0] - 2026-11-28

- Vault files are now tamper-proof (format v3): the part of the
  file that describes how your password is checked carries a
  checksum and a keyed tag, so a damaged or tampered file is
  reported as damaged instead of looking like a wrong password —
  and pieces of an older copy can no longer be spliced into the
  current file. Vaults from older versions still open and
  upgrade themselves at the first unlock
- If `vault.dat` itself is deleted or quarantined by an
  antivirus but `vault.dat.bak` survives, the app now unlocks
  from the backup instead of offering to create a new vault
- The unlock strength (Argon2id settings) is stored in the file
  and shown in Settings; a vault created with weak settings is
  strengthened automatically at the next unlock, and absurd
  settings planted in a hostile file are refused up front
- Encrypted backups got the same treatment (format v2, old v1
  backups still import), and failed recovery-key tries — at
  unlock or in a verify dialog — can no longer lock you out of
  the password path
- The password strength meter no longer lies: it uses the
  zxcvbn estimator, generated passphrases draw from the full
  7,776-word EFF list (6 words by default), and generated
  passwords show a strength figure computed from how they were
  actually generated
- Health audit reworked: no more nagging about password age;
  it flags weak, reused, insecure (http://) and
  missing-2FA-where-available logins — now including
  passwordless entries — groups duplicates by site, and lets
  you mute a finding per entry (the mute survives unrelated
  edits and clears itself when that entry's password changes)
- Steam Guard codes now work, pasted 2FA secrets are cleaned
  like authenticator apps clean them, and editing an entry no
  longer rewrites its stored 2FA link
- Ctrl+C / Ctrl+X inside the app use the protected copy path
  (auto-clear, kept out of clipboard history); auto-lock is
  enforced by the backend on its own timer, and the clipboard
  cleaner only ever wipes the clipboard while it still holds
  the secret it put there
- Encrypted Bitwarden exports import directly (enter the
  export password in the app); Proton JSON and Dashlane and
  Safari / Apple Passwords CSV exports now import too,
  alongside KeePassXC, LastPass, Chrome and Firefox — Dashlane
  2FA secrets and secondary usernames are no longer dropped,
  and identities keep their passport and SSN, company,
  license and country instead of losing whichever came second
- Sixteen color palettes in Settings → Appearance, each
  derived for light and dark, with text contrast held to at
  least 4.5:1 everywhere (error and warning text included);
  Settings is split into Security / Appearance / Backup &
  Import tabs, and interface zoom now uses real page zoom
  (80–150%) so the layout adapts instead of crushing
- Copying one field of an entry (password, 2FA code, card
  number) no longer sends the whole entry to the screen first —
  the backend hands the value straight to the clipboard
- A crash can no longer take the whole app down, and a small
  log file (`aethervault.log`, next to the exe, events only —
  never secrets) records what happened
- Fixed: after editing an entry, its detail view could keep
  showing — and copying — the OLD password; a healthy entry
  could inherit the previous entry's "invalid 2FA secret"
  error; erasing with a master password shaped exactly like a
  recovery key was refused; verify dialogs froze the window
  while checking
- Round-2 hardening (same release): every save now verifies
  the full vault contents after writing, not just the header,
  and backup rotation can no longer delete the only backup
  copy; locking while an unlock is still in progress is no
  longer lost, and an erased vault can no longer come back
  from an unlock that was already running; the clipboard
  Clear button now only works while the vault is unlocked
- Steam Guard secrets in the base64 form Steam itself issues
  now work end to end (before, they could not even be saved)
- More import repairs: 1Password logins keep their section
  fields and dates, Proton identities keep their license
  number, Safari files without a 2FA column import, one
  broken quote in a CSV no longer swallows the rest of the
  file, and imports keep the original creation dates where
  the source format carries them; a value that starts with
  an apostrophe now survives an export → import round trip,
  and SSNs export under the SSN label instead of passport
- Entry saves: if a save fails, the password prompt now stays
  open with the error inside it (retry is one click), and the
  save-failure message no longer disappears on its own; the
  2FA widget retries a failed code fetch before calling a
  secret invalid; audit finding headings read as plain words;
  the strength cache is forgotten the moment the vault locks;
  search is faster on large vaults (its index is now cached)
- Lock screen copy corrected: the recovery key is 33
  characters including the AEV prefix and dashes, and it is
  reusable until rotated (it was wrongly called "one-time"
  and "24-character")
- Under the hood: the two flagged dependency advisories
  (cookie, url) are updated, the Rust and Node toolchains are
  pinned in the repo, and CI checks least-privilege
  permissions and all six version pins

## [1.0.13] - 2026-11-18

- Fixed the double eye icon on password fields: WebView2 draws
  its own reveal button inside password inputs, and the app's
  toggle sat next to it. The built-in one is now hidden, so each
  field shows exactly one eye
- Fixed Bitwarden CSV imports silently dropping all card and
  identity fields (number, expiry, CVV, name, email, phone,
  address, ID number) — cards and identities now import whole
- Bitwarden JSON items of unsupported types (for example SSH
  keys) are now skipped instead of becoming empty login entries
- Fixed the unlock throttle being bypassed when `vault.dat` was
  corrupt: wrong passwords tried against `vault.dat.bak` were
  never counted, so the lockout never engaged
- A second launch of the app now focuses the running window
  instead of opening a twin instance whose saves could silently
  overwrite the first instance's entries
- Changing the master password or rotating the recovery key on
  a vault whose primary file is corrupt no longer overwrites
  the good `.bak` with the corrupt bytes
- The stale-temp sweep no longer deletes temp files that a
  write in flight is about to rename into place
- Health audit: entries that share an id (possible after an
  import) no longer produce colliding issue ids or
  "Shared with ." descriptions
- The strength meter no longer reports more bits after its
  pattern penalty than the password had before it, and password
  length checks count characters the same way in the UI and the
  backend (emoji passwords included)

## [1.0.12] - 2026-11-17

- Updated the `rand` crate from 0.8 to 0.10. Randomness for keys,
  salts, nonces and the password generator now comes from the
  current release line. No behavior change.

## [1.0.11] - 2026-11-17

- Removed the dead `breachedCount` field from the health report
  end to end (Rust report, types, app state) — it was always 0
- Fixed the audit score formula in the module docs to match the code

## [1.0.10] - 2026-11-17

- Health audit no longer shows a "Breached" row: the app has no breach
  database, so the count was always 0 — the row is removed instead of
  pretending to check
- Passphrase generator now defaults to 6 words in both the vault
  default and the window, about 78 bits before the added digit
  (corrected 2026-11-28: this entry originally claimed 8 words /
  64 bits, which never matched the shipped build)
- CI now runs the Rust tests against the committed lockfile

## [1.0.9] - 2026-11-16

- Fixed 7-digit TOTP codes: the frontend parser no longer downgrades
  them to 6 digits, and the Rust test that contradicted the code is
  fixed (7 digits is supported, as the README says)
- Master-password gate now uses the same common-password list as the
  frontend strength meter (76 words, was 20)
- Import files are capped at 10 MB, matching the vault save cap
- README/SECURITY notes clarified (see below)

## [1.0.8] - 2026-11-16

- New app icon and in-app logo

## [1.0.7] - 2026-11-14

First public release.

- Local-first offline vault: Argon2id (64 MiB, 3 iterations) +
  XChaCha20-Poly1305, one portable exe for Windows 10/11
- TOTP codes (6, 7, and 8 digits), password and passphrase generator
- Health audit: vault score, weak / reused / aging checks,
  duplicate-site merge
- Encrypted backup export and import (`.aevbackup`)
- Recovery key unlock, escalating unlock lockout
  (30 s, 2 min, 10 min, 1 h)
- System tray: hide to tray, lock, quit
- Imports from Bitwarden, 1Password, and generic CSV

[1.1.0]: https://github.com/iK4w4/AetherVault/compare/1.0.13...1.1.0
[1.0.13]: https://github.com/iK4w4/AetherVault/releases/tag/1.0.13
[1.0.12]: https://github.com/iK4w4/AetherVault/compare/1.0.11...1.0.12
[1.0.11]: https://github.com/iK4w4/AetherVault/releases/tag/1.0.11
[1.0.10]: https://github.com/iK4w4/AetherVault/releases/tag/1.0.10
[1.0.9]: https://github.com/iK4w4/AetherVault/releases/tag/1.0.9
[1.0.8]: https://github.com/iK4w4/AetherVault/releases/tag/1.0.8
[1.0.7]: https://github.com/iK4w4/AetherVault/releases/tag/1.0.7
