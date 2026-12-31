# Security Policy

## Reporting a vulnerability

Please do **not** open a public issue for a security vulnerability.

Report it privately through the Telegram bot:
[@AskKawaBot](https://t.me/AskKawaBot)

Include what you found, how to reproduce it, and which version you
used. You should get a reply within a few days. Please give a
reasonable amount of time for a fix before disclosing publicly.

## Supported versions

Only the latest release is supported. Fixes are not backported to
older versions.

## Verifying the release download

Download `AetherVault.exe` only from this repository's
[releases](https://github.com/iK4w4/AetherVault/releases). Check
the file against the fingerprint below before running it.

The in-app updater does the same check automatically: it only
downloads `AetherVault.exe` from this repository's release
address for that version, and installs it only if its SHA-256
matches the digest GitHub publishes with the release. That
proves the download matches the release metadata — nothing
more. The trust root is the GitHub account and this
repository; a compromised account could publish a release
whose published checksum matches a bad download, and the
check would pass. There is no separate signing key. The
previous version is kept beside the app until the new
version unlocks your vault, and is restored automatically
after repeated failed starts of the new version. Opening
the new version and closing it without unlocking does not
roll it back. A copy installed with WinGet never replaces
its own exe: it only checks, and `winget upgrade` installs
the new version; its vault lives in
`%LOCALAPPDATA%\AetherVault`, outside the folder WinGet
manages. A vault found beside the exe is copied there once,
byte for byte, with the original kept; erasing the vault
removes that original too when the same password or recovery
key proves it, and a copy that cannot be proven is kept but
never restored automatically.

Release 2.3.5:

- Size: 12,521,472 bytes
- SHA-256: `32795fc328d9e6478a32c51fa0d8d7809a35a3a4934aa935fee8659445286873`

Release 2.3.4:

- Size: 12,465,152 bytes
- SHA-256: `2390c60bd9759db56616c52296043efb9307bcce9598804f633aeef4a035d06d`

Release 2.3.3:

- Size: 12,320,768 bytes
- SHA-256: `cadc72a8aa4ec828e361107b306efff25bf91942ca54eb0ac4a5dc9dc146a1c4`

Release 2.3.2:

- Size: 12,294,656 bytes
- SHA-256: `0c2abf4f2b569a77b26f20e1b113492fa4c51cb1495f4f397ac3e694811178c1`

Release 2.3.1:

- Size: 12,251,136 bytes
- SHA-256: `a2f6d2fac908a7aca3054ee36315f6934fd2de1fe81750cc5622fa583a482633`

Release 2.3.0:

- Size: 12,249,600 bytes
- SHA-256: `90651d6dff744a89247a835a0793f378be375cd3fd64289dd209f8f53624f462`

Release 2.2.0:

- Size: 12,014,592 bytes
- SHA-256: `cc2fedbdc6d1c96107c2474da5641c9e35ca8fbff5dc6f854294e71be499415a`

Release 2.1.0:

- Size: 11,650,048 bytes
- SHA-256: `3a1e2990fd140fd7ccc5602a967921ee3ef83488090b19fbcf5e29f56e428f70`

Release 2.0.2:

- Size: 11,516,928 bytes
- SHA-256: `81f35b5eebd85aed11037e6a13f9dd61f4b1292d9fa9a7fbb0a663a084121301`

Release 2.0.1:

- Size: 11,347,968 bytes
- SHA-256: `e7754b40ba37f9dba06aeb32f6b0c4f21f8dbb22bde38424cf4b27c7a7dac6aa`

Release 2.0.0:

- Size: 11,284,480 bytes
- SHA-256: `95419895c594ac8a27673eb27a0cbd1c1db544a85ab4ac3a79f1026e1fa6157b`

Release 1.1.0:

- Size: 10,765,824 bytes
- SHA-256: `5b6aa0822c3363b22a737fc97ac21410633f5e515d00f6276bb52fddb0f67b30`

Release 1.0.13:

- Size: 5,240,832 bytes
- SHA-256: `1992434966ab54386b26c66397e9f4a6772f5fb1ea2ee674a0a497cd31daa3f6`

Release 1.0.12:

- Size: 5,217,792 bytes
- SHA-256: `50f6f492720b2c03c136cb4f35d1bde92f04c2bb6cbea1052fea09ac97b94845`

Release 1.0.11:

- Size: 5,219,840 bytes
- SHA-256: `9f4eb4d38385a8076ec0f91b9b5e552e57e5ccec4cf409e60b3d41d7a06ea122`

Release 1.0.10:

- Size: 5,219,840 bytes
- SHA-256: `b039fe0304b872bb26bb83fc2972849897a073df1edef1c40efae64c2eeaded1`

Release 1.0.9:

- Size: 5,219,840 bytes
- SHA-256: `461f077fd7001d0b12416a3e9459bfc85793d0b50216ee86d81e7aea55df711c`

Release 1.0.8:

- Size: 5,219,328 bytes
- SHA-256: `8d4e1aaf3b8c62a7cdfc344860b692680a082df307d43886366d96133a68a941`

Release 1.0.7:

- Size: 5,204,992 bytes
- SHA-256: `e8c16fa4e5c762f57e9580db04aad4380f52bf6488789453806cde9d9663cf97`

On Windows, in PowerShell:

```powershell
Get-FileHash .\AetherVault.exe -Algorithm SHA256
```

## Scope notes

AetherVault collects no telemetry. Its only automatic network
request is the update check, which is on by default
(Settings, Security): at startup, and once a day while the
app stays open (retrying after an hour if a check fails), a
GET of the latest-release data from GitHub, plus the release
download after you click Install update, checked against the
SHA-256 GitHub publishes with the release before anything is
replaced (see the trust note above). The requests carry a
`User-Agent: AetherVault/<version>` header, so GitHub sees
the app name, its version, and your IP address, as with any
download. Turn automatic checks off and the app makes no
network connections on its own; a manual update check, an
install, or a link you click still goes online when you ask
for it. Your vault file (`vault.dat`) never leaves your
device, and an update never reads or changes it.

Anyone with your master password (or your recovery key) and a
copy of `vault.dat` can open your vault — protect both.
Changing your master password or recovery key does not
change the master key that encrypts your entries: the same
key is only re-locked under the new credential, and the
entries are not re-encrypted under a new key. The old
credential stops opening the current files, including the
backup copy in the vault folder. But anyone holding an older copy
of `vault.dat` plus the credential that was current when
that copy was made can still get the master key from it, and
that key decrypts your current and future vault files too.
Deleting old copies you control is still worth doing, but if
an old copy and its credential may already be in someone
else's hands, a credential change does not cut off their
access — only a fresh vault, with a new master key, does.
Backup files (`.aevbackup`) are separate: each is locked with
the backup password chosen when it was saved, and changing
your master password does not change old backups.
