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

AetherVault is fully offline: it makes no network connections and
collects no telemetry. Your vault file (`vault.dat`) never leaves
your device. Anyone with your master password (or your recovery
key) and a copy of `vault.dat` can open your vault — protect both.
Changing your password or recovery key protects the current files;
an older vault copy kept elsewhere can still be opened with the
credential that was current when that copy was made, so delete old
copies you no longer need.
