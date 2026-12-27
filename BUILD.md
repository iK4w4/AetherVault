# Building AetherVault

You need Rust 1.100.0. The version is pinned in
`rust-toolchain.toml` (with the clippy and rustfmt components and
the `x86_64-pc-windows-msvc` target), so rustup installs the right
toolchain for you; `Cargo.toml` also declares it as the minimum.

On Windows, one command:

    cargo build --locked --release

Output: `target\release\AetherVault.exe` — the whole app, portable,
no installer, no runtime to install, no admin rights. That single
exe is the release artifact; nothing else is shipped.

Cross-building the Windows exe from Linux (mingw-w64 installed):

    rustup target add x86_64-pc-windows-gnu
    cargo build --locked --release --target x86_64-pc-windows-gnu

Output: `target/x86_64-pc-windows-gnu/release/AetherVault.exe`.

Tests and lints (any platform):

    cargo fmt --check
    cargo test --locked --release
    cargo clippy --locked --all-targets -- -D warnings
    cargo audit --deny warnings --ignore RUSTSEC-2026-0370 --ignore RUSTSEC-2026-0371 --ignore RUSTSEC-2026-0372

The audit command is the CI policy: any advisory warning fails,
except the three documented allowances above (`zvariant`,
`zbus_names` and `zvariant_derive`, unmaintained as standalone
crates since they merged into zbus 6; they enter only through
the Linux dependency graph, never the shipped Windows exe),
plus the one allowance in `.cargo/audit.toml`
(RUSTSEC-2026-0724, zbus: in the lockfile only, compiled
into neither target; the file carries the proof).
CI runs the same checks on Windows and Linux, plus a release
build whose exe version info must match `Cargo.toml`.

Fonts, icons, the EFF word list and the 2FA domain list are
compiled into the exe. At runtime the only download is the
optional update check against GitHub releases (WinHTTP on
Windows; other platforms report that updates install on Windows
only).

Never commit a vault: `vault.dat`, `vault.dat.bak`,
`*.aevbackup`, `vault.throttle.json`, `.vault.*.tmp`,
`aethervault.log` and `aethervault.log.old` are in `.gitignore`
on purpose (the frozen backup fixtures under `tests/fixtures/`
are the one exception). Keep your real vault out of any
repository.
