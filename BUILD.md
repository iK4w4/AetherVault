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

    cargo test --locked --release
    cargo clippy --locked --all-targets -- -D warnings
    cargo audit

Nothing is downloaded at runtime. Fonts, icons, the EFF word list
and the 2FA domain list are compiled into the exe.

Never commit a vault: `vault.dat`, `vault.dat.bak` and
`*.aevbackup` are in `.gitignore` on purpose. Keep your real vault
out of any repository.
