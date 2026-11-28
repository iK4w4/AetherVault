fn main() {
    // Explicit application manifest (execution level, DPI
    // awareness, UTF-8 code page, Common Controls v6) instead
    // of the default tauri-build one.
    let windows = tauri_build::WindowsAttributes::new()
        .app_manifest(include_str!("app.manifest"));
    let attrs = tauri_build::Attributes::new().windows_attributes(windows);
    tauri_build::try_build(attrs).expect("failed to run tauri-build");
}
