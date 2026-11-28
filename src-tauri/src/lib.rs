//! AetherVault 1.1.0 — Tauri backend (Rust vault engine, WebView2 UI).
//!
//! The vault engine lives in `vault` (envelope, key slots, session,
//! TOTP, generator, backup, clipboard, persisted throttle)
//! on top of the crypto engine in `crypto`. The frontend
//! talks to it only through the Tauri commands in `commands`.

pub mod autolock;
pub mod commands;
pub mod crypto;
pub mod errors;
pub mod log;
pub mod tray;
pub mod vault;

pub use commands::AppState;

pub fn run() {
    log::install_panic_hook();
    log::line(concat!("app starting (AetherVault ", env!("CARGO_PKG_VERSION"), ")"));
    let result = tauri::Builder::default()
        // Single instance, registered FIRST (the plugin requires
        // early registration): a second launch focuses the running
        // window instead of starting a twin. Two instances hold
        // independent in-memory payloads and overwrite each
        // other's saves — last writer wins, entries silently lost.
        .plugin(tauri_plugin_single_instance::init(|app, _args, _cwd| {
            // The tray's own restore routine, so both restore
            // paths end in the same state — including hiding
            // the tray icon (the "icon visible ⇔ window
            // hidden" invariant).
            tray::restore(app);
        }))
        .plugin(tauri_plugin_opener::init())
        .manage(AppState::new())
        .manage(tray::TrayState::default())
        .invoke_handler(tauri::generate_handler![
            commands::vault_exists,
            commands::create_vault,
            commands::unlock_vault,
            commands::unlock_with_recovery_key,
            commands::throttle_status,
            commands::vault_slot_info,
            commands::verify_master_password,
            commands::verify_recovery_key,
            commands::save_vault,
            commands::lock_vault,
            commands::change_password,
            commands::regenerate_recovery_key,
            commands::export_backup,
            commands::import_backup,
            commands::erase_vault,
            commands::totp_code,
            commands::copy_entry_field,
            commands::reveal_entry_field,
            commands::totp_code_for_entry,
            commands::generate_password,
            commands::generate_passphrase,
            commands::copy_secret,
            commands::copy_persistent,
            commands::clear_clipboard,
            commands::read_clipboard,
            commands::set_auto_lock_minutes,
            commands::note_activity,
            commands::decrypt_bitwarden_export,
            tray::hide_to_tray,
        ])
        .setup(|app| {
            // The auto-lock watchdog runs in Rust so a throttled
            // or tray-hidden webview cannot stall the lock.
            autolock::spawn_watchdog(app.handle().clone());
            Ok(())
        })
        // Closing the main window exits the app; the clipboard reaper
        // thread dies with the process, so a copied secret could
        // outlive the app past its TTL. Sweep the tracked secret
        // (never a persistent copy) before the window goes away.
        .on_window_event(|window, event| {
            if let tauri::WindowEvent::CloseRequested { .. } = event {
                if window.label() == "main" {
                    crate::vault::clipboard::clear_tracked_secret();
                }
            }
        })
        .run(tauri::generate_context!());
    // Log instead of expect(): a startup failure should leave
    // the same trace as every other failure, not a panic.
    if let Err(e) = result {
        log::line(&format!("app failed to run: {e}"));
    }
}
