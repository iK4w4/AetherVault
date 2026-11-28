//! Backend auto-lock watchdog.
//!
//! Auto-lock used to live entirely in the frontend: activity
//! listeners plus a `setTimeout`/`setInterval` pair. A hidden
//! or tray-minimized WebView2 throttles its timers, so exactly
//! when the window was out of sight the lock could stall
//! indefinitely with the master key resident. The watchdog
//! thread runs in Rust, independent of the webview: the
//! frontend only reports the configured timeout
//! (`set_auto_lock_minutes`) and pings activity
//! (`note_activity`, throttled). When the idle deadline passes
//! with a session live, the watchdog locks the session itself
//! (dropping it zeroizes the master key), sweeps the tracked
//! clipboard secret, and emits `aethervault://auto-lock` so the
//! UI can catch up whenever it wakes.

use std::sync::atomic::{AtomicI64, AtomicU32, Ordering};
use std::time::Duration;

use tauri::{AppHandle, Emitter, Manager};

use crate::commands::AppState;
use crate::vault::clipboard;

static MINUTES: AtomicU32 = AtomicU32::new(0);
static LAST_ACTIVITY_MS: AtomicI64 = AtomicI64::new(0);

fn now_ms() -> i64 {
    // Monotonic, not wall-clock: a system clock jump (NTP sync,
    // manual change) must not fire auto-lock early or postpone
    // it past the configured timeout. Elapsed since a lazily
    // pinned process-start Instant.
    static START: std::sync::OnceLock<std::time::Instant> = std::sync::OnceLock::new();
    START
        .get_or_init(std::time::Instant::now)
        .elapsed()
        .as_millis() as i64
}

pub fn set_minutes(minutes: u32) {
    // Defense in depth alongside the command-layer clamp.
    MINUTES.store(minutes.min(1440), Ordering::SeqCst);
    note_activity();
}

pub fn note_activity() {
    LAST_ACTIVITY_MS.store(now_ms(), Ordering::SeqCst);
}

/// Whether the idle deadline has passed. Pure over the stored
/// values so the decision is testable without the thread.
fn due(now: i64, minutes: u32, last_activity: i64) -> bool {
    minutes > 0
        && last_activity > 0
        && now.saturating_sub(last_activity) >= i64::from(minutes) * 60_000
}

pub fn spawn_watchdog(app: AppHandle) {
    // No expect(): a failed watchdog spawn must not panic the
    // app at startup. Log it and run without the watchdog (the
    // frontend's own behavior is unchanged either way).
    let spawned = std::thread::Builder::new()
        .name("aethervault-autolock".to_string())
        .spawn(move || loop {
            // 1 s poll: the old 10 s sleep could overshoot the
            // configured deadline by up to 10 s every time.
            std::thread::sleep(Duration::from_secs(1));
            let minutes = MINUTES.load(Ordering::SeqCst);
            let last = LAST_ACTIVITY_MS.load(Ordering::SeqCst);
            if !due(now_ms(), minutes, last) {
                continue;
            }
            let state = app.state::<AppState>();
            let had_session = {
                let mut guard =
                    state.session.lock().unwrap_or_else(|e| e.into_inner());
                // Re-check inside the guard: an activity ping
                // that landed between the outer check and this
                // lock (the user is actively typing) must not
                // still cost them a lockout.
                if !due(now_ms(), minutes, LAST_ACTIVITY_MS.load(Ordering::SeqCst)) {
                    false
                } else {
                    let had = guard.is_some();
                    *guard = None;
                    had
                }
            };
            if had_session {
                // Same epoch interlock as an explicit lock: an
                // unlock still in flight must not reinstall a
                // session over this lock.
                state.epoch.fetch_add(1, Ordering::SeqCst);
                clipboard::clear_tracked_secret();
                crate::log::line("auto-lock: idle timeout reached, session locked");
                let _ = app.emit("aethervault://auto-lock", ());
                // Re-arm from now so a stale event loop doesn't
                // re-fire every tick while the UI is locked.
                note_activity();
            }
        });
    if let Err(e) = spawned {
        crate::log::line(&format!("auto-lock watchdog failed to start: {e}"));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn due_only_after_the_full_timeout_with_a_session_clock() {
        assert!(!due(1_000_000, 0, 1)); // never-lock setting
        assert!(!due(1_000_000, 5, 0)); // no activity recorded yet
        assert!(!due(1_000_000 + 4 * 60_000, 5, 1_000_000));
        assert!(due(1_000_000 + 5 * 60_000, 5, 1_000_000));
        assert!(due(1_000_000 + 6 * 60_000, 5, 1_000_000));
    }
}
