//! Auto-lock watchdog.
//!
//! The idle clock lives in Rust on its own thread, independent of
//! whether the window is visible, minimised or hidden in the tray:
//! the UI only reports the configured timeout (`set_minutes`) and
//! notes activity (`note_activity`). When the idle deadline passes
//! with a session live, the watchdog locks the session itself
//! (dropping it zeroizes the master key), sweeps the tracked
//! clipboard secret, and wakes the UI so it can catch up.

use std::sync::atomic::{AtomicI64, AtomicU32, Ordering};
use std::time::Duration;

use crate::service::Service;
use crate::vault::clipboard;

static MINUTES: AtomicU32 = AtomicU32::new(0);
static LAST_ACTIVITY_MS: AtomicI64 = AtomicI64::new(0);

fn monotonic_ms() -> i64 {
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
    LAST_ACTIVITY_MS.store(monotonic_ms(), Ordering::SeqCst);
}

/// Whether the idle deadline has passed. Pure over the stored
/// values so the decision is testable without the thread.
fn due(now: i64, minutes: u32, last_activity: i64) -> bool {
    minutes > 0
        && last_activity > 0
        && now.saturating_sub(last_activity) >= i64::from(minutes) * 60_000
}

/// Start the watchdog. `wake` is called after an idle lock so the
/// UI repaints into the lock screen even while hidden.
pub fn spawn_watchdog(service: std::sync::Arc<Service>, wake: impl Fn() + Send + 'static) {
    // No expect(): a failed watchdog spawn must not panic the
    // app at startup. Log it and run without the watchdog.
    let spawned = std::thread::Builder::new()
        .name("aethervault-autolock".to_string())
        .spawn(move || loop {
            // 1 s poll: a longer sleep overshoots the deadline.
            std::thread::sleep(Duration::from_secs(1));
            let minutes = MINUTES.load(Ordering::SeqCst);
            let last = LAST_ACTIVITY_MS.load(Ordering::SeqCst);
            if !due(monotonic_ms(), minutes, last) {
                continue;
            }
            // Re-check inside the session guard: an activity note
            // that landed between the outer check and the lock
            // (the user is actively typing) must not still cost
            // them a lockout.
            let had_session = service.lock_if(|| {
                due(
                    monotonic_ms(),
                    minutes,
                    LAST_ACTIVITY_MS.load(Ordering::SeqCst),
                )
            });
            if had_session {
                clipboard::clear_tracked_secret();
                crate::log::line("auto-lock: idle timeout reached, session locked");
                wake();
                // Re-arm from now so a stale loop doesn't re-fire
                // every tick while the UI is locked.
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
