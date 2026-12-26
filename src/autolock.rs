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
use std::sync::Mutex;
use std::time::Duration;

use zeroize::Zeroizing;

use crate::service::Service;
use crate::vault::clipboard;

static MINUTES: AtomicU32 = AtomicU32::new(0);
static LAST_ACTIVITY_MS: AtomicI64 = AtomicI64::new(-1);

/// The only copy of a freshly rotated recovery key, held from
/// the moment rotation commits until the user confirms they
/// saved it. Rotation invalidates the old key in the backend
/// before the UI can show the new one, so the key must survive
/// everything short of process exit: auto-lock, tray Lock, the
/// window hidden/minimised with no UI frames to poll the rotate
/// job, and the vault screen being wiped. It is parked here by
/// the service the instant rotation commits (under the session
/// guard, so a lock cannot slip between commit and park), the
/// vault screen re-presents it on every unlock while held, and
/// quitting is refused while held (see `ui::app`). Cleared only
/// by the user's "I've saved it", an erase, or a fresh create.
static RECOVERY_HOLD: Mutex<Option<Zeroizing<String>>> = Mutex::new(None);

pub fn hold_recovery_key(key: &str) {
    let mut hold = RECOVERY_HOLD.lock().unwrap_or_else(|e| e.into_inner());
    *hold = Some(Zeroizing::new(key.to_string()));
}

/// A copy for display; the hold itself stays until acknowledged,
/// so locking again before confirming still loses nothing.
pub fn held_recovery_key() -> Option<Zeroizing<String>> {
    let hold = RECOVERY_HOLD.lock().unwrap_or_else(|e| e.into_inner());
    hold.as_ref().map(|k| Zeroizing::new(k.to_string()))
}

pub fn recovery_key_held() -> bool {
    RECOVERY_HOLD
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .is_some()
}

pub fn clear_recovery_hold() {
    let mut hold = RECOVERY_HOLD.lock().unwrap_or_else(|e| e.into_inner());
    *hold = None;
}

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

/// The armed timeout, for tests that prove a session install
/// armed it (a fresh create/restore used to leave it at the
/// process-start 0 — never — until the vault screen opened).
#[cfg(test)]
pub(crate) fn minutes() -> u32 {
    MINUTES.load(Ordering::SeqCst)
}

pub fn note_activity() {
    LAST_ACTIVITY_MS.store(monotonic_ms(), Ordering::SeqCst);
}

/// Whether the idle deadline has passed. Pure over the stored
/// values so the decision is testable without the thread.
/// `last_activity` is -1 until the first activity is noted;
/// 0 is a real timestamp (activity in the first millisecond
/// after start, when `monotonic_ms()` still reads 0), so it
/// must count — the old `> 0` guard silently disabled
/// auto-lock until the next activity note in that case.
fn due(now: i64, minutes: u32, last_activity: i64) -> bool {
    minutes > 0
        && last_activity >= 0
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
        assert!(!due(1_000_000, 5, -1)); // no activity recorded yet
        assert!(!due(1_000_000 + 4 * 60_000, 5, 1_000_000));
        assert!(due(1_000_000 + 5 * 60_000, 5, 1_000_000));
        assert!(due(1_000_000 + 6 * 60_000, 5, 1_000_000));
        // Activity in the first millisecond after start reads 0
        // and must still count: the old `> 0` guard never fired.
        assert!(!due(4 * 60_000, 5, 0));
        assert!(due(5 * 60_000, 5, 0));
    }

    #[test]
    fn recovery_hold_survives_peeks_until_acknowledged() {
        clear_recovery_hold();
        assert!(!recovery_key_held());
        hold_recovery_key("AEV-TEST-KEY");
        assert!(recovery_key_held());
        // Peeking for display (each unlock) must not consume it:
        // locking again before confirming loses nothing.
        assert_eq!(
            held_recovery_key().as_deref().map(String::as_str),
            Some("AEV-TEST-KEY")
        );
        assert_eq!(
            held_recovery_key().as_deref().map(String::as_str),
            Some("AEV-TEST-KEY")
        );
        clear_recovery_hold();
        assert!(!recovery_key_held());
        assert!(held_recovery_key().is_none());
    }
}
