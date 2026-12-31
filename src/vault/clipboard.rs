//! Ephemeral clipboard with a self-clearing daemon — and
//! persistent copies that never clear.
//!
//! Two classes of copy:
//!
//! * Clearable secrets (`copy_secret`): entry passwords,
//!   usernames, TOTP codes, generated passwords. Written
//!   excluded from Windows clipboard history + cloud sync,
//!   tracked in `LAST_SECRET`, and swept after the TTL by a
//!   reaper thread — and immediately on lock/exit by
//!   `clear_tracked_secret`. The reaper clears only if the
//!   clipboard still holds exactly that secret, so a
//!   clipboard that now holds something else is never wiped.
//! * Persistent copies (`copy_persistent`): the recovery
//!   key ONLY (the command layer enforces this — the text
//!   must parse as a recovery key). No reaper, no
//!   tracking, no lock/exit sweep. They stay in Windows
//!   clipboard history until something else is copied, but
//!   are excluded from cloud sync.
//!   They can still be cleared deliberately via the
//!   `clear_clipboard` command (session-gated at the command
//!   layer; unconditional here, for the live session's
//!   explicit "Clear now" action).
//!
//! The reaper thread dies with the process, so the last
//! copied clearable secret is also tracked in `LAST_SECRET`:
//! `clear_tracked_secret` (called on lock and on the main
//! window's close event, see `lib.rs`) clears the clipboard
//! immediately when it still holds exactly that secret,
//! instead of relying on the TTL thread. Persistent copies
//! are never tracked, so the lock/exit sweep cannot touch
//! them.
//!
//! The comparison buffer is zeroized after the check.
//!
//! Ownership checks use the Windows clipboard sequence number
//! first (unchanged sequence ⇒ the clipboard provably still
//! holds our copy, no content read needed) and fall back to
//! the constant-time text comparison elsewhere.

use std::sync::Mutex;
use std::time::Duration;
use subtle::ConstantTimeEq;
use zeroize::Zeroizing;

use crate::errors::{Result, VaultError};

/// Constant-time byte equality, via `subtle`.
/// The reaper and lock/exit sweeps compare with `ct_eq`, not
/// `==`: `==` short-circuits on the first differing byte and
/// leaks (via timing) how much of the secret the clipboard still
/// holds. `ct_eq` touches every byte of the longer input's
/// length class — the only leak left is the length itself, which
/// is not a secret the comparison is guarding here.
/// Largest text this module will copy or hand back from a
/// paste read. Entry fields, generated passwords, TOTP codes
/// and recovery keys are all far below this; the cap stops a
/// multi-megabyte field (or a hostile clipboard) from being
/// multiplied into tracked/reaper copies and stalling every
/// sweep comparison. 1 MiB is generous for a notes field.
pub const MAX_CLIPBOARD_BYTES: usize = 1024 * 1024;

fn check_clipboard_cap(text: &str) -> Result<()> {
    // Windows CF_UNICODETEXT stops at the first NUL: copying
    // "pw\0suffix" would land "pw" while every comparison
    // against the full string fails and tracking is dropped
    // as "gone". Refuse text that cannot round-trip.
    if text.contains('\0') {
        return Err(VaultError::Clipboard(
            "That text can't be copied safely.".to_string(),
        ));
    }
    if text.len() > MAX_CLIPBOARD_BYTES {
        return Err(VaultError::Clipboard(
            "That text is too large to copy.".to_string(),
        ));
    }
    Ok(())
}

fn clipboard_eq(a: &[u8], b: &[u8]) -> bool {
    a.ct_eq(b).into()
}

/// The most recent CLEARABLE secret handed to the clipboard,
/// kept so lock/exit can clear it even though the reaper
/// thread won't survive them. Persistent copies are never
/// stored here.
static LAST_SECRET: Mutex<Option<Zeroizing<String>>> = Mutex::new(None);

/// Generation counter for the reaper. Every copy bumps it;
/// a reaper only clears when its own generation is still
/// current. Without it, copy A, copy B, copy A again let the
/// FIRST A's reaper wipe the second A's clipboard early
/// (same value, unexpired TTL).
static LAST_GEN: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

/// Serializes complete copy/clear transactions. copy_secret
/// already held LAST_SECRET across its write, but
/// copy_persistent and clear_clipboard did not: a persistent
/// write interleaved with a secret copy could bump the
/// generation and drop tracking AFTER the secret landed,
/// stranding it with no TTL/lock cleanup. Reaper and sweep
/// paths never take this lock (they must run while a copy
/// waits), so lock order is OP -> LAST_SECRET only.
static CLIPBOARD_OP: Mutex<()> = Mutex::new(());

fn clipboard_op() -> std::sync::MutexGuard<'static, ()> {
    CLIPBOARD_OP.lock().unwrap_or_else(|e| e.into_inner())
}

/// Test seam: production talks to the OS clipboard; tests
/// use an in-memory clipboard.
#[cfg(test)]
static TEST_CLIPBOARD: Mutex<Option<String>> = Mutex::new(None);

/// Clipboard tests (here and in `service`) share one
/// process-global clipboard and one tracking slot: serialize
/// them, or a parallel test's copy lands mid-assertion.
#[cfg(test)]
pub(crate) fn lock_tests() -> std::sync::MutexGuard<'static, ()> {
    static SERIAL: Mutex<()> = Mutex::new(());
    SERIAL.lock().unwrap_or_else(|e| e.into_inner())
}

/// Test seams: simulate a write that lands the text and then
/// fails (the Windows exclusion-format failure), and a clear
/// that fails while the secret stays put.
#[cfg(test)]
static TEST_FAIL_WRITE_AFTER_SET: std::sync::atomic::AtomicBool =
    std::sync::atomic::AtomicBool::new(false);
#[cfg(test)]
static TEST_FAIL_CLEAR: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

/// Test seams: reaper thread spawn failure, and a count of
/// sweep attempts so the unbounded-retry regression can prove
/// it kept going past the old 30-attempt give-up.
#[cfg(test)]
static TEST_FAIL_SPAWN: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);
#[cfg(test)]
static TEST_REAP_ATTEMPTS: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

/// Test seam: reaper threads currently alive (each holds
/// its own copy of the secret), so the post-lock stand-down
/// regression can prove the holder actually went away.
#[cfg(test)]
static TEST_LIVE_REAPERS: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);

/// Copies/clears currently writing the clipboard. The reaper and
/// the lock/exit sweep must not judge (or wipe) the clipboard
/// while a copy is in flight: with a same-value re-copy, the
/// clipboard holds the secret both before and after, and only
/// this counter tells the sweep that the TTL just restarted.
static COPY_INFLIGHT: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);

struct InflightGuard;

impl InflightGuard {
    fn new() -> Self {
        COPY_INFLIGHT.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        Self
    }
}

impl Drop for InflightGuard {
    fn drop(&mut self) {
        COPY_INFLIGHT.fetch_sub(1, std::sync::atomic::Ordering::SeqCst);
    }
}

fn copy_inflight() -> bool {
    COPY_INFLIGHT.load(std::sync::atomic::Ordering::SeqCst) > 0
}

/// Test-seam write into the in-memory clipboard, shared by the
/// `clip_set_excluding` / `clip_set_no_cloud` test branches.
/// Production has no plain write: clearable copies use
/// `clip_set_excluding`, persistent copies `clip_set_no_cloud`.
#[cfg(test)]
fn write_test_clipboard(text: &str) -> Result<()> {
    *TEST_CLIPBOARD.lock().unwrap() = Some(text.to_string());
    if TEST_FAIL_WRITE_AFTER_SET.swap(false, std::sync::atomic::Ordering::SeqCst) {
        return Err(VaultError::Clipboard("simulated partial write".to_string()));
    }
    Ok(())
}

/// A failed write, plus whether the text is confirmed still
/// sitting on the clipboard without its exclusions (the write
/// landed, the exclusion step failed, and clearing it failed
/// too). The caller must then track it and arm the retry
/// reaper — reporting a plain failure would strand an
/// unexcluded secret in history + cloud sync, untracked.
struct WriteError {
    error: VaultError,
    landed_unexcluded: bool,
}

impl WriteError {
    // Only the production writers construct this; the test
    // seams write to the in-memory clipboard and build WriteError directly.
    #[cfg_attr(test, allow(dead_code))]
    fn plain(error: VaultError) -> Self {
        Self {
            error,
            landed_unexcluded: false,
        }
    }
}

/// Write excluding the text from Windows clipboard history
/// + cloud sync (clearable secrets only).
fn clip_set_excluding(text: &str) -> std::result::Result<(), WriteError> {
    #[cfg(not(test))]
    {
        let mut cb = arboard::Clipboard::new()
            .map_err(|e| WriteError::plain(VaultError::Clipboard(e.to_string())))?;
        // arboard sets the text first and the exclusion formats
        // after, so an error here can mean the secret IS on the
        // clipboard, without its history/cloud/monitoring
        // exclusions. Never report that as a plain failure and
        // leave it there: wipe it if it landed, then error.
        if let Err(e) = set_text_excluding(&mut cb, text) {
            drop(cb);
            return Err(WriteError {
                error: e,
                landed_unexcluded: clear_if_holds(text),
            });
        }
        Ok(())
    }
    #[cfg(test)]
    {
        if let Err(e) = write_test_clipboard(text) {
            return Err(WriteError {
                error: e,
                landed_unexcluded: clear_if_holds(text),
            });
        }
        Ok(())
    }
}

/// Write excluding the text from cloud sync but NOT from
/// history (persistent copies only: the requirement is that
/// the recovery key stays in Win+V history, not that it syncs
/// to the user's Microsoft account).
fn clip_set_no_cloud(text: &str) -> std::result::Result<(), WriteError> {
    #[cfg(test)]
    {
        if let Err(e) = write_test_clipboard(text) {
            return Err(WriteError {
                error: e,
                landed_unexcluded: clear_if_holds(text),
            });
        }
        Ok(())
    }
    #[cfg(not(test))]
    {
        let mut cb = arboard::Clipboard::new()
            .map_err(|e| WriteError::plain(VaultError::Clipboard(e.to_string())))?;
        // Same partial-failure shape as the excluding writer:
        // text first, cloud exclusion after. A recovery key
        // that landed without its cloud exclusion is wiped
        // rather than left to sync.
        if let Err(e) = set_text_no_cloud(&mut cb, text) {
            drop(cb);
            return Err(WriteError {
                error: e,
                landed_unexcluded: clear_if_holds(text),
            });
        }
        Ok(())
    }
}

/// After a failed write attempt: if the clipboard now holds
/// exactly `text`, the write partially landed (without its
/// exclusions) — clear it. Returns true only when the text is
/// confirmed still there because clearing failed; the caller
/// then tracks it and arms the retry reaper (the
/// clipboard being held open is exactly the condition that
/// causes both failures, so one clear attempt is not enough).
/// A clipboard holding something else is left alone; an
/// unreadable clipboard is logged, since the secret may be
/// sitting there unexcluded.
fn clear_if_holds(text: &str) -> bool {
    for attempt in 0..3 {
        // Atomic compare-and-clear where the OS allows it:
        // check-then-clear could wipe a foreign write that
        // landed between the read and the clear.
        match clip_clear_if_matching(text.as_bytes()) {
            Some(true) => {
                crate::log::line("clipboard write failed after landing; unexcluded copy cleared");
                return false;
            }
            // Conclusively not ours: the write did not land
            // (or is already gone). Nothing to track.
            Some(false) => return false,
            None => {
                if attempt < 2 {
                    std::thread::sleep(Duration::from_millis(50));
                }
            }
        }
    }
    // Landing could not be disproved: track it for retry
    // rather than strand a possibly-unexcluded secret.
    crate::log::line("clipboard write failed; landing unverified; tracking for retry");
    true
}

/// Clipboard read outcome. Empty/non-text is conclusive
/// (the secret is gone); an unreadable clipboard is not —
/// conflating them made the reaper retry forever, retaining
/// the secret, after the user copied an image.
#[cfg_attr(test, allow(dead_code))]
enum ClipRead {
    Text(Zeroizing<String>),
    NoText,
    Unreadable,
}

#[cfg_attr(test, allow(dead_code))]
fn classify_clip_text(result: std::result::Result<String, arboard::Error>) -> ClipRead {
    match result {
        Ok(text) => ClipRead::Text(Zeroizing::new(text)),
        Err(arboard::Error::ContentNotAvailable) => ClipRead::NoText,
        Err(_) => ClipRead::Unreadable,
    }
}

/// Read the clipboard text into a Zeroizing buffer: comparison
/// copies of a secret must not linger in freed heap after the
/// check (previously `clip_get` returned a plain String that
/// callers dropped un-wiped).
fn clip_get() -> ClipRead {
    #[cfg(test)]
    {
        match TEST_CLIPBOARD.lock().unwrap().clone() {
            Some(text) => ClipRead::Text(Zeroizing::new(text)),
            None => ClipRead::NoText,
        }
    }
    #[cfg(not(test))]
    {
        match arboard::Clipboard::new() {
            Ok(mut cb) => classify_clip_text(cb.get_text()),
            Err(_) => ClipRead::Unreadable,
        }
    }
}

/// The OS clipboard sequence number (Windows): it increments on
/// EVERY clipboard change, so "sequence unchanged since our
/// copy" proves the clipboard still holds exactly what we put
/// there — without reading (and copying) the content at all.
/// `None` where unsupported or in tests; callers fall back to
/// the constant-time text comparison.
#[cfg(not(test))]
fn clipboard_sequence() -> Option<u32> {
    #[cfg(windows)]
    {
        let seq = unsafe { windows_sys::Win32::System::DataExchange::GetClipboardSequenceNumber() };
        if seq == 0 {
            None
        } else {
            Some(seq)
        }
    }
    #[cfg(not(windows))]
    {
        None
    }
}

#[cfg(test)]
fn clipboard_sequence() -> Option<u32> {
    None
}

/// Sequence number captured right after the last clearable
/// copy. Persistent copies reset it (their content is not ours
/// to sweep).
static LAST_SEQ: Mutex<Option<u32>> = Mutex::new(None);

fn record_sequence() {
    if let Ok(mut seq) = LAST_SEQ.lock() {
        *seq = clipboard_sequence();
    }
}

fn drop_sequence() {
    if let Ok(mut seq) = LAST_SEQ.lock() {
        *seq = None;
    }
}

/// Does the clipboard still hold the secret? Tri-state because
/// a failed read must not be read as "gone" by the lock sweep
/// (it keeps tracking and retries next time).
enum Holds {
    Yes,
    No,
    Unknown,
}

fn clipboard_holds_state(expected: &[u8]) -> Holds {
    let recorded = LAST_SEQ.lock().ok().and_then(|s| *s);
    if let (Some(recorded), Some(current)) = (recorded, clipboard_sequence()) {
        if recorded == current {
            return Holds::Yes;
        }
    }
    match clip_get() {
        ClipRead::Text(current) => {
            if clipboard_eq(current.as_bytes(), expected) {
                Holds::Yes
            } else {
                Holds::No
            }
        }
        ClipRead::NoText => Holds::No,
        ClipRead::Unreadable => Holds::Unknown,
    }
}

/// Clear the clipboard; `false` when the OS refused (another
/// app holding it open is the usual cause). Callers must not
/// drop tracking on `false` — the secret is still there.
fn clip_clear() -> bool {
    #[cfg(test)]
    {
        if TEST_FAIL_CLEAR.load(std::sync::atomic::Ordering::SeqCst) {
            return false;
        }
        *TEST_CLIPBOARD.lock().unwrap() = None;
        true
    }
    #[cfg(not(test))]
    {
        match arboard::Clipboard::new() {
            Ok(mut cb) => cb.clear().is_ok(),
            Err(_) => false,
        }
    }
}

/// Atomic compare-and-clear where the OS allows it.
/// Some(true): cleared. Some(false): conclusively not ours.
/// None: unknown/failed, tracking must survive.
///
/// Windows: the clipboard is held open across the content
/// check and EmptyClipboard, so a foreign write cannot land
/// between them and be wiped. Elsewhere there is no such
/// primitive through arboard; check-then-clear is repeated
/// immediately before clearing (residual race documented).
#[cfg(all(windows, not(test)))]
fn clip_clear_if_matching(expected: &[u8]) -> Option<bool> {
    use std::ffi::c_void;
    #[link(name = "user32")]
    extern "system" {
        fn OpenClipboard(hwnd: *mut c_void) -> i32;
        fn CloseClipboard() -> i32;
        fn EmptyClipboard() -> i32;
        fn GetClipboardData(format: u32) -> *mut c_void;
        fn IsClipboardFormatAvailable(format: u32) -> i32;
    }
    #[link(name = "kernel32")]
    extern "system" {
        fn GlobalLock(handle: *mut c_void) -> *mut c_void;
        fn GlobalUnlock(handle: *mut c_void) -> i32;
        fn GlobalSize(handle: *mut c_void) -> usize;
    }
    const CF_UNICODETEXT: u32 = 13;
    // SAFETY: standard clipboard sequence; every handle is
    // checked, the lock is released before CloseClipboard,
    // and reads are bounded by GlobalSize.
    unsafe {
        if OpenClipboard(std::ptr::null_mut()) == 0 {
            return None;
        }
        let result = (|| {
            if IsClipboardFormatAvailable(CF_UNICODETEXT) == 0 {
                return Some(false);
            }
            let handle = GetClipboardData(CF_UNICODETEXT);
            if handle.is_null() {
                return None;
            }
            let ptr = GlobalLock(handle) as *const u16;
            if ptr.is_null() {
                return None;
            }
            let max_units = GlobalSize(handle) / 2;
            let mut units = Zeroizing::new(Vec::<u16>::new());
            let mut i = 0;
            while i < max_units {
                let u = *ptr.add(i);
                if u == 0 {
                    break;
                }
                units.push(u);
                i += 1;
            }
            GlobalUnlock(handle);
            let current = Zeroizing::new(String::from_utf16_lossy(&units));
            if clipboard_eq(current.as_bytes(), expected) {
                if EmptyClipboard() != 0 {
                    Some(true)
                } else {
                    None
                }
            } else {
                Some(false)
            }
        })();
        CloseClipboard();
        result
    }
}

#[cfg(any(test, not(windows)))]
fn clip_clear_if_matching(expected: &[u8]) -> Option<bool> {
    match clipboard_holds_state(expected) {
        Holds::Yes if clip_clear() => Some(true),
        Holds::Yes | Holds::Unknown => None,
        Holds::No => Some(false),
    }
}

/// Windows-only exclusion writer. Unused in test builds (the test
/// seam writes to the in-memory clipboard), so the dead-code lint is silenced
/// there; production calls it from `clip_set_excluding`.
#[cfg_attr(test, allow(dead_code))]
fn set_text_excluding(cb: &mut arboard::Clipboard, text: &str) -> Result<()> {
    #[cfg(windows)]
    {
        use arboard::SetExtWindows;
        // arboard silently skips an exclusion whose registered
        // format is unavailable and still reports success.
        // Verify all three formats exist BEFORE writing, so a
        // clearable secret is never claimed excluded when it
        // is not.
        verify_exclusion_formats(&[
            "ExcludeClipboardContentFromMonitorProcessing",
            "CanUploadToCloudClipboard",
            "CanIncludeInClipboardHistory",
        ])?;
        cb.set()
            .exclude_from_monitoring()
            .exclude_from_history()
            .exclude_from_cloud()
            .text(text)
            .map_err(|e| VaultError::Clipboard(e.to_string()))?;
    }
    #[cfg(not(windows))]
    {
        cb.set_text(text.to_string())
            .map_err(|e| VaultError::Clipboard(e.to_string()))?;
    }
    Ok(())
}

/// Windows-only cloud-exclusion writer (history kept).
/// Production calls it from `clip_set_no_cloud`.
#[cfg_attr(test, allow(dead_code))]
fn set_text_no_cloud(cb: &mut arboard::Clipboard, text: &str) -> Result<()> {
    #[cfg(windows)]
    {
        use arboard::SetExtWindows;
        verify_exclusion_formats(&["CanUploadToCloudClipboard"])?;
        cb.set()
            .exclude_from_cloud()
            .text(text)
            .map_err(|e| VaultError::Clipboard(e.to_string()))?;
    }
    #[cfg(not(windows))]
    {
        cb.set_text(text.to_string())
            .map_err(|e| VaultError::Clipboard(e.to_string()))?;
    }
    Ok(())
}

/// Fail before writing if a Windows clipboard-exclusion format
/// cannot be registered (see `set_text_excluding`).
#[cfg_attr(any(test, not(windows)), allow(dead_code))]
fn verify_exclusion_formats(names: &[&str]) -> Result<()> {
    #[cfg(windows)]
    {
        use windows_sys::Win32::System::DataExchange::RegisterClipboardFormatW;
        for name in names {
            let wide: Vec<u16> = name.encode_utf16().chain(Some(0)).collect();
            // SAFETY: NUL-terminated format name.
            if unsafe { RegisterClipboardFormatW(wide.as_ptr()) } == 0 {
                return Err(VaultError::Clipboard(
                    "Clipboard exclusion is unavailable on this system".to_string(),
                ));
            }
        }
    }
    #[cfg(not(windows))]
    {
        let _ = names;
    }
    Ok(())
}

/// Read the current clipboard text — backs the context menu's
/// Paste action. Reads only; never tracks, never clears. The
/// one deliberate plain-String copy: the user asked to paste
/// this text into a field.
pub fn read_clipboard_text() -> Result<String> {
    let ClipRead::Text(text) = clip_get() else {
        return Err(VaultError::Clipboard(
            "Clipboard is empty or unavailable".to_string(),
        ));
    };
    // The OS read already allocated it; the cap still stops
    // the paste path from multiplying a huge clipboard into
    // field state. The Zeroizing buffer wipes on drop.
    check_clipboard_cap(&text)?;
    Ok((*text).clone())
}

/// Drop tracking for `expected`, but only while `gen` is still
/// the current generation: a newer copy (even of the same
/// value) owns the tracking slot now. True when this call
/// actually removed the tracking.
fn untrack_if_current(expected: &[u8], gen: u64) -> bool {
    if LAST_GEN.load(std::sync::atomic::Ordering::SeqCst) != gen {
        return false;
    }
    if let Ok(mut last) = LAST_SECRET.lock() {
        // A copy may have bumped the generation while this
        // thread waited for the lock: never untrack its secret.
        if LAST_GEN.load(std::sync::atomic::Ordering::SeqCst) != gen {
            return false;
        }
        let matches = last
            .as_deref()
            .map(|t| clipboard_eq(t.as_bytes(), expected))
            .unwrap_or(false);
        if matches {
            *last = None;
            return true;
        }
    }
    false
}

/// Stand down every reaper of generation `gen` once the
/// secret is conclusively off the clipboard and untracked.
/// Without this, a successful lock sweep left the TTL
/// reaper (and any retry sibling) holding its own copy of
/// the secret in memory for the rest of the TTL — up to
/// the 3600 s clamp — long after the vault locked. The
/// CAS only fires while `gen` is still current, so a newer
/// copy's reaper is never stood down by a stale sweep;
/// stood-down reapers wake within their 50 ms sleep slice
/// and drop (zeroize) their copy.
fn stand_down_reapers(gen: u64) {
    let _ = LAST_GEN.compare_exchange(
        gen,
        gen.wrapping_add(1),
        std::sync::atomic::Ordering::SeqCst,
        std::sync::atomic::Ordering::SeqCst,
    );
}

/// Delay before retry `attempt` (0-based) of a failed sweep:
/// exponential backoff, capped — and never terminal. The old
/// reaper gave up after 30 attempts, stranding the secret on
/// a clipboard another app held open for longer than that;
/// now it retries until the secret is cleared or a newer
/// copy supersedes it. Test builds scale the delays down so
/// the regression can run past 30 attempts in milliseconds.
fn retry_delay(attempt: u32) -> Duration {
    #[cfg(test)]
    let (base, cap) = (Duration::from_millis(5), Duration::from_millis(20));
    #[cfg(not(test))]
    let (base, cap) = (Duration::from_secs(1), Duration::from_secs(30));
    base.saturating_mul(1u32.checked_shl(attempt.min(16)).unwrap_or(1))
        .min(cap)
}

/// Short retry while a copy is in flight (not a failure, so
/// no backoff): judging the clipboard mid-write could wipe
/// the fresh copy.
fn inflight_delay() -> Duration {
    #[cfg(test)]
    {
        Duration::from_millis(5)
    }
    #[cfg(not(test))]
    {
        Duration::from_millis(250)
    }
}

/// Delay before a failed lock/exit/write sweep hands off to
/// the retry reaper. Test builds scale it down like
/// `retry_delay`: the unscaled 1 s plus a fixed-sleep
/// assertion made the retry tests fail under full-suite
/// load, when the reaper thread woke late.
fn sweep_retry_delay() -> Duration {
    #[cfg(test)]
    {
        Duration::from_millis(50)
    }
    #[cfg(not(test))]
    {
        Duration::from_secs(1)
    }
}

/// Sleep `delay`, waking early if generation `gen` is
/// superseded, so a stood-down reaper drops its copy of the
/// secret promptly instead of holding it for a full backoff.
fn sleep_unless_superseded(gen: u64, delay: Duration) {
    let slice = Duration::from_millis(50).min(delay);
    let mut left = delay;
    while !left.is_zero() {
        if LAST_GEN.load(std::sync::atomic::Ordering::SeqCst) != gen {
            return;
        }
        let step = slice.min(left);
        std::thread::sleep(step);
        left -= step;
    }
}

/// Sweep generation `gen` until the clipboard no longer
/// holds the secret or a newer copy supersedes it. Runs as
/// one loop in the reaper thread — no respawn per attempt,
/// so a spawn failure cannot strand a retry chain mid-way —
/// and never gives up: a clear failure or an unreadable
/// clipboard keeps the tracking and retries with backoff.
fn reap(expected: Zeroizing<String>, gen: u64, first_delay: Duration) {
    reap_many(vec![expected], gen, first_delay);
}

/// Sweep until NONE of `expected` values remain. The
/// failed-write cleanup needs this: when landing was
/// unverified, either the previous secret or the new text
/// may be on the clipboard, and tracking only the new one
/// stranded the old secret permanently.
fn reap_many(expected: Vec<Zeroizing<String>>, gen: u64, first_delay: Duration) {
    #[cfg(test)]
    let _live = {
        struct LiveGuard;
        impl Drop for LiveGuard {
            fn drop(&mut self) {
                TEST_LIVE_REAPERS.fetch_sub(1, std::sync::atomic::Ordering::SeqCst);
            }
        }
        TEST_LIVE_REAPERS.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        LiveGuard
    };
    sleep_unless_superseded(gen, first_delay);
    let mut attempt: u32 = 0;
    loop {
        if LAST_GEN.load(std::sync::atomic::Ordering::SeqCst) != gen {
            return;
        }
        #[cfg(test)]
        TEST_REAP_ATTEMPTS.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        if copy_inflight() {
            // A copy is landing right now; judging the
            // clipboard mid-write (same value or not) could
            // wipe the fresh copy. Retry shortly instead.
            sleep_unless_superseded(gen, inflight_delay());
            continue;
        }
        // Which expected value (if any) is on the clipboard?
        let mut held: Option<&Zeroizing<String>> = None;
        let mut unknown = false;
        for value in &expected {
            match clipboard_holds_state(value.as_bytes()) {
                Holds::Yes => {
                    held = Some(value);
                    break;
                }
                Holds::Unknown => unknown = true,
                Holds::No => {}
            }
        }
        if let Some(value) = held {
            // Re-check right before clearing: a same-value
            // re-copy during the holds check restarted
            // the TTL.
            if LAST_GEN.load(std::sync::atomic::Ordering::SeqCst) != gen || copy_inflight() {
                sleep_unless_superseded(gen, inflight_delay());
                continue;
            }
            match clip_clear_if_matching(value.as_bytes()) {
                Some(_) => {
                    for value in &expected {
                        if untrack_if_current(value.as_bytes(), gen) {
                            stand_down_reapers(gen);
                        }
                    }
                    return;
                }
                None => crate::log::line("clipboard clear failed; secret still tracked, retrying"),
            }
        } else if unknown {
            crate::log::line("clipboard unreadable during sweep; secret still tracked, retrying");
        } else {
            for value in &expected {
                if untrack_if_current(value.as_bytes(), gen) {
                    stand_down_reapers(gen);
                }
            }
            return;
        }
        sleep_unless_superseded(gen, retry_delay(attempt));
        attempt = attempt.saturating_add(1);
    }
}

/// Start the reaper for generation `gen`. Returns whether it
/// started: callers must not report a clean TTL (or drop
/// tracking) when it did not — the old code only logged the
/// failure and left the secret with no auto-clear at all.
/// A few immediate retries ride out a transient spawn
/// failure before the caller falls back.
fn spawn_reap(expected: &str, gen: u64, delay: Duration) -> bool {
    // The caller keeps its copy of the secret so a failed
    // spawn can still fall back to sweeping/tracking it; the
    // thread gets its own Zeroizing clone.
    for attempt in 0..3 {
        #[cfg(test)]
        let forced_failure = TEST_FAIL_SPAWN.load(std::sync::atomic::Ordering::SeqCst);
        #[cfg(not(test))]
        let forced_failure = false;
        if !forced_failure {
            let thread_copy = Zeroizing::new(expected.to_string());
            let spawned = std::thread::Builder::new()
                .name("aethervault-clipboard-reaper".to_string())
                .spawn(move || reap(thread_copy, gen, delay));
            match spawned {
                Ok(_) => return true,
                Err(e) => {
                    crate::log::line(&format!("clipboard reaper failed to start: {e}"));
                }
            }
        }
        if attempt < 2 {
            std::thread::sleep(Duration::from_millis(100));
        }
    }
    crate::log::line("clipboard reaper could not start; falling back to tracked sweep");
    false
}

/// A write landed without its exclusions and clearing it
/// failed: track the text (so the lock/exit sweep knows about
/// it) and arm the retry reaper, like every other
/// clear-failure path in this module. This applies to the
/// persistent class too — that copy FAILED, so the unexcluded
/// recovery key must come off the clipboard, not stay
/// cloud-syncable; a later successful persistent copy bumps
/// the generation and untracks as usual.
fn arm_failed_write_cleanup(text: &str) {
    let gen = LAST_GEN.fetch_add(1, std::sync::atomic::Ordering::SeqCst) + 1;
    drop_sequence();
    // Landing was unverified: the clipboard may still hold
    // the PREVIOUS secret (write never landed) or the new
    // text. Replacing tracking with only the new text let
    // the retry see the old secret as "not ours" and strand
    // it. Sweep for both values in one reaper.
    let previous = {
        let mut last = LAST_SECRET.lock().unwrap_or_else(|e| e.into_inner());
        let previous = last.clone();
        *last = Some(Zeroizing::new(text.to_string()));
        previous.filter(|prev| !clipboard_eq(prev.as_bytes(), text.as_bytes()))
    };
    match previous {
        Some(previous) => {
            let values = vec![Zeroizing::new(text.to_string()), previous];
            let spawned = std::thread::Builder::new()
                .name("aethervault-clipboard-reaper".to_string())
                .spawn(move || reap_many(values, gen, sweep_retry_delay()));
            if spawned.is_err() {
                crate::log::line(
                    "clipboard cleanup reaper could not start; tracking kept for lock sweep",
                );
            }
        }
        None => {
            // Spawn failure leaves the tracking in place: the
            // lock/exit/final sweep is the fallback, and this
            // copy already reported its failure to the caller.
            spawn_reap(text, gen, sweep_retry_delay());
        }
    }
}

/// Clearable secret: TTL reaper + lock/exit tracking (see the
/// module docs). The TTL is unchanged (settings
/// `clipboard_clear_seconds`, default 20 s).
pub fn copy_secret(secret: &str, clear_after: Duration) -> Result<()> {
    // Refuse before touching anything: a refused copy must
    // leave the previous secret's reaper armed, exactly like
    // a failed write does.
    check_clipboard_cap(secret)?;
    let _op = clipboard_op();
    let _inflight = InflightGuard::new();
    // Write FIRST, and touch the generation counter and the
    // tracking only after the write lands:
    //
    // * A failed write must leave the PREVIOUS secret's reaper
    //   armed and its tracking intact. The old order bumped
    //   the generation before writing, so one failed copy
    //   silently disarmed the previous copy's TTL clear.
    // * The tracking update happens under the LAST_SECRET lock
    //   held across the write, so a lock/exit sweep cannot slip
    //   into the gap between "clipboard written" and "tracking
    //   updated" and miss the new secret (the sweep clones the
    //   tracked value under the same lock; it now waits for the
    //   copy to finish, then sweeps the new secret).
    let (write, gen) = {
        let mut last = LAST_SECRET.lock().unwrap_or_else(|e| e.into_inner());
        let write = clip_set_excluding(secret);
        let gen = if write.is_ok() {
            // Known residual race, accepted: the sequence snapshot
            // necessarily happens after the write (the number only
            // exists once the write lands), so a foreign write
            // inside that sub-millisecond gap would be vouched for
            // by the sequence fast path in clipboard_holds_state.
            // The window can't be closed from this side of the
            // Win32 API, and the alternative (always reading the
            // clipboard back on every sweep) reintroduces the
            // multi-second clipboard stalls the fast path exists
            // to avoid.
            record_sequence();
            // Generation and tracking become visible in the
            // same order as the serialized writes: concurrent
            // copies can no longer invert generation vs
            // clipboard order and strand the newer copy
            // without TTL cleanup.
            let gen = LAST_GEN.fetch_add(1, std::sync::atomic::Ordering::SeqCst) + 1;
            *last = Some(Zeroizing::new(secret.to_string()));
            gen
        } else {
            0
        };
        (write, gen)
    };
    if let Err(e) = write {
        // Lock released first: arming cleanup takes it again.
        if e.landed_unexcluded {
            arm_failed_write_cleanup(secret);
        }
        return Err(e.error);
    }
    if !clear_after.is_zero() && !spawn_reap(secret, gen, clear_after) {
        // The write landed but no reaper could start: never
        // report a clean TTL that does not exist. Take the
        // secret straight back off the clipboard (only while
        // it still holds exactly it) and fail the copy; if
        // even that clear fails, the tracking stays for the
        // lock/exit/final sweep.
        match clipboard_holds_state(secret.as_bytes()) {
            Holds::Yes => {
                if matches!(clip_clear_if_matching(secret.as_bytes()), Some(true))
                    && untrack_if_current(secret.as_bytes(), gen)
                {
                    stand_down_reapers(gen);
                }
            }
            Holds::No => {
                if untrack_if_current(secret.as_bytes(), gen) {
                    stand_down_reapers(gen);
                }
            }
            Holds::Unknown => {}
        }
        return Err(VaultError::Clipboard(
            "Couldn't copy that safely. Try again.".to_string(),
        ));
    }
    Ok(())
}

/// Persistent copy — recovery key ONLY (enforced by the
/// `copy_persistent` command, which rejects any other text).
/// No reaper, no tracking, no lock/exit sweep, and written
/// WITHOUT the history exclusion so the copy stays in
/// Windows clipboard history until something else is copied.
/// Cloud sync IS excluded: history is the requirement, and a
/// recovery key must not leave the machine via the user's
/// Microsoft account. Never call this for entry data.
pub fn copy_persistent(secret: &str) -> Result<()> {
    check_clipboard_cap(secret)?;
    let _op = clipboard_op();
    let _inflight = InflightGuard::new();
    // Write first, then bump the generation so any pending
    // clearable-secret reaper stands down, and drop tracking:
    // this copy replaces the clipboard content, so the
    // lock/exit sweep finds nothing of the previous secret to
    // remove. (Write-first, like copy_secret: a failed write
    // must not disarm the previous secret's reaper — unless it
    // landed unexcluded and could not be cleared, in which
    // case cleanup tracking/retry takes over.)
    if let Err(e) = clip_set_no_cloud(secret) {
        if e.landed_unexcluded {
            arm_failed_write_cleanup(secret);
        }
        return Err(e.error);
    }
    LAST_GEN.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
    drop_sequence();
    if let Ok(mut last) = LAST_SECRET.lock() {
        *last = None;
    }
    Ok(())
}

/// Clear the clipboard outright (the `clear_clipboard` command):
/// bump the generation counter so any live reaper stands down,
/// drop lock/exit tracking, and clear. This is the explicit
/// "Clear now" action — it clears persistent copies too.
pub fn clear_clipboard() {
    let _op = clipboard_op();
    let _inflight = InflightGuard::new();
    // Snapshot first: if the clear fails, the retry may only
    // wipe the clipboard while it still holds this snapshot,
    // never whatever the user copies next. An over-cap
    // snapshot is not tracked (a hostile multi-GB clipboard
    // must not force unbounded clones); prior tracking is
    // retained instead, like an unreadable clipboard.
    let snapshot = match clip_get() {
        ClipRead::Text(text) if text.len() > MAX_CLIPBOARD_BYTES => ClipRead::Unreadable,
        other => other,
    };
    LAST_GEN.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
    drop_sequence();
    if clip_clear() {
        if let Ok(mut last) = LAST_SECRET.lock() {
            *last = None;
        }
        return;
    }
    // Clear failed: tracking survives until a clear is
    // known to have landed. Track the snapshot (the user
    // asked for this content gone, persistent or not) and
    // arm the retry BEFORE any lock/exit sweep can run;
    // with no readable snapshot, keep the previous tracking.
    crate::log::line("clipboard clear failed; retrying");
    let gen = LAST_GEN.load(std::sync::atomic::Ordering::SeqCst);
    match snapshot {
        ClipRead::Text(snapshot) => {
            if let Ok(mut last) = LAST_SECRET.lock() {
                *last = Some(Zeroizing::new(snapshot.as_str().to_owned()));
            }
            let _ = spawn_reap(&snapshot, gen, sweep_retry_delay());
        }
        ClipRead::NoText | ClipRead::Unreadable => {
            let tracked = LAST_SECRET
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .clone();
            if let Some(tracked) = tracked {
                let _ = spawn_reap(&tracked, gen, sweep_retry_delay());
            }
        }
    }
}

/// Clear the clipboard NOW if it still holds exactly the last copied
/// CLEARABLE secret. Called on lock and on the main window's close
/// event — the reaper thread cannot be trusted to outlive either.
/// Never touches a clipboard that holds something else, and never
/// touches a persistent copy (those are never tracked).
///
/// The tracked secret is taken from `LAST_SECRET` only after
/// a successful read-and-clear: taking it first would drop
/// tracking on a clipboard read failure (no clipboard, locked
/// clipboard) while the secret stayed on the clipboard with no
/// cleanup path left. On failure the tracking is left in place
/// for the next sweep; a poisoned mutex is recovered via
/// `into_inner()`.
pub fn clear_tracked_secret() {
    clear_tracked_secret_inner(false, None);
}

/// Clear the tracked secret only if it is exactly `expected`.
/// The copy-after-lock recheck in `service` uses this: a copy
/// that landed while a lock/erase raced it must come straight
/// back off the clipboard, but a newer copy (different value,
/// possibly from a fresh unlock) must not be wiped by the
/// stale copy's cleanup.
pub fn clear_tracked_secret_if(expected: &str) {
    clear_tracked_secret_inner(false, Some(expected));
}

/// Final sweep on process exit. A failed clear cannot hand off
/// to a background retry here — the process is about to end and
/// would kill it — so retry synchronously, briefly, while the
/// secret is still tracked.
pub fn clear_tracked_secret_final() {
    for attempt in 0..5 {
        clear_tracked_secret_inner(true, None);
        let still_tracked = LAST_SECRET
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .is_some();
        if !still_tracked {
            return;
        }
        if attempt < 4 {
            std::thread::sleep(Duration::from_millis(250));
        }
    }
}

fn clear_tracked_secret_inner(final_sweep: bool, expected: Option<&str>) {
    // Wait out any in-flight copy first (bounded): sweeping
    // mid-copy could wipe a same-value re-copy whose TTL just
    // restarted, or miss the new secret entirely. After the
    // wait, the tracked value read below is the fresh one.
    for _ in 0..500 {
        if !copy_inflight() {
            break;
        }
        std::thread::sleep(Duration::from_millis(10));
    }
    // Bounded loop: if a newer copy lands while this sweep does
    // clipboard I/O, sweep that one instead of untracking it.
    for _ in 0..3 {
        let gen = LAST_GEN.load(std::sync::atomic::Ordering::SeqCst);
        // Clone the tracked value under the lock, then release it
        // BEFORE doing clipboard I/O: `clip_get` can block for
        // seconds if another app holds the clipboard, and holding
        // the lock across it stalls every copy/clear.
        let tracked: Option<Zeroizing<String>> = {
            let guard = LAST_SECRET.lock().unwrap_or_else(|e| e.into_inner());
            guard.clone()
        };
        let Some(tracked) = tracked else {
            return;
        };
        // Scoped sweep (`clear_tracked_secret_if`): a tracked
        // value that is not the caller's copy belongs to a
        // newer copy — leave it and its tracking alone.
        if let Some(expected) = expected {
            if !clipboard_eq(tracked.as_bytes(), expected.as_bytes()) {
                return;
            }
        }
        match clipboard_holds_state(tracked.as_bytes()) {
            Holds::Yes => {
                if LAST_GEN.load(std::sync::atomic::Ordering::SeqCst) != gen || copy_inflight() {
                    continue;
                }
                if clip_clear_if_matching(tracked.as_bytes()).is_some() {
                    if untrack_if_current(tracked.as_bytes(), gen) {
                        stand_down_reapers(gen);
                    }
                } else {
                    // Keep tracking and retry via the reaper:
                    // dropping it here would strand the secret
                    // on the clipboard with no cleanup path.
                    crate::log::line(
                        "clipboard clear failed on lock/exit sweep; secret still tracked, retrying",
                    );
                    if !final_sweep {
                        // Spawn failure: tracking stays, next sweep retries.
                        spawn_reap(&tracked, gen, sweep_retry_delay());
                    }
                }
                return;
            }
            Holds::No => {
                if untrack_if_current(tracked.as_bytes(), gen) {
                    stand_down_reapers(gen);
                }
                return;
            }
            Holds::Unknown => {
                crate::log::line(
                    "clipboard unreadable on lock/exit sweep; secret still tracked, retrying",
                );
                if !final_sweep {
                    // Spawn failure: tracking stays, next sweep retries.
                    spawn_reap(&tracked, gen, sweep_retry_delay());
                }
                return;
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

    // `lock_tests` (shared with `service` tests) is held
    // across the sleeps; a stale reaper from an earlier test
    // is harmless — its generation is stale by then, so it
    // stands down before touching anything.
    fn reset() {
        TEST_FAIL_WRITE_AFTER_SET.store(false, std::sync::atomic::Ordering::SeqCst);
        TEST_FAIL_CLEAR.store(false, std::sync::atomic::Ordering::SeqCst);
        TEST_FAIL_SPAWN.store(false, std::sync::atomic::Ordering::SeqCst);
        TEST_REAP_ATTEMPTS.store(0, std::sync::atomic::Ordering::SeqCst);
        // Stand down any reaper an earlier test left armed
        // (60 s TTLs outlive their test): without the bump
        // its generation is still current until the next
        // copy, and it can fire into this test.
        LAST_GEN.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        *TEST_CLIPBOARD.lock().unwrap() = None;
        if let Ok(mut last) = LAST_SECRET.lock() {
            *last = None;
        }
    }

    fn clip_now() -> Option<String> {
        TEST_CLIPBOARD.lock().unwrap().clone()
    }

    /// Poll until the clipboard is empty, with a generous
    /// deadline. Fixed sleeps flaked under full-suite load:
    /// the reaper thread can wake far later than its delay
    /// when hundreds of tests compete for the CPU.
    fn wait_until_cleared() {
        let deadline = std::time::Instant::now() + Duration::from_secs(30);
        while clip_now().is_some() {
            assert!(
                std::time::Instant::now() < deadline,
                "clipboard never cleared; still holds {:?}",
                clip_now()
            );
            std::thread::sleep(Duration::from_millis(10));
        }
    }

    #[test]
    fn clipboard_eq_matches_and_mismatches() {
        assert!(clipboard_eq(b"correct-horse", b"correct-horse"));
        assert!(clipboard_eq(b"", b""));
        assert!(!clipboard_eq(b"correct-horse", b"correct-horsf"));
        // Last-byte difference must still be caught (no early
        // exit that only checks a prefix).
        assert!(!clipboard_eq(b"aaaaaaaaaaaaaaaa", b"aaaaaaaaaaaaaaab"));
        assert!(!clipboard_eq(b"short", b"shorter"));
        assert!(!clipboard_eq(b"shorter", b"short"));
    }

    #[test]
    fn read_clipboard_text_round_trips_and_errors_when_empty() {
        let _g = lock_tests();
        reset();
        assert!(read_clipboard_text().is_err());
        copy_persistent("read-me-back").unwrap();
        assert_eq!(read_clipboard_text().unwrap(), "read-me-back");
        reset();
    }

    #[test]
    fn persistent_copy_survives_ttl_and_lock() {
        let _g = lock_tests();
        reset();
        copy_persistent("persist-placeholder").unwrap();
        assert_eq!(clip_now().as_deref(), Some("persist-placeholder"));
        // Longer than any TTL in play: no reaper exists for it.
        std::thread::sleep(Duration::from_millis(150));
        assert_eq!(clip_now().as_deref(), Some("persist-placeholder"));
        // The lock/exit sweep must not touch it either.
        clear_tracked_secret();
        assert_eq!(clip_now().as_deref(), Some("persist-placeholder"));
    }

    #[test]
    fn clearable_copy_clears_after_ttl() {
        let _g = lock_tests();
        reset();
        copy_secret("clear-placeholder", Duration::from_millis(30)).unwrap();
        assert_eq!(clip_now().as_deref(), Some("clear-placeholder"));
        wait_until_cleared();
    }

    #[test]
    fn reaper_leaves_replaced_clipboard_alone() {
        let _g = lock_tests();
        reset();
        copy_secret("orig-placeholder", Duration::from_millis(30)).unwrap();
        // A superseding copy (fresh generation + tracking) must
        // protect the replacement from the first reaper.
        copy_secret("replacement-placeholder", Duration::from_secs(60)).unwrap();
        std::thread::sleep(Duration::from_millis(200));
        assert_eq!(clip_now().as_deref(), Some("replacement-placeholder"));
    }

    #[test]
    fn persistent_copy_supersedes_tracked_secret() {
        let _g = lock_tests();
        reset();
        copy_secret("clear-placeholder", Duration::from_millis(30)).unwrap();
        copy_persistent("persist-placeholder").unwrap();
        assert_eq!(clip_now().as_deref(), Some("persist-placeholder"));
        std::thread::sleep(Duration::from_millis(200));
        // The first copy's reaper stood down (stale generation)
        // and the lock sweep finds nothing tracked.
        assert_eq!(clip_now().as_deref(), Some("persist-placeholder"));
        clear_tracked_secret();
        assert_eq!(clip_now().as_deref(), Some("persist-placeholder"));
    }

    #[test]
    fn lock_sweep_stands_down_the_reaper_holding_the_secret() {
        // Regression: a successful lock sweep untracked the
        // secret but left the TTL reaper thread holding its
        // own copy for the rest of the TTL (up to 3600 s),
        // long after the vault locked.
        let _g = lock_tests();
        reset();
        let live = || TEST_LIVE_REAPERS.load(std::sync::atomic::Ordering::SeqCst);
        let wait_live = |want: usize| {
            let deadline = std::time::Instant::now() + Duration::from_secs(10);
            while live() != want {
                assert!(
                    std::time::Instant::now() < deadline,
                    "live reapers stuck at {}, wanted {want}",
                    live()
                );
                std::thread::sleep(Duration::from_millis(10));
            }
        };
        wait_live(0);
        copy_secret("held-placeholder", Duration::from_secs(60)).unwrap();
        wait_live(1);
        // The lock sweep clears and untracks...
        clear_tracked_secret();
        assert_eq!(clip_now(), None);
        assert!(LAST_SECRET.lock().unwrap().is_none());
        // ...and the reaper drops its copy promptly instead
        // of sleeping out the 60 s TTL with it.
        wait_live(0);
    }

    #[test]
    fn clearable_copy_clears_on_lock() {
        let _g = lock_tests();
        reset();
        copy_secret("clear-placeholder", Duration::from_secs(60)).unwrap();
        clear_tracked_secret();
        assert_eq!(clip_now(), None);
    }

    #[test]
    fn partial_write_failure_clears_unexcluded_copy() {
        let _g = lock_tests();
        reset();
        TEST_FAIL_WRITE_AFTER_SET.store(true, std::sync::atomic::Ordering::SeqCst);
        // The write lands, then fails (exclusion step): the
        // copy must error AND leave nothing behind.
        assert!(copy_secret("partial-placeholder", Duration::from_secs(60)).is_err());
        assert_eq!(clip_now(), None);
        TEST_FAIL_WRITE_AFTER_SET.store(true, std::sync::atomic::Ordering::SeqCst);
        assert!(copy_persistent("partial-placeholder").is_err());
        assert_eq!(clip_now(), None);
    }

    #[test]
    fn partial_write_with_failed_clear_is_tracked_and_retried() {
        let _g = lock_tests();
        reset();
        // Both failures at once (clipboard held open): the
        // write lands unexcluded and the clear fails. The
        // secret must end up tracked with a retry armed, for
        // both copy classes — never stranded untracked.
        for persistent in [false, true] {
            reset();
            TEST_FAIL_WRITE_AFTER_SET.store(true, std::sync::atomic::Ordering::SeqCst);
            TEST_FAIL_CLEAR.store(true, std::sync::atomic::Ordering::SeqCst);
            let r = if persistent {
                copy_persistent("stranded-placeholder")
            } else {
                copy_secret("stranded-placeholder", Duration::from_secs(60))
            };
            assert!(r.is_err());
            assert_eq!(clip_now().as_deref(), Some("stranded-placeholder"));
            assert!(
                LAST_SECRET.lock().unwrap().is_some(),
                "landed-unexcluded secret must be tracked (persistent={persistent})"
            );
            TEST_FAIL_CLEAR.store(false, std::sync::atomic::Ordering::SeqCst);
            // The retry reaper clears and untracks.
            wait_until_cleared();
            assert!(LAST_SECRET.lock().unwrap().is_none());
        }
    }

    #[test]
    fn clear_failure_keeps_tracking_and_retries() {
        let _g = lock_tests();
        reset();
        copy_secret("stuck-placeholder", Duration::from_secs(60)).unwrap();
        TEST_FAIL_CLEAR.store(true, std::sync::atomic::Ordering::SeqCst);
        clear_tracked_secret();
        // Still on the clipboard and still tracked.
        assert_eq!(clip_now().as_deref(), Some("stuck-placeholder"));
        assert!(LAST_SECRET.lock().unwrap().is_some());
        TEST_FAIL_CLEAR.store(false, std::sync::atomic::Ordering::SeqCst);
        // The retry reaper clears and untracks.
        wait_until_cleared();
        assert!(LAST_SECRET.lock().unwrap().is_none());
    }

    #[test]
    fn same_value_recopy_restarts_ttl() {
        let _g = lock_tests();
        reset();
        copy_secret("same-placeholder", Duration::from_millis(40)).unwrap();
        std::thread::sleep(Duration::from_millis(20));
        copy_secret("same-placeholder", Duration::from_secs(60)).unwrap();
        std::thread::sleep(Duration::from_millis(150));
        assert_eq!(clip_now().as_deref(), Some("same-placeholder"));
        clear_tracked_secret();
        assert_eq!(clip_now(), None);
    }

    #[test]
    fn clear_tracked_secret_if_only_clears_its_own_copy() {
        let _g = lock_tests();
        reset();
        copy_secret("ours-placeholder", Duration::from_secs(60)).unwrap();
        // A stale copy's cleanup must not wipe a newer copy.
        clear_tracked_secret_if("someone-elses-placeholder");
        assert_eq!(clip_now().as_deref(), Some("ours-placeholder"));
        assert!(LAST_SECRET.lock().unwrap().is_some());
        // Its own copy comes straight off, tracking dropped.
        clear_tracked_secret_if("ours-placeholder");
        assert_eq!(clip_now(), None);
        assert!(LAST_SECRET.lock().unwrap().is_none());
    }

    #[test]
    fn clear_clipboard_is_unconditional() {
        let _g = lock_tests();
        reset();
        copy_persistent("persist-placeholder").unwrap();
        clear_clipboard();
        assert_eq!(clip_now(), None);
    }
    #[test]
    fn retry_delay_backs_off_and_caps() {
        // Backoff grows, then caps — it never becomes a
        // give-up. (Test builds scale the values down.)
        assert!(retry_delay(0) < retry_delay(1));
        assert!(retry_delay(1) < retry_delay(2));
        assert_eq!(retry_delay(10), retry_delay(100));
        assert_eq!(retry_delay(u32::MAX), retry_delay(100));
    }

    #[test]
    fn reaper_retries_past_the_old_thirty_attempt_give_up() {
        // Regression: after 30 failed clears the reaper used
        // to stand down for good, stranding the secret. It
        // must keep retrying until the clear lands.
        let _g = lock_tests();
        reset();
        TEST_FAIL_CLEAR.store(true, std::sync::atomic::Ordering::SeqCst);
        copy_secret("stuck-placeholder", Duration::from_millis(10)).unwrap();
        // Wait until well past the old cap (test delays are
        // milliseconds; poll with a generous deadline).
        let deadline = std::time::Instant::now() + Duration::from_secs(10);
        while TEST_REAP_ATTEMPTS.load(std::sync::atomic::Ordering::SeqCst) <= 35 {
            assert!(
                std::time::Instant::now() < deadline,
                "reaper stopped retrying at {} attempts",
                TEST_REAP_ATTEMPTS.load(std::sync::atomic::Ordering::SeqCst)
            );
            std::thread::sleep(Duration::from_millis(10));
        }
        assert_eq!(clip_now().as_deref(), Some("stuck-placeholder"));
        assert!(LAST_SECRET.lock().unwrap().is_some());
        // Clipboard frees up: the same reaper clears it.
        TEST_FAIL_CLEAR.store(false, std::sync::atomic::Ordering::SeqCst);
        let deadline = std::time::Instant::now() + Duration::from_secs(10);
        while clip_now().is_some() {
            assert!(std::time::Instant::now() < deadline, "reaper never cleared");
            std::thread::sleep(Duration::from_millis(10));
        }
        assert!(LAST_SECRET.lock().unwrap().is_none());
    }

    #[test]
    fn reaper_spawn_failure_never_reports_a_clean_ttl() {
        // Regression: spawn failure was log-only and the copy
        // reported success with a TTL that did not exist.
        // Now the copy fails and the secret comes straight
        // back off the clipboard, untracked.
        let _g = lock_tests();
        reset();
        TEST_FAIL_SPAWN.store(true, std::sync::atomic::Ordering::SeqCst);
        let r = copy_secret("no-reaper-placeholder", Duration::from_secs(60));
        assert!(r.is_err(), "copy without a reaper must not report success");
        assert_eq!(clip_now(), None, "secret must not sit there un-reaped");
        assert!(LAST_SECRET.lock().unwrap().is_none());
        // And when the immediate clear also fails, the secret
        // stays tracked for the lock/exit sweep fallback.
        reset();
        TEST_FAIL_SPAWN.store(true, std::sync::atomic::Ordering::SeqCst);
        TEST_FAIL_CLEAR.store(true, std::sync::atomic::Ordering::SeqCst);
        assert!(copy_secret("no-reaper-placeholder", Duration::from_secs(60)).is_err());
        assert_eq!(clip_now().as_deref(), Some("no-reaper-placeholder"));
        assert!(
            LAST_SECRET.lock().unwrap().is_some(),
            "sweep fallback must keep tracking"
        );
        TEST_FAIL_SPAWN.store(false, std::sync::atomic::Ordering::SeqCst);
        TEST_FAIL_CLEAR.store(false, std::sync::atomic::Ordering::SeqCst);
        clear_tracked_secret();
        assert_eq!(clip_now(), None);
        assert!(LAST_SECRET.lock().unwrap().is_none());
    }

    #[test]
    fn oversize_copy_is_refused_and_previous_reaper_stays_armed() {
        let _g = lock_tests();
        reset();
        // 500ms, not 30ms: under load the reaper could fire
        // before the still-present assert below and flake.
        copy_secret("small-placeholder", Duration::from_millis(500)).unwrap();
        let huge = "x".repeat(MAX_CLIPBOARD_BYTES + 1);
        assert!(copy_secret(&huge, Duration::from_secs(60)).is_err());
        assert!(copy_persistent(&huge).is_err());
        // Clipboard and tracking still hold the small secret,
        // and its TTL reaper still clears it.
        assert_eq!(clip_now().as_deref(), Some("small-placeholder"));
        wait_until_cleared();
        // A huge clipboard is refused on the paste read too.
        *TEST_CLIPBOARD.lock().unwrap() = Some(huge);
        assert!(read_clipboard_text().is_err());
        reset();
    }

    #[test]
    fn nul_text_copy_is_refused_and_previous_secret_kept() {
        let _g = lock_tests();
        reset();
        copy_secret("keep-placeholder", Duration::from_secs(60)).unwrap();
        assert!(copy_secret("pw\0suffix", Duration::from_secs(60)).is_err());
        assert!(copy_persistent("pw\0suffix").is_err());
        assert_eq!(clip_now().as_deref(), Some("keep-placeholder"));
        reset();
    }

    #[test]
    fn failed_write_cleanup_sweeps_previous_secret_too() {
        // Landing unverified shape: clipboard still holds the
        // OLD secret, cleanup armed for the NEW text. The old
        // secret must still be swept, not stranded as
        // "not ours".
        let _g = lock_tests();
        reset();
        copy_secret("old-placeholder", Duration::from_secs(60)).unwrap();
        arm_failed_write_cleanup("new-placeholder");
        wait_until_cleared();
        reset();
    }
}
