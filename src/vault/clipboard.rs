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
/// then tracks it and arms the bounded retry reaper (the
/// clipboard being held open is exactly the condition that
/// causes both failures, so one clear attempt is not enough).
/// A clipboard holding something else is left alone; an
/// unreadable clipboard is logged, since the secret may be
/// sitting there unexcluded.
fn clear_if_holds(text: &str) -> bool {
    for attempt in 0..3 {
        match clip_get() {
            Some(current) => {
                if clipboard_eq(current.as_bytes(), text.as_bytes()) {
                    if clip_clear() {
                        crate::log::line(
                            "clipboard write failed after landing; unexcluded copy cleared",
                        );
                        return false;
                    }
                    crate::log::line(
                        "clipboard write failed after landing and clearing it failed; tracking it for retry",
                    );
                    return true;
                }
                return false;
            }
            None => {
                if attempt < 2 {
                    std::thread::sleep(Duration::from_millis(50));
                }
            }
        }
    }
    crate::log::line("clipboard write failed; could not verify whether it landed");
    false
}

/// Read the clipboard text into a Zeroizing buffer: comparison
/// copies of a secret must not linger in freed heap after the
/// check (previously `clip_get` returned a plain String that
/// callers dropped un-wiped).
fn clip_get() -> Option<Zeroizing<String>> {
    #[cfg(test)]
    {
        TEST_CLIPBOARD.lock().unwrap().clone().map(Zeroizing::new)
    }
    #[cfg(not(test))]
    {
        arboard::Clipboard::new()
            .ok()?
            .get_text()
            .ok()
            .map(Zeroizing::new)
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
        Some(current) => {
            if clipboard_eq(current.as_bytes(), expected) {
                Holds::Yes
            } else {
                Holds::No
            }
        }
        None => Holds::Unknown,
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
    let text = clip_get()
        .ok_or_else(|| VaultError::Clipboard("Clipboard is empty or unavailable".to_string()))?;
    // The OS read already allocated it; the cap still stops
    // the paste path from multiplying a huge clipboard into
    // field state. The Zeroizing buffer wipes on drop.
    check_clipboard_cap(&text)?;
    Ok((*text).clone())
}

/// Drop tracking for `expected`, but only while `gen` is still
/// the current generation: a newer copy (even of the same
/// value) owns the tracking slot now.
fn untrack_if_current(expected: &[u8], gen: u64) {
    if LAST_GEN.load(std::sync::atomic::Ordering::SeqCst) != gen {
        return;
    }
    if let Ok(mut last) = LAST_SECRET.lock() {
        let matches = last
            .as_deref()
            .map(|t| clipboard_eq(t.as_bytes(), expected))
            .unwrap_or(false);
        if matches {
            *last = None;
        }
    }
}

/// One sweep attempt for generation `gen`. On a clear failure
/// or an unreadable clipboard the tracking is KEPT and the
/// attempt retries via a fresh reaper thread (bounded), so a
/// transiently locked clipboard does not strand the secret.
fn reap(expected: Zeroizing<String>, gen: u64, attempt: u32) {
    const MAX_ATTEMPTS: u32 = 30;
    if LAST_GEN.load(std::sync::atomic::Ordering::SeqCst) != gen {
        return;
    }
    if copy_inflight() {
        // A copy is landing right now; judging the clipboard
        // mid-write (same value or not) could wipe the fresh
        // copy. Retry shortly instead.
        if attempt < MAX_ATTEMPTS {
            spawn_reap(expected, gen, attempt + 1, Duration::from_millis(250));
        }
        return;
    }
    match clipboard_holds_state(expected.as_bytes()) {
        Holds::Yes => {
            // Re-check right before clearing: a same-value
            // re-copy during the holds check restarted the TTL.
            if LAST_GEN.load(std::sync::atomic::Ordering::SeqCst) != gen || copy_inflight() {
                if attempt < MAX_ATTEMPTS {
                    spawn_reap(expected, gen, attempt + 1, Duration::from_millis(250));
                }
                return;
            }
            if clip_clear() {
                untrack_if_current(expected.as_bytes(), gen);
            } else {
                crate::log::line("clipboard clear failed; secret still tracked, retrying");
                if attempt < MAX_ATTEMPTS {
                    spawn_reap(expected, gen, attempt + 1, Duration::from_secs(1));
                }
            }
        }
        Holds::No => untrack_if_current(expected.as_bytes(), gen),
        Holds::Unknown => {
            crate::log::line("clipboard unreadable during sweep; secret still tracked, retrying");
            if attempt < MAX_ATTEMPTS {
                spawn_reap(expected, gen, attempt + 1, Duration::from_secs(1));
            }
        }
    }
}

fn spawn_reap(expected: Zeroizing<String>, gen: u64, attempt: u32, delay: Duration) {
    let spawned = std::thread::Builder::new()
        .name("aethervault-clipboard-reaper".to_string())
        .spawn(move || {
            std::thread::sleep(delay);
            reap(expected, gen, attempt);
        });
    if let Err(e) = spawned {
        crate::log::line(&format!("clipboard reaper failed to start: {e}"));
    }
}

/// A write landed without its exclusions and clearing it
/// failed: track the text (so the lock/exit sweep knows about
/// it) and arm the bounded retry reaper, like every other
/// clear-failure path in this module. This applies to the
/// persistent class too — that copy FAILED, so the unexcluded
/// recovery key must come off the clipboard, not stay
/// cloud-syncable; a later successful persistent copy bumps
/// the generation and untracks as usual.
fn arm_failed_write_cleanup(text: &str) {
    let gen = LAST_GEN.fetch_add(1, std::sync::atomic::Ordering::SeqCst) + 1;
    drop_sequence();
    if let Ok(mut last) = LAST_SECRET.lock() {
        *last = Some(Zeroizing::new(text.to_string()));
    }
    spawn_reap(
        Zeroizing::new(text.to_string()),
        gen,
        0,
        Duration::from_secs(1),
    );
}

/// Clearable secret: TTL reaper + lock/exit tracking (see the
/// module docs). The TTL is unchanged (settings
/// `clipboard_clear_seconds`, default 20 s).
pub fn copy_secret(secret: &str, clear_after: Duration) -> Result<()> {
    // Refuse before touching anything: a refused copy must
    // leave the previous secret's reaper armed, exactly like
    // a failed write does.
    check_clipboard_cap(secret)?;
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
    let write = {
        let mut last = LAST_SECRET.lock().unwrap_or_else(|e| e.into_inner());
        let write = clip_set_excluding(secret);
        if write.is_ok() {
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
            *last = Some(Zeroizing::new(secret.to_string()));
        }
        write
    };
    if let Err(e) = write {
        // Lock released first: arming cleanup takes it again.
        if e.landed_unexcluded {
            arm_failed_write_cleanup(secret);
        }
        return Err(e.error);
    }
    // Bump the generation AFTER the write. An older reaper
    // firing in the gap is still safe: it finds the clipboard
    // holding a value that is not its own secret and stands
    // down without clearing anything.
    let gen = LAST_GEN.fetch_add(1, std::sync::atomic::Ordering::SeqCst) + 1;
    if !clear_after.is_zero() {
        // A spawn failure no longer fails the copy (the write
        // already landed): the secret stays tracked in
        // LAST_SECRET, so the lock/exit sweep still clears it —
        // only the TTL auto-clear is degraded, and the log
        // says so (inside spawn_reap).
        spawn_reap(Zeroizing::new(secret.to_string()), gen, 0, clear_after);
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
    let _inflight = InflightGuard::new();
    // Snapshot first: if the clear fails, the retry may only
    // wipe the clipboard while it still holds this snapshot,
    // never whatever the user copies next.
    let snapshot = clip_get();
    LAST_GEN.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
    drop_sequence();
    if let Ok(mut last) = LAST_SECRET.lock() {
        *last = None;
    }
    if !clip_clear() {
        crate::log::line("clipboard clear failed; retrying");
        if let Some(snapshot) = snapshot {
            let gen = LAST_GEN.load(std::sync::atomic::Ordering::SeqCst);
            spawn_reap(snapshot, gen, 0, Duration::from_secs(1));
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
                if clip_clear() {
                    untrack_if_current(tracked.as_bytes(), gen);
                } else {
                    // Keep tracking and retry via the reaper:
                    // dropping it here would strand the secret
                    // on the clipboard with no cleanup path.
                    crate::log::line(
                        "clipboard clear failed on lock/exit sweep; secret still tracked, retrying",
                    );
                    if !final_sweep {
                        spawn_reap(tracked, gen, 0, Duration::from_secs(1));
                    }
                }
                return;
            }
            Holds::No => {
                untrack_if_current(tracked.as_bytes(), gen);
                return;
            }
            Holds::Unknown => {
                crate::log::line(
                    "clipboard unreadable on lock/exit sweep; secret still tracked, retrying",
                );
                if !final_sweep {
                    spawn_reap(tracked, gen, 0, Duration::from_secs(1));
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
        *TEST_CLIPBOARD.lock().unwrap() = None;
        if let Ok(mut last) = LAST_SECRET.lock() {
            *last = None;
        }
    }

    fn clip_now() -> Option<String> {
        TEST_CLIPBOARD.lock().unwrap().clone()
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
        std::thread::sleep(Duration::from_millis(200));
        assert_eq!(clip_now(), None);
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
            // The retry reaper (1 s) clears and untracks.
            std::thread::sleep(Duration::from_millis(1800));
            assert_eq!(clip_now(), None);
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
        // The retry reaper (1 s) clears and untracks.
        std::thread::sleep(Duration::from_millis(1800));
        assert_eq!(clip_now(), None);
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
    fn oversize_copy_is_refused_and_previous_reaper_stays_armed() {
        let _g = lock_tests();
        reset();
        copy_secret("small-placeholder", Duration::from_millis(30)).unwrap();
        let huge = "x".repeat(MAX_CLIPBOARD_BYTES + 1);
        assert!(copy_secret(&huge, Duration::from_secs(60)).is_err());
        assert!(copy_persistent(&huge).is_err());
        // Clipboard and tracking still hold the small secret,
        // and its TTL reaper still clears it.
        assert_eq!(clip_now().as_deref(), Some("small-placeholder"));
        std::thread::sleep(Duration::from_millis(200));
        assert_eq!(clip_now(), None);
        // A huge clipboard is refused on the paste read too.
        *TEST_CLIPBOARD.lock().unwrap() = Some(huge);
        assert!(read_clipboard_text().is_err());
        reset();
    }
}
