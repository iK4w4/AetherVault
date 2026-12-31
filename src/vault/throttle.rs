//! Persisted unlock throttling.
//!
//! The state lives in a sidecar JSON file `vault.throttle.json`
//! beside `vault.dat`: `{failed_attempts, locked_until_unix}` —
//! counts + timestamps ONLY, never any secret material. Unix time
//! (not `Instant`) is used throughout so the lockout survives
//! restarts. A successful unlock resets the file; an expired
//! lockout is treated as a fresh count.
//!
//! Honesty note: the sidecar is NOT authenticated. Anyone who
//! can write the vault's folder can delete or rewrite it and
//! reset the lockout — it is a speed bump against guessing
//! through this app's UI, not a security boundary. The actual
//! barrier against an attacker holding `vault.dat` is the
//! Argon2id derivation itself; the throttle only slows down
//! attempts made through the app.

use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use crate::errors::{Result, VaultError};

/// Failed unlocks before the lockout engages.
pub const MAX_FAILED_UNLOCKS: u32 = 5;
/// Default lockout length in seconds.
pub const DEFAULT_LOCKOUT_SECS: u64 = 30;

#[derive(Debug, Clone, Copy, Default, Serialize, Deserialize)]
pub struct ThrottleState {
    #[serde(default)]
    pub failed_attempts: u32,
    /// Unix time the lockout ends; 0 = not locked out.
    #[serde(default)]
    pub locked_until_unix: i64,
    /// How many lockouts have engaged since the last successful
    /// unlock. Persists across expired lockouts so the NEXT one is
    /// longer (escalating backoff); only `reset()` clears it.
    #[serde(default)]
    pub lockout_count: u32,
}

impl ThrottleState {
    pub fn is_locked_out(&self, now_unix: i64) -> bool {
        self.locked_until_unix > now_unix
    }

    pub fn remaining_secs(&self, now_unix: i64) -> u64 {
        if self.locked_until_unix > now_unix {
            (self.locked_until_unix - now_unix) as u64
        } else {
            0
        }
    }
}

/// Owns the sidecar file for one vault path. `lockout_secs` is a
/// constructor parameter (test seam: tests use a 1–2 s lockout
/// instead of sleeping 30 s; production always uses 30).
pub struct ThrottleStore {
    path: PathBuf,
    lockout_secs: u64,
    /// In-memory fallback: the last state this process
    /// recorded, kept when the sidecar cannot be written
    /// (read-only folder, locked file). Without it, a folder
    /// the app cannot write to silently disabled the lockout
    /// for the whole session — every failure evaporated.
    /// `authoritative` means the disk copy is known stale
    /// (a save/reset failed to land), so memory wins over
    /// whatever older state the file still holds.
    memory: std::sync::Mutex<MemoryState>,
    /// Serializes whole check/record/reset operations
    /// (read-modify-write incl. the disk write): without it,
    /// concurrent failures could both save count+1 (lost
    /// attempts), and an in-flight failure save could
    /// overwrite a concurrent reset.
    op: std::sync::Mutex<()>,
}

#[derive(Default)]
struct MemoryState {
    state: Option<ThrottleState>,
    authoritative: bool,
}

/// Sidecar size cap on load: a real sidecar is ~80 bytes. A
/// bloated or hostile file must not be read whole into memory.
const MAX_SIDECAR_BYTES: u64 = 64 * 1024;
/// Sanity caps for crafted counts: escalation factors already
/// cap the duration, but absurd counts must not persist or
/// overflow arithmetic downstream.
const MAX_SANE_COUNT: u32 = 1_000;

impl ThrottleStore {
    pub fn with_lockout(vault_path: &Path, lockout_secs: u64) -> Self {
        Self {
            path: throttle_path(vault_path),
            lockout_secs,
            memory: std::sync::Mutex::new(MemoryState::default()),
            op: std::sync::Mutex::new(()),
        }
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Raw stored state. A missing file is a fresh state; a corrupt
    /// file is treated as fresh too (it holds no secrets, and a
    /// corrupt sidecar must never cause a lockout).
    pub fn load(&self) -> ThrottleState {
        let memory = self.memory.lock().unwrap_or_else(|e| e.into_inner());
        if memory.authoritative {
            if let Some(state) = memory.state {
                return state;
            }
        }
        // Cap while reading: metadata can lie (pipe/device) or
        // the file can grow between check and read.
        let from_disk = std::fs::File::open(&self.path)
            .ok()
            .and_then(|file| {
                use std::io::Read;
                let mut bytes = Vec::new();
                file.take(MAX_SIDECAR_BYTES + 1)
                    .read_to_end(&mut bytes)
                    .ok()?;
                if bytes.len() as u64 > MAX_SIDECAR_BYTES {
                    return None;
                }
                String::from_utf8(bytes).ok()
            })
            .and_then(|text| serde_json::from_str::<ThrottleState>(&text).ok());
        match from_disk {
            Some(mut state) => {
                state.failed_attempts = state.failed_attempts.min(MAX_SANE_COUNT);
                state.lockout_count = state.lockout_count.min(MAX_SANE_COUNT);
                state
            }
            // Missing / corrupt / oversized / unreadable sidecar:
            // the in-memory record (if any) is better than
            // pretending no failures ever happened.
            None => memory.state.unwrap_or_default(),
        }
    }

    /// Effective state: an expired lockout reads as a fresh count,
    /// so the next unlock sees a clean slate without waiting
    /// for a write. A crafted sidecar deadline is clamped to one
    /// lockout length — a `locked_until_unix` of `i64::MAX` must
    /// not lock the owner out forever.
    /// Lockout length for cycle `count` (1-based): the base length
    /// multiplied by 1, 4, 20, then 120 for the fourth and beyond
    /// (production base 30 s → 30 s, 2 min, 10 min, 1 h).
    fn lockout_duration(&self, count: u32) -> u64 {
        const FACTORS: [u64; 4] = [1, 4, 20, 120];
        let idx = (count.saturating_sub(1).min(3)) as usize;
        self.lockout_secs.saturating_mul(FACTORS[idx])
    }

    pub fn effective(&self, now_unix: i64) -> ThrottleState {
        self.effective_clamped(now_unix).0
    }

    /// Effective state plus whether a clock-back / crafted
    /// deadline had to be clamped, so callers on a write path
    /// (`check`, `record_failure`) can PERSIST the clamped
    /// deadline: an unpersisted clamp re-derives from the
    /// raw far-future value on every load, and if the clock
    /// later jumps forward past the clamp but not the raw
    /// value, the lockout stretches again.
    fn effective_clamped(&self, now_unix: i64) -> (ThrottleState, bool) {
        let state = self.load();
        if state.locked_until_unix != 0 && state.locked_until_unix <= now_unix {
            // Expired: fresh failure count, but the escalation
            // level survives — otherwise every lockout would be
            // the short first one again.
            (
                ThrottleState {
                    lockout_count: state.lockout_count,
                    ..ThrottleState::default()
                },
                false,
            )
        } else if state.locked_until_unix
            > now_unix.saturating_add(self.lockout_duration(state.lockout_count.max(1)) as i64)
        {
            (
                ThrottleState {
                    locked_until_unix: now_unix
                        .saturating_add(self.lockout_duration(state.lockout_count.max(1)) as i64),
                    ..state
                },
                true,
            )
        } else {
            (state, false)
        }
    }

    fn save(&self, state: &ThrottleState) {
        // Best-effort on disk, exact in memory: a throttle write
        // failure must never block an unlock, but it must not
        // silently disable the lockout either — the in-memory
        // copy becomes authoritative until a write lands again.
        // Atomic temp+rename (same as vault writes) so a crash
        // mid-write can't leave a torn sidecar.
        let landed = serde_json::to_string(state)
            .map(|text| super::atomic_write(&self.path, text.as_bytes()).is_ok())
            .unwrap_or(false);
        let mut memory = self.memory.lock().unwrap_or_else(|e| e.into_inner());
        memory.state = Some(*state);
        memory.authoritative = !landed;
    }

    fn remove(&self) {
        // Reset is authoritative in memory even if the file
        // cannot be removed: a stale sidecar must not resurrect
        // a lockout the owner already cleared by unlocking.
        let landed = match std::fs::remove_file(&self.path) {
            Ok(()) => true,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => true,
            Err(_) => false,
        };
        let mut memory = self.memory.lock().unwrap_or_else(|e| e.into_inner());
        memory.state = Some(ThrottleState::default());
        memory.authoritative = !landed;
    }

    /// Refuse the attempt while locked out, with the seconds left
    /// in the message (the UI shows the wait instead of a bare
    /// failure).
    pub fn check(&self, now_unix: i64) -> Result<()> {
        let _op = self.op.lock().unwrap_or_else(|e| e.into_inner());
        let (state, clamped) = self.effective_clamped(now_unix);
        if clamped {
            self.save(&state);
        }
        if state.is_locked_out(now_unix) {
            return Err(VaultError::Validation(format!(
                "Too many failed unlock attempts — try again in {} seconds.",
                state.remaining_secs(now_unix)
            )));
        }
        Ok(())
    }

    /// Record one failed unlock. At the threshold the lockout is
    /// set; further failures while locked out leave the deadline
    /// alone (no lockout extension — the deadline is fixed from
    /// the 5th failure).
    pub fn record_failure(&self, now_unix: i64) {
        let _op = self.op.lock().unwrap_or_else(|e| e.into_inner());
        let (mut state, clamped) = self.effective_clamped(now_unix);
        if state.is_locked_out(now_unix) {
            if clamped {
                self.save(&state);
            }
            return;
        }
        state.failed_attempts = state.failed_attempts.saturating_add(1);
        if state.failed_attempts >= MAX_FAILED_UNLOCKS {
            state.lockout_count = state.lockout_count.saturating_add(1);
            state.locked_until_unix = now_unix + self.lockout_duration(state.lockout_count) as i64;
        }
        self.save(&state);
    }

    /// Successful unlock: the sidecar is removed entirely.
    pub fn reset(&self) {
        let _op = self.op.lock().unwrap_or_else(|e| e.into_inner());
        self.remove();
    }
}

/// `vault.dat` → `vault.throttle.json` in the same directory.
pub fn throttle_path(vault_path: &Path) -> PathBuf {
    match vault_path.parent() {
        Some(dir) => dir.join("vault.throttle.json"),
        None => PathBuf::from("vault.throttle.json"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn temp_store(name: &str, lockout_secs: u64) -> (ThrottleStore, PathBuf) {
        let dir = std::env::temp_dir().join(format!(
            "aethervault-test-{}-throttle-{name}",
            std::process::id()
        ));
        let _ = std::fs::create_dir_all(&dir);
        let vault = dir.join("vault.dat");
        (ThrottleStore::with_lockout(&vault, lockout_secs), dir)
    }

    #[test]
    fn concurrent_failures_are_not_lost() {
        let (store, _dir) = temp_store("concurrent", 30);
        store.reset();
        let store = std::sync::Arc::new(store);
        let barrier = std::sync::Arc::new(std::sync::Barrier::new(9));
        let mut handles = Vec::new();
        for _ in 0..8 {
            let store = store.clone();
            let barrier = barrier.clone();
            handles.push(std::thread::spawn(move || {
                barrier.wait();
                store.record_failure(1_700_000_000);
            }));
        }
        barrier.wait();
        for h in handles {
            h.join().unwrap();
        }
        assert!(store.check(1_700_000_001).is_err(), "lockout engaged");
    }

    #[test]
    fn throttle_persists_across_reloads() {
        let (store, _dir) = temp_store("persist", 30);
        store.reset();
        let now = 1_700_000_000i64;
        for _ in 0..4 {
            store.record_failure(now);
        }
        assert_eq!(store.effective(now).failed_attempts, 4);
        assert!(!store.effective(now).is_locked_out(now));
        // A fresh store object reading the same sidecar sees it.
        let reloaded =
            ThrottleStore::with_lockout(&store.path().parent().unwrap().join("vault.dat"), 30);
        assert_eq!(reloaded.effective(now).failed_attempts, 4);
        // 5th failure locks out for 30 s.
        store.record_failure(now);
        let state = reloaded.effective(now);
        assert!(state.is_locked_out(now));
        assert_eq!(state.remaining_secs(now), 30);
        assert_eq!(state.locked_until_unix, now + 30);
        // check() refuses while locked out…
        assert!(store.check(now).is_err());
        // …and passes once the deadline is past, with a fresh count.
        assert!(store.check(now + 31).is_ok());
        assert_eq!(store.effective(now + 31).failed_attempts, 0);
        // Reset removes the sidecar.
        store.reset();
        assert!(!store.path().exists());
        assert_eq!(reloaded.effective(now).failed_attempts, 0);
    }

    #[test]
    fn corrupt_sidecar_is_fresh_not_locked() {
        let (store, dir) = temp_store("corrupt", 30);
        std::fs::write(dir.join("vault.throttle.json"), "{not json").expect("write");
        assert_eq!(store.effective(1_700_000_000).failed_attempts, 0);
        assert!(store.check(1_700_000_000).is_ok());
    }
    #[test]
    fn unwritable_sidecar_falls_back_to_memory() {
        // Vault path inside a directory that does not exist:
        // every sidecar write fails, so the lockout must live
        // in memory instead of evaporating.
        let dir = std::env::temp_dir().join(format!(
            "aethervault-test-{}-throttle-nowhere",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        let store = ThrottleStore::with_lockout(&dir.join("vault.dat"), 30);
        let now = 1_700_000_000i64;
        for _ in 0..5 {
            store.record_failure(now);
        }
        assert!(!store.path().exists(), "sidecar never landed");
        let state = store.effective(now);
        assert_eq!(state.failed_attempts, 5);
        assert!(state.is_locked_out(now));
        assert!(store.check(now).is_err());
        // Reset also holds in memory.
        store.reset();
        assert_eq!(store.effective(now).failed_attempts, 0);
        assert!(store.check(now).is_ok());
    }

    #[test]
    fn oversized_sidecar_is_not_read() {
        let (store, dir) = temp_store("oversized", 30);
        let big = " ".repeat((MAX_SIDECAR_BYTES + 1) as usize);
        std::fs::write(dir.join("vault.throttle.json"), big).expect("write");
        assert_eq!(store.effective(1_700_000_000).failed_attempts, 0);
        assert!(store.check(1_700_000_000).is_ok());
    }

    #[test]
    fn clock_back_deadline_is_clamped_and_persisted() {
        let (store, dir) = temp_store("clock-back", 30);
        let now = 1_700_000_000i64;
        // Deadline an hour out (clock was ahead when written,
        // or the sidecar was crafted): effective remaining is
        // one lockout length, and check() persists the clamp.
        std::fs::write(
            dir.join("vault.throttle.json"),
            format!(
                "{{\"failed_attempts\":5,\"locked_until_unix\":{},\"lockout_count\":1}}",
                now + 3600
            ),
        )
        .expect("write sidecar");
        assert_eq!(store.effective(now).remaining_secs(now), 30);
        assert!(store.check(now).is_err());
        let on_disk: ThrottleState =
            serde_json::from_str(&std::fs::read_to_string(store.path()).expect("read"))
                .expect("parse");
        assert_eq!(on_disk.locked_until_unix, now + 30);
        // Crafted absurd counts are sanity-capped on load.
        std::fs::write(
            dir.join("vault.throttle.json"),
            "{\"failed_attempts\":4000000000,\"locked_until_unix\":0,\"lockout_count\":4000000000}",
        )
        .expect("write crafted");
        // A fresh store: the first store's memory is
        // authoritative after its persisted clamp.
        let fresh = ThrottleStore::with_lockout(&dir.join("vault.dat"), 30);
        let state = fresh.effective(now);
        assert!(state.failed_attempts <= MAX_SANE_COUNT);
        assert!(state.lockout_count <= MAX_SANE_COUNT);
    }
}
