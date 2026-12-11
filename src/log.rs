//! Minimal file log beside the executable (`aethervault.log`).
//!
//! Hand-rolled on purpose: the app is one portable exe and the
//! log's whole job is to leave evidence when something goes
//! wrong. Events and error kinds only — NEVER secrets, entry
//! data, or file contents (OWASP logging guidance). Rotates at
//! 1 MiB to `aethervault.log.old` (one generation). Every write
//! is best-effort: a logging failure must never break the app.

use std::io::Write;
use std::sync::Mutex;

const MAX_LOG_BYTES: u64 = 1024 * 1024;

static LOG_LOCK: Mutex<()> = Mutex::new(());

pub fn log_path() -> std::path::PathBuf {
    crate::vault::exe_dir().join("aethervault.log")
}

/// Open the log for appending, creating it if needed. On Unix
/// a newly created log is mode 0600 (it sits beside the
/// executable and names vault events; it should not be
/// world-readable by default). Windows keeps its default ACLs
/// for the executable's folder.
fn open_log(path: &std::path::Path) -> std::io::Result<std::fs::File> {
    let mut opts = std::fs::OpenOptions::new();
    opts.create(true).append(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    opts.open(path)
}

/// Append one line: `<unix secs> | <message>`.
pub fn line(message: &str) {
    let _guard = LOG_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let path = log_path();
    if let Ok(meta) = std::fs::metadata(&path) {
        if meta.len() > MAX_LOG_BYTES {
            let old = path.with_extension("log.old");
            let _ = std::fs::remove_file(&old);
            let _ = std::fs::rename(&path, &old);
        }
    }
    let stamp = crate::vault::now_unix();
    if let Ok(mut f) = open_log(&path) {
        let _ = writeln!(f, "{stamp} | {message}");
    }
}

/// Install a panic hook that leaves one log line (location +
/// message, no payload data beyond the panic's own text) before
/// the default hook prints to stderr. With `panic = "unwind"` a
/// panicking worker thread no longer takes the whole app — and
/// the clipboard reaper's destructors still run — down with it.
pub fn install_panic_hook() {
    let default_hook = std::panic::take_hook();
    std::panic::set_hook(Box::new(move |info| {
        let location = info
            .location()
            .map(|l| format!("{}:{}", l.file(), l.line()))
            .unwrap_or_else(|| "unknown".to_string());
        let message = if let Some(s) = info.payload().downcast_ref::<&str>() {
            s.to_string()
        } else if let Some(s) = info.payload().downcast_ref::<String>() {
            s.clone()
        } else {
            "non-string panic payload".to_string()
        };
        // try_lock, not line(): if the panic happened INSIDE a
        // log call on this thread, the non-reentrant LOG_LOCK is
        // already held and line() would deadlock the hook.
        if let Ok(_guard) = LOG_LOCK.try_lock() {
            let path = log_path();
            let stamp = crate::vault::now_unix();
            if let Ok(mut f) = open_log(&path) {
                let _ = writeln!(f, "{stamp} | PANIC at {location}: {message}");
            }
        }
        default_hook(info);
    }));
}
