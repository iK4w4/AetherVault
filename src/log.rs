//! Minimal file log in the data folder (`aethervault.log`;
//! beside the exe for a portable copy).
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

/// One log line is capped: the rotation check in
/// `append_line` only runs BEFORE the write, so a single
/// multi-megabyte message (an error string carrying outside
/// text, a panic payload) would otherwise blow past the
/// 1 MiB bound in one write and stay oversized until the
/// next append. Legit lines are short events; 4 KiB is
/// generous headroom.
const MAX_LINE_CHARS: usize = 4096;

static LOG_LOCK: Mutex<()> = Mutex::new(());

pub fn log_path() -> std::path::PathBuf {
    crate::vault::data_dir().join("aethervault.log")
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

/// One physical line per event: embedded newlines / control
/// characters in a message (an error string carrying a path or
/// other outside text) must not forge extra log lines.
fn sanitize(message: &str) -> String {
    let mut out: String = message
        .chars()
        .map(|c| {
            // U+2028/U+2029 are line/paragraph separators, not
            // control chars, but log viewers split on them —
            // without this an error string carrying one forges
            // an extra log line just like a newline would.
            if c == '\n'
                || c == '\r'
                || c == '\u{2028}'
                || c == '\u{2029}'
                || (c.is_control() && c != '\t')
            {
                ' '
            } else {
                c
            }
        })
        .collect();
    if out.chars().count() > MAX_LINE_CHARS {
        out = out.chars().take(MAX_LINE_CHARS).collect();
        out.push_str(" …[truncated]");
    }
    out
}

/// Append one sanitized line to `path`, rotating at
/// `MAX_LOG_BYTES`. Rotation failure is BOUNDED: if the
/// rename cannot land (the .old file locked by another
/// process), the log is truncated in place instead of growing
/// without limit; if even that fails, the line is dropped
/// rather than appended to an already-oversized file.
fn append_line(path: &std::path::Path, message: &str) {
    if let Some(parent) = path.parent() {
        let _ = std::fs::create_dir_all(parent);
    }
    if let Ok(meta) = std::fs::metadata(path) {
        if meta.len() > MAX_LOG_BYTES {
            let old = path.with_extension("log.old");
            let _ = std::fs::remove_file(&old);
            if std::fs::rename(path, &old).is_err() {
                let truncated = std::fs::OpenOptions::new()
                    .write(true)
                    .truncate(true)
                    .open(path)
                    .is_ok();
                if !truncated {
                    return;
                }
            }
        }
    }
    let stamp = crate::vault::now_unix();
    if let Ok(mut f) = open_log(path) {
        let _ = writeln!(f, "{stamp} | {}", sanitize(message));
    }
}

/// Append one line: `<unix secs> | <message>`.
pub fn line(message: &str) {
    let _guard = LOG_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    append_line(&log_path(), message);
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
            append_line(&log_path(), &format!("PANIC at {location}: {message}"));
        }
        default_hook(info);
    }));
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sanitize_flattens_newlines_and_controls() {
        assert_eq!(sanitize("a\nb\rc\u{7}d"), "a b c d");
        assert_eq!(sanitize("plain message"), "plain message");
        // U+2028/U+2029 split lines in log viewers too.
        assert_eq!(sanitize("a\u{2028}b\u{2029}c"), "a b c");
    }

    #[test]
    fn sanitize_caps_an_oversized_line() {
        // A single huge message must not blow past the 1 MiB
        // rotation bound in one write: the rotation check only
        // runs before the write, so the cap lives here.
        let huge = "x".repeat(MAX_LINE_CHARS * 3);
        let capped = sanitize(&huge);
        assert!(capped.chars().count() <= MAX_LINE_CHARS + " …[truncated]".chars().count());
        assert!(capped.ends_with(" …[truncated]"), "{capped}");
        assert!(capped.starts_with(&"x".repeat(MAX_LINE_CHARS)));
        // A normal short line is untouched, marker included.
        assert_eq!(sanitize("plain message"), "plain message");
    }

    #[test]
    fn append_line_sanitizes_and_bounds_rotation_failure() {
        let dir = std::env::temp_dir().join(format!("aethervault-test-{}-log", std::process::id()));
        let _ = std::fs::create_dir_all(&dir);
        let path = dir.join("aethervault.log");
        let _ = std::fs::remove_file(&path);
        let _ = std::fs::remove_dir_all(path.with_extension("log.old"));
        append_line(&path, "first\nforged line");
        let text = std::fs::read_to_string(&path).expect("read log");
        assert_eq!(text.lines().count(), 1, "{text}");
        assert!(text.contains("first forged line"), "{text}");
        // Oversized log + rotation blocked (a directory where
        // .old belongs): the file is truncated, not left to
        // grow forever.
        std::fs::write(&path, vec![b'x'; (MAX_LOG_BYTES + 1) as usize]).expect("grow log");
        std::fs::create_dir(path.with_extension("log.old")).expect("block rotation");
        append_line(&path, "after rotation failure");
        let meta = std::fs::metadata(&path).expect("meta");
        assert!(meta.len() < MAX_LOG_BYTES, "log bounded: {}", meta.len());
        let text = std::fs::read_to_string(&path).expect("read log 2");
        assert!(text.contains("after rotation failure"), "{text}");
        let _ = std::fs::remove_dir_all(&dir);
    }
}
