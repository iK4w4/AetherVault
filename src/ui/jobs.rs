//! Background work: every Argon2id call (unlock, create, verify,
//! change password, export, restore) runs on a worker thread so the
//! window never freezes. The UI polls the result each frame; the
//! worker wakes the UI when it finishes.
//!
//! A worker that panics, or a thread that fails to start, is an
//! error outcome, never silence: `poll` returns it once as
//! `Err(..)` and every caller surfaces it in its own error slot
//! (form error or toast), so the form re-enabling is never the
//! only sign something went wrong.

use std::sync::mpsc::{channel, Receiver, TryRecvError};

use eframe::egui::Context;

/// Shown to the user when a worker dies. Deliberately plain: the
/// panic itself (location + message, no secrets) is in the log.
pub const WORKER_FAILED: &str =
    "Something went wrong in the background task — try again. \
     Details are in aethervault.log beside the app.";

pub struct Job<T> {
    rx: Option<Receiver<T>>,
    /// A failure with no worker behind it (spawn failure), handed
    /// out by the first `poll`.
    failed: Option<String>,
}

impl<T> Default for Job<T> {
    fn default() -> Self {
        Self {
            rx: None,
            failed: None,
        }
    }
}

impl<T: Send + 'static> Job<T> {
    pub fn start(ctx: &Context, work: impl FnOnce() -> T + Send + 'static) -> Self {
        let (tx, rx) = channel();
        let ctx = ctx.clone();
        let spawned = std::thread::Builder::new()
            .name("aethervault-job".into())
            .spawn(move || {
                // catch_unwind so a panicking worker still reports
                // back instead of just dropping the channel. The
                // panic hook has already logged the location.
                let result =
                    std::panic::catch_unwind(std::panic::AssertUnwindSafe(work));
                match result {
                    Ok(v) => {
                        let _ = tx.send(v);
                    }
                    Err(_) => {
                        crate::log::line("worker job panicked; error surfaced to the user");
                        // Dropping tx here is the signal: poll()
                        // turns the disconnect into WORKER_FAILED.
                    }
                }
                ctx.request_repaint();
            });
        match spawned {
            Ok(_) => Self {
                rx: Some(rx),
                failed: None,
            },
            Err(e) => {
                crate::log::line(&format!("worker thread failed to start: {e}"));
                Self {
                    rx: None,
                    failed: Some(WORKER_FAILED.to_string()),
                }
            }
        }
    }

    pub fn busy(&self) -> bool {
        self.rx.is_some() || self.failed.is_some()
    }

    /// The result, once, when the worker is done. `Err` means the
    /// worker itself failed (panic, spawn failure, disconnect) —
    /// the caller must show it, not treat it as "nothing happened".
    pub fn poll(&mut self) -> Option<Result<T, String>> {
        if let Some(e) = self.failed.take() {
            return Some(Err(e));
        }
        let rx = self.rx.as_ref()?;
        match rx.try_recv() {
            Ok(v) => {
                self.rx = None;
                Some(Ok(v))
            }
            Err(TryRecvError::Empty) => None,
            Err(TryRecvError::Disconnected) => {
                self.rx = None;
                crate::log::line("worker job ended without a result; error surfaced");
                Some(Err(WORKER_FAILED.to_string()))
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn poll_until_done<T: Send + 'static>(job: &mut Job<T>) -> Result<T, String> {
        for _ in 0..500 {
            if let Some(r) = job.poll() {
                return r;
            }
            std::thread::sleep(std::time::Duration::from_millis(10));
        }
        panic!("job never finished");
    }

    #[test]
    fn finished_job_returns_its_value_once() {
        let ctx = Context::default();
        let mut job = Job::start(&ctx, || 42);
        assert_eq!(poll_until_done(&mut job), Ok(42));
        assert!(!job.busy());
        assert_eq!(job.poll(), None);
    }

    #[test]
    fn panicking_worker_is_an_error_not_silence() {
        let ctx = Context::default();
        let mut job: Job<u32> = Job::start(&ctx, || panic!("worker boom"));
        let r = poll_until_done(&mut job);
        assert_eq!(r, Err(WORKER_FAILED.to_string()));
        assert!(!job.busy());
        assert_eq!(job.poll(), None);
    }

    #[test]
    fn spawn_failure_is_handed_out_once() {
        let mut job: Job<u32> = Job {
            rx: None,
            failed: Some(WORKER_FAILED.to_string()),
        };
        assert!(job.busy());
        assert_eq!(job.poll(), Some(Err(WORKER_FAILED.to_string())));
        assert!(!job.busy());
        assert_eq!(job.poll(), None);
    }
}
