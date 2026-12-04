//! A content-free panic hook (security review M1 on plan 0007 P1).
//!
//! The default hook prints the panic payload, and std's own payloads quote data: a bad string
//! slice prints up to ~256 characters of the string, and `expect` on a parse error can quote the
//! input. Record content must never reach a log, so this hook logs only where the panic happened
//! (`code.filepath` and `code.lineno`, compile-time constants) and the thread name, never the
//! payload, and never captures a backtrace. It is rate-limited so a flood of crafted records that
//! each cause a caught panic cannot flood the logs.

use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

/// Panics logged per second at most; the rest are counted and reported with the next one logged.
pub const PANICS_PER_SECOND: u64 = 10;

static WINDOW: AtomicU64 = AtomicU64::new(0);
static IN_WINDOW: AtomicU64 = AtomicU64::new(0);
static SUPPRESSED: AtomicU64 = AtomicU64::new(0);

/// Replace the process panic hook. Call once at start-up, before spawning workers ([`crate::init`]
/// does). Panics still unwind as before; only what is printed changes.
pub fn install_panic_hook() {
    std::panic::set_hook(Box::new(|info| {
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |d| d.as_secs());
        if WINDOW.swap(now, Ordering::Relaxed) != now {
            IN_WINDOW.store(0, Ordering::Relaxed);
        }
        if IN_WINDOW.fetch_add(1, Ordering::Relaxed) >= PANICS_PER_SECOND {
            SUPPRESSED.fetch_add(1, Ordering::Relaxed);
            return;
        }
        let (file, line) = info
            .location()
            .map_or(("unknown", 0), |l| (l.file(), l.line()));
        let thread = std::thread::current();
        tracing::error!(
            code.filepath = file,
            code.lineno = line,
            thread.name = thread.name().unwrap_or("unnamed"),
            suppressed = SUPPRESSED.swap(0, Ordering::Relaxed),
            "panic (payload withheld)"
        );
    }));
}
