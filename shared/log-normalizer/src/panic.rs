//! A content-free panic hook (security review M1 on plan 0007 P1).
//!
//! The default hook prints the panic payload, and std's own payloads quote data: a bad string
//! slice prints up to ~256 characters of the string, and `expect` on a parse error can quote the
//! input. Record content must never reach a log, so this hook logs only where the panic happened
//! (`code.filepath` and `code.lineno`, compile-time constants) and the thread name, never the
//! payload, and never captures a backtrace. It is rate-limited so a flood of crafted records that
//! each cause a caught panic cannot flood the logs.
//!
//! Suppressed panics are never silent (security review L3). Each is counted twice: in a running
//! total that [`suppressed_panics`] returns (for a metric), and in a pending count that the next
//! line written by [`crate::SentinelLayer`], whatever it is, carries as
//! `sentinel.log.suppressed_panics` and resets. So a burst that ends without a further panic is
//! still reported, by the first ordinary line after it.

use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

/// Panics logged per second at most; the rest are counted and reported (see the module docs).
pub const PANICS_PER_SECOND: u64 = 10;

static WINDOW: AtomicU64 = AtomicU64::new(0);
static IN_WINDOW: AtomicU64 = AtomicU64::new(0);
/// Suppressed and not yet reported on a line.
static PENDING: AtomicU64 = AtomicU64::new(0);
/// Suppressed since the process started.
static TOTAL: AtomicU64 = AtomicU64::new(0);

/// How many panics the hook's rate limit has suppressed since the process started: monotonic, for
/// a metric.
#[must_use]
pub fn suppressed_panics() -> u64 {
    TOTAL.load(Ordering::Relaxed)
}

/// The suppressed panics not yet reported on a line; resets the count.
pub(crate) fn take_pending_suppressed() -> u64 {
    // A cheap load first: the common case (nothing pending) never writes the shared cache line.
    if PENDING.load(Ordering::Relaxed) == 0 {
        return 0;
    }
    PENDING.swap(0, Ordering::Relaxed)
}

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
            TOTAL.fetch_add(1, Ordering::Relaxed);
            PENDING.fetch_add(1, Ordering::Relaxed);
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
            "panic (payload withheld)"
        );
    }));
}
