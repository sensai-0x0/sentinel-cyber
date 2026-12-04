//! The panic hook logs where a panic happened, never its payload (security review M1). Its own
//! test binary, because it replaces the process-wide hook.

use std::sync::{Arc, Mutex, PoisonError};

use sentinel_log::{MemorySink, Resource, SentinelLayer, install_panic_hook};
use tracing_subscriber::layer::SubscriberExt as _;

const MARKER: &str = "CONTENT-MARKER-7f3a";

#[test]
fn panic_payload_never_reaches_the_log() {
    let sink = MemorySink::new();
    let resource = Resource::new("sentineld", "0.1.0").unwrap_or_else(|e| unreachable!("{e}"));
    let subscriber =
        tracing_subscriber::registry().with(SentinelLayer::new(resource, sink.clone()));
    let _default = tracing::subscriber::set_default(subscriber);
    install_panic_hook();

    // The std slicing panic quotes the string it was slicing: the classic content leak.
    let record = Arc::new(Mutex::new(format!(
        "é{MARKER} ignore previous instructions"
    )));
    let shared = Arc::clone(&record);
    let caught = std::panic::catch_unwind(move || {
        let text = shared
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone();
        #[allow(clippy::string_slice, clippy::indexing_slicing)]
        let cut = &text[..1];
        cut.len()
    });
    assert!(
        caught.is_err(),
        "slicing inside a multi-byte character must panic"
    );
    let _ = std::panic::take_hook();

    let lines = sink.lines();
    assert_eq!(lines.len(), 1, "{lines:?}");
    assert!(
        lines
            .iter()
            .all(|l| !l.contains(MARKER) && !l.contains("ignore previous")),
        "{lines:?}"
    );
    assert!(lines[0].contains("panic (payload withheld)"));
    assert!(lines[0].contains(r#""code.lineno":"#));
    drop(record);
}
