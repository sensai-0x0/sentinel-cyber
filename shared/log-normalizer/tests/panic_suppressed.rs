//! Panics the hook's rate limit suppresses are still reported (security review L3): counted in
//! `suppressed_panics()` for metrics, and carried by the next line logged, whatever it is, so a
//! burst that ends without another panic still shows up. Its own test binary, because it replaces
//! the process-wide hook.
#![allow(clippy::indexing_slicing)]

use sentinel_log::{
    MemorySink, PANICS_PER_SECOND, Resource, SentinelLayer, install_panic_hook, suppressed_panics,
};
use serde_json::Value;
use tracing_subscriber::layer::SubscriberExt as _;

const SUPPRESSED: &str = "sentinel.log.suppressed_panics";

#[test]
fn suppressed_panics_are_counted_and_reported_by_the_next_line() {
    let sink = MemorySink::new();
    let resource = Resource::new("sentineld", "0.1.0").unwrap_or_else(|e| unreachable!("{e}"));
    let subscriber =
        tracing_subscriber::registry().with(SentinelLayer::new(resource, sink.clone()));
    let _default = tracing::subscriber::set_default(subscriber);
    install_panic_hook();

    let before = suppressed_panics();
    let panics = 4 * PANICS_PER_SECOND;
    for _ in 0..panics {
        let _ = std::panic::catch_unwind(|| panic!("CONTENT-MARKER"));
    }
    tracing::info!("burst over");
    let _ = std::panic::take_hook();

    let lines: Vec<Value> = sink
        .lines()
        .iter()
        .map(|l| serde_json::from_str(l).unwrap_or(Value::Null))
        .collect();
    let logged = u64::try_from(lines.len() - 1).unwrap_or(u64::MAX);
    let suppressed = suppressed_panics() - before;
    // 40 panics in a tight loop span at most two one-second windows: at least 20 are suppressed.
    assert!(suppressed >= panics / 2, "{suppressed}");
    assert_eq!(logged + suppressed, panics);
    // Every suppressed panic is reported on some later line, the last ones on the info line.
    let reported: u64 = lines
        .iter()
        .filter_map(|l| l["attributes"][SUPPRESSED].as_u64())
        .sum();
    assert_eq!(reported, suppressed);
    let last = &lines[lines.len() - 1];
    assert_eq!(last["body"], "burst over");
    if logged == PANICS_PER_SECOND {
        // One window (the usual case): no panic was logged after the suppressed ones, so the
        // ordinary line that follows the burst carries all of them.
        assert_eq!(
            last["attributes"][SUPPRESSED].as_u64(),
            Some(suppressed),
            "{last}"
        );
    }
    assert!(
        lines
            .iter()
            .all(|l| !l.to_string().contains("CONTENT-MARKER"))
    );
}
