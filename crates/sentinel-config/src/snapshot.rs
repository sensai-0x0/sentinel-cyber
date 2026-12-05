//! The explicit environment snapshot (ADR 0015 §6.3 step 1): ordered name/value pairs from the raw
//! block, so a name present twice is visible, plus `raw_block`, which says whether the block itself
//! was read. Completeness is an input, not host detection.

use std::ffi::OsString;
use std::fmt;

/// The process environment as ordered pairs. Values are never printed (`Debug` shows a count).
#[derive(Clone)]
pub struct Snapshot {
    vars: Vec<(OsString, OsString)>,
    raw_block: bool,
}

impl Snapshot {
    /// The current process environment, from the raw block through `vars_os`, which keeps
    /// duplicates and does not fail on bytes that are not UTF-8. This and its caller in the binary
    /// are the only reads of the environment (ADR 0015 §6.5 item 5).
    #[must_use]
    pub fn from_process() -> Self {
        // This library is one of the two allowed readers of the environment (ADR 0015 §6.5 item 5).
        #[allow(
            clippy::disallowed_methods,
            reason = "sentinel-config is the one Rust reader of the environment (ADR 0015 §6.5)"
        )]
        let vars = std::env::vars_os().collect();
        Self {
            vars,
            raw_block: true,
        }
    }

    /// A snapshot from explicit pairs, in order, duplicates included. `raw_block` says whether the
    /// pairs are the whole raw block (vectors set it explicitly).
    pub fn from_pairs<I, N, V>(pairs: I, raw_block: bool) -> Self
    where
        I: IntoIterator<Item = (N, V)>,
        N: Into<OsString>,
        V: Into<OsString>,
    {
        Self {
            vars: pairs
                .into_iter()
                .map(|(n, v)| (n.into(), v.into()))
                .collect(),
            raw_block,
        }
    }

    #[must_use]
    pub const fn raw_block(&self) -> bool {
        self.raw_block
    }

    #[must_use]
    pub fn len(&self) -> usize {
        self.vars.len()
    }

    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.vars.is_empty()
    }

    pub(crate) fn pairs(&self) -> impl Iterator<Item = (&OsString, &OsString)> {
        self.vars.iter().map(|(n, v)| (n, v))
    }
}

impl fmt::Debug for Snapshot {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Snapshot")
            .field(
                "vars",
                &format_args!("<{} pairs redacted>", self.vars.len()),
            )
            .field("raw_block", &self.raw_block)
            .finish()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pairs_keep_order_and_duplicates() {
        let s = Snapshot::from_pairs([("A", "1"), ("A", "2"), ("B", "3")], false);
        let names: Vec<_> = s.pairs().map(|(n, _)| n.to_str().unwrap()).collect();
        assert_eq!(names, ["A", "A", "B"]);
        assert!(!s.raw_block());
    }

    #[test]
    fn debug_never_shows_a_value() {
        let s = Snapshot::from_pairs([("NAME", "value-marker")], true);
        assert!(!format!("{s:?}").contains("value-marker"));
    }

    #[test]
    fn the_process_snapshot_is_a_complete_block() {
        assert!(Snapshot::from_process().raw_block());
    }
}
