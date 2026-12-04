//! The snapshot as the evaluation sees it (ADR 0015 §6.3 steps 1 and 2): UTF-8 names with every
//! occurrence of each, so duplicates are visible, and empty meaning unset.

use std::collections::BTreeMap;

use crate::snapshot::Snapshot;

/// One occurrence of a value: text, or bytes that are not UTF-8 (a `type_error` on its flag).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Raw<'s> {
    Text(&'s str),
    NotUtf8,
}

/// A name in the snapshot, after "empty means unset".
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Presence<'s> {
    Absent,
    /// Present more than once: `duplicate_env`, and the flag's evaluation ends.
    Duplicate,
    Given(Raw<'s>),
}

impl Presence<'_> {
    pub(crate) const fn is_given(self) -> bool {
        matches!(self, Self::Given(_))
    }

    /// Present at all, duplicates included.
    pub(crate) const fn is_present(self) -> bool {
        !matches!(self, Self::Absent)
    }
}

#[derive(Debug)]
pub(crate) struct Vars<'s> {
    by_name: BTreeMap<&'s str, Vec<Raw<'s>>>,
    /// At least one name is not UTF-8 (Amendment 1, A1.6): one `type_error` on `*`.
    pub(crate) bad_names: bool,
}

impl<'s> Vars<'s> {
    pub(crate) fn new(snapshot: &'s Snapshot) -> Self {
        let mut by_name: BTreeMap<&str, Vec<Raw<'_>>> = BTreeMap::new();
        let mut bad_names = false;
        for (name, value) in snapshot.pairs() {
            let Some(name) = name.to_str() else {
                bad_names = true;
                continue;
            };
            let raw = value.to_str().map_or(Raw::NotUtf8, Raw::Text);
            by_name.entry(name).or_default().push(raw);
        }
        Self { by_name, bad_names }
    }

    pub(crate) fn presence(&self, name: &str) -> Presence<'s> {
        match self.by_name.get(name).map(Vec::as_slice) {
            None | Some([] | [Raw::Text("")]) => Presence::Absent,
            Some([raw]) => Presence::Given(*raw),
            Some(_) => Presence::Duplicate,
        }
    }

    /// Every distinct UTF-8 name, sorted, with how many times it occurs.
    pub(crate) fn names(&self) -> impl Iterator<Item = (&'s str, usize)> + '_ {
        self.by_name.iter().map(|(name, raws)| (*name, raws.len()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn empty_is_unset_and_twice_is_a_duplicate() {
        let s = Snapshot::from_pairs(
            [("A", ""), ("B", "x"), ("C", "1"), ("C", "1"), ("D", "")],
            true,
        );
        let v = Vars::new(&s);
        assert_eq!(v.presence("A"), Presence::Absent);
        assert_eq!(v.presence("B"), Presence::Given(Raw::Text("x")));
        assert_eq!(v.presence("C"), Presence::Duplicate);
        assert_eq!(v.presence("Z"), Presence::Absent);
        assert!(!v.bad_names);
    }
}
