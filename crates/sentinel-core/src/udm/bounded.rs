//! Types for the schema's size, enum and label constraints, so Rust rejects what the schema
//! rejects (parse, don't validate).
//!
//! Lengths count Unicode scalar values, as JSON Schema `minLength`/`maxLength` count
//! code points.

use std::fmt;
use std::ops::{Deref, DerefMut};

use serde::de::{self, Deserializer, Unexpected};
use serde::{Deserialize, Serialize, Serializer};

use super::{ORIGIN_LABEL_PREFIX, Origin};

/// A collection or string outside its schema bounds.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error("length {len} is outside {min}..={max}")]
pub struct BoundsError {
    pub len: usize,
    pub min: usize,
    pub max: usize,
}

fn check(len: usize, min: usize, max: usize) -> Result<(), BoundsError> {
    if (min..=max).contains(&len) {
        Ok(())
    } else {
        Err(BoundsError { len, min, max })
    }
}

/// An array with `MIN..=MAX` items (`minItems`, `maxItems`).
///
/// Derefs to a slice, so elements can be read and edited but the length cannot leave the
/// bounds; build a new one with [`TryFrom<Vec<T>>`] to change it.
#[derive(Clone, PartialEq, Eq, Hash)]
pub struct BoundedVec<T, const MIN: usize, const MAX: usize>(Vec<T>);

/// An array with at least one item.
pub type NonEmpty<T> = BoundedVec<T, 1, { usize::MAX }>;

impl<T, const MIN: usize, const MAX: usize> BoundedVec<T, MIN, MAX> {
    #[must_use]
    pub fn as_slice(&self) -> &[T] {
        &self.0
    }

    #[must_use]
    pub fn into_vec(self) -> Vec<T> {
        self.0
    }

    /// Append an item, unless that would exceed `MAX`.
    pub fn push(&mut self, item: T) -> Result<(), BoundsError> {
        check(self.0.len() + 1, MIN, MAX)?;
        self.0.push(item);
        Ok(())
    }
}

impl<T> NonEmpty<T> {
    /// A one-item array.
    #[must_use]
    pub fn one(item: T) -> Self {
        Self(vec![item])
    }
}

impl<T, const MIN: usize, const MAX: usize> TryFrom<Vec<T>> for BoundedVec<T, MIN, MAX> {
    type Error = BoundsError;

    fn try_from(items: Vec<T>) -> Result<Self, Self::Error> {
        check(items.len(), MIN, MAX)?;
        Ok(Self(items))
    }
}

impl<T, const MIN: usize, const MAX: usize> Deref for BoundedVec<T, MIN, MAX> {
    type Target = [T];

    fn deref(&self) -> &[T] {
        &self.0
    }
}

impl<T, const MIN: usize, const MAX: usize> DerefMut for BoundedVec<T, MIN, MAX> {
    fn deref_mut(&mut self) -> &mut [T] {
        &mut self.0
    }
}

impl<'a, T, const MIN: usize, const MAX: usize> IntoIterator for &'a BoundedVec<T, MIN, MAX> {
    type Item = &'a T;
    type IntoIter = std::slice::Iter<'a, T>;

    fn into_iter(self) -> Self::IntoIter {
        self.0.iter()
    }
}

impl<'a, T, const MIN: usize, const MAX: usize> IntoIterator for &'a mut BoundedVec<T, MIN, MAX> {
    type Item = &'a mut T;
    type IntoIter = std::slice::IterMut<'a, T>;

    fn into_iter(self) -> Self::IntoIter {
        self.0.iter_mut()
    }
}

impl<T: fmt::Debug, const MIN: usize, const MAX: usize> fmt::Debug for BoundedVec<T, MIN, MAX> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.0.fmt(f)
    }
}

impl<T: Serialize, const MIN: usize, const MAX: usize> Serialize for BoundedVec<T, MIN, MAX> {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        self.0.serialize(serializer)
    }
}

impl<'de, T: Deserialize<'de>, const MIN: usize, const MAX: usize> Deserialize<'de>
    for BoundedVec<T, MIN, MAX>
{
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let items = Vec::<T>::deserialize(deserializer)?;
        Self::try_from(items).map_err(de::Error::custom)
    }
}

/// A string of `MIN..=MAX` characters (`minLength`, `maxLength`).
#[derive(Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct BoundedString<const MIN: usize, const MAX: usize>(String);

/// A string with at least one character.
pub type NonEmptyString = BoundedString<1, { usize::MAX }>;

impl<const MIN: usize, const MAX: usize> BoundedString<MIN, MAX> {
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }

    #[must_use]
    pub fn into_string(self) -> String {
        self.0
    }
}

impl<const MIN: usize, const MAX: usize> TryFrom<String> for BoundedString<MIN, MAX> {
    type Error = BoundsError;

    fn try_from(value: String) -> Result<Self, Self::Error> {
        // Byte length bounds the character count, so most values skip the count.
        if value.len() < MIN || value.len() > MAX {
            check(value.chars().count(), MIN, MAX)?;
        }
        Ok(Self(value))
    }
}

impl<const MIN: usize, const MAX: usize> TryFrom<&str> for BoundedString<MIN, MAX> {
    type Error = BoundsError;

    fn try_from(value: &str) -> Result<Self, Self::Error> {
        Self::try_from(value.to_owned())
    }
}

impl<const MIN: usize, const MAX: usize> Deref for BoundedString<MIN, MAX> {
    type Target = str;

    fn deref(&self) -> &str {
        &self.0
    }
}

impl<const MIN: usize, const MAX: usize> PartialEq<str> for BoundedString<MIN, MAX> {
    fn eq(&self, other: &str) -> bool {
        self.0 == other
    }
}

impl<const MIN: usize, const MAX: usize> PartialEq<&str> for BoundedString<MIN, MAX> {
    fn eq(&self, other: &&str) -> bool {
        self.0 == *other
    }
}

impl<const MIN: usize, const MAX: usize> fmt::Debug for BoundedString<MIN, MAX> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.0.fmt(f)
    }
}

impl<const MIN: usize, const MAX: usize> fmt::Display for BoundedString<MIN, MAX> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl<const MIN: usize, const MAX: usize> Serialize for BoundedString<MIN, MAX> {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(&self.0)
    }
}

impl<'de, const MIN: usize, const MAX: usize> Deserialize<'de> for BoundedString<MIN, MAX> {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let value = String::deserialize(deserializer)?;
        Self::try_from(value).map_err(de::Error::custom)
    }
}

/// An OCSF `activity_id` of a class whose enum is `0..=MAX` plus `99` (Other). True of every
/// class in the profile except DNS Activity ([`DnsActivityId`]).
#[derive(Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct ActivityId<const MAX: u8>(u8);

/// Not an `activity_id` of the class.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error("activity_id must be 0..={max} or 99")]
pub struct ActivityIdError {
    pub max: u8,
}

impl<const MAX: u8> ActivityId<MAX> {
    /// Other (99).
    pub const OTHER: Self = Self(99);

    /// Activity `ID`, checked at compile time: `ActivityId::<5>::known::<6>()` does not build.
    #[must_use]
    pub const fn known<const ID: u8>() -> Self {
        const {
            assert!(ID <= MAX || ID == 99, "not an activity_id of this class");
        }
        Self(ID)
    }

    #[must_use]
    pub const fn id(self) -> u8 {
        self.0
    }
}

impl<const MAX: u8> TryFrom<u8> for ActivityId<MAX> {
    type Error = ActivityIdError;

    fn try_from(id: u8) -> Result<Self, Self::Error> {
        if id <= MAX || id == 99 {
            Ok(Self(id))
        } else {
            Err(ActivityIdError { max: MAX })
        }
    }
}

impl<const MAX: u8> fmt::Debug for ActivityId<MAX> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.0)
    }
}

impl<const MAX: u8> Serialize for ActivityId<MAX> {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_u8(self.0)
    }
}

impl<'de, const MAX: u8> Deserialize<'de> for ActivityId<MAX> {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let id = u64::deserialize(deserializer)?;
        u8::try_from(id)
            .ok()
            .and_then(|id| Self::try_from(id).ok())
            .ok_or_else(|| de::Error::invalid_value(Unexpected::Unsigned(id), &"an activity_id"))
    }
}

/// DNS Activity (4003) `activity_id`: OCSF 1.10.0 defines 1 Query, 2 Response and 6 Traffic
/// (3 to 5 are unassigned), plus 0 Unknown and 99 Other. Not a range, so not an
/// [`ActivityId`]: that would accept 3 to 5, which the schema rejects.
#[derive(Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct DnsActivityId(u8);

/// Not a DNS Activity `activity_id`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error("DNS activity_id must be 0, 1, 2, 6 or 99")]
pub struct DnsActivityIdError;

impl DnsActivityId {
    pub const UNKNOWN: Self = Self(0);
    pub const QUERY: Self = Self(1);
    pub const RESPONSE: Self = Self(2);
    pub const TRAFFIC: Self = Self(6);
    pub const OTHER: Self = Self(99);

    #[must_use]
    pub const fn id(self) -> u8 {
        self.0
    }
}

impl TryFrom<u8> for DnsActivityId {
    type Error = DnsActivityIdError;

    fn try_from(id: u8) -> Result<Self, Self::Error> {
        match id {
            0 | 1 | 2 | 6 | 99 => Ok(Self(id)),
            _ => Err(DnsActivityIdError),
        }
    }
}

impl fmt::Debug for DnsActivityId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.0)
    }
}

impl Serialize for DnsActivityId {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_u8(self.0)
    }
}

impl<'de> Deserialize<'de> for DnsActivityId {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let id = u64::deserialize(deserializer)?;
        u8::try_from(id)
            .ok()
            .and_then(|id| Self::try_from(id).ok())
            .ok_or_else(|| {
                de::Error::invalid_value(Unexpected::Unsigned(id), &"a DNS Activity activity_id")
            })
    }
}

/// OCSF `metadata.labels` or STIX `labels`: any strings, exactly one of which is an
/// [`Origin`] label (`origin:synthetic|production|replay`), as the schema's
/// `contains`/`minContains`/`maxContains` require.
#[derive(Clone, PartialEq, Eq, Hash)]
pub struct Labels(Vec<String>);

/// Labels without exactly one origin label.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error("labels must contain exactly one origin label, found {found}")]
pub struct LabelsError {
    pub found: usize,
}

impl Labels {
    /// Just the origin label.
    #[must_use]
    pub fn of(origin: Origin) -> Self {
        Self(vec![origin.label().to_owned()])
    }

    /// The origin the labels carry.
    #[must_use]
    pub fn origin(&self) -> Origin {
        // Invariant: exactly one origin label.
        self.0
            .iter()
            .find_map(|l| origin_of(l))
            .unwrap_or(Origin::Synthetic)
    }

    /// Every label with the `origin:` prefix, including any that is not a known origin.
    pub fn origin_labels(&self) -> impl Iterator<Item = &str> {
        self.0
            .iter()
            .map(String::as_str)
            .filter(|l| l.starts_with(ORIGIN_LABEL_PREFIX))
    }

    #[must_use]
    pub fn as_slice(&self) -> &[String] {
        &self.0
    }
}

fn origin_of(label: &str) -> Option<Origin> {
    [Origin::Synthetic, Origin::Production, Origin::Replay]
        .into_iter()
        .find(|o| o.label() == label)
}

impl TryFrom<Vec<String>> for Labels {
    type Error = LabelsError;

    fn try_from(labels: Vec<String>) -> Result<Self, Self::Error> {
        let found = labels.iter().filter(|l| origin_of(l).is_some()).count();
        if found == 1 {
            Ok(Self(labels))
        } else {
            Err(LabelsError { found })
        }
    }
}

impl Deref for Labels {
    type Target = [String];

    fn deref(&self) -> &[String] {
        &self.0
    }
}

impl fmt::Debug for Labels {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.0.fmt(f)
    }
}

impl Serialize for Labels {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        self.0.serialize(serializer)
    }
}

impl<'de> Deserialize<'de> for Labels {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let labels = Vec::<String>::deserialize(deserializer)?;
        Self::try_from(labels).map_err(de::Error::custom)
    }
}

/// A token restricted to `[A-Za-z0-9]` first, then up to `MAX - 1` of `[A-Za-z0-9]` and
/// the bytes in `EXTRA`.
macro_rules! token {
    ($(#[$doc:meta])* $name:ident, $max:literal, $extra:literal, $pattern:literal) => {
        $(#[$doc])*
        #[derive(Clone, PartialEq, Eq, Hash, PartialOrd, Ord, Deserialize)]
        #[serde(try_from = "String")]
        pub struct $name(String);

        impl $name {
            #[must_use]
            pub fn as_str(&self) -> &str {
                &self.0
            }

            #[must_use]
            pub fn is_valid(s: &str) -> bool {
                let bytes = s.as_bytes();
                matches!(bytes.first(), Some(b) if b.is_ascii_alphanumeric())
                    && bytes.len() <= $max
                    && bytes
                        .iter()
                        .all(|b| b.is_ascii_alphanumeric() || $extra.contains(b))
            }
        }

        impl TryFrom<String> for $name {
            type Error = TokenError;

            fn try_from(value: String) -> Result<Self, Self::Error> {
                if Self::is_valid(&value) {
                    Ok(Self(value))
                } else {
                    Err(TokenError {
                        pattern: $pattern,
                    })
                }
            }
        }

        impl TryFrom<&str> for $name {
            type Error = TokenError;

            fn try_from(value: &str) -> Result<Self, Self::Error> {
                Self::try_from(value.to_owned())
            }
        }

        impl fmt::Debug for $name {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.debug_tuple(stringify!($name)).field(&self.0).finish()
            }
        }

        impl fmt::Display for $name {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str(&self.0)
            }
        }

        impl Serialize for $name {
            fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
                serializer.serialize_str(&self.0)
            }
        }
    };
}

/// A string that does not match its token pattern.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error("must match {pattern}")]
pub struct TokenError {
    pub pattern: &'static str,
}

token!(
    /// `SafeToken`: a plain identifier safe to write into triage reasons (analyst names and
    /// versions), `^[A-Za-z0-9][A-Za-z0-9._:-]{0,63}$`.
    SafeToken,
    64,
    b"._:-",
    "^[A-Za-z0-9][A-Za-z0-9._:-]{0,63}$"
);
token!(
    /// `ModelId`: an LLM model identifier, `^[A-Za-z0-9][A-Za-z0-9._:/@-]{0,127}$`.
    ModelId,
    128,
    b"._:/@-",
    "^[A-Za-z0-9][A-Za-z0-9._:/@-]{0,127}$"
);

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bounded_vec_enforces_item_counts() {
        assert!(serde_json::from_str::<NonEmpty<u8>>("[]").is_err());
        let v: NonEmpty<u8> = serde_json::from_str("[1,2]").unwrap();
        assert_eq!(v.as_slice(), [1, 2]);
        assert_eq!(serde_json::to_string(&v).unwrap(), "[1,2]");
        let mut v: BoundedVec<u8, 0, 2> = serde_json::from_str("[1,2]").unwrap();
        assert!(serde_json::from_str::<BoundedVec<u8, 0, 2>>("[1,2,3]").is_err());
        assert!(v.push(3).is_err());
        v[0] = 9;
        assert_eq!(v.into_vec(), [9, 2]);
    }

    #[test]
    fn bounded_string_counts_characters() {
        type Two = BoundedString<1, 2>;
        assert!(Two::try_from("éé").is_ok(), "two characters, four bytes");
        assert!(Two::try_from("abc").is_err());
        assert!(Two::try_from("").is_err());
        assert!(serde_json::from_str::<NonEmptyString>("\"\"").is_err());
        assert_eq!(
            serde_json::from_str::<NonEmptyString>("\"x\"").unwrap(),
            "x"
        );
    }

    #[test]
    fn activity_ids_are_zero_to_max_or_other() {
        for ok in ["0", "3", "99"] {
            assert!(serde_json::from_str::<ActivityId<3>>(ok).is_ok(), "{ok}");
        }
        for bad in ["4", "98", "100", "256", "-1", "\"1\""] {
            assert!(serde_json::from_str::<ActivityId<3>>(bad).is_err(), "{bad}");
        }
        assert_eq!(ActivityId::<3>::OTHER.id(), 99);
        assert_eq!(ActivityId::<3>::known::<3>().id(), 3);
        assert_eq!(ActivityId::<3>::known::<99>(), ActivityId::<3>::OTHER);
    }

    #[test]
    fn dns_activity_ids_are_the_ocsf_set() {
        for ok in [0_u8, 1, 2, 6, 99] {
            let id: DnsActivityId = serde_json::from_str(&ok.to_string()).unwrap();
            assert_eq!(id.id(), ok);
            assert_eq!(serde_json::to_string(&id).unwrap(), ok.to_string());
            assert_eq!(DnsActivityId::try_from(ok).map(DnsActivityId::id), Ok(ok));
        }
        for bad in ["3", "4", "5", "7", "98", "100", "256", "-1", "\"1\""] {
            assert!(serde_json::from_str::<DnsActivityId>(bad).is_err(), "{bad}");
        }
        assert!(DnsActivityId::try_from(5).is_err());
        assert_eq!(DnsActivityId::OTHER.id(), 99);
        assert_eq!(DnsActivityId::RESPONSE.id(), 2);
    }

    #[test]
    fn labels_hold_exactly_one_origin() {
        let ok: Labels =
            serde_json::from_str(r#"["c2", "origin:replay", "origin:custom"]"#).unwrap();
        assert_eq!(ok.origin(), Origin::Replay);
        assert_eq!(
            ok.origin_labels().collect::<Vec<_>>(),
            ["origin:replay", "origin:custom"]
        );
        for bad in [
            "[]",
            r#"["c2"]"#,
            r#"["origin:synthetic", "origin:replay"]"#,
            r#"["origin:synthetic", "origin:synthetic"]"#,
        ] {
            assert!(serde_json::from_str::<Labels>(bad).is_err(), "{bad}");
        }
        assert_eq!(
            Labels::of(Origin::Production).as_slice(),
            ["origin:production"]
        );
    }

    #[test]
    fn tokens() {
        for ok in ["triage-floor", "a", "v1.2:rc_3", &"a".repeat(64)] {
            assert!(SafeToken::try_from(ok).is_ok(), "{ok}");
        }
        for bad in ["", "-a", "a b", "a/b", "a\u{1b}", "é", &"a".repeat(65)] {
            assert!(SafeToken::try_from(bad).is_err(), "{bad:?}");
        }
        for ok in [
            "claude-opus-5-5",
            "org/model@2026-11:latest",
            &"m".repeat(128),
        ] {
            assert!(ModelId::try_from(ok).is_ok(), "{ok}");
        }
        for bad in ["", "/model", "a b", &"m".repeat(129)] {
            assert!(ModelId::try_from(bad).is_err(), "{bad:?}");
        }
    }
}
