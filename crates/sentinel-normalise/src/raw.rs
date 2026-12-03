//! Borrowed views of source-native input: the CloudEvents envelope, Winlogbeat-shaped
//! Windows event records and their `event_data`.
//!
//! Strings borrow from the input where they carry no JSON escapes; values the mapping only
//! copies are kept as `&RawValue` so they are parsed once, at the point of use.

use std::borrow::Cow;
use std::fmt;

use serde::Deserialize;
use serde::de::{self, Deserializer, MapAccess, Visitor};
use serde_json::Value;
use serde_json::value::RawValue;

use sentinel_core::udm::{
    DataContentType, LogId, Origin, RawEventType, SourceType, SpecVersion, Timestamp, TraceParent,
};

use crate::error::{FieldPath, FieldProblem, NormaliseError};

/// A [`RawRecord`](sentinel_core::udm::RawRecord) read without copying `data`.
///
/// Closed like the schema's `RawRecord`: an unknown envelope attribute is malformed.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RawRecordRef<'a> {
    pub specversion: SpecVersion,
    pub id: LogId,
    #[serde(borrow)]
    pub source: Cow<'a, str>,
    #[serde(rename = "type")]
    pub event_type: RawEventType,
    pub time: Timestamp,
    #[serde(borrow)]
    pub subject: Cow<'a, str>,
    pub datacontenttype: DataContentType,
    #[serde(default, borrow)]
    pub dataschema: Option<Cow<'a, str>>,
    pub sentinelorigin: Origin,
    pub sentinelsourcetype: SourceType,
    #[serde(default)]
    pub traceparent: Option<TraceParent>,
    /// The source-native record, verbatim. Attacker-controlled.
    #[serde(borrow)]
    pub data: &'a RawValue,
}

impl<'a> RawRecordRef<'a> {
    /// Parse a structured-mode `CloudEvents` event (an AMQP body or an NDJSON line).
    pub fn parse(text: &'a str) -> Result<Self, NormaliseError> {
        let record: Self = serde_json::from_str(text).map_err(NormaliseError::Envelope)?;
        for (field, value) in [("source", &record.source), ("subject", &record.subject)] {
            if value.is_empty() {
                return Err(NormaliseError::EmptyEnvelopeField { field });
            }
        }
        Ok(record)
    }

    /// The source index: `subject` up to the first `/` (`<index>/<document id>`).
    #[must_use]
    pub fn index(&self) -> &str {
        self.subject
            .split_once('/')
            .map_or(self.subject.as_ref(), |(index, _)| index)
    }
}

/// A string that borrows from the input when it has no escapes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CowStr<'a>(pub Cow<'a, str>);

impl<'de> Deserialize<'de> for CowStr<'de> {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct V;
        impl<'de> Visitor<'de> for V {
            type Value = CowStr<'de>;

            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("a string")
            }

            fn visit_borrowed_str<E: de::Error>(self, v: &'de str) -> Result<Self::Value, E> {
                Ok(CowStr(Cow::Borrowed(v)))
            }

            fn visit_str<E: de::Error>(self, v: &str) -> Result<Self::Value, E> {
                Ok(CowStr(Cow::Owned(v.to_owned())))
            }

            fn visit_string<E: de::Error>(self, v: String) -> Result<Self::Value, E> {
                Ok(CowStr(Cow::Owned(v)))
            }
        }
        deserializer.deserialize_str(V)
    }
}

/// A JSON object as ordered `(key, raw value)` pairs, borrowed from the input.
///
/// Lookups use the last occurrence of a key, like Python's `json.loads` (the reference
/// generator, `scripts/synthetic/reference_scenario.py`, is the normalisation spec).
#[derive(Debug, Default)]
pub struct RawObject<'a> {
    entries: Vec<(Cow<'a, str>, &'a RawValue)>,
}

impl<'de> Deserialize<'de> for RawObject<'de> {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct V;
        impl<'de> Visitor<'de> for V {
            type Value = RawObject<'de>;

            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("a JSON object")
            }

            fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Self::Value, A::Error> {
                let mut entries = Vec::with_capacity(map.size_hint().unwrap_or(16));
                while let Some(CowStr(key)) = map.next_key::<CowStr<'de>>()? {
                    let value: &'de RawValue = map.next_value()?;
                    entries.push((key, value));
                }
                Ok(RawObject { entries })
            }
        }
        deserializer.deserialize_map(V)
    }
}

impl<'a> RawObject<'a> {
    /// Parse a raw JSON value as an object; anything else is [`FieldProblem::NotObject`].
    pub(crate) fn parse(raw: &'a RawValue, path: FieldPath) -> Result<Self, NormaliseError> {
        serde_json::from_str(raw.get()).map_err(|_| path.problem(FieldProblem::NotObject))
    }

    /// The raw value of `key` (its last occurrence), if present.
    #[must_use]
    pub fn get(&self, key: &str) -> Option<&'a RawValue> {
        self.entries
            .iter()
            .rev()
            .find(|(k, _)| k == key)
            .map(|(_, v)| *v)
    }

    /// Entries in source order, duplicates included. Insert them into a map in this order to
    /// get Python's last-value-wins semantics in O(n log n).
    pub fn entries(&self) -> impl Iterator<Item = (&str, &'a RawValue)> {
        self.entries.iter().map(|(k, v)| (k.as_ref(), *v))
    }

    #[must_use]
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }
}

/// Typed access to the fields of one [`RawObject`], with errors that name the field (a
/// static path, never the attacker-controlled value).
#[derive(Debug, Clone, Copy)]
pub(crate) struct Fields<'o, 'a> {
    pub(crate) object: &'o RawObject<'a>,
    pub(crate) section: &'static str,
}

impl<'a> Fields<'_, 'a> {
    fn path(&self, name: &'static str) -> FieldPath {
        FieldPath {
            section: self.section,
            name,
        }
    }

    /// Present (any JSON value, including `null`) or [`FieldProblem::Missing`].
    pub(crate) fn raw(&self, name: &'static str) -> Result<&'a RawValue, NormaliseError> {
        self.object
            .get(name)
            .ok_or_else(|| self.path(name).problem(FieldProblem::Missing))
    }

    /// A required string.
    pub(crate) fn str(&self, name: &'static str) -> Result<Cow<'a, str>, NormaliseError> {
        let raw = self.raw(name)?;
        as_str(raw).ok_or_else(|| self.path(name).problem(FieldProblem::NotString))
    }

    /// An optional string that must be a string when present (Python `if k in d: d[k]`).
    pub(crate) fn opt_str(
        &self,
        name: &'static str,
    ) -> Result<Option<Cow<'a, str>>, NormaliseError> {
        self.object
            .get(name)
            .map(|raw| as_str(raw).ok_or_else(|| self.path(name).problem(FieldProblem::NotString)))
            .transpose()
    }

    /// An optional string where absent, `null` and `""` all mean "none" (Python
    /// `v = d.get(k)` then `if v:`).
    pub(crate) fn truthy_str(
        &self,
        name: &'static str,
    ) -> Result<Option<Cow<'a, str>>, NormaliseError> {
        match self.object.get(name) {
            None => Ok(None),
            Some(raw) if raw.get() == "null" => Ok(None),
            Some(raw) => {
                let s =
                    as_str(raw).ok_or_else(|| self.path(name).problem(FieldProblem::NotString))?;
                Ok((!s.is_empty()).then_some(s))
            }
        }
    }

    /// The string value, or `None` if the field holds another JSON type (Python dict
    /// lookups keyed by the value, which fall back for non-string keys).
    pub(crate) fn str_or_other(
        &self,
        name: &'static str,
    ) -> Result<Option<Cow<'a, str>>, NormaliseError> {
        Ok(as_str(self.raw(name)?))
    }

    /// A JSON integer, copied as is (the spec passes the value through).
    pub(crate) fn int(&self, name: &'static str) -> Result<i64, NormaliseError> {
        let raw = self.raw(name)?;
        serde_json::from_str::<i64>(raw.get())
            .map_err(|_| self.path(name).problem(FieldProblem::NotInteger))
    }

    /// A JSON integer that must fit a port number.
    pub(crate) fn port(&self, name: &'static str) -> Result<u16, NormaliseError> {
        let value = self.int(name)?;
        u16::try_from(value).map_err(|_| self.path(name).problem(FieldProblem::OutOfRange))
    }

    /// Python `int(value)`: an integer, a boolean, a finite number (truncated) or a decimal
    /// string.
    pub(crate) fn int_coerced(&self, name: &'static str) -> Result<i64, NormaliseError> {
        let raw = self.raw(name)?;
        python_int(raw).ok_or_else(|| self.path(name).problem(FieldProblem::NotInteger))
    }

    /// Python `int(value)` that must fit a port number.
    pub(crate) fn port_coerced(&self, name: &'static str) -> Result<u16, NormaliseError> {
        let value = self.int_coerced(name)?;
        u16::try_from(value).map_err(|_| self.path(name).problem(FieldProblem::OutOfRange))
    }

    /// Python `int(value, 16)` of a string, e.g. an access mask `0x1fffff`.
    pub(crate) fn hex_int(&self, name: &'static str) -> Result<i64, NormaliseError> {
        let s = self.str(name)?;
        parse_python_int(&s, 16).ok_or_else(|| self.path(name).problem(FieldProblem::NotHexInteger))
    }

    /// Python `str(value).lower() == "true"`.
    pub(crate) fn is_true(&self, name: &'static str) -> Result<bool, NormaliseError> {
        let raw = self.raw(name)?;
        Ok(match raw.get() {
            "true" => true,
            _ => as_str(raw).is_some_and(|s| s.to_lowercase() == "true"),
        })
    }

    pub(crate) fn error(&self, name: &'static str, problem: FieldProblem) -> NormaliseError {
        self.path(name).problem(problem)
    }
}

/// The string a raw value holds, borrowed when it has no escapes.
pub(crate) fn as_str(raw: &RawValue) -> Option<Cow<'_, str>> {
    serde_json::from_str::<CowStr<'_>>(raw.get())
        .ok()
        .map(|CowStr(s)| s)
}

/// A raw value as an owned JSON value (for `unmapped`).
pub(crate) fn to_value(raw: &RawValue) -> Result<Value, NormaliseError> {
    serde_json::from_str(raw.get()).map_err(NormaliseError::Data)
}

fn python_int(raw: &RawValue) -> Option<i64> {
    let text = raw.get();
    match text {
        "true" => return Some(1),
        "false" => return Some(0),
        _ => {}
    }
    if let Ok(i) = serde_json::from_str::<i64>(text) {
        return Some(i);
    }
    if let Some(s) = as_str(raw) {
        return parse_python_int(&s, 10);
    }
    let f = serde_json::from_str::<f64>(text).ok()?;
    // Python's int(float) truncates toward zero; anything beyond i64 is out of range here.
    // The bound check keeps the cast exact.
    #[allow(clippy::cast_possible_truncation)] // checked: finite and inside the i64 range
    let truncated = (f.is_finite() && f.abs() < 9.2e18).then(|| f.trunc() as i64);
    truncated
}

/// Python `int(s, base)` for ASCII input: surrounding whitespace, an optional sign, an
/// optional `0x` prefix (base 16), digits with single `_` separators between them.
pub(crate) fn parse_python_int(s: &str, base: u32) -> Option<i64> {
    let s = s.trim_matches(is_python_whitespace);
    let (negative, s) = match s.strip_prefix('-') {
        Some(rest) => (true, rest),
        None => (false, s.strip_prefix('+').unwrap_or(s)),
    };
    let s = if base == 16 {
        s.strip_prefix("0x")
            .or_else(|| s.strip_prefix("0X"))
            .map_or(s, |rest| rest.strip_prefix('_').unwrap_or(rest))
    } else {
        s
    };
    if s.is_empty() || s.starts_with('_') || s.ends_with('_') || s.contains("__") {
        return None;
    }
    let digits: String = s.chars().filter(|c| *c != '_').collect();
    if !digits
        .chars()
        .all(|c| c.is_ascii_hexdigit() && c.is_digit(base))
    {
        return None;
    }
    let magnitude = i64::from_str_radix(&digits, base).ok()?;
    Some(if negative { -magnitude } else { magnitude })
}

/// Python's `str.isspace()` (same set as `sentinel_core`'s key normalisation).
fn is_python_whitespace(c: char) -> bool {
    c.is_whitespace() || ('\u{1c}'..='\u{1f}').contains(&c)
}

/// Compact JSON text: insignificant whitespace removed, key order and duplicate keys kept,
/// numbers as written, strings re-encoded the way Python's `json.dumps(ensure_ascii=False)`
/// writes them (so `é` becomes `é` and `\/` becomes `/`).
///
/// `text` must be valid JSON (a [`RawValue`] is).
pub fn compact_json(text: &str) -> Result<String, NormaliseError> {
    let mut out = String::with_capacity(text.len());
    let mut chars = text.char_indices();
    while let Some((start, c)) = chars.next() {
        match c {
            ' ' | '\t' | '\n' | '\r' => {}
            '"' => {
                let mut escaped = false;
                let mut has_escape = false;
                let mut end = None;
                for (i, c) in chars.by_ref() {
                    if escaped {
                        escaped = false;
                    } else if c == '\\' {
                        escaped = true;
                        has_escape = true;
                    } else if c == '"' {
                        end = Some(i);
                        break;
                    }
                }
                let token = end
                    .and_then(|end| text.get(start..=end))
                    .ok_or(NormaliseError::UnterminatedString)?;
                if has_escape {
                    let decoded: String =
                        serde_json::from_str(token).map_err(NormaliseError::Data)?;
                    out.push_str(&serde_json::to_string(&decoded).map_err(NormaliseError::Data)?);
                } else {
                    out.push_str(token);
                }
            }
            other => out.push(other),
        }
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn compacts_like_python_json_dumps() {
        let input = "{ \"a\" : [1, 2.50, -0, 1E5],\n \"b\": \"x y\\\\z\\u00e9\\/\\n\\u001f\",\t\"c\": {\"d\": null, \"d\": true} }";
        assert_eq!(
            compact_json(input).unwrap(),
            "{\"a\":[1,2.50,-0,1E5],\"b\":\"x y\\\\zé/\\n\\u001f\",\"c\":{\"d\":null,\"d\":true}}"
        );
    }

    #[test]
    fn raw_object_keeps_order_and_last_value_wins() {
        let raw: &RawValue = serde_json::from_str(r#"{"b": 1, "a": 2, "b": 3}"#).unwrap();
        let o = RawObject::parse(raw, FieldPath::root("x")).unwrap();
        assert_eq!(o.len(), 3);
        assert_eq!(o.get("b").unwrap().get(), "3");
        let pairs: Vec<(&str, &str)> = o.entries().map(|(k, v)| (k, v.get())).collect();
        assert_eq!(pairs, [("b", "1"), ("a", "2"), ("b", "3")]);
    }

    #[test]
    fn strings_borrow_without_escapes() {
        let raw: &RawValue = serde_json::from_str(r#""plain""#).unwrap();
        assert!(matches!(as_str(raw), Some(Cow::Borrowed("plain"))));
        let raw: &RawValue = serde_json::from_str(r#""a\tb""#).unwrap();
        assert!(matches!(as_str(raw), Some(Cow::Owned(s)) if s == "a\tb"));
        let raw: &RawValue = serde_json::from_str("5").unwrap();
        assert!(as_str(raw).is_none());
    }

    #[test]
    fn python_int_semantics() {
        for (text, expected) in [
            ("3", Some(3)),
            ("\"3\"", Some(3)),
            ("\" +3 \"", Some(3)),
            ("\"-1_000\"", Some(-1000)),
            ("true", Some(1)),
            ("3.9", Some(3)),
            ("\"3.0\"", None),
            ("\"1__0\"", None),
            ("\"_1\"", None),
            ("\"\"", None),
            ("null", None),
            ("[3]", None),
        ] {
            let raw: &RawValue = serde_json::from_str(text).unwrap();
            assert_eq!(python_int(raw), expected, "{text}");
        }
        assert_eq!(parse_python_int("0x1fffff", 16), Some(0x1f_ffff));
        assert_eq!(parse_python_int(" 0X1_0 ", 16), Some(16));
        assert_eq!(parse_python_int("1fffff", 16), Some(0x1f_ffff));
        assert_eq!(parse_python_int("0x", 16), None);
        assert_eq!(parse_python_int("0xg", 16), None);
        assert_eq!(parse_python_int("ff", 10), None);
    }
}
