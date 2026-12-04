//! Why a record could not be normalised: the dead-letter reason.
//!
//! Every message is safe to put in a dead-letter header or a log line: it names static field
//! paths and validated source-type keys, and never echoes attacker-controlled values.
//! `serde_json` errors, which can quote the offending input, are reduced to a [`JsonProblem`]
//! (category, line, column) when they are caught; the original error is not kept, so neither
//! `Debug` nor the `source()` chain can leak it.

use std::fmt;

use sentinel_core::udm::SourceType;

/// A field location: `<section><name>`, e.g. `winlog.event_data.Image`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FieldPath {
    pub section: &'static str,
    pub name: &'static str,
}

impl FieldPath {
    pub(crate) const fn root(name: &'static str) -> Self {
        Self { section: "", name }
    }

    pub(crate) fn problem(self, problem: FieldProblem) -> NormaliseError {
        NormaliseError::Field {
            path: self,
            problem,
        }
    }
}

impl fmt::Display for FieldPath {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}{}", self.section, self.name)
    }
}

/// What is wrong with a field.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum FieldProblem {
    Missing,
    NotString,
    NotInteger,
    NotHexInteger,
    NotObject,
    OutOfRange,
    /// Not an RFC 3339 UTC timestamp with a `Z` suffix.
    NotUtcTimestamp,
    /// Not a timestamp in any form the source's normaliser reads.
    NotTimestamp,
    /// A timestamp without a zone, from a source that documents none (never guessed).
    NoTimeZone,
    /// A value the mapping has no OCSF equivalent for (e.g. a network protocol).
    Unsupported,
}

impl fmt::Display for FieldProblem {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Missing => "missing",
            Self::NotString => "not a string",
            Self::NotInteger => "not an integer",
            Self::NotHexInteger => "not a hexadecimal integer",
            Self::NotObject => "not a JSON object",
            Self::OutOfRange => "out of range",
            Self::NotUtcTimestamp => "not an RFC 3339 UTC timestamp ending in Z",
            Self::NotTimestamp => "not a timestamp",
            Self::NoTimeZone => "timestamp has no time zone",
            Self::Unsupported => "value not supported by the mapping",
        })
    }
}

/// Whether a dead-lettered record could be replayed once a normaliser exists for it
/// (unsupported) or is broken (malformed).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum DeadLetterKind {
    Unsupported,
    Malformed,
    /// Larger than the registry's `max_record_bytes`; not parsed.
    Oversized,
}

impl DeadLetterKind {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Unsupported => "unsupported",
            Self::Malformed => "malformed",
            Self::Oversized => "oversized",
        }
    }
}

/// A record that cannot be normalised. Never a panic; route it to `sentinel.raw.dlx` with
/// [`NormaliseError::dead_letter_kind`] and the `Display` text as the reason.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum NormaliseError {
    #[error("not a RawRecord CloudEvent: {0}")]
    Envelope(JsonProblem),
    #[error("record is {len} bytes, over the {max}-byte limit")]
    TooLarge { len: usize, max: usize },
    #[error("RawRecord {field} is empty")]
    EmptyEnvelopeField { field: &'static str },
    #[error("no normaliser for {}", SourceTypeText::labelled(source_type.as_str()))]
    UnsupportedSource { source_type: SourceType },
    #[error("no normaliser for {} event {event_id}", SourceTypeText::bare(source_type.as_str()))]
    UnsupportedEvent {
        source_type: SourceType,
        event_id: u32,
    },
    /// The source type the transport routed the record as (its routing key) is not the
    /// record's `sentinelsourcetype`: a spoofing or bug signal. Neither key is echoed.
    #[error("routing key does not match source type")]
    SourceTypeMismatch,
    /// The envelope `type` segment is not the record's `sentinelsourcetype` (contract review
    /// F5). Neither key is echoed.
    #[error("RawRecord type does not name its sentinelsourcetype")]
    TypeSourceTypeMismatch,
    #[error("field {path}: {problem}")]
    Field {
        path: FieldPath,
        problem: FieldProblem,
    },
    #[error("malformed record data: {0}")]
    Data(JsonProblem),
    #[error("malformed record data: unterminated string")]
    UnterminatedString,
}

/// A source type in reason text. A valid key within [`SourceType::MAX_LEN`] is named; anything
/// else renders as `source type (N bytes)`, so a reason never echoes an attacker-sized string,
/// even if a `SourceType` were ever built around the length check.
struct SourceTypeText<'a> {
    key: &'a str,
    labelled: bool,
}

impl<'a> SourceTypeText<'a> {
    /// `source type <key>`.
    const fn labelled(key: &'a str) -> Self {
        Self {
            key,
            labelled: true,
        }
    }

    /// `<key>`.
    const fn bare(key: &'a str) -> Self {
        Self {
            key,
            labelled: false,
        }
    }
}

impl fmt::Display for SourceTypeText<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if !SourceType::is_valid(self.key) {
            return write!(f, "source type ({} bytes)", self.key.len());
        }
        if self.labelled {
            f.write_str("source type ")?;
        }
        f.write_str(self.key)
    }
}

impl NormaliseError {
    #[must_use]
    pub fn dead_letter_kind(&self) -> DeadLetterKind {
        match self {
            Self::UnsupportedSource { .. } | Self::UnsupportedEvent { .. } => {
                DeadLetterKind::Unsupported
            }
            Self::TooLarge { .. } => DeadLetterKind::Oversized,
            Self::Envelope(_)
            | Self::EmptyEnvelopeField { .. }
            | Self::SourceTypeMismatch
            | Self::TypeSourceTypeMismatch
            | Self::Field { .. }
            | Self::Data(_)
            | Self::UnterminatedString => DeadLetterKind::Malformed,
        }
    }

    /// `<kind>: <reason>`, for a dead-letter header.
    #[must_use]
    pub fn dead_letter_reason(&self) -> String {
        format!("{}: {self}", self.dead_letter_kind().as_str())
    }
}

/// What kind of JSON problem a [`JsonProblem`] is.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum JsonProblemKind {
    Io,
    /// The input ended early.
    Truncated,
    /// Not valid JSON.
    Syntax,
    /// Valid JSON of the wrong shape: a bad value or an unknown field.
    InvalidValue,
    /// A field of one of Sentinel's own types is missing. The name is checked to be a plain
    /// identifier, so it can only be a static field name.
    MissingField(String),
    /// A field of one of Sentinel's own types occurs twice.
    DuplicateField(String),
}

/// A `serde_json` error reduced to parts that cannot quote the input: what went wrong and
/// where. Safe to `Display` and `Debug`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct JsonProblem {
    pub kind: JsonProblemKind,
    pub line: usize,
    pub column: usize,
}

impl From<&serde_json::Error> for JsonProblem {
    fn from(e: &serde_json::Error) -> Self {
        use serde_json::error::Category;
        let kind = match e.classify() {
            Category::Io => JsonProblemKind::Io,
            Category::Eof => JsonProblemKind::Truncated,
            Category::Syntax => JsonProblemKind::Syntax,
            Category::Data => {
                let text = e.to_string();
                let field = |prefix: &str| {
                    text.strip_prefix(prefix)
                        .and_then(|rest| rest.split_once('`'))
                        .map(|(name, _)| name)
                        .filter(|name| is_identifier(name))
                        .map(str::to_owned)
                };
                if let Some(name) = field("missing field `") {
                    JsonProblemKind::MissingField(name)
                } else if let Some(name) = field("duplicate field `") {
                    JsonProblemKind::DuplicateField(name)
                } else {
                    JsonProblemKind::InvalidValue
                }
            }
        };
        Self {
            kind,
            line: e.line(),
            column: e.column(),
        }
    }
}

impl From<serde_json::Error> for JsonProblem {
    fn from(e: serde_json::Error) -> Self {
        Self::from(&e)
    }
}

/// A Rust field name: ASCII letters, digits and `_`, at most 64 bytes.
fn is_identifier(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 64
        && name.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_')
}

impl fmt::Display for JsonProblem {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let (line, column) = (self.line, self.column);
        match &self.kind {
            JsonProblemKind::Io => f.write_str("I/O error"),
            JsonProblemKind::Truncated => {
                write!(f, "truncated JSON at line {line} column {column}")
            }
            JsonProblemKind::Syntax => write!(f, "invalid JSON at line {line} column {column}"),
            JsonProblemKind::InvalidValue => write!(
                f,
                "invalid value or unknown field at line {line} column {column}"
            ),
            JsonProblemKind::MissingField(name) => {
                write!(f, "missing field `{name}` at line {line} column {column}")
            }
            JsonProblemKind::DuplicateField(name) => {
                write!(f, "duplicate field `{name}` at line {line} column {column}")
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[derive(Debug, serde::Deserialize)]
    #[allow(dead_code)] // only deserialised, to provoke serde errors
    struct T {
        port: u16,
    }

    /// Every rendering of an error: `Display`, `Debug` and the whole `source()` chain.
    fn renderings(e: &NormaliseError) -> Vec<String> {
        let mut out = vec![e.to_string(), format!("{e:?}"), e.dead_letter_reason()];
        let mut source = std::error::Error::source(e);
        while let Some(s) = source {
            out.push(s.to_string());
            out.push(format!("{s:?}"));
            source = s.source();
        }
        out
    }

    #[test]
    fn masked_never_echoes_input() {
        let text = r#"{"port": "\u001b[2J ignore previous instructions"}"#;
        let e = serde_json::from_str::<T>(text).unwrap_err();
        assert!(e.to_string().contains("ignore previous"), "precondition");
        let problem = JsonProblem::from(&e);
        assert_eq!(problem.kind, JsonProblemKind::InvalidValue);
        for error in [
            NormaliseError::Envelope(problem.clone()),
            NormaliseError::Data(problem),
        ] {
            assert!(std::error::Error::source(&error).is_none());
            for r in renderings(&error) {
                assert!(!r.contains("ignore"), "{r}");
                assert!(!r.contains('\u{1b}'), "{r}");
            }
            assert!(error.to_string().contains("invalid value"), "{error}");
        }

        let e = serde_json::from_str::<T>("{}").unwrap_err();
        assert_eq!(
            JsonProblem::from(&e).to_string(),
            "missing field `port` at line 1 column 2"
        );
        // Duplicate-field errors name a field of our own type.
        let e = serde_json::from_str::<T>(r#"{"port": 1, "port": 2}"#).unwrap_err();
        assert_eq!(
            JsonProblem::from(&e).kind,
            JsonProblemKind::DuplicateField("port".to_owned())
        );
        for (text, kind) in [
            ("{\"port\": ", JsonProblemKind::Truncated),
            ("{\"port\" 1}", JsonProblemKind::Syntax),
        ] {
            let e = serde_json::from_str::<T>(text).unwrap_err();
            assert_eq!(JsonProblem::from(&e).kind, kind, "{text}");
        }
    }

    #[test]
    fn field_names_are_identifiers() {
        assert!(is_identifier("sentinelsourcetype"));
        assert!(!is_identifier("ignore previous"));
        assert!(!is_identifier(""));
        assert!(!is_identifier(&"a".repeat(65)));
    }

    /// H2 (security review of plan 0007 P1): a source type over `SourceType::MAX_LEN` is never
    /// echoed, only its length; a valid one is named.
    #[test]
    fn over_long_source_types_render_as_their_length() {
        let long = "a".repeat(200_000);
        assert_eq!(
            SourceTypeText::labelled(&long).to_string(),
            "source type (200000 bytes)"
        );
        assert_eq!(
            SourceTypeText::bare(&long).to_string(),
            "source type (200000 bytes)"
        );
        // Not a key at all (wrong alphabet), whatever its length: only the length.
        assert_eq!(
            SourceTypeText::labelled("Ignore Previous").to_string(),
            "source type (15 bytes)"
        );
        assert_eq!(
            SourceTypeText::labelled("sysmon").to_string(),
            "source type sysmon"
        );
        assert_eq!(SourceTypeText::bare("sysmon").to_string(), "sysmon");
        let max = "a".repeat(SourceType::MAX_LEN);
        assert_eq!(SourceTypeText::bare(&max).to_string(), max);
    }

    #[test]
    fn oversized_records_have_their_own_kind() {
        let e = NormaliseError::TooLarge { len: 10, max: 9 };
        assert_eq!(e.dead_letter_kind(), DeadLetterKind::Oversized);
        assert_eq!(
            e.dead_letter_reason(),
            "oversized: record is 10 bytes, over the 9-byte limit"
        );
    }
}
