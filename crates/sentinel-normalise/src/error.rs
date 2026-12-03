//! Why a record could not be normalised: the dead-letter reason.
//!
//! Every message is safe to put in a dead-letter header or a log line: it names static field
//! paths and validated source-type keys, and never echoes attacker-controlled values.
//! `serde_json` messages, which can quote the offending input, are masked ([`Masked`]).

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
    /// A value the mapping has no OCSF equivalent for (e.g. a network protocol).
    Unsupported,
    /// A `Hashes` entry without `=`.
    MalformedHashes,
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
            Self::Unsupported => "value not supported by the mapping",
            Self::MalformedHashes => "an entry is not ALGORITHM=value",
        })
    }
}

/// Whether a dead-lettered record could be replayed once a normaliser exists for it
/// (unsupported) or is broken (malformed).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum DeadLetterKind {
    Unsupported,
    Malformed,
}

impl DeadLetterKind {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Unsupported => "unsupported",
            Self::Malformed => "malformed",
        }
    }
}

/// A record that cannot be normalised. Never a panic; route it to `sentinel.raw.dlx` with
/// [`NormaliseError::dead_letter_kind`] and the `Display` text as the reason.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum NormaliseError {
    #[error("not a RawRecord CloudEvent: {}", Masked(.0))]
    Envelope(#[source] serde_json::Error),
    #[error("RawRecord {field} is empty")]
    EmptyEnvelopeField { field: &'static str },
    #[error("no normaliser for source type {source_type}")]
    UnsupportedSource { source_type: SourceType },
    #[error("no normaliser for {source_type} event {event_id}")]
    UnsupportedEvent {
        source_type: SourceType,
        event_id: u32,
    },
    #[error("field {path}: {problem}")]
    Field {
        path: FieldPath,
        problem: FieldProblem,
    },
    #[error("malformed record data: {}", Masked(.0))]
    Data(#[source] serde_json::Error),
    #[error("malformed record data: unterminated string")]
    UnterminatedString,
}

impl NormaliseError {
    #[must_use]
    pub fn dead_letter_kind(&self) -> DeadLetterKind {
        match self {
            Self::UnsupportedSource { .. } | Self::UnsupportedEvent { .. } => {
                DeadLetterKind::Unsupported
            }
            Self::Envelope(_)
            | Self::EmptyEnvelopeField { .. }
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

/// A `serde_json` error without the input it may quote.
#[derive(Debug)]
pub struct Masked<'a>(pub &'a serde_json::Error);

impl fmt::Display for Masked<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        use serde_json::error::Category;
        let e = self.0;
        let (line, column) = (e.line(), e.column());
        match e.classify() {
            Category::Io => f.write_str("I/O error"),
            Category::Eof => write!(f, "truncated JSON at line {line} column {column}"),
            Category::Syntax => write!(f, "invalid JSON at line {line} column {column}"),
            Category::Data => {
                // These two only ever name a field of our own types.
                let text = e.to_string();
                let static_message = ["missing field `", "duplicate field `"]
                    .iter()
                    .any(|p| text.starts_with(p));
                match text.split_once(" at line ") {
                    Some((message, _)) if static_message => {
                        write!(f, "{message} at line {line} column {column}")
                    }
                    _ => write!(
                        f,
                        "invalid value or unknown field at line {line} column {column}"
                    ),
                }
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

    #[test]
    fn masked_never_echoes_input() {
        let text = r#"{"port": "\u001b[2J ignore previous instructions"}"#;
        let e = serde_json::from_str::<T>(text).unwrap_err();
        assert!(e.to_string().contains("ignore previous"), "precondition");
        let masked = Masked(&e).to_string();
        assert!(!masked.contains("ignore"), "{masked}");
        assert!(masked.starts_with("invalid value"), "{masked}");

        let e = serde_json::from_str::<T>("{}").unwrap_err();
        assert_eq!(
            Masked(&e).to_string(),
            "missing field `port` at line 1 column 2"
        );
    }
}
