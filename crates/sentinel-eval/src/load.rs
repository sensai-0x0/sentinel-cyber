//! Reading `.json` / `.ndjson` files and dispatching objects to canonical-model types
//! ([`ObjectKind::of`], the schema's dispatch rule).

use std::fs;
use std::io::ErrorKind;
use std::path::{Component, Path, PathBuf};

use serde::de::DeserializeOwned;
use serde_json::Value;

use sentinel_core::udm::{
    AnalysisNote, DetectionFinding, Entity, IncidentBundle, IncidentFinding, IncidentMessage,
    Indicator, KindError, ObjectKind, OcsfEvent, RawRecord, Scenario,
};

use crate::EvalError;

/// How a file holds its objects.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Format {
    /// One JSON value.
    Json,
    /// One JSON value per non-blank line.
    Ndjson,
}

impl Format {
    pub(crate) fn of(path: &Path) -> Option<Self> {
        match path.extension().and_then(|e| e.to_str()) {
            Some("json") => Some(Self::Json),
            Some("ndjson") => Some(Self::Ndjson),
            _ => None,
        }
    }
}

/// One JSON value read from a file, or why it could not be read.
#[derive(Debug)]
pub(crate) struct Line {
    /// 1-based line number (always 1 for `.json`).
    pub(crate) line: usize,
    pub(crate) value: Result<Value, String>,
}

/// Read a file into lines. I/O failures are errors; undecodable content is a per-line problem.
pub(crate) fn read_lines(path: &Path, format: Format) -> Result<Vec<Line>, EvalError> {
    let text = match fs::read_to_string(path) {
        Ok(text) => text,
        Err(e) if e.kind() == ErrorKind::InvalidData => {
            return Ok(vec![Line {
                line: 1,
                value: Err("file is not valid UTF-8".to_owned()),
            }]);
        }
        Err(e) => return Err(EvalError::io(path, e)),
    };
    Ok(match format {
        Format::Json => vec![Line {
            line: 1,
            value: serde_json::from_str(&text).map_err(|e| format!("invalid JSON: {e}")),
        }],
        Format::Ndjson => text
            .lines()
            .enumerate()
            .filter(|(_, l)| !l.trim().is_empty())
            .map(|(n, l)| Line {
                line: n + 1,
                value: serde_json::from_str(l).map_err(|e| format!("invalid JSON: {e}")),
            })
            .collect(),
    })
}

/// The canonical-model type of a JSON value, per the schema's dispatch rule.
pub(crate) fn kind_of(value: &Value) -> Result<ObjectKind, KindError> {
    ObjectKind::of(value)
}

/// The identifier of a JSON object: `metadata.uid` for OCSF objects, else `id`.
pub(crate) fn id_of(value: &Value) -> Option<&str> {
    match kind_of(value) {
        Ok(kind) => kind.id_of(value),
        Err(_) => value.get("id").and_then(Value::as_str),
    }
}

/// Recursively collect `.json`/`.ndjson` files under `dir`, sorted. Symlinked directories
/// are not followed (no loops).
pub(crate) fn walk(dir: &Path, out: &mut Vec<PathBuf>) -> Result<(), EvalError> {
    let mut entries: Vec<(PathBuf, bool)> = Vec::new();
    for entry in fs::read_dir(dir).map_err(|e| EvalError::io(dir, e))? {
        let entry = entry.map_err(|e| EvalError::io(dir, e))?;
        let is_dir = entry
            .file_type()
            .map_err(|e| EvalError::io(entry.path(), e))?
            .is_dir();
        entries.push((entry.path(), is_dir));
    }
    entries.sort();
    for (path, is_dir) in entries {
        if is_dir {
            walk(&path, out)?;
        } else if path.is_file() && Format::of(&path).is_some() {
            out.push(path);
        }
    }
    Ok(())
}

/// A relative path that stays inside its base directory (no `..`, no root).
pub(crate) fn is_contained(rel: &str) -> bool {
    let path = Path::new(rel);
    !rel.is_empty()
        && path
            .components()
            .all(|c| matches!(c, Component::Normal(_) | Component::CurDir))
}

/// A canonical-model object parsed into its Rust type.
#[derive(Debug)]
pub(crate) enum Obj {
    Raw(Box<RawRecord>),
    Message(Box<IncidentMessage>),
    Event(Box<OcsfEvent>),
    DetectionFinding(Box<DetectionFinding>),
    IncidentFinding(Box<IncidentFinding>),
    Indicator(Box<Indicator>),
    Bundle(Box<IncidentBundle>),
    Entity(Box<Entity>),
    Analysis(Box<AnalysisNote>),
    Scenario(Box<Scenario>),
}

fn parse<T: DeserializeOwned>(value: Value) -> Result<Box<T>, serde_json::Error> {
    serde_json::from_value(value).map(Box::new)
}

impl Obj {
    pub(crate) fn parse(kind: ObjectKind, value: Value) -> Result<Self, serde_json::Error> {
        Ok(match kind {
            ObjectKind::RawRecord => Self::Raw(parse(value)?),
            ObjectKind::IncidentMessage => Self::Message(parse(value)?),
            ObjectKind::Event => Self::Event(parse(value)?),
            ObjectKind::DetectionFinding => Self::DetectionFinding(parse(value)?),
            ObjectKind::IncidentFinding => Self::IncidentFinding(parse(value)?),
            ObjectKind::Indicator => Self::Indicator(parse(value)?),
            ObjectKind::IncidentBundle => Self::Bundle(parse(value)?),
            ObjectKind::Entity => Self::Entity(parse(value)?),
            ObjectKind::AnalysisNote => Self::Analysis(parse(value)?),
            ObjectKind::Scenario => Self::Scenario(parse(value)?),
            // `ObjectKind` is non-exhaustive: a kind added in core must be added here.
            _ => {
                return Err(serde::de::Error::custom(
                    "object kind not supported by sentinel-eval",
                ));
            }
        })
    }

    pub(crate) fn id(&self) -> &str {
        match self {
            Self::Raw(o) => o.id.as_str(),
            Self::Message(o) => o.id.as_str(),
            Self::Event(o) => o.uid().as_str(),
            Self::DetectionFinding(o) => o.uid().as_str(),
            Self::IncidentFinding(o) => o.uid().as_str(),
            Self::Indicator(o) => o.id.as_str(),
            Self::Bundle(o) => o.id.as_str(),
            Self::Entity(o) => o.id.as_str(),
            Self::Analysis(o) => o.id.as_str(),
            Self::Scenario(o) => o.id.as_str(),
        }
    }

    pub(crate) fn kind(&self) -> ObjectKind {
        match self {
            Self::Raw(_) => ObjectKind::RawRecord,
            Self::Message(_) => ObjectKind::IncidentMessage,
            Self::Event(_) => ObjectKind::Event,
            Self::DetectionFinding(_) => ObjectKind::DetectionFinding,
            Self::IncidentFinding(_) => ObjectKind::IncidentFinding,
            Self::Indicator(_) => ObjectKind::Indicator,
            Self::Bundle(_) => ObjectKind::IncidentBundle,
            Self::Entity(_) => ObjectKind::Entity,
            Self::Analysis(_) => ObjectKind::AnalysisNote,
            Self::Scenario(_) => ObjectKind::Scenario,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn contained_paths() {
        assert!(is_contained("logs.ndjson"));
        assert!(is_contained("./data/logs.ndjson"));
        assert!(!is_contained("../logs.ndjson"));
        assert!(!is_contained("/etc/passwd"));
        assert!(!is_contained("a/../../b"));
        assert!(!is_contained(""));
    }
}
