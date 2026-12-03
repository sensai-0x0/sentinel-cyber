//! Reading `.json` / `.ndjson` files and dispatching objects to UDM types by ID prefix.

use std::fs;
use std::io::ErrorKind;
use std::path::{Component, Path, PathBuf};

use serde::de::DeserializeOwned;
use serde_json::Value;

use sentinel_core::udm::{
    AnalysisNote, Entity, Event, Finding, IdKind, Incident, Indicator, LogEvent, Scenario,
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

/// The `id` of a JSON object, if it has a string one.
pub(crate) fn id_of(value: &Value) -> Option<&str> {
    value.get("id").and_then(Value::as_str)
}

/// The UDM kind an object claims through its `id` prefix.
pub(crate) fn kind_of(value: &Value) -> Option<IdKind> {
    id_of(value).and_then(IdKind::of)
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

/// A UDM object parsed into its Rust type.
#[derive(Debug)]
pub(crate) enum Obj {
    Log(LogEvent),
    Event(Event),
    Entity(Entity),
    Finding(Finding),
    Incident(Box<Incident>),
    Analysis(AnalysisNote),
    Indicator(Indicator),
    Scenario(Scenario),
}

fn parse<T: DeserializeOwned>(value: Value) -> Result<T, serde_json::Error> {
    serde_json::from_value(value)
}

impl Obj {
    pub(crate) fn parse(kind: IdKind, value: Value) -> Result<Self, serde_json::Error> {
        Ok(match kind {
            IdKind::Log => Self::Log(parse(value)?),
            IdKind::Event => Self::Event(parse(value)?),
            IdKind::Entity => Self::Entity(parse(value)?),
            IdKind::Finding => Self::Finding(parse(value)?),
            IdKind::Incident => Self::Incident(Box::new(parse(value)?)),
            IdKind::Analysis => Self::Analysis(parse(value)?),
            IdKind::Indicator => Self::Indicator(parse(value)?),
            IdKind::Scenario => Self::Scenario(parse(value)?),
        })
    }

    pub(crate) fn id(&self) -> &str {
        match self {
            Self::Log(o) => o.id.as_str(),
            Self::Event(o) => o.id.as_str(),
            Self::Entity(o) => o.id.as_str(),
            Self::Finding(o) => o.id.as_str(),
            Self::Incident(o) => o.id.as_str(),
            Self::Analysis(o) => o.id.as_str(),
            Self::Indicator(o) => o.id.as_str(),
            Self::Scenario(o) => o.id.as_str(),
        }
    }

    pub(crate) fn kind(&self) -> IdKind {
        match self {
            Self::Log(_) => IdKind::Log,
            Self::Event(_) => IdKind::Event,
            Self::Entity(_) => IdKind::Entity,
            Self::Finding(_) => IdKind::Finding,
            Self::Incident(_) => IdKind::Incident,
            Self::Analysis(_) => IdKind::Analysis,
            Self::Indicator(_) => IdKind::Indicator,
            Self::Scenario(_) => IdKind::Scenario,
        }
    }
}

/// Read an NDJSON file of one UDM type, strictly: any bad line is an input error.
pub(crate) fn read_typed<T: DeserializeOwned>(path: &Path) -> Result<Vec<T>, EvalError> {
    read_lines(path, Format::Ndjson)?
        .into_iter()
        .map(|l| {
            let value = l.value.map_err(|m| EvalError::input(path, l.line, m))?;
            serde_json::from_value(value).map_err(|e| EvalError::input(path, l.line, e.to_string()))
        })
        .collect()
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
