//! Typed flag values and the per-type parsers (ADR 0015 §6.3 "Parsing", §6.6, Amendment 1 A1.3).
//! Every parser is strict: nothing is trimmed, and a control character is a `type_error`.

use std::collections::BTreeSet;
use std::fmt;

use serde::Serialize;

use crate::registry::model::{Check, FlagEntry, FlagType, Literal};

/// The largest magnitude an `int` may have, so every value is exact under RFC 8785 (2^53 − 1).
pub const MAX_SAFE_INT: i64 = 9_007_199_254_740_991;
/// The longest `duration_ms`: one day.
pub const MAX_DURATION_MS: i64 = 86_400_000;

/// A parsed, typed flag value. `List` items are sorted by code point, as the summary holds them.
/// `Debug` shows the type only: values are printed nowhere but the startup summary.
#[derive(Clone, PartialEq, Eq, Serialize)]
#[serde(untagged)]
pub enum FlagValue {
    Bool(bool),
    Int(i64),
    Str(String),
    List(Vec<String>),
}

impl FlagValue {
    #[must_use]
    pub const fn as_bool(&self) -> Option<bool> {
        match self {
            Self::Bool(b) => Some(*b),
            _ => None,
        }
    }

    #[must_use]
    pub const fn as_int(&self) -> Option<i64> {
        match self {
            Self::Int(i) => Some(*i),
            _ => None,
        }
    }

    #[must_use]
    pub fn as_str(&self) -> Option<&str> {
        match self {
            Self::Str(s) => Some(s),
            _ => None,
        }
    }

    #[must_use]
    pub fn as_list(&self) -> Option<&[String]> {
        match self {
            Self::List(items) => Some(items),
            _ => None,
        }
    }

    pub(crate) fn from_literal(literal: &Literal) -> Self {
        match literal {
            Literal::Bool(b) => Self::Bool(*b),
            Literal::Int(i) => Self::Int(*i),
            Literal::Str(s) => Self::Str(s.clone()),
            Literal::List(items) => Self::List(sorted(items.iter().cloned())),
        }
    }

    /// Equal to a registry literal (`allowed_values`, `not_values`); lists compare as sets.
    pub(crate) fn matches(&self, literal: &Literal) -> bool {
        *self == Self::from_literal(literal)
    }
}

impl fmt::Debug for FlagValue {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let kind = match self {
            Self::Bool(_) => "Bool",
            Self::Int(_) => "Int",
            Self::Str(_) => "Str",
            Self::List(_) => "List",
        };
        write!(f, "{kind}(<redacted>)")
    }
}

fn sorted(items: impl Iterator<Item = String>) -> Vec<String> {
    let mut v: Vec<String> = items.collect();
    v.sort();
    v
}

/// What the type step learned beyond the value, for the type-specific checks (§6.3 step 4).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Facts {
    None,
    Url(UrlFacts),
    Log(LogLevels),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct UrlFacts {
    /// The scheme is on `insecure_schemes`, not `schemes`.
    pub(crate) insecure: bool,
    /// Userinfo, a query or a fragment: refused on a URL that is not a secret.
    pub(crate) extras: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub(crate) struct LogLevels {
    pub(crate) trace: bool,
    pub(crate) debug: bool,
}

/// Parse `text` as `entry`'s type, with its `check`s that are type errors. `None` is `type_error`.
pub(crate) fn parse(entry: &FlagEntry, text: &str) -> Option<(FlagValue, Facts)> {
    if text.chars().any(|c| c.is_ascii_control()) {
        return None;
    }
    let plain = |v| Some((v, Facts::None));
    match entry.kind {
        FlagType::Bool => match text {
            "true" => plain(FlagValue::Bool(true)),
            "false" => plain(FlagValue::Bool(false)),
            _ => None,
        },
        FlagType::Int => int(text, entry, -MAX_SAFE_INT, MAX_SAFE_INT).and_then(plain),
        FlagType::DurationMs => int(text, entry, 0, MAX_DURATION_MS).and_then(plain),
        FlagType::Enum => entry
            .values
            .as_ref()
            .filter(|values| values.iter().any(|v| v == text))
            .and_then(|_| plain(FlagValue::Str(text.to_owned()))),
        FlagType::Path => text
            .starts_with('/')
            .then(|| (FlagValue::Str(text.to_owned()), Facts::None)),
        FlagType::List => list(text, entry.check == Some(Check::Hostname)).and_then(plain),
        FlagType::Url => {
            url(text, entry).map(|(_, facts)| (FlagValue::Str(text.to_owned()), Facts::Url(facts)))
        }
        FlagType::String => match entry.check {
            Some(Check::LogFilter) => {
                log_filter(text).map(|levels| (FlagValue::Str(text.to_owned()), Facts::Log(levels)))
            }
            Some(Check::Sha256Hex) => {
                is_sha256_hex(text).then(|| (FlagValue::Str(text.to_owned()), Facts::None))
            }
            _ => plain(FlagValue::Str(text.to_owned())),
        },
    }
}

/// `^-?(0|[1-9][0-9]*)$`, within `lo..=hi` and the entry's own `minimum`/`maximum`.
fn int(text: &str, entry: &FlagEntry, lo: i64, hi: i64) -> Option<FlagValue> {
    let digits = text.strip_prefix('-').unwrap_or(text);
    let shaped = match digits.as_bytes() {
        [b'0'] => true,
        [b'1'..=b'9', rest @ ..] => rest.iter().all(u8::is_ascii_digit),
        _ => false,
    };
    if !shaped {
        return None;
    }
    let value: i64 = text.parse().ok()?;
    let in_bounds = (lo..=hi).contains(&value)
        && entry.minimum.is_none_or(|m| value >= m)
        && entry.maximum.is_none_or(|m| value <= m);
    in_bounds.then_some(FlagValue::Int(value))
}

/// Comma-separated items, each non-empty, without whitespace, without duplicates; with the
/// `hostname` check, each a lower-case DNS host name without a wildcard.
fn list(text: &str, hostnames: bool) -> Option<FlagValue> {
    let mut seen = BTreeSet::new();
    for item in text.split(',') {
        let ok = !item.is_empty()
            && !item.chars().any(char::is_whitespace)
            && (!hostnames || is_hostname(item))
            && seen.insert(item);
        if !ok {
            return None;
        }
    }
    Some(FlagValue::List(
        seen.into_iter().map(str::to_owned).collect(),
    ))
}

/// `^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?(\.[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)*$`, at most 253.
pub(crate) fn is_hostname(text: &str) -> bool {
    text.len() <= 253
        && text.split('.').all(|label| {
            let b = label.as_bytes();
            let alnum = |c: &u8| c.is_ascii_lowercase() || c.is_ascii_digit();
            (1..=63).contains(&b.len())
                && b.first().is_some_and(alnum)
                && b.last().is_some_and(alnum)
                && b.iter().all(|c| alnum(c) || *c == b'-')
        })
}

fn is_sha256_hex(text: &str) -> bool {
    text.len() == 64
        && text
            .bytes()
            .all(|c| c.is_ascii_digit() || (b'a'..=b'f').contains(&c))
}

/// The parts of a URL the rules look at.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Url {
    /// Lower-cased: host names compare without case (the egress list, the test hosts).
    pub(crate) host: String,
}

/// `scheme://[userinfo@]host[:port][/path][?query][#fragment]`, printable ASCII only, with the
/// scheme on `schemes` or `insecure_schemes`, a non-empty host and a port, when given, of 0 to
/// 65535; anything else is a `type_error`. The split follows Python's `urlsplit` (the C4 parity
/// rules), except that a backslash is refused: WHATWG parsers read `\` as `/`, so a URL holding
/// one can name a different host to the client than to this check.
pub(crate) fn url(text: &str, entry: &FlagEntry) -> Option<(Url, UrlFacts)> {
    if !text.chars().all(|c| ('!'..='~').contains(&c)) || text.contains('\\') {
        return None;
    }
    let (scheme, rest) = text.split_once("://")?;
    let listed = |list: &Option<Vec<String>>| list.iter().flatten().any(|s| s == scheme);
    let insecure = if listed(&entry.schemes) {
        false
    } else if listed(&entry.insecure_schemes) {
        true
    } else {
        return None;
    };
    let end = rest.find(['/', '?', '#']).unwrap_or(rest.len());
    let (authority, tail) = rest.split_at(end);
    let (userinfo, host_port) = match authority.rsplit_once('@') {
        Some((_, hp)) => (true, hp),
        None => (false, authority),
    };
    let host = host_and_port(host_port)?.to_ascii_lowercase();
    let facts = UrlFacts {
        insecure,
        extras: userinfo || tail.contains(['?', '#']),
    };
    Some((Url { host }, facts))
}

/// The host of `host[:port]` or `[v6][:port]`. As `urlsplit`: the port follows the first colon
/// (or the closing bracket), may be empty, and is otherwise 0 to 65535; a bracketed host is an
/// IPv6 literal; brackets anywhere else are refused.
fn host_and_port(text: &str) -> Option<&str> {
    let (host, port) = if let Some(bracketed) = text.strip_prefix('[') {
        let (inside, after) = bracketed.split_once(']')?;
        let ok = inside.contains(':')
            && inside
                .chars()
                .all(|c| c.is_ascii_hexdigit() || c == ':' || c == '.');
        if !ok {
            return None;
        }
        let port = if after.is_empty() {
            ""
        } else {
            after.strip_prefix(':')?
        };
        (inside, port)
    } else {
        let (host, port) = text.split_once(':').unwrap_or((text, ""));
        if host.contains(['[', ']']) {
            return None;
        }
        (host, port)
    };
    let port_ok = port.is_empty()
        || (port.bytes().all(|c| c.is_ascii_digit()) && port.parse::<u16>().is_ok());
    (!host.is_empty() && port_ok).then_some(host)
}

/// The strict `SENTINEL_LOG` grammar (ADR 0015 §6.6), checked before any value reaches `tracing`:
/// ```text
/// filter    = directive *("," directive)
/// directive = level / target "=" level
/// level     = "trace" / "debug" / "info" / "warn" / "error" / "off"   ; lowercase only
/// target    = segment *( ("::" / ".") segment ) ; segment = [a-z_][a-z0-9_]*
/// ```
/// `None` is outside the grammar (`type_error`): a bare target, an upper- or mixed-case level, a
/// numeric level, an empty directive.
pub(crate) fn log_filter(text: &str) -> Option<LogLevels> {
    let mut levels = LogLevels::default();
    for directive in text.split(',') {
        let level = match directive.split_once('=') {
            Some((target, level)) => is_target(target).then_some(level)?,
            None => directive,
        };
        match level {
            "trace" => levels.trace = true,
            "debug" => levels.debug = true,
            "info" | "warn" | "error" | "off" => {}
            _ => return None,
        }
    }
    Some(levels)
}

fn is_target(text: &str) -> bool {
    text.split("::").all(|part| part.split('.').all(is_segment))
}

fn is_segment(text: &str) -> bool {
    let b = text.as_bytes();
    b.first()
        .is_some_and(|c| c.is_ascii_lowercase() || *c == b'_')
        && b.iter()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || *c == b'_')
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_log_grammar_accepts_levels_and_targets() {
        assert_eq!(log_filter("info"), Some(LogLevels::default()));
        assert_eq!(
            log_filter("warn,sentinel_pipeline::ingest=info,sentinel_cti.admission=error"),
            Some(LogLevels::default())
        );
        assert_eq!(
            log_filter("warn,x=trace,y=debug"),
            Some(LogLevels {
                trace: true,
                debug: true
            })
        );
    }

    #[test]
    fn the_log_grammar_refuses_what_tracing_would_widen() {
        for bad in [
            "x",
            "warn,sentinel_pipeline",
            "x=TRACE",
            "Info",
            "x=5",
            "5",
            "info,,x=warn",
            "",
            "Sentinel=info",
            "x::=info",
            "x..y=info",
            "x=info=debug",
            "1x=info",
            " info",
            "x =info",
        ] {
            assert_eq!(log_filter(bad), None, "{bad:?}");
        }
    }

    #[test]
    fn hostnames_are_lower_case_dns_names_without_wildcards() {
        assert!(is_hostname("opencti-test.example"));
        assert!(is_hostname("egress-proxy"));
        for bad in [
            "*.example",
            "Upper.example",
            "-a.example",
            "a-.example",
            "a..b",
            "",
            "a_b",
        ] {
            assert!(!is_hostname(bad), "{bad:?}");
        }
    }

    #[test]
    fn sha256_hex_is_64_lower_case_digits() {
        assert!(is_sha256_hex(&"0a".repeat(32)));
        assert!(!is_sha256_hex(&"0A".repeat(32)));
        assert!(!is_sha256_hex(&"0a".repeat(31)));
    }

    #[test]
    fn host_and_port_follow_urlsplit() {
        assert_eq!(host_and_port("opencti.example"), Some("opencti.example"));
        assert_eq!(host_and_port("127.0.0.1:8080"), Some("127.0.0.1"));
        assert_eq!(host_and_port("[::1]:443"), Some("::1"));
        assert_eq!(host_and_port("[::1]"), Some("::1"));
        assert_eq!(host_and_port("host:"), Some("host"));
        assert_eq!(host_and_port("host:0"), Some("host"));
        assert_eq!(host_and_port("a!b"), Some("a!b"));
        for bad in [
            "",
            ":80",
            "host:65536",
            "host:8x",
            "a:b:80",
            "[::1]x",
            "[zz]",
            "[]",
            "a[b",
        ] {
            assert_eq!(host_and_port(bad), None, "{bad:?}");
        }
    }

    fn url_entry() -> FlagEntry {
        serde_json::from_str(
            r#"{"name":"X_URL_FOR_TEST","type":"url","schemes":["https"],"owners":["harness"],"secret":false,"env":{"dev":{},"test":{},"prod":{}},"status":"active","description":"t"}"#,
        )
        .unwrap()
    }

    #[test]
    fn urls_are_printable_ascii_lower_case_scheme_and_lower_cased_host() {
        let e = url_entry();
        let host = |t: &str| url(t, &e).map(|(u, _)| u.host);
        assert_eq!(
            host("https://Host.Example"),
            Some("host.example".to_owned())
        );
        assert_eq!(host("https://h?x"), Some("h".to_owned()));
        for bad in [
            "HTTPS://h",
            "https://h/p a",
            "https://h/\u{e9}",
            "https://:80",
            "https://user@",
            "ftp://h",
            // A backslash is refused (WHATWG reads it as '/'): unlike Python's urlsplit.
            "https://h\\x",
            "https://evil.example\\@egress-proxy",
        ] {
            assert_eq!(host(bad), None, "{bad:?}");
        }
    }

    #[test]
    fn debug_never_shows_a_value() {
        assert_eq!(
            format!("{:?}", FlagValue::Str("marker".into())),
            "Str(<redacted>)"
        );
    }
}
