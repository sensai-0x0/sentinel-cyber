//! Findings: the closed set of codes (ADR 0015 §9), their levels per environment (§2), the sort
//! order (§6.3 step 5) and the one line format (§1), which never prints a value.

use std::cmp::Ordering;
use std::fmt;

use crate::profile::Environment;

/// A finding's level. `Error` sorts first.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Level {
    Error,
    Warning,
}

impl Level {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Error => "error",
            Self::Warning => "warning",
        }
    }
}

macro_rules! codes {
    ($($variant:ident => $text:literal, $rule:literal;)*) => {
        /// The closed set of codes: 22 error codes and 4 warning-only codes (ADR 0015 §9).
        #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
        pub enum Code {
            $($variant,)*
        }

        impl Code {
            pub const ALL: &'static [Self] = &[$(Self::$variant,)*];

            #[must_use]
            pub const fn as_str(self) -> &'static str {
                match self {
                    $(Self::$variant => $text,)*
                }
            }

            /// The rule the finding reports, in words. Never holds a value.
            #[must_use]
            pub const fn rule(self) -> &'static str {
                match self {
                    $(Self::$variant => $rule,)*
                }
            }
        }
    };
}

codes! {
    InvalidEnv => "invalid_env", "the environment is not exactly dev, test or prod, so prod rules apply";
    DuplicateEnv => "duplicate_env", "the name is present more than once in the environment block";
    SnapshotIncomplete => "snapshot_incomplete", "the raw environment block could not be read, so duplicates cannot be detected";
    Unregistered => "unregistered", "the service asks for a name the registry does not give it";
    UnknownPrefixed => "unknown_prefixed", "an unregistered name with a registered prefix, in any casing";
    AmbientForbidden => "ambient_forbidden", "an ambient variable on the denylist, which third-party code reads by itself";
    ForbiddenInEnv => "forbidden_in_env", "set, but forbidden in this environment";
    TypeError => "type_error", "not parseable as the flag's type";
    ForbiddenValue => "forbidden_value", "a value outside this environment's allowed values";
    RequiredMissing => "required_missing", "required, but unset";
    RequiresUnmet => "requires_unmet", "a prerequisite of this flag is not met";
    UrlUnsafe => "url_unsafe", "an unsafe URL: a plain scheme without the dev flag, userinfo, a query, a fragment or an unlisted proxy host";
    RestrictedPath => "restricted_path", "the path resolves under restricted_ground_truth";
    CaFileUnsafe => "ca_file_unsafe", "the CA path is not a regular file, or is group- or world-writable";
    SecretBothSources => "secret_both_sources", "the secret is given both as a value and as a file";
    SecretPlainInProd => "secret_plain_in_prod", "prod accepts a secret only from a file";
    SecretFileUnsafe => "secret_file_unsafe", "the secret file is not a safe regular file with valid content";
    ForeignSecret => "foreign_secret", "another service's secret is present";
    DeprecatedName => "deprecated_name", "a deprecated name: set its replacement instead";
    DeprecatedConflict => "deprecated_conflict", "a deprecated name and its replacement have different values";
    LogLevelRefused => "log_level_refused", "trace logging is refused in prod";
    SyntheticHostUnlisted => "synthetic_host_unlisted", "the OpenCTI host is not on the list of test hosts";
    EnvDefaulted => "env_defaulted", "unset or empty, so prod applies";
    InsecureDevTransport => "insecure_dev_transport", "dev-only insecure transport is on";
    LogLevelDebug => "log_level_debug", "debug logging in prod";
    DeprecatedAlias => "deprecated_alias", "a deprecated name set beside its replacement with the same value";
}

impl Code {
    /// The level of this code in `env` (ADR 0015 §2): some errors are only warnings in `dev`, or in
    /// `dev` and `test`; four codes are always warnings.
    #[must_use]
    pub const fn level(self, env: Environment) -> Level {
        match self {
            Self::EnvDefaulted
            | Self::InsecureDevTransport
            | Self::LogLevelDebug
            | Self::DeprecatedAlias => Level::Warning,
            Self::UnknownPrefixed | Self::AmbientForbidden | Self::SnapshotIncomplete => {
                if matches!(env, Environment::Dev) {
                    Level::Warning
                } else {
                    Level::Error
                }
            }
            Self::ForeignSecret | Self::DeprecatedName => {
                if matches!(env, Environment::Prod) {
                    Level::Error
                } else {
                    Level::Warning
                }
            }
            _ => Level::Error,
        }
    }
}

impl fmt::Display for Code {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// The name of a finding about the whole snapshot.
pub const WHOLE_SNAPSHOT: &str = "*";

/// One finding: `[level, code, name, related]`, plus what the line needs to say which environment
/// it was evaluated in. Never holds a value.
#[derive(Debug, Clone)]
pub struct Finding {
    level: Level,
    code: Code,
    name: String,
    related: Option<String>,
    env_var: String,
    env: Environment,
}

impl Finding {
    pub(crate) fn new(
        code: Code,
        name: &str,
        related: Option<&str>,
        env_var: &str,
        env: Environment,
    ) -> Self {
        Self {
            level: code.level(env),
            code,
            name: name.to_owned(),
            related: related.map(str::to_owned),
            env_var: env_var.to_owned(),
            env,
        }
    }

    #[must_use]
    pub const fn level(&self) -> Level {
        self.level
    }

    #[must_use]
    pub const fn code(&self) -> Code {
        self.code
    }

    /// The variable or flag name; `*` for a finding about the whole snapshot.
    #[must_use]
    pub fn name(&self) -> &str {
        &self.name
    }

    #[must_use]
    pub fn related(&self) -> Option<&str> {
        self.related.as_deref()
    }

    /// `(level, code, name, related)`, the form the parity vectors compare.
    #[must_use]
    pub fn as_tuple(&self) -> (&'static str, &'static str, &str, Option<&str>) {
        (
            self.level.as_str(),
            self.code.as_str(),
            &self.name,
            self.related.as_deref(),
        )
    }

    fn key(&self) -> (Level, &'static str, &str, Option<&str>) {
        (
            self.level,
            self.code.as_str(),
            &self.name,
            self.related.as_deref(),
        )
    }
}

impl PartialEq for Finding {
    fn eq(&self, other: &Self) -> bool {
        self.key() == other.key()
    }
}

impl Eq for Finding {}

impl PartialOrd for Finding {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

/// By (level, code, name, related), with a null related first (ADR 0015 §6.3 step 5). Strings
/// compare by code point, as Python's do.
impl Ord for Finding {
    fn cmp(&self, other: &Self) -> Ordering {
        self.key().cmp(&other.key())
    }
}

/// `config <level> [<code>] <NAME>[ -> <RELATED>]: <rule> (SENTINEL_ENV=<env>)` (ADR 0015 §1), with
/// the environment variable's name taken from the registry and `<env>` the environment evaluated,
/// never the raw value. Anything in a name that is not printable ASCII is escaped as `\u{hex}`, so a
/// name cannot forge a line.
impl fmt::Display for Finding {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "config {} [{}] ",
            self.level.as_str(),
            self.code.as_str()
        )?;
        write_name(f, &self.name)?;
        if let Some(related) = &self.related {
            f.write_str(" -> ")?;
            write_name(f, related)?;
        }
        write!(f, ": {} (", self.code.rule())?;
        write_name(f, &self.env_var)?;
        write!(f, "={})", self.env.as_str())
    }
}

fn write_name(f: &mut fmt::Formatter<'_>, name: &str) -> fmt::Result {
    for c in name.chars() {
        if (' '..='~').contains(&c) {
            write!(f, "{c}")?;
        } else {
            write!(f, "{}", c.escape_unicode())?;
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    const ENV_VAR: &str = "THE_ENV";

    #[test]
    fn there_are_22_error_codes_and_4_warning_only_codes() {
        assert_eq!(Code::ALL.len(), 26);
        let warning_only = Code::ALL
            .iter()
            .filter(|c| {
                Environment::ALL
                    .iter()
                    .all(|&e| c.level(e) == Level::Warning)
            })
            .count();
        assert_eq!(warning_only, 4);
    }

    #[test]
    fn the_line_has_the_adr_format() {
        let f = Finding::new(
            Code::RequiresUnmet,
            "A_FLAG",
            Some("B_FLAG"),
            ENV_VAR,
            Environment::Test,
        );
        assert_eq!(
            f.to_string(),
            "config error [requires_unmet] A_FLAG -> B_FLAG: a prerequisite of this flag is not met (THE_ENV=test)"
        );
        let f = Finding::new(
            Code::EnvDefaulted,
            "THE_ENV",
            None,
            ENV_VAR,
            Environment::Prod,
        );
        assert_eq!(
            f.to_string(),
            "config warning [env_defaulted] THE_ENV: unset or empty, so prod applies (THE_ENV=prod)"
        );
    }

    #[test]
    fn a_name_cannot_forge_a_second_line() {
        let f = Finding::new(
            Code::UnknownPrefixed,
            "X\nconfig ok",
            None,
            ENV_VAR,
            Environment::Dev,
        );
        assert!(!f.to_string().contains('\n'));
    }

    #[test]
    fn findings_sort_by_level_code_name_then_related_with_null_first() {
        let mut v = [
            Finding::new(Code::UnknownPrefixed, "a", None, ENV_VAR, Environment::Dev),
            Finding::new(
                Code::RequiresUnmet,
                "S",
                Some("Z"),
                ENV_VAR,
                Environment::Prod,
            ),
            Finding::new(Code::RequiresUnmet, "S", None, ENV_VAR, Environment::Prod),
            Finding::new(Code::DuplicateEnv, "Z", None, ENV_VAR, Environment::Prod),
            Finding::new(
                Code::RequiresUnmet,
                "S",
                Some("A"),
                ENV_VAR,
                Environment::Prod,
            ),
        ];
        v.sort();
        let got: Vec<_> = v.iter().map(Finding::as_tuple).collect();
        assert_eq!(
            got,
            vec![
                ("error", "duplicate_env", "Z", None),
                ("error", "requires_unmet", "S", None),
                ("error", "requires_unmet", "S", Some("A")),
                ("error", "requires_unmet", "S", Some("Z")),
                ("warning", "unknown_prefixed", "a", None),
            ]
        );
    }
}
