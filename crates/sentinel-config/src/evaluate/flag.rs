//! One flag's evaluation (ADR 0015 §6.3 step 3): the first failing step ends it.
//! 1. set but forbidden in this environment: `forbidden_in_env`;
//! 2. the secret rules on this flag: both sources, a plain value in `prod`, the file (§4);
//! 3. not parseable as its type: `type_error`;
//! 4. not in `allowed_values`: `forbidden_value`;
//! 5. a type-specific check: `url_unsafe`, `restricted_path`, `ca_file_unsafe`, `log_level_refused`;
//! 6. unset but required: `required_missing`; otherwise unset: the default applies.

use std::path::Path;

use super::Ctx;
use super::vars::{Presence, Raw};
use crate::finding::Code;
use crate::profile::Environment;
use crate::registry::model::{Check, FlagEntry, FlagType};
use crate::registry::{DEV_INSECURE_FLAG, FILE_SUFFIX};
use crate::secret::{Secret, SecretFileError, ca_file_is_safe, is_restricted, read_secret_file};
use crate::summary::SecretSource;
use crate::value::{Facts, FlagValue, parse};

/// What one flag's evaluation produced.
#[derive(Debug, Default)]
pub(crate) struct FlagState {
    /// Given in the snapshot (under its name, its file form or an accepted alias), not empty.
    pub(crate) present: bool,
    /// Given and evaluated without error.
    pub(crate) value: Option<FlagValue>,
    /// The registry default for this environment, when the flag is unset.
    pub(crate) default: Option<FlagValue>,
    /// Some step failed.
    pub(crate) error: bool,
    /// Given as `<NAME>_FILE` and read without error (requirement `{flag, source: file}`).
    pub(crate) file_ok: bool,
    pub(crate) source: Option<SecretSource>,
    pub(crate) secret: Option<Secret>,
}

impl FlagState {
    /// The value or, when unset, the default; nothing when in error.
    pub(crate) fn effective(&self) -> Option<&FlagValue> {
        if self.error {
            None
        } else {
            self.value.as_ref().or(self.default.as_ref())
        }
    }
}

/// The names a flag's value is read from: its own, or an accepted deprecated alias's.
pub(crate) struct Names<'n> {
    pub(crate) value: &'n str,
    pub(crate) file: Option<String>,
}

/// Evaluate one flag. Findings go to `ctx` only when `owned`; an unowned flag is evaluated quietly
/// and its files are never opened.
pub(crate) fn evaluate_flag(
    ctx: &mut Ctx<'_>,
    entry: &FlagEntry,
    names: &Names<'_>,
    owned: bool,
) -> FlagState {
    let mut flag = Flag {
        ctx,
        entry,
        owned,
        state: FlagState::default(),
    };
    flag.run(names);
    flag.state
}

struct Flag<'c, 'a, 'e> {
    ctx: &'c mut Ctx<'a>,
    entry: &'e FlagEntry,
    owned: bool,
    state: FlagState,
}

impl Flag<'_, '_, '_> {
    fn report(&mut self, code: Code) {
        if self.owned {
            self.ctx.push(code, &self.entry.name, None);
        }
    }

    fn fail(&mut self, code: Code) {
        self.report(code);
        self.state.error = true;
    }

    fn run(&mut self, names: &Names<'_>) {
        let env = self.ctx.env;
        let rule = self.entry.env.get(env);
        let plain = self.ctx.vars.presence(names.value);
        let file = names
            .file
            .as_deref()
            .map_or(Presence::Absent, |n| self.ctx.vars.presence(n));
        self.state.present = plain.is_present() || file.is_present();
        self.state.source = Some(if file.is_present() {
            SecretSource::File
        } else if plain.is_present() {
            SecretSource::Env
        } else {
            SecretSource::Unset
        });
        if plain == Presence::Duplicate || file == Presence::Duplicate {
            self.state.error = true; // duplicate_env is reported once, on the name
            return;
        }
        if !plain.is_given() && !file.is_given() {
            if rule.required {
                self.report(Code::RequiredMissing);
            } else {
                self.state.default = rule.default.as_ref().map(FlagValue::from_literal);
            }
            return;
        }
        if rule.forbidden {
            return self.fail(Code::ForbiddenInEnv);
        }
        let raw = match (plain, file) {
            (Presence::Given(_), Presence::Given(_)) => return self.fail(Code::SecretBothSources),
            (Presence::Given(_), _) if self.entry.secret && env == Environment::Prod => {
                return self.fail(Code::SecretPlainInProd);
            }
            (Presence::Given(raw), _) => raw,
            (_, Presence::Given(path)) => {
                if let Some(secret) = self.read_file(path) {
                    let text = secret.expose().to_owned();
                    self.check_text(&text, Some(secret));
                }
                return;
            }
            _ => return,
        };
        match raw {
            Raw::Text(text) => {
                let secret = self.entry.secret.then(|| Secret::new(text.to_owned()));
                self.check_text(text, secret);
            }
            Raw::NotUtf8 => self.fail(Code::TypeError),
        }
    }

    /// Read `<NAME>_FILE` (§4). An unowned secret's file is never opened.
    fn read_file(&mut self, path: Raw<'_>) -> Option<Secret> {
        if !self.owned {
            self.state.error = true;
            return None;
        }
        let Raw::Text(path) = path else {
            self.fail(Code::SecretFileUnsafe);
            return None;
        };
        match read_secret_file(self.ctx.input.opener, Path::new(path), self.ctx.env) {
            Ok(secret) => {
                self.state.file_ok = true;
                Some(secret)
            }
            Err(SecretFileError::Restricted) => {
                self.fail(Code::RestrictedPath);
                None
            }
            Err(_) => {
                self.fail(Code::SecretFileUnsafe);
                None
            }
        }
    }

    /// Steps 3 to 5 on the text of a given value.
    fn check_text(&mut self, text: &str, secret: Option<Secret>) {
        let Some((value, facts)) = parse(self.entry, text) else {
            self.state.file_ok = false;
            return self.fail(Code::TypeError);
        };
        let rule = self.entry.env.get(self.ctx.env);
        if let Some(allowed) = &rule.allowed_values
            && !allowed.iter().any(|l| value.matches(l))
        {
            return self.fail(Code::ForbiddenValue);
        }
        if let Some(code) = self.type_check(&value, facts) {
            self.state.file_ok = false;
            return self.fail(code);
        }
        if self.entry.name == DEV_INSECURE_FLAG
            && value == FlagValue::Bool(true)
            && self.ctx.env == Environment::Dev
        {
            self.report(Code::InsecureDevTransport);
        }
        self.state.value = Some(value);
        self.state.secret = secret;
    }

    /// Step 5. `log_level_debug` is a warning: it is reported here and does not end the flag.
    fn type_check(&mut self, value: &FlagValue, facts: Facts) -> Option<Code> {
        match facts {
            Facts::Url(url) => {
                let unsafe_parts = !self.entry.secret && url.extras;
                let unlisted_proxy = self.entry.check == Some(Check::EgressProxy)
                    && value
                        .as_str()
                        .and_then(|text| crate::value::url(text, self.entry))
                        .is_none_or(|(u, _)| {
                            !self.ctx.registry.egress_proxy_hosts.contains(&u.host)
                        });
                (url.insecure && !self.ctx.dev_insecure || unsafe_parts || unlisted_proxy)
                    .then_some(Code::UrlUnsafe)
            }
            Facts::Log(levels) if self.ctx.env == Environment::Prod => {
                if levels.trace {
                    Some(Code::LogLevelRefused)
                } else {
                    if levels.debug {
                        self.report(Code::LogLevelDebug);
                    }
                    None
                }
            }
            Facts::None if self.entry.kind == FlagType::Path => self.path_check(value),
            Facts::Log(_) | Facts::None => None,
        }
    }

    /// Path flags: `restricted_path` (invariant 10), then `ca_file_unsafe` for a CA path. An unowned
    /// flag's path is not looked at.
    fn path_check(&self, value: &FlagValue) -> Option<Code> {
        let path = Path::new(value.as_str()?);
        if !self.owned {
            return None;
        }
        let opener = self.ctx.input.opener;
        if is_restricted(opener, path) {
            Some(Code::RestrictedPath)
        } else if self.entry.check == Some(Check::CaFile) && !ca_file_is_safe(opener, path) {
            Some(Code::CaFileUnsafe)
        } else {
            None
        }
    }
}

/// The file form of a secret's name.
pub(crate) fn file_name(entry: &FlagEntry, name: &str) -> Option<String> {
    entry.secret.then(|| format!("{name}{FILE_SUFFIX}"))
}
