//! Evaluation, identical in both libraries (ADR 0015 §6.3 and Amendment 1):
//! 1. the snapshot: names that are not UTF-8, completeness, the environment switch;
//! 2. deprecation, which decides which aliases are accepted;
//! 3. every flag, owned ones reporting (`flag`);
//! 4. across flags and names (`cross`);
//! 5. findings sorted by (level, code, name, related), without duplicates; then the summary.

mod assemble;
mod cross;
mod flag;
mod vars;

use std::collections::BTreeMap;

use flag::{FlagState, Names, evaluate_flag, file_name};
use vars::{Presence, Raw, Vars};

use crate::finding::{Code, Finding, WHOLE_SNAPSHOT};
use crate::profile::{Environment, EnvironmentSource};
use crate::registry::model::Status;
use crate::registry::{DEV_INSECURE_FLAG, Registry};
use crate::{Evaluation, Input};

/// What every rule reads, and where findings go.
pub(crate) struct Ctx<'a> {
    pub(crate) registry: &'a Registry,
    pub(crate) input: &'a Input<'a>,
    pub(crate) vars: Vars<'a>,
    pub(crate) env: Environment,
    /// `dev` with the dev flag set to `true`: `insecure_schemes` are accepted.
    pub(crate) dev_insecure: bool,
    findings: Vec<Finding>,
}

impl Ctx<'_> {
    pub(crate) fn push(&mut self, code: Code, name: &str, related: Option<&str>) {
        let finding = Finding::new(code, name, related, &self.registry.env_flag, self.env);
        self.findings.push(finding);
    }
}

/// Evaluate `input` against `registry` (ADR 0015 §6.3). Never fails and never panics: every problem
/// is a finding, and [`Evaluation::exit_code`] is 78 when any is an error.
#[must_use]
pub fn evaluate<'a>(registry: &'a Registry, input: &'a Input<'a>) -> Evaluation {
    let vars = Vars::new(input.snapshot);
    let (env, source) = environment(&vars, &registry.env_flag);
    let dev_insecure = env == Environment::Dev
        && vars.presence(DEV_INSECURE_FLAG) == Presence::Given(Raw::Text("true"));
    let mut ctx = Ctx {
        registry,
        input,
        vars,
        env,
        dev_insecure,
        findings: Vec::new(),
    };
    let env_ok = snapshot_findings(&mut ctx, source);
    let aliases = cross::deprecation(&mut ctx);
    let states = flag_states(&mut ctx, &aliases);
    cross::requires(&mut ctx, &states);
    cross::synthetic_host(&mut ctx, &states);
    cross::foreign_secrets(&mut ctx);
    cross::names(&mut ctx);
    cross::requests(&mut ctx);
    let mut findings = std::mem::take(&mut ctx.findings);
    findings.sort();
    findings.dedup();
    assemble::evaluation(&ctx, findings, &states, source, env_ok)
}

/// The environment switch (§1): exactly `dev`, `test` or `prod`; unset or empty is `prod`;
/// anything else, or the name given twice, is evaluated as `prod`.
fn environment(vars: &Vars<'_>, env_flag: &str) -> (Environment, EnvironmentSource) {
    match vars.presence(env_flag) {
        Presence::Absent => (Environment::Prod, EnvironmentSource::Default),
        Presence::Given(Raw::Text(text)) => Environment::parse_exact(text)
            .map_or((Environment::Prod, EnvironmentSource::Invalid), |e| {
                (e, EnvironmentSource::Env)
            }),
        Presence::Duplicate | Presence::Given(Raw::NotUtf8) => {
            (Environment::Prod, EnvironmentSource::Invalid)
        }
    }
}

/// Findings about the snapshot and the switch. Returns whether the switch's own value stands (set
/// to a valid environment the service may run in).
fn snapshot_findings(ctx: &mut Ctx<'_>, source: EnvironmentSource) -> bool {
    let env_flag = ctx.registry.env_flag.clone();
    if ctx.vars.bad_names {
        ctx.push(Code::TypeError, WHOLE_SNAPSHOT, None);
    }
    if !ctx.input.snapshot.raw_block() {
        ctx.push(Code::SnapshotIncomplete, WHOLE_SNAPSHOT, None);
    }
    match source {
        EnvironmentSource::Default => ctx.push(Code::EnvDefaulted, &env_flag, None),
        EnvironmentSource::Invalid if ctx.vars.presence(&env_flag) != Presence::Duplicate => {
            ctx.push(Code::InvalidEnv, &env_flag, None);
        }
        EnvironmentSource::Invalid | EnvironmentSource::Env => {}
    }
    if ctx.registry.allows(ctx.input.service, ctx.env) {
        source == EnvironmentSource::Env
    } else {
        ctx.push(Code::ForbiddenInEnv, &env_flag, None);
        false
    }
}

/// Every non-deprecated flag but the switch, owned ones reporting. A replacement whose deprecated
/// alias was accepted reads the alias's names.
fn flag_states<'r>(
    ctx: &mut Ctx<'r>,
    aliases: &BTreeMap<String, String>,
) -> BTreeMap<&'r str, FlagState> {
    let registry = ctx.registry;
    let mut states = BTreeMap::new();
    for entry in registry.entries() {
        if entry.status == Status::Deprecated || entry.name == registry.env_flag {
            continue;
        }
        let read_as = aliases
            .get(&entry.name)
            .and_then(|old| registry.entry(old))
            .unwrap_or(entry);
        let names = Names {
            value: &read_as.name,
            file: file_name(entry, &read_as.name),
        };
        let owned = entry.owners.contains(&ctx.input.service);
        let state = evaluate_flag(ctx, entry, &names, owned);
        states.insert(entry.name.as_str(), state);
    }
    states
}
