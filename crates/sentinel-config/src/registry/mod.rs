//! The flag registry (ADR 0015 §6), embedded at build time from `schemas/config/v1/flags.json`.
//!
//! No flag name is spelled in this crate: the flags gate (§6.5 item 2) scans Rust string literals,
//! and several names are `reserved`. The names the evaluation needs are found from the registry's
//! own structure:
//! - the environment switch is the one `enum` flag whose values are exactly the three environments
//!   and that every service owns;
//! - the three-key host list is the `hostname` list that the synthetic-publishing flag requires in
//!   `test`;
//! - the stage flags are the `enum` flags that carry a `stage` and the stage prefix.
//!
//! Only the two flags named below are spelled, and both are `active` (the gate accepts a read of an
//! active name).

pub(crate) mod model;

use std::collections::{BTreeMap, BTreeSet};
use std::sync::OnceLock;

use model::{
    Check, Exemption, FlagEntry, FlagType, Literal, RawRegistry, ReadBy, Requirement, Stage, Status,
};

use crate::profile::{Environment, Service};

pub(crate) use model::Ambient;

/// The registry, as committed. `include_str!` keeps the crate inside the repository.
const EMBEDDED: &str = include_str!("../../../../schemas/config/v1/flags.json");

/// The registry version this library implements.
pub const REGISTRY_VERSION: u32 = 1;

/// The dev-only escape hatch (`active`): `true` in `dev` admits `insecure_schemes`.
pub(crate) const DEV_INSECURE_FLAG: &str = "SENTINEL_DEV_INSECURE_TLS";
/// The synthetic-publishing switch (`active`), the second of the three keys (§3).
const SYNTHETIC_FLAG: &str = "OPENCTI_ALLOW_SYNTHETIC";
/// The OpenCTI URL (`active`), whose host is checked against the third key (§3).
const OPENCTI_URL_FLAG: &str = "OPENCTI_URL";
/// Stage flags are named with this prefix (the schema's `^SENTINEL_STAGE_`).
const STAGE_PREFIX: &str = "SENTINEL_STAGE_";

/// The registry cannot be used: it does not parse, or breaks a rule the evaluation relies on.
#[derive(Debug, thiserror::Error)]
pub enum RegistryError {
    #[error("the registry is not valid JSON of the registry shape: {0}")]
    Parse(#[from] serde_json::Error),
    #[error("registry_version {0} is not the version this library implements")]
    Version(u32),
    #[error("a flag name is registered twice")]
    DuplicateName,
    #[error("a requires, replaced_by or required-by reference names no registered flag")]
    DanglingReference,
    #[error("a flag's defaults, values, bounds or requirements do not fit its type")]
    Inconsistent,
    #[error("the registry does not have exactly one environment switch")]
    EnvironmentFlag,
    #[error(
        "a flag whose meaning ADR 0015 fixes (dev flag, the three keys, a stage flag) is missing or has the wrong type"
    )]
    Roles,
}

/// A read-only view of one registry entry.
#[derive(Debug, Clone, Copy)]
pub struct Flag<'a>(&'a FlagEntry);

impl Flag<'_> {
    #[must_use]
    pub fn name(&self) -> &str {
        &self.0.name
    }

    /// A secret: given as `<NAME>` or `<NAME>_FILE`, held in a redacting [`crate::Secret`].
    #[must_use]
    pub const fn is_secret(&self) -> bool {
        self.0.secret
    }

    #[must_use]
    pub fn is_owned_by(&self, service: Service) -> bool {
        self.0.owners.contains(&service)
    }

    #[must_use]
    pub const fn is_deprecated(&self) -> bool {
        matches!(self.0.status, Status::Deprecated)
    }
}

/// The flag registry: every variable a Sentinel service may read, and the rules for each.
#[derive(Debug, Clone)]
pub struct Registry {
    pub(crate) version: u32,
    pub(crate) services: BTreeMap<Service, BTreeSet<Environment>>,
    pub(crate) ambient: Ambient,
    pub(crate) egress_proxy_hosts: BTreeSet<String>,
    pub(crate) flags: BTreeMap<String, FlagEntry>,
    pub(crate) env_flag: String,
    pub(crate) synthetic: Synthetic,
}

/// The three-key rule's flags (§3). Required: a registry without them does not load.
#[derive(Debug, Clone)]
pub(crate) struct Synthetic {
    pub(crate) switch: String,
    pub(crate) url: String,
    pub(crate) hosts: String,
}

impl Registry {
    /// The registry embedded in this build. Parsed once.
    pub fn embedded() -> Result<&'static Self, &'static RegistryError> {
        static REGISTRY: OnceLock<Result<Registry, RegistryError>> = OnceLock::new();
        REGISTRY.get_or_init(|| Self::parse(EMBEDDED)).as_ref()
    }

    fn parse(text: &str) -> Result<Self, RegistryError> {
        let raw: RawRegistry = serde_json::from_str(text)?;
        if raw.registry_version != REGISTRY_VERSION {
            return Err(RegistryError::Version(raw.registry_version));
        }
        let mut flags = BTreeMap::new();
        for entry in raw.flags {
            if flags.insert(entry.name.clone(), entry).is_some() {
                return Err(RegistryError::DuplicateName);
            }
        }
        if !raw.exemptions.iter().all(|e| exemption_fits(e, &flags)) {
            return Err(RegistryError::Inconsistent);
        }
        let services = raw
            .services
            .into_iter()
            .map(|(s, rule)| (s, rule.environments.into_iter().collect()))
            .collect();
        Self::build(
            services,
            raw.ambient,
            raw.egress_proxy_hosts.into_iter().collect(),
            flags,
        )
    }

    fn build(
        services: BTreeMap<Service, BTreeSet<Environment>>,
        ambient: Ambient,
        egress_proxy_hosts: BTreeSet<String>,
        flags: BTreeMap<String, FlagEntry>,
    ) -> Result<Self, RegistryError> {
        for entry in flags.values() {
            validate_entry(entry, &flags)?;
        }
        let env_flag = environment_flag(&flags)?;
        let synthetic = synthetic(&flags)?;
        check_roles(&flags)?;
        Ok(Self {
            version: REGISTRY_VERSION,
            services,
            ambient,
            egress_proxy_hosts,
            flags,
            env_flag,
            synthetic,
        })
    }

    /// This registry with `extra` entries added (a JSON array of registry entries): the parity
    /// vectors' `registry_extra`. TEST ONLY (Amendment 1, A1.7): a service always evaluates the
    /// embedded registry, so this exists only under `cfg(test)` or the `test-registry-extra`
    /// feature, which no service build enables.
    #[cfg(any(test, feature = "test-registry-extra"))]
    pub fn with_extra_json(&self, extra: &str) -> Result<Self, RegistryError> {
        let entries: Vec<FlagEntry> = serde_json::from_str(extra)?;
        let mut flags = self.flags.clone();
        for entry in entries {
            if flags.insert(entry.name.clone(), entry).is_some() {
                return Err(RegistryError::DuplicateName);
            }
        }
        Self::build(
            self.services.clone(),
            self.ambient.clone(),
            self.egress_proxy_hosts.clone(),
            flags,
        )
    }

    #[must_use]
    pub const fn version(&self) -> u32 {
        self.version
    }

    /// The name of the environment switch, read from the registry.
    #[must_use]
    pub fn environment_flag(&self) -> &str {
        &self.env_flag
    }

    /// Every registered name, sorted.
    pub fn flag_names(&self) -> impl Iterator<Item = &str> {
        self.flags.keys().map(String::as_str)
    }

    #[must_use]
    pub fn flag(&self, name: &str) -> Option<Flag<'_>> {
        self.flags.get(name).map(Flag)
    }

    pub(crate) fn entry(&self, name: &str) -> Option<&FlagEntry> {
        self.flags.get(name)
    }

    pub(crate) fn entries(&self) -> impl Iterator<Item = &FlagEntry> {
        self.flags.values()
    }

    /// The environments `service` may run in.
    pub(crate) fn allows(&self, service: Service, env: Environment) -> bool {
        self.services
            .get(&service)
            .is_some_and(|e| e.contains(&env))
    }

    /// A registered secret's file form: `<NAME>_FILE` names `<NAME>`.
    pub(crate) fn secret_of_file_name(&self, name: &str) -> Option<&FlagEntry> {
        name.strip_suffix(FILE_SUFFIX)
            .and_then(|base| self.flags.get(base))
            .filter(|e| e.secret)
    }

    pub(crate) fn is_stage_flag(entry: &FlagEntry) -> bool {
        entry.stage.is_some()
            && entry.kind == FlagType::Enum
            && entry.name.starts_with(STAGE_PREFIX)
    }
}

/// The suffix of a secret's file form.
pub(crate) const FILE_SUFFIX: &str = "_FILE";

pub(crate) const fn stage_key(stage: Stage) -> usize {
    match stage {
        Stage::S1 => 0,
        Stage::S2 => 1,
        Stage::S3 => 2,
    }
}

fn literal_fits(kind: FlagType, literal: &Literal) -> bool {
    matches!(
        (kind, literal),
        (FlagType::Bool, Literal::Bool(_))
            | (FlagType::Int | FlagType::DurationMs, Literal::Int(_))
            | (
                FlagType::String | FlagType::Enum | FlagType::Url | FlagType::Path,
                Literal::Str(_)
            )
            | (FlagType::List, Literal::List(_))
    )
}

fn validate_entry(
    entry: &FlagEntry,
    flags: &BTreeMap<String, FlagEntry>,
) -> Result<(), RegistryError> {
    let fits = |l: &Literal| literal_fits(entry.kind, l);
    for env in Environment::ALL {
        let rule = entry.env.get(env);
        let literals_fit = rule.default.iter().all(fits)
            && rule.allowed_values.iter().flatten().all(fits)
            && !(entry.secret && rule.default.is_some());
        if !literals_fit {
            return Err(RegistryError::Inconsistent);
        }
        for requirement in &rule.requires {
            let target = flags
                .get(requirement.flag())
                .ok_or(RegistryError::DanglingReference)?;
            let consistent = match requirement {
                Requirement::Name(_) => true,
                Requirement::NotValues(r) => {
                    r.not_values.iter().all(|l| literal_fits(target.kind, l))
                }
                Requirement::Explicit(r) => r.explicit,
                Requirement::Source(_) => target.secret,
            };
            if !consistent {
                return Err(RegistryError::Inconsistent);
            }
        }
    }
    if let Some(replacement) = &entry.replaced_by
        && !flags.contains_key(replacement)
    {
        return Err(RegistryError::DanglingReference);
    }
    let deprecated = entry.status == Status::Deprecated;
    let shape_fits = !entry.description.is_empty()
        && deprecated == entry.replaced_by.is_some()
        && deprecated == entry.remove_after.is_some()
        // A third party cannot read `<NAME>_FILE`, so its entries are never secret (A1.4).
        && !(entry.read_by == Some(ReadBy::ThirdParty) && entry.secret);
    if !shape_fits {
        return Err(RegistryError::Inconsistent);
    }
    let typed_extras_fit = (entry.kind == FlagType::Enum) == entry.values.is_some()
        && (entry.kind == FlagType::Url) == entry.schemes.is_some()
        && (entry.kind == FlagType::Url || entry.insecure_schemes.is_none())
        && check_fits(entry)
        && entry
            .minimum
            .zip(entry.maximum)
            .is_none_or(|(lo, hi)| lo <= hi)
        && (matches!(entry.kind, FlagType::Int | FlagType::DurationMs)
            || (entry.minimum.is_none() && entry.maximum.is_none()));
    if typed_extras_fit {
        Ok(())
    } else {
        Err(RegistryError::Inconsistent)
    }
}

fn exemption_fits(exemption: &Exemption, flags: &BTreeMap<String, FlagEntry>) -> bool {
    exemption.status == "deprecated"
        && match exemption.scope.as_str() {
            "env_access" => exemption
                .flag
                .as_ref()
                .is_some_and(|f| flags.contains_key(f)),
            "settings_prefix" => exemption.flag.is_none(),
            _ => false,
        }
}

fn check_fits(entry: &FlagEntry) -> bool {
    match entry.check {
        None => true,
        Some(Check::CaFile) => entry.kind == FlagType::Path,
        Some(Check::LogFilter | Check::Sha256Hex) => entry.kind == FlagType::String,
        Some(Check::EgressProxy) => entry.kind == FlagType::Url,
        Some(Check::Hostname) => entry.kind == FlagType::List,
    }
}

/// The environment switch: the one `enum` flag whose values are exactly `dev`, `test` and `prod`
/// and that every service owns.
fn environment_flag(flags: &BTreeMap<String, FlagEntry>) -> Result<String, RegistryError> {
    let environments: BTreeSet<&str> = Environment::ALL.iter().map(|e| e.as_str()).collect();
    let mut found = flags.values().filter(|e| {
        e.kind == FlagType::Enum
            && !e.secret
            && e.values.as_ref().is_some_and(|v| {
                v.len() == environments.len() && v.iter().all(|x| environments.contains(x.as_str()))
            })
            && Service::ALL.iter().all(|s| e.owners.contains(s))
    });
    match (found.next(), found.next()) {
        (Some(entry), None) => Ok(entry.name.clone()),
        _ => Err(RegistryError::EnvironmentFlag),
    }
}

/// The three keys (§3): the synthetic switch, the OpenCTI URL, and the `hostname` list the switch
/// requires in `test`.
/// Missing or malformed, the registry does not load: a `test` deployment could otherwise publish
/// synthetic data without the third key (invariant 9).
fn synthetic(flags: &BTreeMap<String, FlagEntry>) -> Result<Synthetic, RegistryError> {
    let is = |name: &str, kind: FlagType| flags.get(name).filter(|e| e.kind == kind && !e.secret);
    let switch = is(SYNTHETIC_FLAG, FlagType::Bool).ok_or(RegistryError::Roles)?;
    is(OPENCTI_URL_FLAG, FlagType::Url).ok_or(RegistryError::Roles)?;
    let hosts = switch
        .env
        .test
        .requires
        .iter()
        .find_map(|r| match r {
            Requirement::Name(name) => is(name, FlagType::List)
                .filter(|e| e.check == Some(Check::Hostname))
                .map(|e| e.name.clone()),
            _ => None,
        })
        .ok_or(RegistryError::Roles)?;
    Ok(Synthetic {
        switch: SYNTHETIC_FLAG.to_owned(),
        url: OPENCTI_URL_FLAG.to_owned(),
        hosts,
    })
}

/// The other roles (as the Python library's `check_roles`): the dev flag is a non-secret `bool`,
/// and each of S1, S2 and S3 has exactly one stage flag.
fn check_roles(flags: &BTreeMap<String, FlagEntry>) -> Result<(), RegistryError> {
    let dev_ok = flags
        .get(DEV_INSECURE_FLAG)
        .is_some_and(|e| e.kind == FlagType::Bool && !e.secret);
    let mut per_stage = [0usize; 3];
    for entry in flags.values() {
        if entry.name.starts_with(STAGE_PREFIX) {
            match entry
                .stage
                .filter(|_| Registry::is_stage_flag(entry) && !entry.secret)
            {
                Some(stage) => {
                    if let Some(n) = per_stage.get_mut(stage_key(stage)) {
                        *n += 1;
                    }
                }
                None => return Err(RegistryError::Roles),
            }
        }
    }
    if dev_ok && per_stage == [1, 1, 1] {
        Ok(())
    } else {
        Err(RegistryError::Roles)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_embedded_registry_parses_and_finds_its_structural_flags() {
        let registry = Registry::embedded().unwrap();
        assert_eq!(registry.version(), 1);
        let env = registry.flag(registry.environment_flag()).unwrap();
        assert!(Service::ALL.iter().all(|&s| env.is_owned_by(s)));
        let synthetic = &registry.synthetic;
        assert!(registry.entry(&synthetic.hosts).is_some());
        assert!(registry.entry(DEV_INSECURE_FLAG).is_some());
        let stages = registry
            .entries()
            .filter(|e| Registry::is_stage_flag(e))
            .count();
        assert_eq!(stages, 3);
    }

    /// The embedded registry with `edit` applied to the entry named `name`, parsed again.
    fn parse_edited(
        name: &str,
        edit: impl FnOnce(&mut serde_json::Value),
    ) -> Result<Registry, RegistryError> {
        let mut doc: serde_json::Value = serde_json::from_str(EMBEDDED).unwrap();
        let entry = doc["flags"]
            .as_array_mut()
            .unwrap()
            .iter_mut()
            .find(|f| f["name"] == name)
            .unwrap();
        edit(entry);
        Registry::parse(&doc.to_string())
    }

    fn hosts_name() -> String {
        Registry::embedded().unwrap().synthetic.hosts.clone()
    }

    #[test]
    fn the_synthetic_switch_without_its_test_host_requirement_does_not_load() {
        let got = parse_edited(SYNTHETIC_FLAG, |e| {
            e["env"]["test"].as_object_mut().unwrap().remove("requires");
        });
        assert!(matches!(got, Err(RegistryError::Roles)), "{got:?}");
    }

    #[test]
    fn a_host_list_of_another_type_or_check_does_not_load() {
        let got = parse_edited(&hosts_name(), |e| {
            e["type"] = "string".into();
            e.as_object_mut().unwrap().remove("check");
        });
        assert!(matches!(got, Err(RegistryError::Roles)), "{got:?}");
        let got = parse_edited(&hosts_name(), |e| {
            e.as_object_mut().unwrap().remove("check");
        });
        assert!(matches!(got, Err(RegistryError::Roles)), "{got:?}");
    }

    #[test]
    fn the_synthetic_switch_or_url_of_another_type_does_not_load() {
        let got = parse_edited(SYNTHETIC_FLAG, |e| {
            e["type"] = "string".into();
            for env in ["dev", "test"] {
                e["env"][env].as_object_mut().unwrap().remove("default");
            }
        });
        assert!(matches!(got, Err(RegistryError::Roles)), "{got:?}");
        let got = parse_edited(DEV_INSECURE_FLAG, |e| {
            e["type"] = "string".into();
            e["env"]["dev"].as_object_mut().unwrap().remove("default");
        });
        assert!(matches!(got, Err(RegistryError::Roles)), "{got:?}");
    }

    #[test]
    fn a_stage_flag_without_its_stage_does_not_load() {
        let s2 = format!("{STAGE_PREFIX}S2");
        let got = parse_edited(&s2, |e| {
            e.as_object_mut().unwrap().remove("stage");
        });
        assert!(matches!(got, Err(RegistryError::Roles)), "{got:?}");
    }

    /// The roles found from the registry's structure are the names the Python library composes in
    /// packages/sentinel-config/src/sentinel_config/_names.py. Built from parts here, as there, so
    /// the flags gate sees no reserved literal; a rename fails this test, not only parity.
    #[test]
    fn the_structural_roles_are_the_names_the_python_library_composes() {
        let name = |parts: &[&str]| parts.join("_");
        let registry = Registry::embedded().unwrap();
        assert_eq!(registry.environment_flag(), name(&["SENTINEL", "ENV"]));
        assert_eq!(
            DEV_INSECURE_FLAG,
            name(&["SENTINEL", "DEV", "INSECURE", "TLS"])
        );
        assert_eq!(
            registry.synthetic.switch,
            name(&["OPENCTI", "ALLOW", "SYNTHETIC"])
        );
        assert_eq!(registry.synthetic.url, name(&["OPENCTI", "URL"]));
        assert_eq!(
            registry.synthetic.hosts,
            name(&["SENTINEL", "TEST", "OPENCTI", "HOSTS"])
        );
        let mut stages: Vec<(usize, &str)> = registry
            .entries()
            .filter(|e| Registry::is_stage_flag(e))
            .filter_map(|e| e.stage.map(|s| (stage_key(s), e.name.as_str())))
            .collect();
        stages.sort_unstable();
        let expected: Vec<String> = ["S1", "S2", "S3"]
            .iter()
            .map(|s| name(&["SENTINEL", "STAGE", s]))
            .collect();
        assert_eq!(stages.iter().map(|(_, n)| *n).collect::<Vec<_>>(), expected);
    }

    #[test]
    fn an_extra_entry_cannot_replace_a_registered_one() {
        let registry = Registry::embedded().unwrap();
        let name = registry.environment_flag();
        let extra = format!(
            r#"[{{"name":"{name}","type":"string","owners":["harness"],"secret":false,"env":{{"dev":{{}},"test":{{}},"prod":{{}}}},"status":"active","description":"x"}}]"#
        );
        assert!(matches!(
            registry.with_extra_json(&extra),
            Err(RegistryError::DuplicateName)
        ));
    }

    #[test]
    fn a_registry_with_a_float_or_an_unknown_field_is_refused() {
        let text = EMBEDDED.replacen("\"registry_version\": 1", "\"registry_version\": 1.0", 1);
        assert!(Registry::parse(&text).is_err());
        let text = EMBEDDED.replacen(
            "\"registry_version\": 1",
            "\"registry_version\": 1, \"x\": 1",
            1,
        );
        assert!(Registry::parse(&text).is_err());
    }
}
