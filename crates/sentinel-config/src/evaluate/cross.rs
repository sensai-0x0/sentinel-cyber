//! Rules across flags and names (ADR 0015 §6.3 step 4, §6.4, §3, §5): deprecation, `requires`,
//! the three keys, foreign secrets, duplicate, unknown and ambient names, and requests.

use std::collections::BTreeMap;

use super::Ctx;
use super::flag::{FlagState, file_name};
use super::vars::Presence;
use crate::finding::Code;
use crate::profile::Environment;
use crate::registry::model::{FlagEntry, FlagType, Requirement, Status};
use crate::value::{FlagValue, url};

/// The prefixes of the registry's name rule (Amendment 1, A1.4). An unregistered name that starts
/// with one, in any casing (Unicode upper case, as Python's `str.upper`), is `unknown_prefixed`.
const PREFIXES: [&str; 5] = [
    "SENTINEL_",
    "OPENCTI_",
    "RABBITMQ_",
    "OPENSEARCH_",
    "CONNECTOR_",
];

/// What one name gives in the snapshot, in both forms; equal raw inputs compare equal.
fn given<'s>(ctx: &Ctx<'s>, entry: &FlagEntry) -> (Presence<'s>, Presence<'s>) {
    let file = file_name(entry, &entry.name).map_or(Presence::Absent, |n| ctx.vars.presence(&n));
    (ctx.vars.presence(&entry.name), file)
}

/// Deprecation (§6.4), for every deprecated entry the service owns. Returns the accepted aliases:
/// replacement name -> deprecated name, used when only the old name is given outside `prod`.
pub(crate) fn deprecation(ctx: &mut Ctx<'_>) -> BTreeMap<String, String> {
    let mut aliases = BTreeMap::new();
    let deprecated: Vec<&FlagEntry> = ctx
        .registry
        .entries()
        .filter(|e| e.status == Status::Deprecated && e.owners.contains(&ctx.input.service))
        .collect();
    for old in deprecated {
        let Some(new) = old
            .replaced_by
            .as_deref()
            .and_then(|n| ctx.registry.entry(n))
        else {
            continue;
        };
        let (old_plain, old_file) = given(ctx, old);
        let (new_plain, new_file) = given(ctx, new);
        let duplicated = [old_plain, old_file, new_plain, new_file].contains(&Presence::Duplicate);
        if duplicated || !(old_plain.is_given() || old_file.is_given()) {
            continue;
        }
        if new_plain.is_given() || new_file.is_given() {
            let code = if (old_plain, old_file) == (new_plain, new_file) {
                Code::DeprecatedAlias
            } else {
                Code::DeprecatedConflict
            };
            ctx.push(code, &old.name, Some(&new.name));
        } else {
            ctx.push(Code::DeprecatedName, &old.name, Some(&new.name));
            if ctx.env != Environment::Prod {
                aliases.insert(new.name.clone(), old.name.clone());
            }
        }
    }
    aliases
}

/// Whether a flag's `requires` apply (§6.3): on `bool` true, on an `enum` value other than `off`,
/// and on any other type when it is set (`0` included; a default is not set).
fn triggers(entry: &FlagEntry, state: &FlagState) -> bool {
    if state.error {
        return false;
    }
    match entry.kind {
        FlagType::Bool => state.effective() == Some(&FlagValue::Bool(true)),
        FlagType::Enum => state
            .effective()
            .and_then(FlagValue::as_str)
            .is_some_and(|v| v != "off"),
        _ => state.value.is_some(),
    }
}

/// `requires` for every flag the service owns that triggers.
pub(crate) fn requires(ctx: &mut Ctx<'_>, states: &BTreeMap<&str, FlagState>) {
    let none = FlagState::default();
    for (name, state) in states {
        let Some(entry) = ctx.registry.entry(name) else {
            continue;
        };
        if !entry.owners.contains(&ctx.input.service) || !triggers(entry, state) {
            continue;
        }
        for requirement in &entry.env.get(ctx.env).requires {
            let flag = requirement.flag();
            // A target the service does not own is unmet; one in error already blocks start, so
            // only `explicit` (which counts it present) looks at it.
            let target = states
                .get(flag)
                .filter(|_| {
                    ctx.registry
                        .entry(flag)
                        .is_some_and(|e| e.owners.contains(&ctx.input.service))
                })
                .unwrap_or(&none);
            if target.error && !matches!(requirement, Requirement::Explicit(_)) {
                continue;
            }
            match requirement {
                Requirement::Name(_) if !target.present && target.default.is_none() => {
                    ctx.push(Code::RequiresUnmet, name, Some(flag));
                }
                Requirement::NotValues(r)
                    if target
                        .effective()
                        .is_some_and(|v| r.not_values.iter().any(|l| v.matches(l))) =>
                {
                    ctx.push(Code::RequiresUnmet, name, Some(flag));
                }
                Requirement::Explicit(_) if !target.present => {
                    ctx.push(Code::RequiredMissing, flag, Some(name));
                }
                Requirement::Source(_) if !target.file_ok => {
                    ctx.push(Code::RequiresUnmet, name, Some(flag));
                }
                _ => {}
            }
        }
    }
}

/// The third key (§3): in `test`, with synthetic publishing on, the OpenCTI URL's host must be on
/// the test host list. A missing list is `requires_unmet`, reported by [`requires`].
pub(crate) fn synthetic_host(ctx: &mut Ctx<'_>, states: &BTreeMap<&str, FlagState>) {
    let Some(keys) = ctx.registry.synthetic.clone() else {
        return;
    };
    let owned = ctx
        .registry
        .entry(&keys.switch)
        .is_some_and(|e| e.owners.contains(&ctx.input.service));
    if ctx.env != Environment::Test || !owned {
        return;
    }
    let on = states
        .get(keys.switch.as_str())
        .and_then(FlagState::effective)
        == Some(&FlagValue::Bool(true));
    let hosts = states
        .get(keys.hosts.as_str())
        .and_then(|s| s.value.as_ref());
    let url_text = states
        .get(keys.url.as_str())
        .and_then(|s| s.value.as_ref())
        .and_then(FlagValue::as_str);
    let url_entry = ctx.registry.entry(&keys.url);
    let (Some(FlagValue::List(hosts)), Some(text), Some(url_entry)) = (hosts, url_text, url_entry)
    else {
        return;
    };
    let listed = url(text, url_entry).is_some_and(|(u, _)| hosts.contains(&u.host));
    if on && !listed {
        ctx.push(Code::SyntheticHostUnlisted, &keys.switch, Some(&keys.url));
    }
}

/// A registered secret the service does not own, present in either form (§2).
pub(crate) fn foreign_secrets(ctx: &mut Ctx<'_>) {
    let foreign: Vec<String> = ctx
        .registry
        .entries()
        .filter(|e| e.secret && !e.owners.contains(&ctx.input.service))
        .filter(|e| {
            // Empty means unset; a duplicate gets duplicate_env only.
            let (plain, file) = given(ctx, e);
            plain.is_given() || file.is_given()
        })
        .map(|e| e.name.clone())
        .collect();
    for name in foreign {
        ctx.push(Code::ForeignSecret, &name, None);
    }
}

/// Every name in the snapshot: duplicates, then, for an unregistered name, the ambient denylist
/// (§5) or the registered prefixes. An ambient name gets one finding, `ambient_forbidden`.
pub(crate) fn names(ctx: &mut Ctx<'_>) {
    let names: Vec<(&str, usize)> = ctx.vars.names().collect();
    for (name, count) in names {
        if count > 1 {
            // A duplicated name gets this finding and no other.
            ctx.push(Code::DuplicateEnv, name, None);
            continue;
        }
        let registered =
            ctx.registry.entry(name).is_some() || ctx.registry.secret_of_file_name(name).is_some();
        if registered {
            continue;
        }
        if is_ambient(ctx, name) {
            ctx.push(Code::AmbientForbidden, name, None);
        } else if PREFIXES.iter().any(|p| name.to_uppercase().starts_with(p)) {
            ctx.push(Code::UnknownPrefixed, name, None);
        }
    }
}

/// The ambient denylist: exact names, `any_case` names in any casing (Unicode upper case, as
/// Python's `str.upper`), and case-sensitive prefixes and suffixes of names that are not registered
/// (the caller has already skipped registered names).
fn is_ambient(ctx: &Ctx<'_>, name: &str) -> bool {
    let a = &ctx.registry.ambient;
    a.exact.iter().any(|n| n == name)
        || a.any_case.contains(&name.to_uppercase())
        || a.prefixes.iter().any(|p| name.starts_with(p.as_str()))
        || a.suffixes_unregistered
            .iter()
            .any(|s| name.ends_with(s.as_str()))
}

/// A name the service asks for that the registry does not give it (§6.3 step 4).
pub(crate) fn requests(ctx: &mut Ctx<'_>) {
    let unregistered: Vec<String> = ctx
        .input
        .requests
        .iter()
        .filter(|n| {
            ctx.registry
                .entry(n)
                .is_none_or(|e| !e.owners.contains(&ctx.input.service))
        })
        .cloned()
        .collect();
    for name in unregistered {
        ctx.push(Code::Unregistered, &name, None);
    }
}
