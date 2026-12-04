//! The [`Evaluation`]: the summary (ADR 0015 §8), the service's typed values and its secrets.

use std::collections::BTreeMap;

use super::Ctx;
use super::flag::FlagState;
use crate::finding::Finding;
use crate::profile::EnvironmentSource;
use crate::registry::model::Status;
use crate::registry::{Registry, stage_key};
use crate::summary::{SecretSource, SnapshotSummary, Stages, Summary, sha256_hex};
use crate::value::FlagValue;
use crate::{Evaluation, Secret};

pub(super) fn evaluation(
    ctx: &Ctx<'_>,
    findings: Vec<Finding>,
    states: &BTreeMap<&str, FlagState>,
    source: EnvironmentSource,
    env_ok: bool,
) -> Evaluation {
    let service = ctx.input.service;
    let mut flags = BTreeMap::new();
    let mut secrets = BTreeMap::new();
    let mut secret_values = BTreeMap::new();
    let mut stage_values: [Option<String>; 3] = [None, None, None];
    let owned = ctx
        .registry
        .entries()
        .filter(|e| e.owners.contains(&service) && e.status != Status::Deprecated);
    for entry in owned {
        if entry.name == ctx.registry.env_flag {
            let value = env_ok.then(|| FlagValue::Str(ctx.env.as_str().to_owned()));
            flags.insert(entry.name.clone(), value);
            continue;
        }
        let Some(state) = states.get(entry.name.as_str()) else {
            continue;
        };
        if entry.secret {
            secrets.insert(
                entry.name.clone(),
                state.source.unwrap_or(SecretSource::Unset),
            );
            if let Some(secret) = state.secret.as_ref().filter(|_| !state.error) {
                secret_values.insert(entry.name.clone(), Secret::clone(secret));
            }
            continue;
        }
        let value = state.effective().cloned();
        if let (true, Some(stage)) = (Registry::is_stage_flag(entry), entry.stage)
            && let Some(slot) = stage_values.get_mut(stage_key(stage))
        {
            *slot = value
                .as_ref()
                .and_then(FlagValue::as_str)
                .map(str::to_owned);
        }
        flags.insert(entry.name.clone(), value);
    }
    let [s1, s2, s3] = stage_values;
    let summary = Summary {
        environment: ctx.env,
        environment_source: source,
        files: ctx
            .input
            .config_files
            .iter()
            .map(|(name, bytes)| (name.clone(), sha256_hex(bytes)))
            .collect(),
        flags,
        registry_version: ctx.registry.version(),
        secrets,
        service,
        snapshot: SnapshotSummary {
            raw_block: ctx.input.snapshot.raw_block(),
        },
        stages: Stages { s1, s2, s3 },
    };
    let values = summary
        .flags
        .iter()
        .filter_map(|(name, value)| value.clone().map(|v| (name.clone(), v)))
        .collect();
    Evaluation {
        findings,
        summary,
        values,
        secrets: secret_values,
    }
}
