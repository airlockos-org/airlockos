//! Combine setup adapter receipts without treating logs as execution authority.

mod boot;
pub(crate) mod tasks;
mod wire;

pub(crate) use boot::{BootConfiguration, BootReport, BootScope, CombinedBoot};

pub(crate) use airlock_nix_core::configuration::setup::SetupSchema as Schema;
pub(super) use wire::{Action, ActionKind, VmAction};
pub(crate) use wire::{Counts, Mode, Phase, Scope, SetupEvent, SetupPaths, SetupReport};

use super::wire::{BootDomain, TopologyDomains};
use crate::{model::CheckStatus, state::Release};
use airlock_deployment_core::setup as verified;
use anyhow::{Context, Result, ensure};
use serde::{Deserialize, Serialize, de::DeserializeOwned};
use serde_json::Value;
use std::{
    fs,
    io::Write,
    path::{Path, PathBuf},
};

/// Expected setup identity, constructed from coordinator-owned invocation and configuration inputs.
pub(crate) struct ExpectedSetup {
    // Invocation propagated to setup and its helpers.
    run: crate::model::TransactionId,
    // Content identity of the effective topology rather than its filename.
    topology: airlock_nix_core::identity::LockHash,
    // Scope requested by the invoking coordinator.
    scope: Scope,
    /// Typed guest declarations used to derive task coverage independently of the report.
    topology_input: TopologyDomains<BootDomain>,
}

/// Checked evidence from the finalized setup report for this invocation.
pub(crate) struct CompletedSetup {
    // Verus-checked binding to the run, topology, scope and complete task set.
    evidence: verified::CompletedSetup,
    // Report retained after the completion check.
    report: Box<SetupReport>,
}

impl ExpectedSetup {
    /// Bind the current attempt to the complete effective setup input.
    pub(crate) fn new(run: crate::model::TransactionId, topology: &Value) -> Result<Self> {
        Ok(Self {
            run,
            topology: fingerprint(topology)?,
            scope: Scope::All,
            topology_input: TopologyDomains::deserialize(topology)?,
        })
    }

    /// Bind setup to the captured release and its typed task inputs.
    pub(crate) fn for_release(run: crate::model::TransactionId, release: &Release) -> Result<Self> {
        Ok(Self {
            run,
            topology: fingerprint(release.topology_document())?,
            scope: Scope::All,
            topology_input: TopologyDomains::deserialize(release.setup_topology())?,
        })
    }

    /// Allocate a fresh setup invocation independently of process ID reuse and wall-clock changes.
    pub(crate) fn fresh(topology: &Value) -> Result<Self> {
        Self::new(fresh_id()?, topology)
    }

    /// Retain the requested boot partition without confusing it with the whole topology.
    pub(crate) fn scoped(mut self, scope: Scope) -> Self {
        self.scope = scope;
        self
    }

    /// Share the same snapshot and invocation with every in-process task.
    pub(super) fn tasks<'a>(&'a self, directory: &'a Path, apply: bool) -> tasks::Run<'a> {
        tasks::Run {
            directory,
            id: &self.run,
            hash: &self.topology,
            topology: &self.topology_input,
            apply,
        }
    }

    /// Environment value propagated to the invoked native setup program.
    pub(crate) fn run(&self) -> &str {
        self.run.as_str()
    }

    /// Decode once and require same-run, same-configuration, applied final completion.
    pub(crate) fn complete(&self, path: &Path) -> Result<CompletedSetup> {
        self.check(crate::state::read(path)?)
    }

    /// Check a captured report so the publisher can retain the exact verified bytes.
    pub(crate) fn check(&self, report: SetupReport) -> Result<CompletedSetup> {
        ensure!(
            report.scope == self.scope && report.rust_reconciled.as_ref() == Some(&report.run_id),
            "setup did not finalize the complete requested configuration"
        );
        let pending = report.evidence().pending;
        let domains = tasks::domains(&self.topology_input, self.scope)?;
        let outcomes = report
            .task_results
            .iter()
            .map(tasks::Outcome::verified)
            .collect::<Vec<_>>();
        let evidence = verified::CompletedSetup::check_tasks(
            self.run.as_str(), self.topology.as_str(), self.scope.as_str(),
            report.evidence(), &domains, &outcomes,
        )
        .with_context(|| format!("setup left failed, unsupported, deferred or mismatched work: run={run} expected={expected} topology={topology} expected_topology={expected_topology} scope={scope:?} status={status:?} mode={mode:?} phase={phase:?} pending={pending} unsupported={unsupported} deferred={deferred:?}",
            run = report.run_id.as_str(), expected = self.run.as_str(), topology = report.topology_hash,
            expected_topology = self.topology, scope = report.scope, status = report.status, mode = report.mode,
            phase = report.phase, unsupported = report.counts.unsupported_domains_count,
            deferred = report.restart_actions.iter().map(|event| (&event.kind, &event.field)).collect::<Vec<_>>()))?;
        Ok(CompletedSetup {
            evidence,
            report: Box::new(report),
        })
    }
}

impl CompletedSetup {
    /// Prevent downstream progress from substituting another attempt or effective configuration.
    pub(crate) fn require(&self, expected: &ExpectedSetup) -> Result<()> {
        ensure!(
            self.evidence.matches(
                expected.run.as_str(),
                expected.topology.as_str(),
                expected.scope.as_str()
            ),
            "setup completion belongs to another attempt or configuration"
        );
        Ok(())
    }

    /// Hand boot reporting the exact report that established completion for this invocation.
    pub(crate) fn into_boot_report(self, expected: &ExpectedSetup) -> Result<BootReport> {
        self.require(expected)?;
        ensure!(
            !self.report.diagnostics.contains_key("boot_outcome"),
            "reserved boot outcome in helper report"
        );
        Ok(BootReport::Applied(self.report))
    }
}

/// Revoke earlier completion before invoking a helper that must publish a fresh result.
pub(crate) fn clear_result(path: &Path) -> Result<()> {
    match fs::remove_file(path) {
        Ok(()) => Ok(()),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(error) => Err(error.into()),
    }
}

/// Hash the complete decoded setup configuration using deterministic JSON serialization.
/// This new protocol is independent of legacy Python-compatible approval fingerprints.
pub(crate) fn fingerprint(topology: &Value) -> Result<airlock_nix_core::identity::LockHash> {
    use sha2::{Digest, Sha256};
    Ok(format!("{:x}", Sha256::digest(serde_json::to_vec(topology)?)).parse()?)
}

/// Append one informational Rust reconciliation event to the current setup log.
pub(super) fn append(directory: &Path, file: &str, event: &impl Serialize) -> Result<()> {
    fs::create_dir_all(directory)?;
    let mut output = fs::OpenOptions::new()
        .append(true)
        .create(true)
        .open(directory.join(file))?;
    let mut line = serde_json::to_vec(event)?;
    line.push(b'\n');
    output.write_all(&line)?;
    Ok(())
}

/// Read complete JSONL events; malformed evidence must not silently become success.
fn lines<T: DeserializeOwned>(path: &Path) -> Result<Vec<T>> {
    if !path.try_exists()? {
        return Ok(Vec::new());
    }
    fs::read_to_string(path)?
        .lines()
        .filter(|line| !line.is_empty())
        .map(|line| airlock_nix_core::state::parse_json(line.as_bytes(), path).map_err(Into::into))
        .collect()
}

/// Merge diagnostic helper reports and require independent task outcomes for a final result.
/// Finalization is idempotent; it never changes VM or storage state.
pub(super) fn finalize(path: &Path) -> Result<()> {
    let mut root: SetupReport = crate::state::read(path)?;
    finalize_attempt(path, &mut root)
}

/// Keep the session's original task and invocation identity through aggregation.
pub(super) fn finalize_attempt(path: &Path, root: &mut SetupReport) -> Result<()> {
    let directory = path.parent().context("setup result directory")?;
    let run = root.run_id.clone();
    if root.rust_reconciled.as_ref() == Some(&run) {
        return Ok(());
    }
    let evidence = helpers(directory, root)?;
    let evidence = actions(directory, root, evidence)?;
    let evidence = outcomes(directory, root, evidence)?;
    root.status = if evidence.passed {
        CheckStatus::Passed
    } else {
        CheckStatus::Failed
    };
    root.mode = if evidence.applied {
        Mode::Apply
    } else {
        Mode::Plan
    };
    root.restart_required = evidence.pending;
    root.counts.unsupported_domains_count = evidence.unsupported;
    root.rust_reconciled = Some(run);
    save(path, root)?;
    tasks::publish(directory, root)?;
    if root.phase == Phase::PrepareOnly {
        save(&directory.join("setup-prepare.json"), root)?;
    }
    Ok(())
}

/// Only the verified merge can combine the invocation identities and blockers.
fn merge_helper(
    root: &mut SetupReport,
    evidence: verified::Evidence,
    child: SetupReport,
) -> Result<verified::Evidence> {
    let merged = evidence
        .merge(&child.evidence())
        .context("setup evidence belongs to another run or configuration, or overflows")?;
    root.counts.add(&child.counts)?;
    root.live_actions.extend(child.live_actions);
    root.restart_actions.extend(child.restart_actions);
    root.unsupported_domains.extend(child.unsupported_domains);
    Ok(merged)
}

/// Process each detailed report once, retaining the original attempt status throughout.
fn helpers(directory: &Path, root: &mut SetupReport) -> Result<verified::Evidence> {
    let mut evidence = root.evidence();
    if root.phase == Phase::FinishOnly {
        let prepared: SetupReport = crate::state::read(&directory.join("setup-prepare.json"))?;
        ensure!(
            prepared.phase == Phase::PrepareOnly && prepared.scope == root.scope,
            "setup preparation has the wrong phase or scope"
        );
        evidence = merge_helper(root, evidence, prepared)?;
    }
    let mut seen = std::collections::BTreeSet::new();
    for helper in lines::<String>(&directory.join("rust-setup-helpers.jsonl"))? {
        let name = helper.as_str();
        ensure!(
            !name.is_empty() && !name.contains('/') && name != "." && name != "..",
            "invalid helper receipt path"
        );
        ensure!(seen.insert(name.to_owned()), "duplicate helper receipt");
        let receipt = directory.join(name).join("setup-config.json");
        // Missing receipts are expected only when collecting diagnostics for a failed run.
        if root.status != CheckStatus::Passed && !receipt.try_exists()? {
            continue;
        }
        let child: SetupReport =
            crate::state::read(&receipt).context("missing or invalid helper receipt")?;
        ensure!(
            matches!(child.phase, Phase::BackendOnly | Phase::DevicesOnly),
            "helper has the wrong setup phase"
        );
        evidence = merge_helper(root, evidence, child)?;
    }
    ensure!(
        root.status != CheckStatus::Passed || evidence.passed,
        "helper did not complete successfully"
    );
    Ok(evidence)
}

/// Preserve deferred settings from the common reconciler even without a helper report.
fn actions(
    directory: &Path,
    root: &mut SetupReport,
    mut evidence: verified::Evidence,
) -> Result<verified::Evidence> {
    for event in lines::<VmAction>(&directory.join("rust-vm-actions.jsonl"))? {
        if event.action != Action::Defer {
            let counter = event.kind.counter(&mut root.counts);
            *counter = counter.checked_add(1).context("setup count overflow")?;
        }
        let pending = event.pending();
        let mut event = event.into_setup_event();
        root.live_actions.push(event.clone());
        evidence = evidence.with_pending(pending);
        if pending {
            event.require_restart();
            root.restart_actions.push(event);
        }
    }
    Ok(evidence)
}

/// A successful final phase must account for every independently selected task.
fn outcomes(
    directory: &Path,
    root: &mut SetupReport,
    mut evidence: verified::Evidence,
) -> Result<verified::Evidence> {
    if !evidence.final_phase || !evidence.passed {
        return Ok(evidence);
    }
    let topology = root
        .topology
        .as_deref()
        .context("setup topology path is missing")?;
    let topology = crate::state::configuration(topology)?;
    ensure!(
        fingerprint(&topology)? == root.topology_hash,
        "setup topology changed before finalization"
    );
    let boot = super::wire::TopologyDomains::deserialize(&topology)?;
    let required = tasks::required(&boot, root.scope)?;
    root.task_results = tasks::collect(directory, &required)?;
    for outcome in &root.task_results {
        let task = outcome.verified().evidence;
        // Detailed reports already contribute totals. Compact snapshots can restore
        // blockers after lost logs, but must not count the same work twice.
        let unsupported = evidence.unsupported.max(task.unsupported);
        evidence = evidence
            .merge(&task)
            .context("setup task belongs to another run or topology")?;
        evidence.unsupported = unsupported;
    }
    Ok(evidence)
}

impl SetupReport {
    /// Validate the exact topology being published and preserve all outstanding work.
    pub(crate) fn require_standalone(&self, topology: &Value, scope: Scope) -> Result<()> {
        ensure!(
            self.rust_reconciled.as_ref() == Some(&self.run_id)
                && self.scope == scope
                && fingerprint(topology)? == self.topology_hash,
            "standalone setup report differs from the finalized topology or scope"
        );
        let boot = TopologyDomains::deserialize(topology)?;
        let domains = tasks::domains(&boot, scope)?;
        let outcomes = self
            .task_results
            .iter()
            .map(tasks::Outcome::verified)
            .collect::<Vec<_>>();
        ensure!(
            verified::tasks::standalone(&self.evidence(), &domains, &outcomes),
            "standalone setup requires applied outcomes for every requested task"
        );
        Ok(())
    }
}

/// Manual setup helpers publish one receipt for a VM and phase in the current run.
#[derive(Clone, Copy)]
pub(super) enum Adapter {
    Backend,
    Devices,
}

impl Adapter {
    pub(super) fn flag(self) -> &'static str {
        match self {
            Self::Backend => "--backend-only",
            Self::Devices => "--devices-only",
        }
    }

    fn name(self, run: &str, domain: &str) -> String {
        format!("vm-{run}-{domain}-{mode}", mode = self.flag())
    }

    pub(super) fn receipt(
        self,
        directory: &Path,
        run: tasks::Run<'_>,
        domain: &str,
    ) -> Result<SetupReport> {
        let report: SetupReport = crate::state::read(&directory.join("setup-config.json"))?;
        let (phase, kind) = match self {
            Self::Backend => (Phase::BackendOnly, tasks::Kind::Backend),
            Self::Devices => (Phase::DevicesOnly, tasks::Kind::Devices),
        };
        let task = tasks::Task::Vm {
            domain: domain.parse()?,
            kind,
        };
        let mode = if run.apply { Mode::Apply } else { Mode::Plan };
        ensure!(
            &report.run_id == run.id
                && &report.topology_hash == run.hash
                && report.scope == Scope::Single
                && report.rust_reconciled.as_ref() == Some(run.id)
                && report.phase == phase
                && report.mode == mode
                && report.status == CheckStatus::Passed
                && report.task.as_ref() == Some(&task),
            "unexpected setup helper receipt"
        );
        Ok(report)
    }
}

/// Children share the explicit parent identity. A standalone invocation gets a fresh ID.
pub(super) fn invocation_id() -> Result<crate::model::TransactionId> {
    match std::env::var("AIRLOCK_SETUP_RUN_ID") {
        Ok(id) => id.try_into(),
        Err(std::env::VarError::NotPresent) => fresh_id(),
        Err(error) => Err(error.into()),
    }
}

fn fresh_id() -> Result<crate::model::TransactionId> {
    use std::io::Read;
    let mut bytes = [0u8; 16];
    fs::File::open("/dev/urandom")?.read_exact(&mut bytes)?;
    u128::from_ne_bytes(bytes).to_string().try_into()
}

/// Allocate one child directory tied to the parent run, VM and responsibility.
pub(super) fn helper_directory_for(
    root: &Path,
    domain: &str,
    mode: Adapter,
    run: &crate::model::TransactionId,
) -> Result<PathBuf> {
    let _: airlock_nix_core::identity::GuestName = domain.parse()?;
    let run = run.as_str();
    ensure!(
        run.bytes().all(|b| b.is_ascii_digit()) && !run.is_empty(),
        "invalid setup run ID"
    );
    let name = mode.name(run, domain);
    let directory = root.join(&name);
    fs::create_dir_all(&directory)?;
    clear_result(&directory.join("setup-config.json"))?;
    append(root, "rust-setup-helpers.jsonl", &name)?;
    Ok(directory)
}

/// Persist completion evidence for subsequent setup and apply stages.
/// These receipts do not grant deployment approval.
pub(crate) fn save(path: &Path, value: &impl serde::Serialize) -> Result<()> {
    let mut bytes = serde_json::to_vec_pretty(value)?;
    bytes.push(b'\n');
    ensure!(
        bytes.len() as u64 <= crate::state::LIMIT,
        "setup evidence exceeds size limit"
    );
    crate::store::replace_record(path, &bytes, 0o600)
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    /// A minimal receipt keeps each merge boundary and run identity explicit.
    fn receipt(root: &Path, phase: &str) -> Value {
        let topology = json!({"schema":"test", "domains":{}});
        fs::write(
            root.join("topology.json"),
            serde_json::to_vec(&topology).unwrap(),
        )
        .unwrap();
        let mut value = serde_json::to_value(Counts::default()).unwrap();
        for (key, field) in json!({"schema":"airlock.setup-config.v1", "mode":"apply", "scope":"all",
            "topology_hash":fingerprint(&topology).unwrap(), "topology":root.join("topology.json"), "run_id":"123", "phase":phase, "status":"passed", "prefs_changed":1,
            "reason":"fixture completed", "live_actions":[{"type":"global-pref","action":"set"}], "restart_actions":[],
            "unsupported_domains":[], "restart_required":false}).as_object().unwrap() {
            value[key] = field.clone();
        }
        if matches!(phase, "all" | "prepare-only") {
            tasks::prepared(root, &serde_json::from_value(value.clone()).unwrap()).unwrap();
        }
        value
    }

    /// Preparation, one child and Rust changes are counted once across repeated finalization.
    #[test]
    fn merges_preparation_and_helpers_without_losing_restart_evidence() -> Result<()> {
        let directory = tempfile::tempdir()?;
        let root = directory.path();
        let path = root.join("setup-config.json");
        save(&path, &receipt(root, "prepare-only"))?;
        finalize(&path)?;
        fs::create_dir(root.join("child"))?;
        let mut child = receipt(root, "backend-only");
        child["restart_required"] = json!(true);
        child["restart_actions"] = json!([{"type":"domain-root","domain":"usr-home"}]);
        save(&root.join("child/setup-config.json"), &child)?;
        append(root, "rust-setup-helpers.jsonl", &json!("child"))?;
        append(
            root,
            "rust-vm-actions.jsonl",
            &json!({"type":"domain-feature","action":"set","restart":false}),
        )?;
        append(
            root,
            "rust-vm-actions.jsonl",
            &json!({"type":"domain-pref","action":"defer"}),
        )?;
        save(&path, &receipt(root, "finish-only"))?;
        finalize(&path)?;
        let result: Value = crate::state::read(&path)?;
        assert_eq!(result["prefs_changed"], 3);
        assert_eq!(result["features_changed"], 1);
        assert_eq!(result["live_actions"].as_array().unwrap().len(), 5);
        assert_eq!(result["restart_required"], true);
        assert_eq!(result["restart_actions"][0], child["restart_actions"][0]);
        assert_eq!(result["restart_actions"][1]["type"], "domain-pref");
        assert_eq!(result["restart_actions"].as_array().unwrap().len(), 2);
        let before = fs::read(&path)?;
        finalize(&path)?;
        assert_eq!(fs::read(&path)?, before);
        Ok(())
    }

    /// A helper that failed before writing its receipt must not hide the original failure.
    #[test]
    fn failed_run_keeps_diagnostics_without_child_receipt() -> Result<()> {
        let directory = tempfile::tempdir()?;
        let root = directory.path();
        let path = root.join("setup-config.json");
        append(root, "rust-setup-helpers.jsonl", &json!("child"))?;
        let mut failed = receipt(root, "all");
        failed["status"] = json!("failed");
        failed["reason"] = json!("child exited before reporting");
        save(&path, &failed)?;
        finalize(&path)?;
        let result: Value = crate::state::read(&path)?;
        assert_eq!(result["status"], failed["status"]);
        assert_eq!(result["reason"], failed["reason"]);
        assert_eq!(result["rust_reconciled"], failed["run_id"]);
        Ok(())
    }

    /// Incomplete, stale, failed or duplicate child evidence cannot become a passed report.
    #[test]
    fn refuses_invalid_helper_evidence() -> Result<()> {
        let directory = tempfile::tempdir()?;
        let root = directory.path();
        let path = root.join("setup-config.json");
        fs::create_dir(root.join("child"))?;
        append(root, "rust-setup-helpers.jsonl", &json!("child"))?;
        for invalid in 0..5 {
            save(&path, &receipt(root, "all"))?;
            let mut child = receipt(root, "backend-only");
            match invalid {
                0 => {}
                1 => {
                    child["run_id"] = json!("other");
                    save(&root.join("child/setup-config.json"), &child)?;
                }
                2 => {
                    child["status"] = json!("failed");
                    save(&root.join("child/setup-config.json"), &child)?;
                }
                3 => {
                    child["topology_hash"] = json!("b".repeat(64));
                    save(&root.join("child/setup-config.json"), &child)?;
                }
                _ => {
                    save(&root.join("child/setup-config.json"), &child)?;
                    append(root, "rust-setup-helpers.jsonl", &json!("child"))?;
                }
            }
            assert!(finalize(&path).is_err());
        }
        Ok(())
    }

    /// Completion rejects malformed, stale, predictive, failed and contradictory success evidence.
    #[test]
    fn completion_requires_final_applied_matching_and_unblocked_results() -> Result<()> {
        let directory = tempfile::tempdir()?;
        let root = directory.path();
        let path = root.join("setup-config.json");
        let topology = json!({"schema":"test", "domains":{}});
        let expected = ExpectedSetup::new("123".to_string().try_into()?, &topology)?;
        let mut valid = receipt(root, "all");
        valid["topology_hash"] = json!(fingerprint(&topology)?);
        save(&path, &valid)?;
        finalize(&path)?;
        let valid: Value = crate::state::read(&path)?;
        let complete = expected.complete(&path)?;
        complete.require(&expected)?;
        // A daemon restart already performed is distinct from a VM restart still required.
        let mut restarted = valid.clone();
        restarted["live_actions"] =
            json!([{"type":"systemd", "action":"restart", "service":"qubesd.service"}]);
        save(&path, &restarted)?;
        expected.complete(&path)?;
        assert!(
            complete
                .require(&ExpectedSetup::new(
                    "124".to_string().try_into()?,
                    &topology
                )?)
                .is_err()
        );

        for (field, value) in [
            ("run_id", json!("124")),
            ("topology_hash", json!("b".repeat(64))),
            ("status", json!("failed")),
            ("mode", json!("plan")),
            ("phase", json!("prepare-only")),
            ("scope", json!("single")),
            ("unsupported_domains_count", json!(1)),
            ("unsupported_domains", json!(["app"])),
            ("restart_required", json!(true)),
            ("restart_actions", json!([{"action":"restart"}])),
            ("live_actions", json!([{"action":"defer"}])),
        ] {
            let mut invalid = valid.clone();
            invalid[field] = value;
            save(&path, &invalid)?;
            assert!(expected.complete(&path).is_err(), "accepted {field}");
        }
        for field in [
            "restart_required",
            "unsupported_domains_count",
            "topology_hash",
            "run_id",
        ] {
            let mut invalid = valid.clone();
            invalid.as_object_mut().unwrap().remove(field);
            save(&path, &invalid)?;
            assert!(
                expected.complete(&path).is_err(),
                "accepted missing {field}"
            );
        }
        let mut invalid = valid.clone();
        invalid["unsupported_domains_count"] = json!("0");
        save(&path, &invalid)?;
        assert!(expected.complete(&path).is_err());
        Ok(())
    }

    /// Build independent required-work evidence without a helper invocation list.
    fn task_fixture(root: &Path) -> Result<(ExpectedSetup, Value)> {
        let mut report = receipt(root, "all");
        let topology = json!({"schema":"test", "domains":{"app":{}}});
        let topology_path = root.join("topology.json");
        fs::write(&topology_path, serde_json::to_vec(&topology)?)?;
        report["topology_hash"] = json!(fingerprint(&topology)?);
        let typed: SetupReport = serde_json::from_value(report.clone())?;
        tasks::prepared(root, &typed)?;
        let expected = ExpectedSetup::new(typed.run_id, &topology)?;
        for kind in [
            tasks::Kind::Configuration,
            tasks::Kind::Backend,
            tasks::Kind::Devices,
        ] {
            expected.tasks(root, true).completed(tasks::Task::Vm {
                domain: "app".parse()?,
                kind,
            })?;
        }
        Ok((expected, report))
    }

    /// Independent requirements reject missing work even when no helper log was published.
    #[test]
    fn missing_task_cannot_disappear_with_the_invocation_log() -> Result<()> {
        let directory = tempfile::tempdir()?;
        let root = directory.path();
        let path = root.join("setup-config.json");
        let (expected, report) = task_fixture(root)?;
        assert!(!root.join("rust-setup-helpers.jsonl").exists());
        fs::remove_file(root.join("task-app-devices.json"))?;
        save(&path, &report)?;
        assert!(finalize(&path).is_err());
        assert!(expected.complete(&path).is_err());

        let (_, report) = task_fixture(root)?;
        fs::remove_file(root.join("task-preparation.json"))?;
        save(&path, &report)?;
        assert!(finalize(&path).is_err());

        // A repeated attempt cannot reuse an earlier successful per-VM receipt.
        let (_, report) = task_fixture(root)?;
        tasks::clear(root, "app")?;
        save(&path, &report)?;
        assert!(finalize(&path).is_err());
        Ok(())
    }

    /// The coordinator rechecks coverage even if finalization was skipped, corrupted or misimplemented.
    #[test]
    fn completion_rechecks_exact_task_identity_and_each_outcome() -> Result<()> {
        let directory = tempfile::tempdir()?;
        let root = directory.path();
        let path = root.join("setup-config.json");
        let (expected, report) = task_fixture(root)?;
        save(&path, &report)?;
        finalize(&path)?;
        expected.complete(&path)?.require(&expected)?;
        let valid: Value = crate::state::read(&path)?;
        assert_eq!(valid["task_results"].as_array().unwrap().len(), 4);
        let mut invalid = valid.clone();
        invalid["task_results"].as_array_mut().unwrap().remove(1);
        save(&path, &invalid)?;
        assert!(expected.complete(&path).is_err());

        for field in [
            "task",
            "run_id",
            "topology_hash",
            "scope",
            "mode",
            "status",
            "pending",
            "unsupported",
        ] {
            let mut invalid = valid.clone();
            let task = &mut invalid["task_results"][1];
            task[field] = match field {
                "task" => json!({"vm":{"domain":"other","kind":"configuration"}}),
                "run_id" => json!("124"),
                "topology_hash" => json!("b".repeat(64)),
                "scope" => json!("all"),
                "mode" => json!("plan"),
                "status" => json!("failed"),
                "pending" => json!(true),
                "unsupported" => json!(1),
                _ => unreachable!(),
            };
            save(&path, &invalid)?;
            assert!(expected.complete(&path).is_err(), "accepted task {field}");
        }
        for replacement in [valid["task_results"][1].clone(), json!({"unknown":true})] {
            let mut invalid = valid.clone();
            invalid["task_results"][2] = replacement;
            save(&path, &invalid)?;
            assert!(expected.complete(&path).is_err());
        }
        let mut invalid = valid.clone();
        invalid["task_results"]
            .as_array_mut()
            .unwrap()
            .push(valid["task_results"][1].clone());
        save(&path, &invalid)?;
        assert!(expected.complete(&path).is_err());
        let mut invalid = valid.clone();
        invalid["task_results"][0]["scope"] = json!("deferred");
        save(&path, &invalid)?;
        assert!(expected.complete(&path).is_err());
        Ok(())
    }

    /// Task snapshots retain deferred VM changes independently of later diagnostic-log loss.
    #[test]
    fn task_outcome_retains_pending_configuration() -> Result<()> {
        let directory = tempfile::tempdir()?;
        let root = directory.path();
        let path = root.join("setup-config.json");
        let (expected, report) = task_fixture(root)?;
        append(
            root,
            "rust-vm-actions.jsonl",
            &json!({"type":"domain-pref", "domain":"app", "action":"defer", "restart":true}),
        )?;
        expected.tasks(root, true).completed(tasks::Task::Vm {
            domain: "app".parse()?,
            kind: tasks::Kind::Configuration,
        })?;
        fs::remove_file(root.join("rust-vm-actions.jsonl"))?;
        save(&path, &report)?;
        finalize(&path)?;
        assert!(expected.complete(&path).is_err());
        Ok(())
    }

    /// Direct administrative helpers keep results in their own directory; nested helpers report to their root.
    #[test]
    fn helper_task_publication_stays_within_the_owning_setup_directory() -> Result<()> {
        let parent = tempfile::tempdir()?;
        let root = parent.path().join("logs");
        fs::create_dir(&root)?;
        let mut report: SetupReport = serde_json::from_value(receipt(&root, "backend-only"))?;
        report.task = Some(tasks::Task::Vm {
            domain: "app".parse()?,
            kind: tasks::Kind::Backend,
        });
        tasks::publish(&root, &report)?;
        assert!(root.join("task-app-backend.json").exists());
        assert!(!parent.path().join("task-app-backend.json").exists());
        fs::remove_file(root.join("task-app-backend.json"))?;
        let child = helper_directory_for(&root, "app", Adapter::Backend, &report.run_id)?;
        let topology = crate::state::configuration(&root.join("topology.json"))?;
        let expected = ExpectedSetup::new(report.run_id.clone(), &topology)?;
        report.scope = Scope::Single;
        report.rust_reconciled = Some(report.run_id.clone());
        save(&child.join("setup-config.json"), &report)?;
        let _other = helper_directory_for(&root, "other", Adapter::Devices, &report.run_id)?;
        Adapter::Backend.receipt(&child, expected.tasks(&root, true), "app")?;
        assert!(
            Adapter::Devices
                .receipt(&child, expected.tasks(&root, true), "app")
                .is_err()
        );
        assert!(
            Adapter::Backend
                .receipt(&child, expected.tasks(&root, true), "other")
                .is_err()
        );
        assert!(
            Adapter::Backend
                .receipt(&child, expected.tasks(&root, false), "app")
                .is_err()
        );
        let other = ExpectedSetup::new(report.run_id.clone(), &json!({"domains":{"other":{}}}))?;
        assert!(
            Adapter::Backend
                .receipt(&child, other.tasks(&root, true), "app")
                .is_err()
        );
        tasks::publish(&child, &report)?;
        assert!(root.join("task-app-backend.json").exists());
        assert!(!child.join("task-app-backend.json").exists());
        Ok(())
    }
}
