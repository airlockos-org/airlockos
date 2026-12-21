//! Shared setup session: command evidence, predicted changes and compatibility receipts.

use super::{
    backend::SetupBackendDomain,
    devices::DeviceDomain,
    policy::{Paths, PolicyInput},
    report::{Counts, Mode, Phase, Schema, Scope, SetupEvent, SetupPaths, SetupReport},
    run::Preparation,
    selection::BootSetup,
    wire::{BootDomain, QubesScalar, TopologyDomains},
};
use crate::model::CheckStatus;
use crate::process::Runner;
use airlock_deployment_core::configuration::Definition;
use airlock_nix_core::identity::{GuestName, LockHash};
use anyhow::{Context, Result, ensure};
use serde::{Deserialize, de::IgnoredAny};
use serde_json::Value;
use std::{
    collections::BTreeMap,
    ffi::OsString,
    fs::{self, File, OpenOptions},
    io::Write,
    path::{Path, PathBuf},
    time::Duration,
};

/// Exact topology snapshot with typed views for each setup phase.
pub(super) struct SetupTopology {
    /// Original JSON for fingerprints and projections specific to the requested phase.
    snapshot: Value,
    /// Boot scope reused by preparation and VM selection.
    boot: Option<TopologyDomains<BootDomain>>,
    /// Global preferences reused before and after VM reconciliation.
    preferences: Option<BTreeMap<String, QubesScalar>>,
}

impl SetupTopology {
    pub(super) fn schema(&self) -> Result<String> {
        #[derive(Deserialize)]
        struct Header {
            /// Schema reported by the topology producer.
            schema: String,
        }

        Ok(Header::deserialize(&self.snapshot)?.schema)
    }

    pub(super) fn contains_domain(&self, domain: &GuestName) -> Result<bool> {
        Ok(TopologyDomains::<IgnoredAny>::deserialize(&self.snapshot)?
            .domains
            .contains_key(domain))
    }

    pub(super) fn boot_domains(&mut self) -> Result<&TopologyDomains<BootDomain>> {
        if self.boot.is_none() {
            self.boot = Some(TopologyDomains::deserialize(&self.snapshot)?);
        }
        Ok(self.boot.as_ref().expect("boot declaration was decoded"))
    }

    pub(super) fn global_preferences(&mut self) -> Result<&BTreeMap<String, QubesScalar>> {
        #[derive(Deserialize)]
        struct Globals {
            /// Dynamic Qubes preference names, including explicitly cleared values.
            prefs: Option<BTreeMap<String, QubesScalar>>,
        }

        if self.preferences.is_none() {
            self.preferences = Some(
                Globals::deserialize(&self.snapshot)?
                    .prefs
                    .unwrap_or_default(),
            );
        }
        Ok(self.preferences.as_ref().expect("preferences were decoded"))
    }

    pub(super) fn policy(&self) -> Result<PolicyInput> {
        Ok(PolicyInput::deserialize(&self.snapshot)?)
    }

    pub(super) fn preparation(&self) -> Result<Preparation> {
        Ok(Preparation::deserialize(&self.snapshot)?)
    }

    pub(super) fn backends(&self) -> Result<TopologyDomains<SetupBackendDomain>> {
        Ok(TopologyDomains::deserialize(&self.snapshot)?)
    }

    pub(super) fn devices(&self) -> Result<TopologyDomains<DeviceDomain>> {
        Ok(TopologyDomains::deserialize(&self.snapshot)?)
    }

    pub(super) fn definitions(&self, program: &str, path: &Path) -> Result<Vec<Definition>> {
        super::definitions::definitions(&self.snapshot, program, path)
    }

    pub(super) fn checked_boot(&self, path: &Path, digest: &LockHash) -> Result<BootSetup> {
        BootSetup::read(path, digest, &self.snapshot)
    }
}

/// Runtime paths and informational evidence for one setup invocation.
pub(super) struct Session {
    /// Bounded command adapter, retaining the VM writer lock during native backend setup.
    pub(super) runner: Runner,
    /// Decoded desired topology; never inferred from current Qubes settings.
    pub topology: SetupTopology,
    /// Apply external changes, or only record their intended requests.
    pub apply: bool,
    /// Child/helper receipts and command evidence belonging to this invocation.
    pub directory: PathBuf,
    /// Selected policy execution paths, separate from the mutable diagnostic report.
    pub policy_paths: Paths,
    /// Mutable compatibility receipt; not an authorization or transaction record.
    pub result: SetupReport,
    /// Legacy/manual or deployment generation map; checked boot carries its selection explicitly.
    pub staged: Option<PathBuf>,
    /// Append-only command diagnostics, separate from protocol output.
    log: File,
}

/// Read an optional runtime path override without changing process-global environment.
pub(super) fn path(key: &str, default: &str) -> PathBuf {
    std::env::var_os(key).map_or_else(|| default.into(), PathBuf::from)
}

/// Observe the target again at every decision that depends on its power.
pub(super) const POWER_QUERY: &[&str] = &["--raw-data", "--fields", "NAME,STATE", "--no-spinner"];

/// A missing, malformed or duplicate row cannot establish a VM's power state.
pub(super) fn power_row<'a>(output: &'a str, domain: &str) -> Result<&'a str> {
    let mut found = None;
    for line in output.lines() {
        let (name, state) = line
            .split_once('|')
            .context("invalid VM power observation")?;
        ensure!(
            !name.is_empty() && !state.is_empty() && !state.contains('|'),
            "invalid VM power observation"
        );
        if name == domain {
            ensure!(found.is_none(), "VM power state is ambiguous");
            found = Some(state);
        }
    }
    let state = found.context("VM power state is missing")?;
    ensure!(
        airlock_deployment_core::inventory::PowerState::classify(state).is_known(),
        "VM power state is unknown"
    );
    Ok(state)
}

/// Observe a declared VM setting using the caller's command policy.
pub(super) fn setting_value(
    runner: &Runner,
    program: &str,
    domain: &str,
    key: &str,
) -> Result<Option<String>> {
    observed_setting(
        program,
        runner.capture(
            program,
            &[domain.into(), key.into()],
            Duration::from_secs(60),
            &[],
        )?,
    )
}

/// Only a silent exit 1 denotes an unset Qubes key. Timeouts, failed transports
/// and diagnostics must never turn an unreadable value into a request to write.
fn observed_setting(program: &str, output: crate::process::Captured) -> Result<Option<String>> {
    if !output.limited
        && output.status.code() == Some(1)
        && output.stdout.is_empty()
        && output.stderr.is_empty()
    {
        return Ok(None);
    }
    Session::output(program, output).map(Some)
}

impl Session {
    /// Initialize a receipt and reset only this invocation's fixed evidence files.
    pub fn new(topology: &Path, apply: bool, scope: Scope, phase: Phase) -> Result<Self> {
        let directory = path("AIRLOCK_LOG_DIR", "/var/log/airlock");
        Self::at(
            topology,
            apply,
            scope,
            phase,
            directory,
            super::report::invocation_id()?,
        )
    }

    /// Initialize an isolated child receipt without mutating the caller's environment.
    pub fn at(
        topology: &Path,
        apply: bool,
        scope: Scope,
        phase: Phase,
        directory: PathBuf,
        run_id: crate::model::TransactionId,
    ) -> Result<Self> {
        // Decode before opening/truncating evidence: retain the actual read error.
        let mut decoded = SetupTopology {
            snapshot: crate::state::configuration(topology)?,
            boot: None,
            preferences: None,
        };

        fs::create_dir_all(&directory)?;
        if matches!(phase, Phase::All | Phase::PrepareOnly) {
            for task in super::report::tasks::required(decoded.boot_domains()?, scope)? {
                super::report::clear_result(&task.path(&directory))?;
            }
        }
        for name in ["live-actions", "restart-actions", "unsupported-domains"] {
            File::create(directory.join(format!("setup-config-{name}.jsonl")))?;
        }
        if phase != Phase::FinishOnly {
            File::create(directory.join("rust-vm-actions.jsonl"))?;
            File::create(directory.join("rust-setup-helpers.jsonl"))?;
        }
        let command_log = directory.join("setup-config.commands.log");
        let log = OpenOptions::new()
            .create(true)
            .write(true)
            .append(phase == Phase::FinishOnly)
            .truncate(phase != Phase::FinishOnly)
            .open(&command_log)?;
        let policy_paths = Paths::configured(&directory)?;
        let result = SetupReport {
            schema: Schema::V1,
            status: CheckStatus::Failed,
            mode: if apply { Mode::Apply } else { Mode::Plan },
            scope,
            phase,
            run_id,
            topology_hash: super::report::fingerprint(&decoded.snapshot)?,
            counts: Counts::default(),
            live_actions: Vec::new(),
            restart_actions: Vec::new(),
            unsupported_domains: Vec::new(),
            restart_required: false,
            rust_reconciled: None,
            task: None,
            task_results: Vec::new(),
            reason: "setup interrupted".into(),
            topology: Some(topology.to_path_buf()),
            paths: SetupPaths {
                live_actions_log: Some(directory.join("setup-config-live-actions.jsonl")),
                restart_actions_log: Some(directory.join("setup-config-restart-actions.jsonl")),
                unsupported_domains_log: Some(
                    directory.join("setup-config-unsupported-domains.jsonl"),
                ),
                qrexec_policy_file: Some(policy_paths.target().to_owned()),
                qrexec_policy_rendered: Some(policy_paths.rendered().to_owned()),
                command_log: Some(command_log),
            },
            diagnostics: Default::default(),
        };
        Ok(Self {
            runner: Runner::default(),
            topology: decoded,
            policy_paths,
            apply,
            directory,
            staged: std::env::var_os("AIRLOCK_STAGED_GENERATIONS").map(PathBuf::from),
            result,
            log,
        })
    }

    /// Retain both helper streams, accepting output only after bounded successful completion.
    pub fn command(&mut self, program: &str, args: &[&str]) -> Result<String> {
        let output = self.capture(program, args)?;
        Self::output(program, output)
    }

    /// Plan mode does not consult live VM settings.
    pub(super) fn read_setting(&mut self, program: &str, args: &[&str]) -> Result<Option<String>> {
        if !self.apply {
            return Ok(None);
        }
        observed_setting(program, self.capture(program, args)?)
    }

    /// An absent key clears the start restriction. A failed read cannot clear it.
    pub(super) fn start_prohibition(&mut self, domain: &str) -> Result<String> {
        Ok(self
            .read_setting(
                "qvm-features",
                &[
                    domain,
                    airlock_deployment_core::storage::root_import::FEATURE,
                ],
            )?
            .unwrap_or_default())
    }

    fn capture(&mut self, program: &str, args: &[&str]) -> Result<crate::process::Captured> {
        writeln!(self.log, "+ {program} {args:?}")?;
        let mut environment = vec![(
            "AIRLOCK_SETUP_RUN_ID".into(),
            self.result.run_id.as_str().into(),
        )];
        if let Some(staged) = &self.staged {
            environment.push((
                "AIRLOCK_STAGED_GENERATIONS".into(),
                staged.as_os_str().to_owned(),
            ));
        }
        let output = self.runner.capture(
            program,
            &args.iter().map(OsString::from).collect::<Vec<_>>(),
            Duration::from_secs(600),
            &environment,
        )?;
        self.log.write_all(&output.stdout)?;
        self.log.write_all(&output.stderr)?;
        Ok(output)
    }

    fn output(program: &str, output: crate::process::Captured) -> Result<String> {
        ensure!(
            !output.limited && output.status.success(),
            "{program} failed or exceeded its limits: {stdout}{stderr}",
            stdout = String::from_utf8_lossy(&output.stdout),
            stderr = String::from_utf8_lossy(&output.stderr)
        );
        Ok(String::from_utf8(output.stdout)?
            .trim_end_matches('\n')
            .into())
    }

    /// Dispatch an existing dom0 storage/setup API using the selected native helper.
    pub fn service(&mut self, args: &[&str]) -> Result<String> {
        let program = path("AIRLOCK_DOM0_SERVICE", "airlock-dom0-service");
        self.command(program.to_str().context("non-UTF-8 service path")?, args)
    }

    /// Record a mutating request in both modes; only apply mode invokes its adapter.
    pub fn change(&mut self, program: &str, args: &[&str]) -> Result<()> {
        if self.apply {
            self.command(program, args)?;
        } else {
            writeln!(self.log, "+ {program} {args:?}")?;
        }
        Ok(())
    }

    /// Increment an informational compatibility count with checked arithmetic.
    pub fn count(&mut self, name: &str) -> Result<()> {
        let counter = self.result.counts.counter(name)?;
        *counter = counter.checked_add(1).context("setup count overflow")?;
        Ok(())
    }

    /// Append an observable setup action, omitting unused optional fields.
    pub fn action(
        &mut self,
        kind: &str,
        action: &str,
        domain: &str,
        field: &str,
        value: &str,
    ) -> Result<SetupEvent> {
        let event = SetupEvent {
            kind: Some(kind.into()),
            action: Some(action.into()),
            domain: (!domain.is_empty()).then(|| domain.into()),
            field: (!field.is_empty()).then(|| field.into()),
            value: (!value.is_empty()).then(|| value.into()),
            ..SetupEvent::default()
        };
        self.result.live_actions.push(event.clone());
        super::report::append(&self.directory, "setup-config-live-actions.jsonl", &event)?;
        Ok(event)
    }

    /// Observe a VM's Qubes state without treating unavailable observations as halted.
    pub fn state(&mut self, domain: &str) -> Result<String> {
        let output = self.command("qvm-ls", POWER_QUERY)?;
        Ok(power_row(&output, domain)?.to_owned())
    }

    /// Defer every known active state; missing and unsupported observations are errors.
    pub fn running(&mut self, domain: &str) -> Result<bool> {
        if !self.apply {
            return Ok(false);
        }
        Ok(self.state(domain)? != "Halted")
    }

    /// Preserve a storage-change restart requirement without changing the live boot identity.
    pub fn defer(&mut self, domain: &str, kind: &str, field: &str, value: &str) -> Result<()> {
        let state = self.state(domain)?;
        let mut event = SetupEvent {
            kind: Some(kind.into()),
            domain: Some(domain.into()),
            field: Some(field.into()),
            reason: Some("domain is running; stop it and re-run setup-config for this storage change to take effect".into()),
            value: Some(value.into()),
            state: Some(state),
            ..SetupEvent::default()
        };
        event.require_restart();
        self.result.restart_actions.push(event.clone());
        self.result.restart_required = true;
        super::report::append(
            &self.directory,
            "setup-config-restart-actions.jsonl",
            &event,
        )
    }

    /// Reconcile a derived boot property or feature, retaining existing restart evidence.
    pub fn setting(&mut self, program: &str, domain: &str, key: &str, value: &str) -> Result<()> {
        if self
            .read_setting(program, &[domain, key])?
            .is_some_and(|current| {
                airlock_deployment_core::configuration::value_matches(value, Some(&current))
            })
        {
            return Ok(());
        }
        self.change(program, &[domain, key, value])?;
        let feature = program == "qvm-features";
        self.count(if feature {
            "features_changed"
        } else {
            "prefs_changed"
        })?;
        let kind = if feature {
            "domain-feature"
        } else {
            "domain-pref"
        };
        let mut event = self.action(kind, "set", domain, key, value)?;
        if self.apply
            && let state = self.state(domain)?
            && state != "Halted"
        {
            event.require_restart();
            event.state = Some(state);
            self.result.restart_actions.push(event.clone());
            self.result.restart_required = true;
            super::report::append(
                &self.directory,
                "setup-config-restart-actions.jsonl",
                &event,
            )?;
        }
        Ok(())
    }

    /// Write the compatible result on success or failure and merge child receipts once.
    pub fn finish(&mut self, result: &Result<()>) -> Result<()> {
        self.result.status = if result.is_ok() {
            CheckStatus::Passed
        } else {
            CheckStatus::Failed
        };
        self.result.reason = match result {
            Ok(()) => "Qubes config setup completed".into(),
            Err(error) => format!("{error:#}"),
        };
        let file = self.directory.join("setup-config.json");
        super::report::save(&file, &self.result)?;
        super::report::finalize(&file)?;
        self.result = crate::state::read(&file)?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn power_is_scoped_to_one_unambiguous_guest() {
        assert_eq!(power_row("a|Running\nb|Halted", "b").unwrap(), "Halted");
        for rows in [
            "a|Halted",
            "b|Running\nb|Halted",
            "b|",
            "b|Halted|Running",
            "b|Unknown",
            "bad\nb|Halted",
        ] {
            assert!(power_row(rows, "b").is_err(), "{rows}");
        }
    }

    /// Compatibility diagnostics are projections of selected paths, with no reverse conversion.
    #[test]
    fn report_paths_match_the_typed_session_selection() -> Result<()> {
        let temporary = tempfile::tempdir()?;
        let topology = temporary.path().join("topology.json");
        fs::write(
            &topology,
            br#"{"schema":"airlock.qubes-topology.v1","domains":{}}"#,
        )?;
        let session = Session::at(
            &topology,
            false,
            Scope::All,
            Phase::All,
            temporary.path().join("logs"),
            "123".to_owned().try_into()?,
        )?;
        let report = serde_json::to_value(&session.result)?;
        assert_eq!(
            report["qrexec_policy_file"],
            serde_json::json!(session.policy_paths.target())
        );
        assert_eq!(
            report["qrexec_policy_rendered"],
            serde_json::json!(session.policy_paths.rendered())
        );
        Ok(())
    }

    /// Invalid input retains its read diagnostic and does not truncate earlier setup evidence.
    #[test]
    fn invalid_configuration_preserves_diagnostics_and_previous_logs() -> Result<()> {
        let temporary = tempfile::tempdir()?;
        let topology = temporary.path().join("topology.json");
        let logs = temporary.path().join("logs");
        fs::create_dir(&logs)?;
        let evidence = logs.join("setup-config-live-actions.jsonl");
        fs::write(&evidence, "previous evidence\n")?;
        fs::write(&topology, b"{broken")?;
        let error = Session::at(
            &topology,
            true,
            Scope::All,
            Phase::All,
            logs,
            "123".to_owned().try_into()?,
        )
        .err()
        .context("invalid input accepted")?;
        assert!(format!("{error:#}").contains("topology.json"));
        assert_eq!(fs::read_to_string(evidence)?, "previous evidence\n");
        Ok(())
    }
}
