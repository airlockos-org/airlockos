//! Read-only compatibility status: intended configuration, persisted progress and runtime observations stay distinct.

use super::apply::{ApplyReport, DeploymentReport};
use crate::{process::Runner, setup_config::report};
use airlock_nix_core::{
    Error,
    admission::CheckStatus,
    configuration::{
        AttemptStatus,
        setup::SetupSummary,
        system::{
            self, ApplyReceipt, ApplyStatus, PlanAction, RebootEvidence, SwitchAction, SystemPlan,
        },
        vault::AttemptSchema,
    },
};
use anyhow::{Context, Result, ensure};
use serde::{
    Deserialize, Serialize,
    de::{DeserializeOwned, IgnoredAny},
};
use serde_json::Value;
use std::{
    collections::{BTreeMap, BTreeSet},
    fs,
    path::{Path, PathBuf},
    time::Duration,
};

/// Select the existing nonempty environment override without evaluating its contents.
fn path(key: &str, fallback: impl AsRef<Path>) -> PathBuf {
    std::env::var_os(key)
        .filter(|value| !value.is_empty())
        .map(PathBuf::from)
        .unwrap_or_else(|| fallback.as_ref().into())
}

/// Missing or invalid informational records remain null, never reconstructed authority.
fn read<T: DeserializeOwned>(path: &Path) -> Option<T> {
    airlock_nix_core::state::read_json(path, 32 * 1024 * 1024)
        .ok()
        .flatten()
}

/// Treat an absent host record as missing evidence and preserve errors from present records.
fn read_host<T: DeserializeOwned>(path: &Path) -> Result<Option<T>> {
    match airlock_nix_core::state::read_json(path, 32 * 1024 * 1024) {
        Ok(value) => Ok(value),
        Err(Error::Io { source, .. }) if source.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(error) => Err(error.into()),
    }
}

/// Literal and resolved filesystem identities of a host profile or running system.
#[derive(Clone, Serialize)]
struct LinkObservation {
    /// Configured link path.
    path: PathBuf,
    /// Literal link destination, or an empty path when unavailable.
    target: PathBuf,
    /// Canonical path of the observed destination, or an empty path when unavailable.
    resolved_target: PathBuf,
}

impl LinkObservation {
    /// Observe both link identities without substituting a target when inspection fails.
    fn observe(path: PathBuf) -> Self {
        Self {
            target: fs::read_link(&path).unwrap_or_default(),
            resolved_target: fs::canonicalize(&path).unwrap_or_default(),
            path,
        }
    }
}

/// Reboot requirements that were not cleared by the host currently running.
#[derive(Clone, Serialize)]
struct PendingReboot {
    /// Whether reboot work is still reported.
    required: bool,
    /// Outstanding planned operations.
    actions: Vec<PlanAction>,
    /// Explanations for the outstanding requirements.
    reasons: Vec<String>,
}

impl PendingReboot {
    /// Resolve partial legacy fields, preferring the current plan over the last activation.
    fn observe(current: &RebootEvidence, last: &RebootEvidence, active: bool) -> Self {
        let requested = current
            .reboot_actions
            .as_deref()
            .or(last.reboot_actions.as_deref())
            .unwrap_or(&[]);
        let actions: Vec<_> = requested
            .iter()
            .filter(|action| !(active && action.is_host_boot()))
            .cloned()
            .collect();
        let required_flag = current
            .reboot_required
            .or(last.reboot_required)
            .unwrap_or(false);
        let prior_reasons = current
            .reboot_reasons
            .as_deref()
            .or(last.reboot_reasons.as_deref())
            .unwrap_or(&[]);
        let reasons = if !actions.is_empty() {
            actions
                .iter()
                .filter_map(|action| action.reason.clone())
                .collect()
        } else if required_flag && requested.is_empty() {
            prior_reasons.to_vec()
        } else {
            Vec::new()
        };
        Self {
            required: !actions.is_empty()
                || (required_flag && requested.is_empty() && !prior_reasons.is_empty()),
            actions,
            reasons,
        }
    }
}

/// External status assembled from typed observations and original evidence.
#[derive(Serialize)]
pub(super) struct StatusDocument {
    /// Version of the configuration status reply.
    schema: &'static str,
    /// Strongest observed configuration milestone.
    status: &'static str,
    /// Selected and running host generation.
    host_generation: HostGeneration,
    /// Sources consulted to assemble the reply.
    paths: StatusPaths,
    /// Names and policy count from the effective declaration.
    topology: TopologyStatus,
    /// Domain inventory observed through Qubes.
    qvm: QvmStatus,
    /// Installed managed policy file.
    qrexec_policy: PolicyStatus,
    /// Outstanding reboot work, also exposed alongside the host generation.
    pending_reboot: PendingReboot,
    /// Deferred VM restart actions and their affected domains.
    pending_vm_restarts: PendingRestarts,
    /// Original deployment records attached for diagnosis.
    deployment: DeploymentEvidence,
    /// Selected setup report used for this status.
    setup: Option<SetupEvidence>,
    /// Origin of the selected setup report.
    setup_source: &'static str,
    /// Most recent setup log, including failed attempts.
    setup_log: Option<SetupEvidence>,
    /// Last installed setup record.
    current_setup: Option<SetupEvidence>,
    /// Most recent configuration apply log.
    apply: Option<AttemptEvidence<ApplyReport>>,
    /// Host evidence and profile links under the existing system view.
    system: SystemStatus,
}

#[derive(Serialize)]
struct StatusPaths {
    /// Topology source chosen for this reply.
    topology: PathBuf,
    /// Topology shipped in the booted system.
    boot_topology: PathBuf,
    /// Topology last installed by configuration.
    current_topology: PathBuf,
    /// Most recent setup log location.
    setup: PathBuf,
    /// Installed setup record location.
    current_setup: PathBuf,
    /// Most recent apply log location.
    apply: PathBuf,
    /// Directory holding host state records.
    system_state_dir: PathBuf,
    /// Managed policy file inspected for this reply.
    qrexec_policy_file: PathBuf,
}

#[derive(Serialize)]
struct TopologyStatus {
    /// Which topology source was selected.
    source: &'static str,
    /// Whether the selected topology was readable.
    present: bool,
    /// Whether the shipped topology was readable.
    boot_present: bool,
    /// Whether the installed topology was readable.
    current_present: bool,
    /// Domain names in the effective declaration.
    domain_names: Vec<String>,
    /// Template names in the effective declaration.
    template_names: Vec<String>,
    /// Kernel names in the effective declaration.
    kernel_names: Vec<String>,
    /// Rules declared by the effective topology.
    qrexec_policy_rule_count: usize,
}

#[derive(Serialize)]
struct QvmStatus {
    /// Whether the inventory command returned usable output.
    available: bool,
    /// Inventory command outcome.
    status: &'static str,
    /// All domain rows returned by Qubes.
    domains: Vec<QvmDomain>,
    /// Rows belonging to domains declared in the effective topology.
    managed_domains: Vec<QvmDomain>,
}

#[derive(Serialize)]
struct PolicyStatus {
    /// Managed policy path.
    file: PathBuf,
    /// Whether the file was read.
    exists: bool,
    /// Number of installed non-comment rules.
    rule_count: usize,
}

#[derive(Serialize)]
struct DeploymentEvidence {
    /// Original active deployment record.
    current: Option<AttemptEvidence<DeploymentReport>>,
    /// Original most recent deployment attempt.
    last_attempt: Option<AttemptEvidence<DeploymentReport>>,
    /// Original active configuration apply record.
    current_apply: Option<AttemptEvidence<ApplyReport>>,
    /// Original most recent configuration apply result.
    last_apply_result: Option<AttemptEvidence<ApplyReport>>,
}

#[derive(Serialize)]
struct PendingRestarts {
    /// Whether deferred VM restart work was reported.
    required: bool,
    /// Actions retained from setup, in their reported order.
    actions: Vec<report::SetupEvent>,
    /// Unique affected domains.
    domains: Vec<String>,
    /// Unique restart reasons.
    reasons: Vec<String>,
}

#[derive(Clone, Serialize)]
struct HostGeneration {
    /// Whether the selected profile matches the running system.
    active: bool,
    /// Canonical path of the running NixOS system.
    current_source: PathBuf,
    /// Expected next system when reboot work is pending, otherwise empty.
    staged_source: PathBuf,
    /// Selected host system profile.
    profile: LinkObservation,
    /// Running host system profile.
    running: LinkObservation,
    /// Effective reboot requirements after accounting for the current boot.
    pending_reboot: PendingReboot,
    /// Fixed projection of the most recent host apply receipt.
    last_apply: LastHostApply,
}

#[derive(Clone, Serialize)]
struct LastHostApply {
    /// Outcome of the overall host apply attempt, when present.
    status: Option<ApplyStatus>,
    /// Outcome of the NixOS system step, when present.
    host_system_status: Option<ApplyStatus>,
    /// Intended host generation, or an empty path when absent.
    source: PathBuf,
    /// Resolved path observed by the activation adapter, or an empty path when absent.
    source_physical: PathBuf,
    /// Requested switch action, or an empty string when absent.
    switch_action: &'static str,
    /// Reboot flag recorded by the apply attempt itself.
    reboot_required: bool,
}

#[derive(Serialize)]
struct SystemStatus {
    /// Directory containing the inspected host system records.
    state_dir: PathBuf,
    /// Original applied system declaration.
    current_system: Option<SystemEvidence>,
    /// Original plan used when projecting reboot work.
    current_plan: Option<PlanEvidence>,
    /// Effective reboot requirements.
    pending_reboot: PendingReboot,
    /// Typed view of selected and running host generations.
    host_generation: HostGeneration,
    /// Original receipt used for the prior-apply projection.
    last_apply: Option<ApplyReceipt>,
    /// Airlock management profile path.
    profile: PathBuf,
    /// Literal destination of the Airlock management profile.
    profile_target: PathBuf,
    /// Canonical destination of the Airlock management profile.
    profile_resolved_target: PathBuf,
    /// Host NixOS profile path.
    host_system_profile: PathBuf,
    /// Literal destination of the host NixOS profile.
    host_system_profile_target: PathBuf,
    /// Canonical destination of the host NixOS profile.
    host_system_profile_resolved_target: PathBuf,
    /// Running NixOS system link.
    run_current_system: PathBuf,
    /// Literal destination of the running system link.
    run_current_system_target: PathBuf,
    /// Canonical destination of the running system link.
    run_current_system_resolved_target: PathBuf,
}

/// Restart evidence present in native and compatibility setup reports.
#[derive(Clone, Default, Deserialize, Serialize)]
struct RestartObservation {
    /// Explicit pending-work flag, if the report included one.
    #[serde(skip_serializing_if = "Option::is_none")]
    restart_required: Option<bool>,
    /// Deferred VM operations, independent of the reported flag.
    #[serde(skip_serializing_if = "Option::is_none")]
    restart_actions: Option<Vec<report::SetupEvent>>,
}

/// Status needs the topology's resource names and policy size even for legacy declarations.
#[derive(Default, Deserialize)]
struct TopologyObservation {
    /// Declared domain names, independent of the backend configuration they name.
    domains: Option<BTreeMap<String, IgnoredAny>>,
    /// Declared template names, with backend data omitted from this observation.
    templates: Option<BTreeMap<String, IgnoredAny>>,
    /// Declared kernel names, with installation data omitted from this observation.
    kernels: Option<BTreeMap<String, IgnoredAny>>,
    /// Policy evidence used only to compare counts with the installed policy file.
    qrexec_policy: Option<PolicyObservation>,
}

#[derive(Deserialize)]
struct PolicyObservation {
    /// Declared rules. Status counts them without interpreting their permissions.
    rules: Option<Vec<IgnoredAny>>,
}

#[derive(Clone, Serialize)]
struct QvmDomain {
    /// VM name returned by qvm-ls, including domains outside the configured topology.
    name: String,
    /// Qubes VM class as reported by qvm-ls.
    #[serde(rename = "class")]
    class_name: String,
    /// Reported power state; an omitted column has an empty display value.
    state: String,
    /// Template reported by Qubes, if applicable.
    template: String,
    /// Qubes display label.
    label: String,
}

impl QvmDomain {
    /// Decode the requested qvm-ls columns in order for display and name matching.
    fn from_row(row: &str) -> Self {
        let mut columns = row.split('|').map(str::to_owned);
        Self {
            name: columns.next().unwrap_or_default(),
            class_name: columns.next().unwrap_or_default(),
            state: columns.next().unwrap_or_default(),
            template: columns.next().unwrap_or_default(),
            label: columns.next().unwrap_or_default(),
        }
    }
}

/// Preserve a complete producer report or the fields from a partial status snapshot.
#[derive(Deserialize, Serialize)]
#[serde(untagged)]
enum AttemptEvidence<T> {
    Report(Box<T>),
    Summary(AttemptObservation),
}

#[derive(Deserialize, Serialize)]
struct AttemptObservation {
    /// Report family when old or partial evidence includes its schema.
    #[serde(skip_serializing_if = "Option::is_none")]
    schema: Option<AttemptSchema>,
    /// Observed outcome of the attempt.
    #[serde(skip_serializing_if = "Option::is_none")]
    status: Option<CheckStatus>,
    /// Correlation identity when the attempt recorded one.
    #[serde(skip_serializing_if = "Option::is_none")]
    deployment_id: Option<String>,
    /// Candidate spelling, which need not be an admitted revision in display-only evidence.
    #[serde(skip_serializing_if = "Option::is_none")]
    candidate_commit: Option<String>,
    /// Optional diagnostics from a partial producer record.
    #[serde(flatten)]
    details: BTreeMap<String, Value>,
}

impl AttemptEvidence<ApplyReport> {
    fn passed(&self) -> bool {
        match self {
            Self::Report(report) => {
                report.attempt.schema == AttemptSchema::Apply
                    && report.attempt.status == CheckStatus::Passed
                    && matches!(report.stage.as_str(), "full" | "deploy")
            }
            Self::Summary(summary) => {
                summary.schema == Some(AttemptSchema::Apply)
                    && summary.status == Some(CheckStatus::Passed)
                    && summary
                        .details
                        .get("stage")
                        .is_none_or(|stage| matches!(stage.as_str(), Some("full" | "deploy")))
            }
        }
    }
}

/// Native setup emits a complete report. The aggregate boot and early setup paths emit summaries.
#[derive(Clone, Deserialize, Serialize)]
#[serde(untagged)]
enum SetupEvidence {
    Native(Box<report::SetupReport>),
    Summary(SetupObservation),
}

#[derive(Clone, Deserialize, Serialize)]
struct SetupObservation {
    /// Outcome supplied by complete and partial setup producers.
    #[serde(flatten)]
    summary: SetupSummary,
    /// Deferred restart evidence included by some producers.
    #[serde(flatten)]
    restarts: RestartObservation,
    /// Extra details included by the aggregate boot and setup reporters.
    #[serde(flatten)]
    details: BTreeMap<String, Value>,
}

impl SetupEvidence {
    fn passed(&self) -> bool {
        match self {
            Self::Native(report) => report.status == CheckStatus::Passed,
            Self::Summary(report) => report.summary.status == AttemptStatus::Passed,
        }
    }

    fn restarts(&self) -> RestartObservation {
        match self {
            Self::Native(report) => RestartObservation {
                restart_required: Some(report.restart_required),
                restart_actions: Some(report.restart_actions.clone()),
            },
            Self::Summary(report) => report.restarts.clone(),
        }
    }
}

/// Allow a complete evaluated plan and partial observational receipts from the host path.
#[derive(Deserialize, Serialize)]
#[serde(untagged)]
enum PlanEvidence {
    Full(SystemPlan),
    Partial(PartialPlan),
}

#[derive(Deserialize, Serialize)]
struct PartialPlan {
    /// Pending reboot observations may precede capture of a full evaluated plan.
    #[serde(flatten)]
    reboot: RebootEvidence,
    /// Live actions when a partial writer has already supplied them.
    #[serde(skip_serializing_if = "Option::is_none")]
    live_actions: Option<Vec<PlanAction>>,
    /// Other evaluator metadata kept for the operator.
    #[serde(flatten)]
    details: BTreeMap<String, Value>,
}

impl PlanEvidence {
    fn reboot(&self) -> RebootEvidence {
        match self {
            Self::Full(plan) => RebootEvidence::from(plan),
            Self::Partial(plan) => plan.reboot.clone(),
        }
    }
}

/// Status includes the evaluated host declaration, whose open component settings remain evidence.
#[derive(Deserialize, Serialize)]
struct SystemEvidence {
    /// Version of the normalized machine declaration.
    schema: system::Schema,
    /// Evaluator-generated host component settings, including upstream extensions.
    dom0: BTreeMap<String, Value>,
    /// Evaluated plan when included in the saved declaration.
    #[serde(skip_serializing_if = "Option::is_none")]
    plan: Option<PlanEvidence>,
    /// Other properties emitted by the evaluator.
    #[serde(flatten)]
    details: BTreeMap<String, Value>,
}

/// Return stable unique nonempty reason or guest strings from restart observations.
fn unique<'a>(
    actions: &'a [report::SetupEvent],
    field: impl Fn(&'a report::SetupEvent) -> Option<&'a str>,
) -> Vec<String> {
    actions
        .iter()
        .filter_map(field)
        .filter(|value| !value.is_empty())
        .map(str::to_owned)
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect()
}

fn observe_system(state: &Path) -> Result<SystemStatus> {
    let plan: Option<PlanEvidence> =
        read_host(&state.join("current-plan.json")).context("invalid current host plan")?;
    let last_apply: Option<ApplyReceipt> = read_host(&state.join("last-apply.json"))
        .context("invalid last host activation receipt")?;
    let profile = LinkObservation::observe(path(
        "AIRLOCK_CONFIG_STATUS_SYSTEM_PROFILE",
        "/nix/var/nix/profiles/airlock-system",
    ));
    let host = LinkObservation::observe(path(
        "AIRLOCK_CONFIG_STATUS_HOST_SYSTEM_PROFILE",
        "/nix/var/nix/profiles/system",
    ));
    let running = LinkObservation::observe(path(
        "AIRLOCK_CONFIG_STATUS_RUN_CURRENT_SYSTEM",
        "/run/current-system",
    ));
    let active = !host.resolved_target.as_os_str().is_empty()
        && host.resolved_target == running.resolved_target;
    let current_reboot = plan.as_ref().map(PlanEvidence::reboot).unwrap_or_default();
    let empty_reboot = RebootEvidence::default();
    let last_reboot = last_apply
        .as_ref()
        .map_or(&empty_reboot, |record| &record.reboot);
    let pending = PendingReboot::observe(&current_reboot, last_reboot, active);
    let last_source = last_apply
        .as_ref()
        .and_then(|record| record.activation.host_system_source.as_deref());
    let staged = if pending.required {
        last_source.unwrap_or(&host.resolved_target)
    } else {
        Path::new("")
    };
    let activation = last_apply.as_ref().map(|record| &record.activation);
    let generation = HostGeneration {
        active,
        current_source: running.resolved_target.clone(),
        staged_source: staged.to_owned(),
        profile: host.clone(),
        running: running.clone(),
        pending_reboot: pending,
        last_apply: LastHostApply {
            status: last_apply.as_ref().map(|record| record.status),
            host_system_status: activation.and_then(|value| value.host_system_status),
            source: last_source.unwrap_or(Path::new("")).to_owned(),
            source_physical: activation
                .and_then(|value| value.host_system_source_physical.clone())
                .unwrap_or_default(),
            switch_action: activation
                .and_then(|value| value.host_system_switch_action)
                .map_or("", SwitchAction::as_str),
            reboot_required: last_reboot.reboot_required.unwrap_or(false),
        },
    };
    Ok(SystemStatus {
        current_system: read(&state.join("current-system.json")),
        state_dir: state.to_owned(),
        current_plan: plan,
        pending_reboot: generation.pending_reboot.clone(),
        host_generation: generation,
        last_apply,
        profile: profile.path,
        profile_target: profile.target,
        profile_resolved_target: profile.resolved_target,
        host_system_profile: host.path,
        host_system_profile_target: host.target,
        host_system_profile_resolved_target: host.resolved_target,
        run_current_system: running.path,
        run_current_system_target: running.target,
        run_current_system_resolved_target: running.resolved_target,
    })
}

/// Produce the existing status schema without using observations to grant control authority.
pub(super) fn observe() -> Result<StatusDocument> {
    let logs = path("AIRLOCK_LOG_DIR", "/var/log/airlock");
    let state = path("AIRLOCK_SYSTEM_STATE_DIR", "/var/lib/airlock/system");
    let guard = if state.try_exists()? {
        let guard = fs::File::open(&state)?;
        guard
            .try_lock_shared()
            .context("configuration update in progress")?;
        for group in [super::current::GROUP, "current", "last"] {
            ensure!(
                !state.join(format!("{group}.pending")).try_exists()?,
                "incomplete {group} publication"
            );
        }
        Some(guard)
    } else {
        None
    };
    let boot_path = path(
        "AIRLOCK_CONFIG_STATUS_BOOT_TOPOLOGY_JSON",
        "/etc/airlock/qubes-topology.json",
    );
    let current_path = path(
        "AIRLOCK_CONFIG_STATUS_CURRENT_TOPOLOGY_JSON",
        state.join(super::current::TOPOLOGY),
    );
    let boot: Option<TopologyObservation> = crate::state::configuration(&boot_path).ok().flatten();
    let current: Option<TopologyObservation> =
        airlock_nix_core::state::read_json(&current_path, 32 * 1024 * 1024)
            .ok()
            .flatten();
    let (boot_present, current_present) = (boot.is_some(), current.is_some());
    let (topology_path, topology_source, topology) = if let Some(override_path) =
        std::env::var_os("AIRLOCK_CONFIG_STATUS_TOPOLOGY_JSON").filter(|value| !value.is_empty())
    {
        let path = PathBuf::from(override_path);
        let value = crate::state::configuration(&path).ok().flatten();
        (path, "override", value)
    } else if current_present {
        (current_path.clone(), "current", current)
    } else {
        (boot_path.clone(), "boot", boot)
    };
    let setup_path = path(
        "AIRLOCK_CONFIG_STATUS_SETUP_JSON",
        logs.join("setup-config.json"),
    );
    let current_setup_path = path(
        "AIRLOCK_CONFIG_STATUS_CURRENT_SETUP_JSON",
        state.join(super::current::REPORT),
    );
    let setup_log: Option<SetupEvidence> = read(&setup_path);
    let current_setup = read(&current_setup_path);
    let (setup_source, setup) = if setup_log.is_some()
        && (current_setup.is_none() || !state.join("setup-config.json.generation").try_exists()?)
    {
        ("log", &setup_log)
    } else {
        ("current", &current_setup)
    };
    let apply_path = path(
        "AIRLOCK_CONFIG_STATUS_APPLY_JSON",
        logs.join("config-apply.json"),
    );
    let apply: Option<AttemptEvidence<ApplyReport>> = read(&apply_path);
    let system = observe_system(&state)?;
    let restarts = setup
        .as_ref()
        .map(SetupEvidence::restarts)
        .unwrap_or_default();
    let actions = restarts.restart_actions.unwrap_or_default();
    let pending_restarts = PendingRestarts {
        required: restarts.restart_required.unwrap_or(false) || !actions.is_empty(),
        domains: unique(&actions, |event| event.domain.as_deref()),
        reasons: unique(&actions, |event| event.reason.as_deref()),
        actions,
    };
    let qvm = path("AIRLOCK_QVM_LS_BIN", "qvm-ls");
    let exists = if qvm.components().count() > 1 {
        qvm.is_file()
    } else {
        std::env::split_paths(&std::env::var_os("PATH").unwrap_or_default())
            .any(|directory| directory.join(&qvm).is_file())
    };
    let (qvm_status, domains) = if exists {
        match Runner::default().capture(
            &qvm,
            &[
                "--raw-data".into(),
                "--fields".into(),
                "NAME,CLASS,STATE,TEMPLATE,LABEL".into(),
                "--no-spinner".into(),
            ],
            Duration::from_secs(60),
            &[],
        ) {
            Ok(output) if output.status.success() && !output.limited => {
                let domains = String::from_utf8(output.stdout)?
                    .lines()
                    .filter(|line| !line.is_empty())
                    .map(QvmDomain::from_row)
                    .collect::<Vec<_>>();
                ("ok", domains)
            }
            _ => ("failed", Vec::new()),
        }
    } else {
        ("missing", Vec::new())
    };
    let topology_present = topology.is_some();
    let topology = topology.unwrap_or_default();
    let declared = topology.domains.unwrap_or_default();
    let managed = domains
        .iter()
        .filter(|domain| declared.contains_key(&domain.name))
        .cloned()
        .collect::<Vec<_>>();
    let expected_rules = topology
        .qrexec_policy
        .and_then(|policy| policy.rules)
        .map_or(0, |rules| rules.len());
    let policy = path(
        "AIRLOCK_QUBES_POLICY_DIR",
        "/var/lib/airlock/qubes-policy.d",
    )
    .join(path(
        "AIRLOCK_QUBES_MANAGED_POLICY_FILE",
        "90-airlock.policy",
    ));
    let policy_text = fs::read_to_string(&policy).ok();
    let rule_count = policy_text
        .as_deref()
        .unwrap_or("")
        .lines()
        .filter(|line| {
            let line = line.trim();
            !line.is_empty() && !line.starts_with('#')
        })
        .count();
    let status = if apply.as_ref().is_some_and(AttemptEvidence::passed) {
        "applied"
    } else if setup.as_ref().is_some_and(SetupEvidence::passed) {
        "setup"
    } else if topology_present {
        "declared"
    } else {
        "unknown"
    };
    let deployment = DeploymentEvidence {
        current: read_host(&state.join("current-deployment.json"))?,
        last_attempt: read_host(&state.join("last-deployment.json"))?,
        current_apply: read_host(&state.join("current-config-apply.json"))?,
        last_apply_result: read_host(&state.join("last-config-apply.json"))?,
    };
    // Legacy publishers did not fence a partially installed pair.
    for (record, receipt) in [
        (&deployment.current, &deployment.current_apply),
        (&deployment.last_attempt, &deployment.last_apply_result),
    ] {
        let identity = match record {
            Some(AttemptEvidence::Report(value)) => Some(value.attempt.deployment_id.as_str()),
            Some(AttemptEvidence::Summary(value)) => value.deployment_id.as_deref(),
            None => None,
        };
        let confirmed = match receipt {
            Some(AttemptEvidence::Report(value)) => Some(value.attempt.deployment_id.as_str()),
            Some(AttemptEvidence::Summary(value)) => value.deployment_id.as_deref(),
            None => None,
        };
        ensure!(
            (record.is_none() && receipt.is_none())
                || (identity.is_some_and(|id| !id.is_empty()) && identity == confirmed),
            "inconsistent deployment and apply receipt"
        );
    }
    ensure!(
        guard.is_some() || !state.try_exists()?,
        "configuration state appeared during observation"
    );
    Ok(StatusDocument {
        schema: "airlock.config-status.v1",
        status,
        host_generation: system.host_generation.clone(),
        paths: StatusPaths {
            topology: topology_path,
            boot_topology: boot_path,
            current_topology: current_path,
            setup: setup_path,
            current_setup: current_setup_path,
            apply: apply_path,
            system_state_dir: state.clone(),
            qrexec_policy_file: policy.clone(),
        },
        topology: TopologyStatus {
            source: topology_source,
            present: topology_present,
            boot_present,
            current_present,
            domain_names: declared.into_keys().collect(),
            template_names: topology.templates.unwrap_or_default().into_keys().collect(),
            kernel_names: topology.kernels.unwrap_or_default().into_keys().collect(),
            qrexec_policy_rule_count: expected_rules,
        },
        qvm: QvmStatus {
            available: qvm_status == "ok",
            status: qvm_status,
            domains,
            managed_domains: managed,
        },
        qrexec_policy: PolicyStatus {
            file: policy,
            exists: policy_text.is_some(),
            rule_count,
        },
        pending_reboot: system.pending_reboot.clone(),
        pending_vm_restarts: pending_restarts,
        deployment,
        setup: setup.clone(),
        setup_source,
        setup_log,
        current_setup,
        apply,
        system,
    })
}

#[derive(Serialize)]
struct BootVerification<'a> {
    /// Version of the boot verification receipt.
    schema: &'static str,
    /// Whether the running system passed all checks.
    status: CheckStatus,
    /// Human-readable check outcome.
    reason: String,
    /// System path expected by the boot verification.
    expected_host_system_source: &'a Path,
    /// Source named in the last apply receipt.
    last_apply_host_system_source: &'a Path,
    /// Canonical target of the selected host profile.
    host_system_profile_resolved_target: &'a Path,
    /// Canonical target of the running system link.
    run_current_system_resolved_target: &'a Path,
    /// Outstanding reboot work when status was available.
    pending_reboot: Option<&'a PendingReboot>,
    /// Complete configuration status if observation succeeded.
    status_json: Option<&'a StatusDocument>,
    /// Boot marker contents, when readable.
    marker: Option<&'a str>,
}

/// Check selected, running and pending-reboot state without mutating the machine.
pub(super) fn boot_verify() -> Result<()> {
    let logs = path("AIRLOCK_LOG_DIR", "/var/log/airlock");
    fs::create_dir_all(&logs)?;
    let mut observation = None;
    let mut expected = path("AIRLOCK_EXPECTED_HOST_SYSTEM_SOURCE", "");
    let marker = fs::read_to_string("/etc/airlock/inside-config-applied-message").ok();
    if let Some(marker) = &marker {
        fs::write(logs.join("config-boot-verify-marker.log"), marker)?;
    }
    let result: Result<()> = (|| {
        let status = observation.insert(observe()?);
        report::save(
            &logs.join("config-boot-verify-status.json"),
            &serde_json::to_value(&*status)?,
        )?;
        if expected.as_os_str().is_empty() {
            expected = status.host_generation.last_apply.source.clone();
        }
        ensure!(
            !expected.as_os_str().is_empty(),
            "expected host system source is empty"
        );
        ensure!(
            status.host_generation.profile.resolved_target.as_os_str() == expected.as_os_str(),
            "host system profile does not point at expected generation"
        );
        ensure!(
            status.host_generation.running.resolved_target.as_os_str() == expected.as_os_str(),
            "running system does not point at expected generation"
        );
        ensure!(
            !status.pending_reboot.required,
            "config status still reports a pending reboot"
        );
        let message = std::env::var("AIRLOCK_EXPECTED_APPLIED_MESSAGE").unwrap_or_default();
        ensure!(
            message.is_empty()
                || marker
                    .as_deref()
                    .is_some_and(|marker| marker.lines().any(|line| line == message)),
            "inside-config marker did not match expected message"
        );
        Ok(())
    })();
    let status = observation.as_ref();
    let generation = status.map(|status| &status.host_generation);
    let empty = Path::new("");
    let record = serde_json::to_value(BootVerification {
        schema: "airlock.config-boot-verify.v1",
        status: if result.is_ok() {
            CheckStatus::Passed
        } else {
            CheckStatus::Failed
        },
        reason: result
            .as_ref()
            .map(|()| "running dom0 booted into the staged NixOS generation".to_owned())
            .unwrap_or_else(|error| format!("{error:#}")),
        expected_host_system_source: &expected,
        last_apply_host_system_source: generation
            .map_or(empty, |generation| &generation.last_apply.source),
        host_system_profile_resolved_target: generation
            .map_or(empty, |generation| &generation.profile.resolved_target),
        run_current_system_resolved_target: generation
            .map_or(empty, |generation| &generation.running.resolved_target),
        pending_reboot: status.map(|status| &status.pending_reboot),
        status_json: status,
        marker: marker.as_deref(),
    })?;
    report::save(&logs.join("config-boot-verify.json"), &record)?;
    println!("{record}");
    result
}
