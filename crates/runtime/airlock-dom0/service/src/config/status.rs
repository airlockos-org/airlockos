//! Collect a coherent snapshot, interpret its evidence and independently verify host boot.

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
};

mod collect;
mod evidence;
mod host;
mod interpret;
mod verify;

use evidence::{AttemptEvidence, PlanEvidence, SetupEvidence, SystemEvidence};
use host::HostObservation;
pub(super) use verify::boot_verify;

pub(super) fn observe() -> Result<StatusDocument> {
    collect::collect()?.interpret()
}

/// Select the existing nonempty environment override without evaluating its contents.
fn path(key: &str, fallback: impl AsRef<Path>) -> PathBuf {
    std::env::var_os(key)
        .filter(|value| !value.is_empty())
        .map(PathBuf::from)
        .unwrap_or_else(|| fallback.as_ref().into())
}

/// Keep the origin attached to each optional observation.
struct Source<T> {
    // Location actually consulted, including environment overrides.
    path: PathBuf,
    // Decoded value when available. Invalid sources also appear in diagnostics.
    value: Option<T>,
}

enum Inventory {
    Missing,
    Failed,
    Observed(Vec<QvmDomain>),
}

/// All I/O is complete before interpreting this snapshot.
struct Snapshot {
    // Directory observed under the shared publication lock.
    state: PathBuf,
    // Shipped VM and policy definitions.
    boot: Source<TopologyObservation>,
    // Last published VM and policy definitions.
    current: Source<TopologyObservation>,
    // Explicit request, including an unreadable override.
    requested: Option<Source<TopologyObservation>>,
    // Most recent setup attempt.
    setup_log: Source<SetupEvidence>,
    // Installed setup outcome.
    current_setup: Source<SetupEvidence>,
    // A fenced setup generation supersedes unbound logs.
    setup_generation: bool,
    // Observed apply attempt.
    apply: Source<AttemptEvidence<ApplyReport>>,
    // Host receipts and links used for reboot interpretation.
    host: HostObservation,
    // Observed VM rows before filtering against the chosen topology.
    inventory: Inventory,
    // Installed policy.
    policy: Source<String>,
    // Records whose deployment identities must agree.
    deployment: DeploymentEvidence,
    // Invalid informational inputs.
    invalid_sources: Vec<PathBuf>,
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

/// External status assembled from typed observations and original evidence.
#[derive(Serialize)]
pub(super) struct StatusDocument {
    /// Version of the configuration status reply.
    schema: &'static str,
    /// Informational records that could not be read or decoded.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    invalid_sources: Vec<PathBuf>,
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
