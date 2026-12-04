//! Host configuration emitted by machine evaluation and consumed by the validator and dom0.

use crate::{Error, Result, admission::CheckStatus};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::{
    collections::BTreeMap,
    path::{Component, Path, PathBuf},
};

/// Protocol name exported by the host configuration authoring interface.
pub const SCHEMA: &str = "airlock.system.v1";

/// Supported host configuration format.
#[derive(Deserialize, Serialize)]
pub enum Schema {
    /// Host configuration with separate declarations and a deployment plan.
    #[serde(rename = "airlock.system.v1")]
    V1,
}

/// Normalized host declarations from the evaluated candidate.
#[derive(Deserialize)]
pub struct SystemConfiguration {
    /// Wire version shared between machine evaluation and the runtime readers.
    pub schema: Schema,
    /// Requests affecting dom0.
    pub dom0: Dom0,
    /// Published plan for status reporting. Activation consumes the declarations in `dom0`.
    pub plan: SystemPlan,
}

/// Profile, boot and service declarations for the control domain.
#[derive(Deserialize)]
pub struct Dom0 {
    /// Optional activation of the Airlock management profile.
    pub profile: Option<Profile>,
    /// Optional host system and boot artifact declarations.
    pub nixos: Option<Nixos>,
    /// Optional live service operations.
    pub systemd: Option<Systemd>,
}

impl Dom0 {
    /// Iterate declared artifact descriptors in the order used by validation and resolution.
    pub fn sources(&self) -> impl Iterator<Item = (&'static str, &SourceDescriptor)> {
        let nixos = self.nixos.as_ref();
        [
            (
                "dom0.profile",
                self.profile.as_ref().map(|profile| &profile.artifact),
            ),
            (
                "dom0.nixos.system",
                nixos.and_then(|nixos| nixos.system.as_ref().map(|system| &system.artifact)),
            ),
            (
                "dom0.nixos.kernel",
                nixos.and_then(|nixos| nixos.kernel.as_ref()),
            ),
            ("dom0.nixos.xen", nixos.and_then(|nixos| nixos.xen.as_ref())),
            (
                "dom0.nixos.bootloader",
                nixos.and_then(|nixos| nixos.bootloader.as_ref()),
            ),
            (
                "dom0.nixos.qubes",
                nixos.and_then(|nixos| nixos.qubes.as_ref()),
            ),
        ]
        .into_iter()
        .filter_map(|(name, source)| source.map(|source| (name, source)))
    }
}

/// The live Airlock management profile, independent of the NixOS boot configuration.
#[derive(Deserialize)]
pub struct Profile {
    /// File tree that provides the profile and its activation command.
    #[serde(flatten)]
    pub artifact: SourceDescriptor,
    /// Relative executable within the profile. Missing or null uses the installed default.
    pub activation_command: Option<String>,
    /// Whether the executable should run. Missing or null keeps the historical `run` default.
    pub activation_action: Option<ActivationAction>,
}

/// Boot artifacts declared within the host configuration.
#[derive(Deserialize)]
pub struct Nixos {
    /// NixOS generation, with optional live or boot-only activation.
    pub system: Option<NixosSystem>,
    /// Kernel artifact declared for a reboot.
    pub kernel: Option<SourceDescriptor>,
    /// Xen artifact declared for a reboot.
    pub xen: Option<SourceDescriptor>,
    /// Bootloader artifact declared for a reboot.
    pub bootloader: Option<SourceDescriptor>,
    /// Qubes component declared for a reboot.
    pub qubes: Option<SourceDescriptor>,
}

/// Intended activation of one complete NixOS generation.
#[derive(Deserialize)]
pub struct NixosSystem {
    /// Output or direct source providing `bin/switch-to-configuration`.
    #[serde(flatten)]
    pub artifact: SourceDescriptor,
    /// Only an explicit true value authorizes a request to activate this generation.
    pub enable: Option<bool>,
    /// Mode passed to the existing NixOS switch program.
    pub switch_action: Option<SwitchAction>,
}

/// A set of named service requests issued together by machine evaluation.
#[derive(Deserialize)]
pub struct Systemd {
    /// Units and live operations, if supplied. An empty map requests no work.
    pub services: Option<BTreeMap<String, Service>>,
}

/// What to do to an existing systemd unit and why.
#[derive(Deserialize)]
pub struct Service {
    /// Requested operation on the unit.
    pub action: ServiceAction,
    /// Operator-facing explanation of the request.
    pub reason: Option<String>,
}

/// Normalized Nix plan published as observational data alongside host declarations.
#[derive(Deserialize, Serialize)]
pub struct SystemPlan {
    /// Planned live work published by the evaluator, for display.
    pub live_actions: Vec<PlanAction>,
    /// Boot work published by the evaluator, for display.
    pub reboot_actions: Vec<PlanAction>,
    /// Human descriptions of the declared reboot requirements.
    pub reboot_reasons: Vec<String>,
    /// Whether this plan proposed any reboot work.
    pub reboot_required: bool,
    /// Extra metadata supplied by the evaluator for reporting.
    #[serde(flatten)]
    pub details: BTreeMap<String, Value>,
}

/// Evaluator action retained in reports, with explicit fields for reboot interpretation.
#[derive(Clone, Deserialize, Serialize)]
pub struct PlanAction {
    /// Action family, including future action types which remain visible as diagnostics.
    #[serde(rename = "type", skip_serializing_if = "Option::is_none")]
    pub kind: Option<String>,
    /// NixOS switch mode for reboot entries.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub switch_action: Option<SwitchAction>,
    /// Live action name. Older plans also used this field for a NixOS boot switch.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub action: Option<String>,
    /// Operator-facing explanation retained with the action.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
    /// The systemd unit named by a service action.
    #[serde(
        default,
        deserialize_with = "crate::wire::present",
        skip_serializing_if = "Option::is_none"
    )]
    pub name: Option<Option<String>>,
    /// Concrete source path emitted for the profile or host component.
    #[serde(
        default,
        deserialize_with = "crate::wire::present",
        skip_serializing_if = "Option::is_none"
    )]
    pub source: Option<Option<String>>,
    /// Flake output used when the source is resolved during staging.
    #[serde(
        default,
        deserialize_with = "crate::wire::present",
        skip_serializing_if = "Option::is_none"
    )]
    pub source_ref: Option<Option<OutputReference>>,
    /// Profile activation entry point relative to its installed output.
    #[serde(
        default,
        deserialize_with = "crate::wire::present",
        skip_serializing_if = "Option::is_none"
    )]
    pub activation_command: Option<Option<String>>,
    /// Whether the selected profile should be activated.
    #[serde(
        default,
        deserialize_with = "crate::wire::present",
        skip_serializing_if = "Option::is_none"
    )]
    pub activation_action: Option<Option<ActivationAction>>,
    /// Evaluator-provided description of the selected profile.
    #[serde(
        default,
        deserialize_with = "crate::wire::present",
        skip_serializing_if = "Option::is_none"
    )]
    pub message: Option<Option<String>>,
    /// Other evaluator fields rendered as supplied.
    #[serde(flatten)]
    pub details: BTreeMap<String, Value>,
}

impl PlanAction {
    /// Identify reboot work discharged by booting the new NixOS generation.
    pub fn is_host_boot(&self) -> bool {
        self.kind.as_deref() == Some("dom0-nixos-system")
            && self.switch_action.map_or_else(
                || self.action.as_deref() == Some(SwitchAction::Boot.as_str()),
                |action| action == SwitchAction::Boot,
            )
    }
}

/// Reboot fields retained in informational receipts, including older partial records.
#[derive(Clone, Default, Deserialize, Serialize)]
pub struct RebootEvidence {
    /// Pending entries retained in the receipt. Absence allows using the other observed record.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub reboot_actions: Option<Vec<PlanAction>>,
    /// Explanation of the reboot requirements when recorded independently of actions.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub reboot_reasons: Option<Vec<String>>,
    /// Explicit reported requirement, which is distinct from a missing flag.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub reboot_required: Option<bool>,
}

impl From<&SystemPlan> for RebootEvidence {
    fn from(plan: &SystemPlan) -> Self {
        Self {
            reboot_actions: Some(plan.reboot_actions.clone()),
            reboot_reasons: Some(plan.reboot_reasons.clone()),
            reboot_required: Some(plan.reboot_required),
        }
    }
}

/// Evidence from executing the declared service actions.
#[derive(Deserialize, Serialize)]
pub struct ServiceActions {
    /// Existing service action report version.
    pub schema: String,
    /// Overall outcome of the executed prefix of the request.
    pub status: ApplyStatus,
    /// Explanation for the aggregate outcome.
    pub reason: String,
    /// Individual operations that were attempted.
    pub actions: Vec<AttemptedService>,
}

/// Result of invoking systemctl for one declared unit.
#[derive(Deserialize, Serialize)]
pub struct AttemptedService {
    /// Systemd unit supplied by the declaration.
    pub name: String,
    /// Live operation attempted for this unit.
    pub action: ServiceAction,
    /// Reason originally given in the configuration.
    pub reason: String,
    /// Whether systemctl completed successfully.
    pub status: CheckStatus,
    /// Local command output for this attempt.
    pub log: PathBuf,
}

/// Host activation receipt written by dom0 and read by status and archival consumers.
#[derive(Deserialize, Serialize)]
pub struct ApplyReceipt {
    /// Wire version of the activation evidence.
    pub schema: ApplySchema,
    /// Observed outcome of the complete activation attempt.
    pub status: ApplyStatus,
    /// Operator-facing summary, absent on some older records.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
    /// Host and step observations, absent before any activation work starts.
    #[serde(flatten)]
    pub activation: ActivationEvidence,
    /// Reboot information copied from the plan on activation.
    #[serde(flatten)]
    pub reboot: RebootEvidence,
    /// Paths and source observations recorded by the host activation adapter.
    #[serde(flatten)]
    pub paths: ApplyPaths,
    /// Result of executing live service actions, explicitly null if evidence was unavailable.
    #[serde(
        default,
        deserialize_with = "crate::wire::present",
        skip_serializing_if = "Option::is_none"
    )]
    pub systemd_actions_result: Option<Option<ServiceActions>>,
    /// Additional diagnostics associated with the attempt.
    #[serde(flatten)]
    pub details: BTreeMap<String, Value>,
}

/// Source and evidence locations written by host activation.
#[derive(Default, Deserialize, Serialize)]
pub struct ApplyPaths {
    /// Declared source of the Airlock management profile.
    #[serde(
        default,
        deserialize_with = "crate::wire::present",
        skip_serializing_if = "Option::is_none"
    )]
    pub profile_source: Option<Option<String>>,
    /// Physical path used to inspect or install that profile.
    #[serde(
        default,
        deserialize_with = "crate::wire::present",
        skip_serializing_if = "Option::is_none"
    )]
    pub profile_source_physical: Option<Option<PathBuf>>,
    /// Destination profile managed by Airlock.
    #[serde(
        default,
        deserialize_with = "crate::wire::present",
        skip_serializing_if = "Option::is_none"
    )]
    pub profile: Option<Option<PathBuf>>,
    /// NixOS system profile selected by activation.
    #[serde(
        default,
        deserialize_with = "crate::wire::present",
        skip_serializing_if = "Option::is_none"
    )]
    pub host_system_profile: Option<Option<PathBuf>>,
    /// Path inspected to identify the system running after activation.
    #[serde(
        default,
        deserialize_with = "crate::wire::present",
        skip_serializing_if = "Option::is_none"
    )]
    pub host_current_system_link: Option<Option<PathBuf>>,
    /// Observed link target after activation, empty before it runs.
    #[serde(
        default,
        deserialize_with = "crate::wire::present",
        skip_serializing_if = "Option::is_none"
    )]
    pub host_current_system: Option<Option<PathBuf>>,
    /// Directory retaining host activation receipts.
    #[serde(
        default,
        deserialize_with = "crate::wire::present",
        skip_serializing_if = "Option::is_none"
    )]
    pub state_dir: Option<Option<PathBuf>>,
    /// Directory receiving the selected system declarations.
    #[serde(
        default,
        deserialize_with = "crate::wire::present",
        skip_serializing_if = "Option::is_none"
    )]
    pub etc_dir: Option<Option<PathBuf>>,
    /// Original system declaration supplied to the activation command.
    #[serde(
        default,
        deserialize_with = "crate::wire::present",
        skip_serializing_if = "Option::is_none"
    )]
    pub system: Option<Option<PathBuf>>,
    /// Saved plan used to report pending reboot work.
    #[serde(
        default,
        deserialize_with = "crate::wire::present",
        skip_serializing_if = "Option::is_none"
    )]
    pub plan: Option<Option<PathBuf>>,
    /// Log from materializing system inputs.
    #[serde(
        default,
        deserialize_with = "crate::wire::present",
        skip_serializing_if = "Option::is_none"
    )]
    pub build_log: Option<Option<PathBuf>>,
    /// Log from the Airlock management profile activation.
    #[serde(
        default,
        deserialize_with = "crate::wire::present",
        skip_serializing_if = "Option::is_none"
    )]
    pub activation_log: Option<Option<PathBuf>>,
    /// Log from the host NixOS activation command.
    #[serde(
        default,
        deserialize_with = "crate::wire::present",
        skip_serializing_if = "Option::is_none"
    )]
    pub host_system_activation_log: Option<Option<PathBuf>>,
    /// Location of the systemd action receipt.
    #[serde(
        default,
        deserialize_with = "crate::wire::present",
        skip_serializing_if = "Option::is_none"
    )]
    pub systemd_actions: Option<Option<PathBuf>>,
    /// Log produced by live systemd actions.
    #[serde(
        default,
        deserialize_with = "crate::wire::present",
        skip_serializing_if = "Option::is_none"
    )]
    pub systemd_actions_log: Option<Option<PathBuf>>,
}

/// Optional step status and exact host generation coordinates recorded during activation.
#[derive(Default, Deserialize, Serialize)]
pub struct ActivationEvidence {
    /// Outcome of the Airlock management profile step.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub profile_status: Option<ApplyStatus>,
    /// Outcome of the NixOS system step.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub host_system_status: Option<ApplyStatus>,
    /// Outcome of the live systemd step.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub systemd_status: Option<ApplyStatus>,
    /// Intended NixOS generation, with an empty string used for no selection.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub host_system_source: Option<PathBuf>,
    /// Resolved path reached by dom0's activation adapter.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub host_system_source_physical: Option<PathBuf>,
    /// Mode requested from the NixOS activation program.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub host_system_switch_action: Option<SwitchAction>,
}

/// Supported host activation receipt protocol.
#[derive(Deserialize, Serialize)]
pub enum ApplySchema {
    /// Compatibility configuration apply evidence.
    #[serde(rename = "airlock.system-apply.v1")]
    V1,
}

pub use super::AttemptStatus as ApplyStatus;

/// Filesystem source alternatives used by evaluated host and VM declarations.
#[derive(Deserialize)]
pub struct SourceDescriptor {
    /// Concrete path, absolute or relative to the candidate checkout.
    pub source: Option<String>,
    /// Candidate output to resolve using Nix before applying this descriptor.
    pub source_ref: Option<OutputReference>,
}

impl SourceDescriptor {
    /// Borrow a direct source only if the descriptor has no conflicting output reference.
    pub fn direct(&self) -> Result<Option<&str>> {
        if self.source.is_some() && self.source_ref.is_some() {
            return Err(Error::InvalidField {
                field: "configuration artifact source",
                expected: "only one of source or source_ref",
            });
        }
        Ok(self.source.as_deref())
    }
}

/// Reference to a specific output of the evaluated candidate flake.
#[derive(Clone, Deserialize, Serialize)]
pub struct OutputReference {
    /// Reference protocol. Older descriptors omitted this marker.
    #[serde(rename = "type")]
    pub kind: Option<OutputReferenceKind>,
    /// Output attribute passed to Nix.
    pub attr: String,
    /// Optional descendant within the built output.
    pub subpath: Option<String>,
}

/// Reference protocols that evaluate within the selected candidate source.
#[derive(Clone, Deserialize, Serialize)]
pub enum OutputReferenceKind {
    /// Output selected by a Nix flake attribute.
    #[serde(rename = "flake-output")]
    FlakeOutput,
}

impl OutputReference {
    /// Validate Nix selection and confine its descendant path to the resulting output tree.
    pub fn selection(&self) -> Result<(&str, &str)> {
        let subpath = self.subpath.as_deref().unwrap_or("");
        let path = Path::new(subpath);
        if self.attr.is_empty()
            || path.is_absolute()
            || path.components().any(|part| part == Component::ParentDir)
        {
            return Err(Error::InvalidField {
                field: "configuration artifact output",
                expected: "a nonempty Nix attribute and optional relative descendant",
            });
        }
        Ok((&self.attr, subpath))
    }
}

/// Resolve a direct source relative to the selected checkout, rejecting parent traversal.
pub fn direct_path(worktree: &Path, source: &str) -> Result<PathBuf> {
    let path = Path::new(source);
    if source.is_empty()
        || (!path.is_absolute()
            && (matches!(source, "." | "./")
                || source.contains("//")
                || path.components().any(|part| part == Component::ParentDir)))
    {
        return Err(Error::InvalidField {
            field: "direct configuration source",
            expected: "a nonempty absolute path or checkout-relative descendant",
        });
    }
    Ok(worktree.join(path))
}

/// Resolve the profile command within the declared profile, using the installed default if absent.
pub fn activation_path(source: &Path, command: Option<&str>) -> Result<PathBuf> {
    let command = command.unwrap_or("bin/airlock-dom0-profile-activate");
    let valid = command.split('/').all(|part| {
        !part.is_empty()
            && !matches!(part, "." | "..")
            && part
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || b"_.+-".contains(&byte))
    });
    if !valid {
        return Err(Error::InvalidField {
            field: "profile activation command",
            expected: "a relative executable path within the profile",
        });
    }
    Ok(source.join(command))
}

/// Activation of the Airlock management profile after it is installed.
#[derive(Clone, Copy, Default, Deserialize, PartialEq, Eq, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum ActivationAction {
    /// Install without running the profile's command.
    None,
    /// Run the profile's command after installation.
    #[default]
    Run,
}

impl ActivationAction {
    /// Operations exposed in the authoring schema.
    pub const ALL: [Self; 2] = [Self::None, Self::Run];

    /// Spelling used in the evaluated configuration.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::None => "none",
            Self::Run => "run",
        }
    }
}

/// Operation allowed on a declared systemd unit during live activation.
#[derive(Clone, Copy, Deserialize, PartialEq, Eq, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum ServiceAction {
    /// Leave the unit as it is.
    None,
    /// Restart the unit through systemd.
    Restart,
    /// Request the unit's reload operation through systemd.
    Reload,
}

impl ServiceAction {
    /// Operations exposed in the authoring schema.
    pub const ALL: [Self; 3] = [Self::None, Self::Restart, Self::Reload];

    /// Spelling shared by the evaluated configuration and systemctl.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::None => "none",
            Self::Restart => "restart",
            Self::Reload => "reload",
        }
    }
}

/// Activation mode passed to NixOS's `switch-to-configuration`.
#[derive(Clone, Copy, Default, Deserialize, PartialEq, Eq, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum SwitchAction {
    /// Switch the running system and select it for the next boot.
    #[default]
    Switch,
    /// Select the system for the next boot.
    Boot,
    /// Activate the system only until the next boot.
    Test,
    /// Ask NixOS to show what activation would do.
    DryActivate,
}

impl SwitchAction {
    /// Operations exposed in the authoring schema.
    pub const ALL: [Self; 4] = [Self::Switch, Self::Boot, Self::Test, Self::DryActivate];

    /// Spelling shared by the evaluated configuration and the NixOS switch program.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Switch => "switch",
            Self::Boot => "boot",
            Self::Test => "test",
            Self::DryActivate => "dry-activate",
        }
    }
}
