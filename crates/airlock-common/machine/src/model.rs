//! A release pairs built NixOS systems with the intended Qubes VM configuration.
//! These records let dom0 compare releases, record activation and verify what runs.

use airlock_nix_core::{
    identity::{ConfigurationHash, GitRevision, GuestName, LockHash, VmName},
    root_artifact::RootDescriptor,
};
use anyhow::{Context, Result, bail, ensure};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::{
    collections::BTreeMap,
    path::{Component, Path},
};

mod account;

pub use account::guest_primary_account;

mod devices;

mod features;

mod identity;

mod journal;

pub(crate) use journal::present;

mod preferences;

mod protocol;

mod storage;

mod volume;

/// Shared Linux guest store settings used by topology, boot, and attachment adapters.
pub use airlock_deployment_core::storage::layout as guest_store_layout;

pub use devices::*;
pub use features::*;
pub use identity::*;
pub use journal::*;
pub use preferences::*;
pub use protocol::*;
pub use storage::*;
pub use volume::*;

/// Machine deployment effects and typed target declarations for any private-volume copies.
pub type Plan = airlock_nix_core::review::DeploymentPlan<Domain>;

/// Deployment plan with the machine model's typed copy targets.
pub type PlannedDeployment<Report = airlock_nix_core::runtime::protocol::deployment::PlanReport> =
    airlock_nix_core::runtime::protocol::deployment::PlannedDeployment<Report, Domain>;

/// Deployment start reply with the machine model's typed copy targets.
pub type StartedDeployment<Report = airlock_nix_core::runtime::protocol::deployment::PlanReport> =
    airlock_nix_core::runtime::protocol::deployment::StartedDeployment<Report, Domain>;

pub use airlock_nix_core::store_path::{StoreArtifact, StoreFile, StorePath};

/// Wire format accepted by runtime topology admission and native machine authoring.
pub const TOPOLOGY_SCHEMA: &str = "airlock.qubes-topology.v1";

/// Decimal journal identifier used to select a recorded activation or recovery attempt.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct TransactionId(
    /// Nonempty decimal journal identifier of at most 40 characters, excluding zero.
    String,
);

impl TryFrom<String> for TransactionId {
    type Error = anyhow::Error;

    fn try_from(s: String) -> Result<Self> {
        ensure!(
            !s.is_empty() && s.len() <= 40 && s.bytes().all(|b| b.is_ascii_digit()) && s != "0",
            "invalid transaction ID"
        );

        Ok(Self(s))
    }
}

impl From<TransactionId> for String {
    fn from(v: TransactionId) -> Self {
        v.0
    }
}

impl TransactionId {
    /// Borrow the validated decimal transaction identifier.
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

pub use airlock_nix_core::configuration::topology::{
    ArtifactReference, BootComponent, PrivateState, PrivateVolumeSetting, QubesScalar,
};

/// Artifact source with extension metadata retained for topology comparison.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Source<T> {
    /// Immutable store location supplying the enclosing artifact.
    pub source: T,
    /// Source to resolve before this artifact can be used.
    #[serde(
        default,
        deserialize_with = "journal::present",
        skip_serializing_if = "Option::is_none"
    )]
    source_ref: Option<Option<ArtifactReference>>,
    /// Root artifact layout, when recorded.
    #[serde(
        default,
        deserialize_with = "journal::present",
        skip_serializing_if = "Option::is_none"
    )]
    mode: Option<Option<String>>,
    /// Whether the root mounting policy declares the image read-only.
    #[serde(
        default,
        deserialize_with = "journal::present",
        skip_serializing_if = "Option::is_none"
    )]
    read_only: Option<Option<bool>>,
    /// Additional protocol metadata retained without treating it as authority.
    #[serde(flatten)]
    pub extra: BTreeMap<String, Value>,
}

/// Qubes kernel selection paired with a guest boot configuration.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Kernel {
    /// Qubes kernel directory name used for this guest.
    pub name: String,
    /// Resolved source directory when declared.
    #[serde(
        default,
        deserialize_with = "journal::present",
        skip_serializing_if = "Option::is_none"
    )]
    source: Option<Option<String>>,
    /// Source to resolve before this artifact can be used.
    #[serde(
        default,
        deserialize_with = "journal::present",
        skip_serializing_if = "Option::is_none"
    )]
    source_ref: Option<Option<ArtifactReference>>,
    /// Additional protocol metadata retained without treating it as authority.
    #[serde(flatten)]
    pub extra: BTreeMap<String, Value>,
}

/// Immutable software view exposed through the existing Qubes storage backend.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Store {
    /// Closure descriptor output or prepared per-guest directory in the Nix store.
    pub source: StoreArtifact,
    /// Sharing protocol expected by the guest storage view.
    pub mode: StoreMode,
    /// Guest mount location exposing the shared Nix closure.
    pub mountpoint: String,
    /// Block-device identifier providing the guest closure view.
    pub device: String,
    /// Block-device identifier providing shared closure data blobs.
    pub blob_device: String,
    /// Storage implementation used to expose the closure to the guest.
    pub view_backend: String,
    /// Source to resolve before this artifact can be used.
    #[serde(
        default,
        deserialize_with = "journal::present",
        skip_serializing_if = "Option::is_none"
    )]
    source_ref: Option<Option<ArtifactReference>>,
    /// Whether this shared view is mounted read-only.
    #[serde(
        default,
        deserialize_with = "journal::present",
        skip_serializing_if = "Option::is_none"
    )]
    read_only: Option<Option<bool>>,
    /// Additional protocol metadata retained without treating it as authority.
    #[serde(flatten)]
    pub extra: BTreeMap<String, Value>,
}

/// Immutable guest system with a backend-specific boot contract.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Backend {
    /// Immutable system object, common to generation identity and source retention.
    pub system: Source<StorePath>,
    /// Guest ABI; Hermit cannot deserialize Linux boot or storage fields.
    #[serde(flatten)]
    pub guest: GuestBackend,
}

/// Closed guest boot contracts, independent of the VM's role.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type")]
pub enum GuestBackend {
    /// Existing NixOS shared-closure boot implementation.
    #[serde(rename = "nix-closure")]
    Nixos(Box<NixosBackend>),
    /// Native Hermit executable with no Linux storage layout.
    #[serde(rename = "hermit")]
    Hermit(HermitBackend),
}

/// Hermit-specific boot metadata authenticated before selecting an executable.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HermitBackend {
    /// Exact executable, build provenance and compiled authority mode.
    pub artifact: airlock_nix_core::hermit_artifact::Descriptor,
    /// Optional encrypted scratch disk; never a Linux root or persistent volume.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub scratch: Option<airlock_nix_core::hermit_artifact::ScratchDisk>,
}

/// Existing Linux root, kernel and shared-store implementation.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct NixosBackend {
    /// Root filesystem image from which the guest starts.
    pub root: Source<StoreFile>,
    /// Kernel configuration paired with the guest root.
    pub kernel: Kernel,
    /// Shared Nix closure and its guest-facing storage settings.
    pub store: Store,
    /// Persistent state compared during migration planning.
    #[serde(default)]
    pub state: Option<PrivateState>,
    /// Template marker carried by the evaluated backend.
    #[serde(
        default,
        deserialize_with = "journal::present",
        skip_serializing_if = "Option::is_none"
    )]
    template: Option<Option<String>>,
    /// Optional initrd declaration.
    #[serde(
        default,
        deserialize_with = "journal::present",
        skip_serializing_if = "Option::is_none"
    )]
    initrd: Option<Option<BootComponent>>,
    /// Optional kernel modules declaration.
    #[serde(
        default,
        deserialize_with = "journal::present",
        skip_serializing_if = "Option::is_none"
    )]
    modules: Option<Option<BootComponent>>,
    /// Extension metadata preserved for existing Linux topology comparisons.
    #[serde(flatten)]
    pub extra: BTreeMap<String, Value>,
}

impl Backend {
    /// Borrow the scratch contract only for guests explicitly admitting that device.
    pub fn hermit_scratch(&self) -> Option<&airlock_nix_core::hermit_artifact::ScratchDisk> {
        match &self.guest {
            GuestBackend::Hermit(backend) => backend.scratch.as_ref(),
            GuestBackend::Nixos(_) => None,
        }
    }
    /// Return the backend protocol without inspecting the VM's name or role.
    pub fn kind(&self) -> BackendKind {
        match self.guest {
            GuestBackend::Nixos(_) => BackendKind::NixClosure,
            GuestBackend::Hermit(_) => BackendKind::Hermit,
        }
    }

    /// Borrow Linux boot settings or reject an accidental Linux-only operation.
    pub fn nixos(&self) -> Result<&NixosBackend> {
        match &self.guest {
            GuestBackend::Nixos(backend) => Ok(backend),
            GuestBackend::Hermit(_) => bail!("Hermit does not support Linux guest storage"),
        }
    }

    /// Borrow the executable descriptor when this guest uses Hermit.
    pub fn hermit(&self) -> Option<&airlock_nix_core::hermit_artifact::Descriptor> {
        match &self.guest {
            GuestBackend::Hermit(backend) => Some(&backend.artifact),
            GuestBackend::Nixos(_) => None,
        }
    }

    /// Describe persistent state; Hermit services have none.
    pub fn state(&self) -> Option<&PrivateState> {
        match &self.guest {
            GuestBackend::Nixos(backend) => backend.state.as_ref(),
            GuestBackend::Hermit(_) => None,
        }
    }
}

/// Missing settings inherit existing/default configuration; explicit null resets
/// it. Collapsing those cases hides changes from planning and scope checks.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub enum VmReference {
    #[default]
    /// Use the enclosing Qubes default or existing setting because this field was omitted.
    Inherit,
    /// Explicitly clear the provider with a JSON null.
    Disabled,
    /// Preserve an explicit empty string, which differs from omission and null.
    Empty,
    /// Select a validated VM identity, including dom0 where the protocol permits it.
    Named(
        /// Explicit VM reference, distinct from inherited, disabled or empty settings.
        VmName,
    ),
}

impl VmReference {
    /// Return whether this setting was omitted and should inherit existing/default state.
    pub fn is_inherited(&self) -> bool {
        matches!(self, Self::Inherit)
    }

    /// Return a named or explicitly empty reference; inherited and disabled settings return `None`.
    pub fn as_deref(&self) -> Option<&str> {
        match self {
            Self::Named(name) => Some(name.as_str()),
            Self::Empty => Some(""),
            _ => None,
        }
    }
}

impl<'de> Deserialize<'de> for VmReference {
    fn deserialize<D: serde::Deserializer<'de>>(d: D) -> std::result::Result<Self, D::Error> {
        match Option::<String>::deserialize(d)? {
            None => Ok(Self::Disabled),
            Some(s) if s.is_empty() => Ok(Self::Empty),
            Some(s) => s.parse().map(Self::Named).map_err(serde::de::Error::custom),
        }
    }
}

impl Serialize for VmReference {
    fn serialize<S: serde::Serializer>(&self, s: S) -> std::result::Result<S::Ok, S::Error> {
        match self {
            Self::Named(name) => name.serialize(s),
            Self::Empty => s.serialize_str(""),
            _ => s.serialize_none(),
        }
    }
}

/// Intended Qubes guest configuration, compared before planning disruptive changes.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Domain {
    /// Guest boot artifacts and the storage arrangement that supplies them.
    pub backend: Backend,
    /// Qubes VM property overrides applied during configuration.
    #[serde(default)]
    pub prefs: GuestPreferences,
    /// Qubes feature values advertised by the guest.
    #[serde(default)]
    pub features: GuestFeatures,
    /// Qubes service enablement settings for the guest.
    #[serde(default)]
    pub services: BTreeMap<String, bool>,
    /// Network-provider reference; absence inherits while explicit null disables it.
    #[serde(default, skip_serializing_if = "VmReference::is_inherited")]
    pub netvm: VmReference,
    /// Template reference; absence inherits while explicit null clears it.
    #[serde(default, skip_serializing_if = "VmReference::is_inherited")]
    pub template: VmReference,
    /// Qubes VM class used when creating or checking the domain.
    #[serde(rename = "class")]
    pub class_name: String,
    /// Device assignments included when comparing guest configuration.
    #[serde(default)]
    pub devices: Option<DeviceAssignments>,
    /// Qubes label requested by the evaluator.
    #[serde(
        default,
        deserialize_with = "journal::present",
        skip_serializing_if = "Option::is_none"
    )]
    label: Option<Option<String>>,
    /// Additional protocol metadata retained without treating it as authority.
    #[serde(flatten)]
    pub extra: BTreeMap<String, Value>,
}

impl Domain {
    /// Select an admitted Linux guest source while keeping the existing storage layout.
    pub fn update_linux_sources(&mut self, info: &GenerationInfo) -> Result<()> {
        let GuestBackend::Nixos(linux) = &mut self.backend.guest else {
            bail!("Hermit does not support Linux guest storage");
        };
        self.prefs
            .rewrite_kernel_system(self.backend.system.source.as_str(), info.system.as_str())?;
        self.backend.system.source = info.system.clone();
        linux.root.source = info.root_source.clone();
        linux.store.source = info.closure_source.clone();
        Ok(())
    }

    /// Observe the declared Qubes GUI service boolean.
    fn provides_gui_service(&self) -> bool {
        self.services.get("guivm") == Some(&true)
    }
}

/// Kernel catalog entry shared by boot checks and setup.
#[derive(Clone, Debug, PartialEq, Eq, Deserialize, Serialize)]
pub struct KernelBundle {
    /// Resolved directory supplying the kernel files.
    #[serde(
        default,
        deserialize_with = "journal::present",
        skip_serializing_if = "Option::is_none"
    )]
    source: Option<Option<String>>,
    /// Source to resolve before this artifact can be used.
    #[serde(
        default,
        deserialize_with = "journal::present",
        skip_serializing_if = "Option::is_none"
    )]
    source_ref: Option<Option<ArtifactReference>>,
    /// Additional evaluator metadata retained for exact configuration comparison.
    #[serde(flatten)]
    extra: BTreeMap<String, Value>,
}

impl KernelBundle {
    /// Borrow the resolved directory and reject a malformed deferred declaration.
    pub fn source(&self) -> Result<&str> {
        if let Some(Some(reference)) = &self.source_ref {
            ensure!(
                reference.kind().is_none_or(|kind| kind == "flake-output")
                    && reference.attribute().is_some(),
                "invalid deferred kernel source"
            );
        }
        self.source
            .as_ref()
            .and_then(Option::as_deref)
            .context("declared kernel requires a source")
    }
}

/// Template catalog entry retaining source and setup policy.
#[derive(Clone, Debug, PartialEq, Eq, Deserialize, Serialize)]
pub struct TemplateBundle {
    /// Resolved directory supplying the template root.
    #[serde(
        default,
        deserialize_with = "journal::present",
        skip_serializing_if = "Option::is_none"
    )]
    source: Option<Option<String>>,
    /// Source to resolve before this artifact can be used.
    #[serde(
        default,
        deserialize_with = "journal::present",
        skip_serializing_if = "Option::is_none"
    )]
    source_ref: Option<Option<ArtifactReference>>,
    /// Permission to import a template if it is missing.
    #[serde(
        default,
        deserialize_with = "journal::present",
        skip_serializing_if = "Option::is_none"
    )]
    import: Option<Option<bool>>,
    /// Whether template import suppresses the initial start.
    #[serde(
        default,
        deserialize_with = "journal::present",
        skip_serializing_if = "Option::is_none"
    )]
    skip_start: Option<Option<bool>>,
    /// Additional evaluator fields retained in deployment comparisons.
    #[serde(flatten)]
    extra: BTreeMap<String, Value>,
}

impl TemplateBundle {
    /// Borrow the resolved template directory, when supplied.
    pub fn source(&self) -> Option<&str> {
        self.source.as_ref().and_then(Option::as_deref)
    }

    /// Whether setup must reject this declaration as still unresolved.
    pub fn has_reference(&self) -> bool {
        self.source_ref
            .as_ref()
            .and_then(Option::as_ref)
            .and_then(ArtifactReference::kind)
            .is_some_and(|kind| !kind.is_empty())
    }

    /// Whether setup may import a missing template.
    pub fn imports_if_missing(&self) -> bool {
        self.import.flatten() == Some(true)
    }

    /// Whether setup should suppress the template's initial start.
    pub fn skip_start(&self) -> bool {
        self.skip_start.flatten() != Some(false)
    }
}

/// Ordered rule declarations. Authorization still requires the verified policy decoder.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct QrexecPolicy {
    /// Rules in their declared order, including explicit denials.
    pub rules: Vec<airlock_machine_planning::ipc_policy::Declaration>,
}

/// Intended machine-wide Qubes configuration, including guests and RPC policy.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Topology {
    /// Wire format identifier used to reject unsupported record versions.
    pub schema: String,
    /// Declared guest names and their intended configuration.
    pub domains: BTreeMap<GuestName, Domain>,
    /// Host-wide Qubes preferences declared by this topology.
    #[serde(default)]
    pub prefs: HostPreferences,
    /// Kernel definitions available to configured guests.
    #[serde(default)]
    pub kernels: BTreeMap<String, KernelBundle>,
    /// Template definitions available to configured guests.
    #[serde(default)]
    pub templates: BTreeMap<String, Option<TemplateBundle>>,
    /// Inter-VM RPC policy declared by this topology.
    #[serde(default)]
    pub qrexec_policy: Option<QrexecPolicy>,
    /// Additional protocol metadata retained without treating it as authority.
    #[serde(flatten)]
    pub extra: BTreeMap<String, Value>,
}

impl Domain {
    /// Decode complete settings for a native firewall; older declarations without
    /// a setting use the shared fallback. Other backends cannot carry this feature.
    pub fn firewall_parameters(&self) -> Result<Option<airlock_firewall_parameters::Document>> {
        Ok(self.firewall_limits()?.map(|limits| *limits.document()))
    }

    /// Return the validated startup selection without exposing a mutable document.
    pub fn firewall_limits(&self) -> Result<Option<airlock_firewall_parameters::Limits>> {
        if !self
            .backend
            .hermit()
            .is_some_and(|artifact| artifact.application.networking())
        {
            ensure!(
                !self.features.has_firewall_parameters(),
                "firewall parameters require a native firewall"
            );
            return Ok(None);
        }
        let limits = airlock_firewall_parameters::decode(self.features.firewall_parameter_bytes()?)
            .map_err(|error| anyhow::anyhow!("invalid firewall parameters: {error:?}"))?;
        Ok(Some(limits))
    }
}

impl Topology {
    /// Reject unsupported topology versions, excessive guest counts and invalid kernel names.
    pub fn validate(&self) -> Result<()> {
        ensure!(
            self.schema == TOPOLOGY_SCHEMA,
            "unsupported topology schema"
        );
        ensure!(self.domains.len() <= 4096, "topology has too many domains");

        for (name, d) in &self.domains {
            d.firewall_parameters()
                .with_context(|| format!("{name}: invalid firewall configuration"))?;
            if let Some(artifact) = d.backend.hermit() {
                artifact.validate(false)?;
                if let Some(scratch) = d.backend.hermit_scratch() {
                    scratch.validate()?;
                }
                ensure!(
                    artifact.executable.as_str()
                        == format!("{system}/kernel.elf", system = d.backend.system.source),
                    "{name}: executable is outside its system object"
                );
                ensure!(
                    d.class_name == "HermitVM" && d.template == VmReference::Disabled,
                    "{name}: Hermit requires a template-free HermitVM"
                );
                let clients = crate::relationships::Relationships::from(self)
                    .network_clients(name)?
                    .len();
                let upstream = match &d.netvm {
                    VmReference::Named(provider) => {
                        provider != name.as_vm_name()
                            && self.domains.iter().any(|(name, domain)| {
                                name.as_vm_name() == provider && domain.prefs.provides_network()
                            })
                    }
                    _ => false,
                };
                ensure!(
                    artifact
                        .application
                        .valid_links(upstream, d.prefs.provides_network(), clients),
                    "{name}: undeclared Hermit networking capabilities"
                );
                if artifact.application.networking() {
                    ensure!(
                        d.backend.hermit_scratch().is_none(),
                        "{name}: native firewall has no scratch disk"
                    );
                } else {
                    ensure!(
                        d.netvm == VmReference::Disabled,
                        "{name}: clipboard networking is disabled"
                    );
                }
                let props = d.prefs.hermit_boot()?;
                ensure!(
                    props.virt_mode == "pvh"
                        && props.vcpus == 1
                        && matches!(
                            d.prefs.references.guivm.reference(),
                            Ok(VmReference::Disabled)
                        )
                        && matches!(
                            d.prefs.references.audiovm.reference(),
                            Ok(VmReference::Disabled)
                        ),
                    "{name}: incompatible Hermit properties"
                );
                let memory = props.memory_mib();
                ensure!(
                    artifact.application.valid_memory(memory) && props.maxmem == memory,
                    "{name}: invalid Hermit memory"
                );
                if artifact.authority == airlock_nix_core::hermit_artifact::AuthorityMode::Normal {
                    ensure!(
                        memory >= 24,
                        "{name}: normal clipboard requires at least 24 MiB"
                    );
                    let gui = d
                        .features
                        .clipboard_authority()
                        .context("normal clipboard has no GUI authority")?;
                    let authority = self
                        .domains
                        .get(&gui.parse::<GuestName>()?)
                        .context("clipboard authority is outside this topology")?;
                    ensure!(
                        gui != name.as_str()
                            && authority.backend.hermit().is_none()
                            && authority.provides_gui_service(),
                        "{name}: clipboard authority must be a Linux GUI VM"
                    );
                } else {
                    ensure!(
                        !d.features.contains_key("airlock-clipboard-authority"),
                        "{name}: disconnected Hermit has a clipboard authority"
                    );
                }
                ensure!(
                    d.features.linux_agents_disabled() && d.services.is_empty(),
                    "{name}: Hermit has no Linux guest services"
                );
                ensure!(
                    d.devices.as_ref().is_none_or(DeviceAssignments::is_empty),
                    "{name}: Hermit has no device assignments"
                );
            } else {
                let kernel = &d.backend.nixos()?.kernel.name;
                ensure!(
                    airlock_nix_core::runtime::kernel_bundle::valid_name(kernel),
                    "{name}: invalid kernel name"
                );
            }
        }
        Ok(())
    }
}

/// Release wire format shared by authoring, inspection and admission.
pub const MANIFEST_SCHEMA: &str = "airlock.machine-release.v1";

/// Baseline the administrator must still be running when starting a host repair.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct HostRepair {
    /// System which must match dom0 at the effect boundary.
    pub baseline_host: StorePath,
    /// Digest of the baseline topology that the repair must preserve.
    pub topology_hash: ConfigurationHash,
    /// Source revision of the repair tooling, when recorded by the producer.
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "journal::present"
    )]
    pub repair_revision: Option<GitRevision>,
}

/// Built release artifacts and source identities used to stage a machine or guest update.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Manifest {
    /// Wire format identifier used to reject unsupported record versions.
    pub schema: String,
    /// Machine configuration name selected when building the release.
    pub profile: MachineProfile,
    /// NixOS system closure selected for dom0.
    pub host: StorePath,
    /// Store-resident setup program applying the topology through Qubes.
    pub setup: StoreFile,
    /// Git commit identifying the candidate source tree.
    pub revision: GitRevision,
    /// SHA-256 of flake.lock, binding the source to its dependency versions.
    pub lock_hash: LockHash,
    /// Optional coordinator executable recorded with the built release.
    #[serde(default)]
    pub coordinator: Option<StoreFile>,
    /// Guest storage generations already admitted for activation.
    #[serde(default)]
    pub staged_generations: BTreeMap<GuestName, GenerationId>,
    /// Guests intentionally removed by this release.
    #[serde(default)]
    pub retire_domains: Vec<GuestName>,
    /// Optional override of the default time retired VM data remains recoverable.
    #[serde(
        default,
        deserialize_with = "journal::present",
        skip_serializing_if = "Option::is_none"
    )]
    pub trash_retention_days: Option<u32>,
    /// Destination-to-source mapping for recoverable private-volume migration.
    #[serde(default)]
    pub private_volume_copies: BTreeMap<GuestName, GuestName>,
    /// Per-guest storage artifact metadata carried by the release.
    #[serde(default)]
    pub guest_root_artifacts: BTreeMap<GuestName, RootDescriptor>,
    /// Per-guest source identities for mixed-source guest updates.
    #[serde(default)]
    pub guest_provenance: BTreeMap<GuestName, Provenance>,
    /// Storage admission protocol used for guest system artifacts.
    #[serde(default)]
    pub guest_transport: Option<GuestTransport>,
    /// Baseline release used to assemble a guest-only candidate.
    #[serde(
        default,
        deserialize_with = "journal::present",
        skip_serializing_if = "Option::is_none"
    )]
    pub base_release: Option<Option<std::path::PathBuf>>,
    /// Whole-machine source release from which a guest update was derived.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source_release: Option<StorePath>,
    /// Admission context constraining a guest-only release to one target.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub guest_admission: Option<GuestAdmission>,
    /// Existing protected pool record to validate. Only omission selects new publication.
    #[serde(
        default,
        deserialize_with = "journal::present",
        skip_serializing_if = "Option::is_none"
    )]
    pub host_pool: Option<crate::host_store::HostReceipt>,
    /// Legacy null and omission both denote an ordinary release.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub host_repair: Option<HostRepair>,
    /// Source timestamp supplied by the release authoring pipeline.
    #[serde(
        default,
        deserialize_with = "journal::present",
        skip_serializing_if = "Option::is_none"
    )]
    pub timestamp: Option<Option<u64>>,
    /// Additional protocol metadata retained without treating it as authority.
    #[serde(flatten)]
    pub extra: BTreeMap<String, Value>,
}

/// Source commit and dependency selection for a guest built independently of the host.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Provenance {
    /// Git commit identifying the candidate source tree.
    pub revision: GitRevision,
    /// SHA-256 of flake.lock, binding the source to its dependency versions.
    #[serde(rename = "lockHash")]
    pub lock_hash: LockHash,
}

/// Schema emitted by the installed host generation's source record.
pub const INSTALLED_MACHINE_SOURCE_SCHEMA: &str = "airlock.machine-source.v1";

/// Source identity carried by an installed host generation.
#[derive(Deserialize, Serialize)]
pub struct InstalledMachineSource {
    /// Format discriminator checked before using the source identity.
    pub schema: String,
    /// Candidate revision and dependency lock selected by this host.
    #[serde(flatten)]
    pub provenance: Provenance,
}

impl InstalledMachineSource {
    /// Return the identity only when the installed record uses the supported format.
    pub fn into_provenance(self) -> Result<Provenance> {
        ensure!(
            self.schema == INSTALLED_MACHINE_SOURCE_SCHEMA,
            "deployed source baseline is unavailable for review"
        );
        Ok(self.provenance)
    }
}

impl Manifest {
    /// Read the release's checked retention period, defaulting to 30 days for old releases.
    pub fn retirement_retention_days(&self) -> Result<u32> {
        let days = self.trash_retention_days.unwrap_or(30);
        ensure!(
            (1..=3650).contains(&days),
            "trash retention must be 1–3650 days"
        );
        Ok(days)
    }

    /// Reject unsupported release versions and inconsistent staging, retirement or copy targets.
    pub fn validate(&self, topology: &Topology) -> Result<()> {
        ensure!(self.schema == MANIFEST_SCHEMA, "unsupported release schema");
        ensure!(
            self.retire_domains
                .iter()
                .collect::<std::collections::BTreeSet<_>>()
                .len()
                == self.retire_domains.len(),
            "duplicate retired VM"
        );
        self.retirement_retention_days()?;

        for name in self.staged_generations.keys() {
            ensure!(
                topology.domains.contains_key(name),
                "invalid staged generation for {name}"
            );
        }
        for root in self.guest_root_artifacts.values() {
            root.validate()?;
        }

        for name in &self.retire_domains {
            ensure!(
                !topology.domains.contains_key(name),
                "retired guest is still declared: {name}"
            );
        }

        for (target, source) in &self.private_volume_copies {
            ensure!(
                target != source
                    && topology.domains.contains_key(target)
                    && self.retire_domains.contains(source),
                "invalid private-volume copy"
            );
        }
        Ok(())
    }
}

/// Durable intended selection and transaction identity, published before VM configuration.
/// This record does not attest that the selected generation is applied or running.
/// Recovery takes both release endpoints from the fingerprint-bound journal instead.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Selection {
    /// Release directory selected by this machine transaction.
    pub release: ReleasePath,
    /// Prior release retained as the rollback baseline.
    pub previous: ReleasePath,
    /// Journal transaction that selected this release.
    pub transaction: TransactionId,
    /// Machine configuration name selected when building the release.
    pub profile: MachineProfile,
}

/// Recovery authority comes from a checked journal, never a JSON flag.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ApplyMode {
    /// Begin a newly authorized activation transaction.
    New,
    /// Continue the recorded transaction after an interruption.
    Resume,
    /// Restore the previous recorded machine selection.
    Rollback,
}

impl ApplyMode {
    /// Return whether the operation continues or rolls back an existing journal.
    pub fn is_recovery(self) -> bool {
        self != Self::New
    }
}

/// Last attempted activation stage; an interrupted phase does not attest completion of its effects.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Phase {
    /// Check prerequisites before changing running systems.
    Preflight,
    /// Prepare the new immutable VM generations.
    Staging,
    /// Prepare the host boot artifacts without selecting them yet.
    HostBootPreparation,
    /// Stop running VMs in dependency-safe order.
    Stopping,
    /// Remove retired VMs from active configuration while preserving recovery data.
    Retiring,
    /// Apply the declared Qubes configuration.
    Configuring,
    /// Select the prepared host generation for the next boot.
    HostBootSelection,
    /// Transfer explicitly authorized persistent VM data.
    CopyingPrivate,
    /// Start the desired VMs after their dependencies.
    Starting,
    /// Check observed systems against the selected configuration.
    Verifying,
    /// Reconnect windows for unchanged applications after GUI replacement.
    GuiReconnecting,
    /// VM verification completed but the host still needs to boot the selection.
    RebootRequired,
    /// The operation completed its required verification.
    Complete,
    /// The operation or check failed; its enclosing record carries the details.
    Failed,
}

impl Phase {
    /// Return whether verification completed, including a release still awaiting host reboot.
    pub fn verified(self) -> bool {
        matches!(self, Self::Complete | Self::RebootRequired)
    }
}

/// Deployment phase reported by machine status, including baseline and older display labels.
#[derive(Serialize)]
#[serde(untagged)]
pub enum MachineStatusPhase {
    /// Phase corresponding to the checked coordinator journal.
    Deployment(Phase),
    /// Display label outside a recorded deployment, with no completion guarantee.
    Other(String),
}

impl<'de> Deserialize<'de> for MachineStatusPhase {
    fn deserialize<D: serde::Deserializer<'de>>(decoder: D) -> Result<Self, D::Error> {
        use serde::de::value::{Error, StrDeserializer};

        let label = String::deserialize(decoder)?;
        Ok(
            match Phase::deserialize(StrDeserializer::<Error>::new(&label)) {
                Ok(phase) => Self::Deployment(phase),
                Err(_) => Self::Other(label),
            },
        )
    }
}

/// Observed installed source and host identity for the first boot.
#[derive(Deserialize, Serialize)]
pub struct ImageBaselineSummary {
    /// Baseline source category displayed to observation clients.
    pub kind: String,
    /// Whether successful setup has recorded an image release.
    pub initialized: bool,
    /// Saved release location, when setup has published one.
    pub release: Option<std::path::PathBuf>,
    /// Effective source revision at the baseline.
    pub revision: GitRevision,
    /// Dependency lock paired with the revision.
    pub lock_hash: LockHash,
    /// Expected host closure supplying the baseline.
    pub host: StorePath,
    /// Machine profile that produced the baseline.
    pub profile: MachineProfile,
    /// Whether the saved baseline corresponds to the running host.
    pub host_matches_baseline: Option<bool>,
    /// Whether saved source identity agrees with the immutable host declaration.
    pub source_matches_image: Option<bool>,
}

/// Live observations accompanying the recorded deployment phase.
#[derive(Deserialize, Serialize)]
pub struct MachineStatusObservations {
    /// Selected machine generation, or null on an unmodified image.
    #[serde(
        default,
        deserialize_with = "journal::present",
        skip_serializing_if = "Option::is_none"
    )]
    pub selection: Option<Option<Selection>>,
    /// Current machine lock holder when a writer owns the lock.
    #[serde(
        default,
        deserialize_with = "journal::present",
        skip_serializing_if = "Option::is_none"
    )]
    pub lock: Option<Option<crate::lock_status::HeldLockStatus>>,
    /// Host system currently observed by dom0.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub host_running_now: Option<StorePath>,
    /// Progress measured for the current deployment.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub progress: Option<ReviewProgress>,
    /// Failure when reading the current deployment progress.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub progress_error: Option<String>,
    /// Dependency lock reported by the image baseline.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub lock_hash: Option<LockHash>,
    /// Baseline host match, including null before initial setup.
    #[serde(
        default,
        deserialize_with = "journal::present",
        skip_serializing_if = "Option::is_none"
    )]
    pub host_matches_baseline: Option<Option<bool>>,
    /// Booted image information before any reviewed deployment.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub baseline: Option<ImageBaselineSummary>,
    /// Current firewall parameter view, including null when unavailable by design.
    #[serde(
        default,
        deserialize_with = "journal::present",
        skip_serializing_if = "Option::is_none"
    )]
    pub firewall_parameters: Option<
        Option<BTreeMap<GuestName, airlock_nix_core::runtime::protocol::FirewallParameterStatus>>,
    >,
    /// Failure when collecting the firewall parameter view.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub firewall_parameters_error: Option<String>,
}

/// Published fields from the latest deployment journal, independent of live measurements.
#[derive(Default, Deserialize, Serialize)]
pub struct MachineStatusJournal {
    /// Identity of the latest deployment transaction.
    #[serde(skip_serializing_if = "Option::is_none")]
    id: Option<TransactionId>,
    /// Host boot under which the journal was written.
    #[serde(skip_serializing_if = "Option::is_none")]
    boot_id: Option<BootId>,
    /// Release addressed by the deployment.
    #[serde(skip_serializing_if = "Option::is_none")]
    release: Option<ReleasePath>,
    /// Original rollback release.
    #[serde(skip_serializing_if = "Option::is_none")]
    previous: Option<ReleasePath>,
    /// Recorded machine effects.
    #[serde(skip_serializing_if = "Option::is_none")]
    plan: Option<Plan>,
    /// Last per-guest observations recorded by the deployment.
    #[serde(skip_serializing_if = "Option::is_none")]
    observed: Option<BTreeMap<GuestName, Observation>>,
    /// Host closure observed when the deployment was verified.
    #[serde(
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    host_running: Option<Option<StorePath>>,
    /// Host closure selected by the deployment.
    #[serde(
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    host_selected: Option<Option<StorePath>>,
    /// Time when the deployed state was verified.
    #[serde(
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    verified_at: Option<Option<f64>>,
    /// Time when the selected machine generation was verified.
    #[serde(
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    generation_verified_at: Option<Option<f64>>,
    /// Native journal version and release bindings.
    #[serde(flatten)]
    origin: Option<NativeJournal>,
    /// Durable authorization-to-execution handoff required at publication.
    #[serde(
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    operation: Option<DeploymentOperation>,
    /// Original target selections, retained unchanged when recovering either endpoint.
    #[serde(
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    guest_generations: Option<Vec<GuestGenerationSnapshot>>,
    /// GUI-provider and guest boot identities captured before disruption.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    gui_preserved: Option<BTreeMap<GuestName, GuiSnapshot>>,
    /// Original transaction this recovery attempt continues or rolls back.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    recovery_of: Option<TransactionId>,
    /// Whether this attempt used the administrative path. Recovery checks development mode again.
    #[serde(
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    administrative: Option<bool>,
    /// Recovery outcomes and diagnostic fields declared by the journal model.
    #[serde(flatten, deserialize_with = "status_journal_details")]
    details: ProgressDetails,
}

fn status_journal_details<'de, D: serde::Deserializer<'de>>(
    decoder: D,
) -> std::result::Result<ProgressDetails, D::Error> {
    let mut details = ProgressDetails::deserialize(decoder)?;
    details.extra.clear();
    Ok(details)
}

impl From<Record> for MachineStatusJournal {
    fn from(record: Record) -> Self {
        let Record { intent, progress } = record;
        let mut details = progress.details;
        details.extra.clear();
        Self {
            id: Some(intent.id),
            boot_id: Some(intent.boot_id),
            release: Some(intent.release),
            previous: Some(intent.previous),
            plan: Some(intent.plan),
            observed: Some(progress.observed),
            host_running: Some(progress.host_running),
            host_selected: Some(progress.host_selected),
            verified_at: Some(progress.verified_at),
            generation_verified_at: Some(progress.generation_verified_at),
            origin: Some(NativeJournal {
                native_coordinator: intent.native_coordinator,
                release_fingerprint: intent.release_fingerprint,
                previous_fingerprint: intent.previous_fingerprint,
            }),
            operation: Some(intent.operation),
            guest_generations: Some(intent.guest_generations),
            gui_preserved: intent.gui_preserved,
            recovery_of: intent.recovery_of,
            administrative: intent.administrative,
            details,
        }
    }
}

/// Status fields shared by dom0 and the controller when recording observed selections.
#[derive(Deserialize, Serialize)]
pub struct MachineStatus {
    /// Current phase reported by the machine coordinator.
    pub phase: MachineStatusPhase,
    /// Source identity observed for the relevant generation, if available.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub revision: Option<GitRevision>,
    /// Whether the host currently runs the selected deployment, or none without a selection.
    pub host_matches_selection: Option<bool>,
    /// Typed live measurements reported by the status endpoint.
    #[serde(flatten)]
    pub observations: MachineStatusObservations,
    /// Recorded deployment details, empty before the first deployment.
    #[serde(flatten)]
    pub journal: MachineStatusJournal,
}

impl MachineStatus {
    /// Identify observations eligible for the controller's current-generation status file.
    pub fn selection_is_current(&self) -> bool {
        matches!(self.phase, MachineStatusPhase::Deployment(Phase::Complete))
            && self.host_matches_selection == Some(true)
    }
}

/// Selected and observed running system identities for one guest.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Observation {
    /// System closure selected for the next guest start.
    pub selected: StorePath,
    /// Currently booted guest closure, or absent if it could not be observed.
    pub running: Option<StorePath>,
}

/// Identity and planned effects fixed when the preflight journal is published.
/// All fields here participate in comparisons between journal copies.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct DeploymentIntent {
    /// Journal identity of the whole-machine deployment transaction.
    pub id: TransactionId,
    /// Host boot identity, preventing metadata from a prior boot being trusted.
    pub boot_id: BootId,
    /// Release directory selected by this machine transaction.
    pub release: ReleasePath,
    /// Prior release retained as the rollback baseline.
    pub previous: ReleasePath,
    /// Git commit identifying the candidate source tree.
    pub revision: GitRevision,
    /// Deployment effects recorded before starting the transaction.
    pub plan: Plan,
    /// Native journal version identifying supported recovery semantics.
    pub native_coordinator: NativeVersion,
    /// Content digest binding the candidate release to this transaction.
    pub release_fingerprint: ReleaseFingerprint,
    /// Content digest binding the rollback baseline to this transaction.
    pub previous_fingerprint: ReleaseFingerprint,
    /// Operation and source authority retained across recovery attempts.
    pub operation: DeploymentOperation,
    /// Both endpoints' pinned selections, populated before publication.
    pub guest_generations: Vec<GuestGenerationSnapshot>,
    /// GUI-provider and guest boot identities captured before disruption.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub gui_preserved: Option<BTreeMap<GuestName, GuiSnapshot>>,
    /// Original transaction this recovery attempt continues or rolls back.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub recovery_of: Option<TransactionId>,
    /// Whether this attempt used the administrative path. Recovery checks development mode again.
    #[serde(
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    pub administrative: Option<bool>,
}

/// Observations and outcomes that may advance independently in the journal copies.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct DeploymentProgress {
    /// Latest reported phase of the operation; diagnostic rather than authorization.
    pub phase: Phase,
    /// Per-guest selected and running system observations.
    #[serde(default)]
    pub observed: BTreeMap<GuestName, Observation>,
    /// Observed currently booted dom0 system closure.
    #[serde(default)]
    pub host_running: Option<StorePath>,
    /// Observed dom0 system selected for the next boot.
    #[serde(default)]
    pub host_selected: Option<StorePath>,
    /// Positive Unix timestamp of verification on this transaction.
    #[serde(default)]
    #[serde(deserialize_with = "positive_time")]
    pub verified_at: Option<f64>,
    /// Positive Unix timestamp confirming the selected whole-machine generation.
    #[serde(default)]
    #[serde(deserialize_with = "positive_time")]
    pub generation_verified_at: Option<f64>,
    /// Recovery and diagnostic information, including unknown extension fields.
    #[serde(flatten)]
    pub details: ProgressDetails,
}

impl DeploymentProgress {
    /// Start an attempt before any guest or host effects.
    pub fn preflight() -> Self {
        Self {
            phase: Phase::Preflight,
            observed: BTreeMap::new(),
            host_running: None,
            host_selected: None,
            verified_at: None,
            generation_verified_at: None,
            details: ProgressDetails::default(),
        }
    }
}

/// Keep the v3 journal flat. Decode intent first so only extensions reach progress metadata.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Record {
    /// Fixed inputs retained even when the history copy lags behind.
    #[serde(flatten, deserialize_with = "journal_intent")]
    pub intent: DeploymentIntent,
    /// Latest observations and the phase that may have started.
    #[serde(flatten)]
    pub progress: DeploymentProgress,
}

fn journal_intent<'de, D: serde::Deserializer<'de>>(
    decoder: D,
) -> std::result::Result<DeploymentIntent, D::Error> {
    let intent = DeploymentIntent::deserialize(decoder)?;
    if intent.administrative.unwrap_or(false)
        != matches!(
            intent.operation.authority,
            OperationAuthority::Administrative
        )
    {
        return Err(serde::de::Error::custom(
            "administrative marker differs from the recorded operation authority",
        ));
    }
    Ok(intent)
}

fn positive_time<'de, D: serde::Deserializer<'de>>(
    d: D,
) -> std::result::Result<Option<f64>, D::Error> {
    let value = Option::<f64>::deserialize(d)?;
    if value.is_some_and(|t| !t.is_finite() || t <= 0.0) {
        return Err(serde::de::Error::custom("invalid verification timestamp"));
    }
    Ok(value)
}

/// Reject relative paths, control characters and traversal components without touching the filesystem.
pub fn absolute(s: &str) -> Result<&Path> {
    let p = Path::new(s);
    ensure!(
        p.is_absolute() && !s.chars().any(char::is_control),
        "invalid absolute path"
    );

    for c in p.components() {
        if !matches!(c, Component::RootDir | Component::Normal(_)) {
            bail!("invalid path component");
        }
    }
    Ok(p)
}

/// Persistent storage identity, excluding mutable usage and filesystem contents.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Volume {
    /// Qubes pool that owns this volume identifier.
    pub pool: String,
    /// Identifier unique within the owning storage pool.
    pub vid: String,
    /// Foreign source volume, if this is a snapshot rather than independent data.
    pub source: Option<String>,
    /// Whether the volume accepts guest writes.
    pub rw: bool,
    /// Whether guest writes survive shutdown.
    pub save_on_stop: bool,
    /// Whether startup takes a snapshot instead of using independent data.
    pub snap_on_start: bool,
}
