//! Deployment effects, private-copy evidence and projection into the verified scope check.

use super::*;

/// Knowledge of whether activating the selected host system requires a later reboot.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum RebootRequirement {
    /// The plan did not establish whether a reboot is needed.
    Unknown,
    /// The plan explicitly requires a host reboot.
    Required,
    /// The plan explicitly reports no host reboot requirement.
    NotRequired,
}

/// Complete classified deployment impact, including copy, GUI and PCI endpoints.
/// Shared by planning, review, activation and the durable deployment journal.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, bound(deserialize = "C: Deserialize<'de>"))]
pub struct DeploymentPlan<C> {
    /// VMs explicitly reconciled by the configuration executor.
    #[serde(default)]
    pub configure: Vec<GuestName>,
    /// Git commit identifying the candidate source tree.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub revision: Option<GitRevision>,
    /// SHA-256 of flake.lock, binding the source to its dependency versions.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub lock_hash: Option<LockHash>,
    /// Configuration changes requiring ordinary offline reconciliation.
    pub changed: Vec<GuestName>,
    /// VMs to stop before applying the configuration.
    pub stop: Vec<GuestName>,
    /// VMs to start after applying the configuration.
    pub start: Vec<GuestName>,
    /// VMs to remove from active configuration while retaining recoverable data.
    #[serde(default)]
    pub retire: Vec<GuestName>,
    /// Previously retired VMs to restore to active configuration.
    #[serde(default)]
    pub restore: Vec<GuestName>,
    /// VMs whose new system generations must be prepared before activation.
    #[serde(default)]
    pub stage: Vec<GuestName>,
    /// Apply the exact staged set as live personal application updates. No
    /// additional VM names or authority are introduced by this mode.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub live_applications: bool,
    /// Additional VM impact explicitly reported by the plan producer.
    #[serde(default)]
    pub affected: Vec<GuestName>,
    /// Private-volume transfers whose source and destination both count as impact.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub private_copies: Vec<PrivateCopy<C>>,
    /// GUI providers and surviving clients affected by a forced provider restart.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub gui_reconnect: BTreeMap<GuestName, Vec<GuestName>>,
    /// Device ownership changes count at both the previous and new VM.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pci_handoff: Option<PciHandoff>,
    /// Retained declarations are informational; this field requests no VM operation.
    #[serde(default)]
    pub retained_undeclared: Vec<GuestName>,
    /// Whether the selected host differs enough to need a reboot.
    pub host_reboot_required: Option<bool>,
    /// Changes to reviewed startup settings, indexed by their affected firewall VM.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub firewall_parameters: BTreeMap<GuestName, FirewallParameterChange>,
}

impl<C> Default for DeploymentPlan<C> {
    fn default() -> Self {
        Self {
            configure: Vec::new(),
            revision: None,
            lock_hash: None,
            changed: Vec::new(),
            stop: Vec::new(),
            start: Vec::new(),
            retire: Vec::new(),
            restore: Vec::new(),
            stage: Vec::new(),
            live_applications: false,
            affected: Vec::new(),
            private_copies: Vec::new(),
            gui_reconnect: BTreeMap::new(),
            pci_handoff: None,
            retained_undeclared: Vec::new(),
            host_reboot_required: Some(false),
            firewall_parameters: BTreeMap::new(),
        }
    }
}

/// When a reviewed firewall parameter selection becomes effective.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum FirewallParameterActivation {
    /// The firewall reads the selected settings when it starts.
    NextVmStart,
}

/// Reviewed before and after settings for one firewall VM.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FirewallParameterChange {
    /// Previous explicit settings, if the old declaration supplied them.
    pub before: Option<airlock_firewall_parameters::Limits>,
    /// New explicit settings, if the new declaration supplies them.
    pub after: Option<airlock_firewall_parameters::Limits>,
    /// The lifecycle point at which the new settings take effect.
    pub activation: FirewallParameterActivation,
    /// Whether the observed VM must restart to select the new settings.
    pub restart_required: bool,
    /// Whether the candidate retains the old executable backend.
    pub executable_unchanged: bool,
    /// Immutable executable selected by the new declaration.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub executable: Option<crate::store_path::StoreFile>,
}

/// PCI ownership transfer, with no implicit or unclassified extra operations.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PciHandoff {
    /// Previous owner of the transferred hardware.
    pub from: GuestName,
    /// New owner of the transferred hardware.
    pub to: GuestName,
}

/// Private-data transfer between VMs, counted at both ends during scope checking.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(bound(deserialize = "C: Deserialize<'de>"))]
pub struct PrivateCopy<C> {
    /// Private volume whose contents will seed the target VM.
    source: PrivateCopySource,
    /// Destination VM receiving the private-volume contents.
    target_name: VmName,
    /// Protected target configuration, interpreted by the machine layer that owns its schema.
    #[serde(
        default,
        deserialize_with = "crate::wire::present",
        skip_serializing_if = "Option::is_none"
    )]
    target_config: Option<C>,
    /// Destination backing pinned during the copy. Explicit null keeps older wire forms readable.
    #[serde(
        default,
        deserialize_with = "crate::wire::present",
        skip_serializing_if = "Option::is_none"
    )]
    target: Option<Option<PrivateCopySource>>,
    /// Last journal phase included by the planner. Legacy display plans can omit it.
    #[serde(
        default,
        deserialize_with = "crate::wire::present",
        skip_serializing_if = "Option::is_none"
    )]
    status: Option<PrivateCopyStatus>,
    /// Additional record metadata retained without treating it as authority.
    #[serde(flatten)]
    details: BTreeMap<String, serde_json::Value>,
}

/// Source VM and additional storage metadata for a private-volume transfer.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PrivateCopySource {
    /// Source VM whose private-volume contents will be copied.
    domain: VmName,
    /// Registered Qubes UUID when the plan includes the source backing.
    #[serde(
        default,
        deserialize_with = "crate::wire::present",
        skip_serializing_if = "Option::is_none"
    )]
    uuid: Option<BootId>,
    /// Pool owning the volume when reported by the planner.
    #[serde(
        default,
        deserialize_with = "crate::wire::present",
        skip_serializing_if = "Option::is_none"
    )]
    pool: Option<String>,
    /// Volume identity within the pool when reported by the planner.
    #[serde(
        default,
        deserialize_with = "crate::wire::present",
        skip_serializing_if = "Option::is_none"
    )]
    vid: Option<String>,
    /// Additional record metadata retained without treating it as authority.
    #[serde(flatten)]
    details: BTreeMap<String, serde_json::Value>,
}

/// Complete identity of one guest's private volume, used by observation and copy journaling.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PrivateVolumeIdentity {
    /// Guest whose registered private volume was observed.
    pub domain: GuestName,
    /// Qubes UUID detecting replacement under the same name.
    pub uuid: BootId,
    /// Pool containing the independent private volume.
    pub pool: String,
    /// Backing identifier unique within that pool.
    pub vid: String,
}

string_enum! {
    /// Durable private-copy phase shared between the planner and activation journal.
    pub enum PrivateCopyStatus("private copy status") {
        /// Work has been planned and no destination has been overwritten.
        Planned => "planned",
        /// The destination was recorded before dispatching the copy.
        Copying => "copying",
        /// The copy completed, so further recovery must preserve the destination data.
        Complete => "complete",
    }
}

/// Complete evidence decoded from a plan before constructing an authorized copy operation.
pub struct PrivateCopyEvidence<'a, C> {
    /// Observed private source backing.
    pub source: PrivateVolumeIdentity,
    /// Intended receiving guest.
    pub target_name: GuestName,
    /// Full target configuration, still requiring the machine layer's validation.
    pub target_config: &'a C,
    /// Destination backing pinned by the original copy, when already chosen.
    pub target: Option<PrivateVolumeIdentity>,
    /// Durable progress observed by planning.
    pub status: PrivateCopyStatus,
}

fn missing_copy_evidence() -> Error {
    Error::InvalidField {
        field: "private copy",
        expected: "complete backing identities, target configuration and phase",
    }
}

impl<C> PrivateCopy<C> {
    /// Package the complete plan written by the coordinator after local preflight.
    pub fn with_evidence(
        source: PrivateVolumeIdentity,
        target_name: GuestName,
        target_config: C,
        target: Option<PrivateVolumeIdentity>,
        status: PrivateCopyStatus,
    ) -> Self {
        Self {
            source: source.into(),
            target_name: target_name.into(),
            target_config: Some(target_config),
            target: target.map(|identity| Some(identity.into())),
            status: Some(status),
            details: BTreeMap::new(),
        }
    }

    /// Require all storage fields before passing a plan to the activation checker.
    pub fn evidence(&self) -> Result<PrivateCopyEvidence<'_, C>> {
        Ok(PrivateCopyEvidence {
            source: self.source.identity()?,
            target_name: self.target_name.clone().try_into()?,
            target_config: self
                .target_config
                .as_ref()
                .ok_or_else(missing_copy_evidence)?,
            target: self
                .target
                .as_ref()
                .and_then(Option::as_ref)
                .map(PrivateCopySource::identity)
                .transpose()?,
            status: self.status.ok_or_else(missing_copy_evidence)?,
        })
    }

    /// Borrow the source private-volume description.
    pub fn source(&self) -> &PrivateCopySource {
        &self.source
    }

    /// Return the VM that will receive the copied private data.
    pub fn target_name(&self) -> &VmName {
        &self.target_name
    }
}

impl PrivateCopySource {
    fn identity(&self) -> Result<PrivateVolumeIdentity> {
        Ok(PrivateVolumeIdentity {
            domain: self.domain.clone().try_into()?,
            uuid: self.uuid.clone().ok_or_else(missing_copy_evidence)?,
            pool: self.pool.clone().ok_or_else(missing_copy_evidence)?,
            vid: self.vid.clone().ok_or_else(missing_copy_evidence)?,
        })
    }

    /// Return the VM whose private data supplies the copy.
    pub fn domain(&self) -> &VmName {
        &self.domain
    }
}

impl From<PrivateVolumeIdentity> for PrivateCopySource {
    fn from(identity: PrivateVolumeIdentity) -> Self {
        Self {
            domain: identity.domain.into(),
            uuid: Some(identity.uuid),
            pool: Some(identity.pool),
            vid: Some(identity.vid),
            details: BTreeMap::new(),
        }
    }
}

impl<C> DeploymentPlan<C> {
    /// Return the source revision reported by the producer, if supplied.
    pub fn revision(&self) -> Option<&GitRevision> {
        self.revision.as_ref()
    }

    /// Return the dependency-lock digest reported by the producer, if supplied.
    pub fn lock_hash(&self) -> Option<&LockHash> {
        self.lock_hash.as_ref()
    }

    /// Return VMs whose declared configuration changed.
    pub fn changed(&self) -> &[GuestName] {
        if self.live_applications {
            &self.stage
        } else {
            &self.changed
        }
    }

    /// Return VMs the plan intends to stop before configuration.
    pub fn stop(&self) -> &[GuestName] {
        &self.stop
    }

    /// Return VMs the plan intends to start after configuration.
    pub fn start(&self) -> &[GuestName] {
        &self.start
    }

    /// Return VMs to remove from active configuration while retaining their data.
    pub fn retire(&self) -> &[GuestName] {
        &self.retire
    }

    /// Return previously retired VMs to restore.
    pub fn restore(&self) -> &[GuestName] {
        &self.restore
    }

    /// Return VMs whose new system generations must be prepared.
    pub fn stage(&self) -> &[GuestName] {
        &self.stage
    }

    /// Return additional VM impact explicitly reported by the producer.
    pub fn affected(&self) -> &[GuestName] {
        &self.affected
    }

    /// Return private-volume transfers; both endpoints count as affected.
    pub fn private_copies(&self) -> &[PrivateCopy<C>] {
        &self.private_copies
    }

    /// Classify every wire field before the verified projection is evaluated.
    /// Exhaustive destructuring makes additions to this wire type require a decision.
    /// Storage identities and receipts describe the named copy, not additional VM effects.
    pub fn effects(&self) -> PlanEffects<'_> {
        let Self {
            configure,
            revision: _,
            lock_hash: _,
            changed,
            stop,
            start,
            retire,
            restore,
            stage,
            live_applications,
            affected,
            private_copies,
            gui_reconnect,
            pci_handoff,
            retained_undeclared: _,
            host_reboot_required,
            firewall_parameters,
        } = self;
        // Borrow typed names without changing their identities at the proof boundary.
        fn names(values: &[GuestName]) -> Vec<&str> {
            values.iter().map(GuestName::as_str).collect()
        }

        let mut unknown = Vec::new();
        if *live_applications
            && (stage.is_empty()
                || !changed.is_empty()
                || !affected.is_empty()
                || !start.is_empty()
                || !stop.is_empty()
                || !retire.is_empty()
                || !restore.is_empty()
                || !private_copies.is_empty()
                || !gui_reconnect.is_empty()
                || pci_handoff.is_some()
                || !firewall_parameters.is_empty()
                || stage.iter().any(|name| !configure.contains(name)))
        {
            unknown.push("mixed live application effects");
        }
        for PrivateCopy {
            source,
            target_name: _,
            target_config: _,
            target: _,
            status: _,
            details,
        } in private_copies
        {
            let PrivateCopySource {
                domain: _,
                uuid: _,
                pool: _,
                vid: _,
                details: source_details,
            } = source;
            unknown.extend(details.keys().map(String::as_str));
            unknown.extend(source_details.keys().map(String::as_str));
        }

        PlanEffects {
            configure: names(configure),
            changed: names(changed),
            stage: names(stage),
            stop: names(stop),
            start: names(start),
            affected: names(affected),
            retire: names(retire),
            restore: names(restore),
            copy_sources: private_copies
                .iter()
                .map(|copy| copy.source.domain.as_str())
                .collect(),
            copy_targets: private_copies
                .iter()
                .map(|copy| copy.target_name.as_str())
                .collect(),
            gui_providers: gui_reconnect.keys().map(GuestName::as_str).collect(),
            gui_clients: gui_reconnect
                .values()
                .flatten()
                .map(GuestName::as_str)
                .collect(),
            pci_sources: pci_handoff
                .iter()
                .map(|PciHandoff { from, to: _ }| from)
                .map(GuestName::as_str)
                .collect(),
            pci_targets: pci_handoff
                .iter()
                .map(|PciHandoff { from: _, to }| to)
                .map(GuestName::as_str)
                .collect(),
            firewall_parameters: firewall_parameters.keys().map(GuestName::as_str).collect(),
            unknown,
            reboot: *host_reboot_required,
        }
    }

    /// Return the sorted union of all known VM effects, including copy endpoints.
    pub fn affected_vms(&self) -> BTreeSet<&VmName> {
        let mut names = [
            &self.configure,
            &self.changed,
            &self.stop,
            &self.start,
            &self.retire,
            &self.restore,
            &self.stage,
            &self.affected,
        ]
        .into_iter()
        .flatten()
        .map(GuestName::as_vm_name)
        .collect::<BTreeSet<_>>();
        for copy in &self.private_copies {
            names.insert(&copy.source.domain);
            names.insert(&copy.target_name);
        }
        for (provider, clients) in &self.gui_reconnect {
            names.insert(provider.as_vm_name());
            names.extend(clients.iter().map(GuestName::as_vm_name));
        }

        if let Some(handoff) = &self.pci_handoff {
            names.insert(handoff.from.as_vm_name());
            names.insert(handoff.to.as_vm_name());
        }
        names.extend(self.firewall_parameters.keys().map(GuestName::as_vm_name));
        names
    }

    /// Return the explicit reboot requirement, preserving unknown as a distinct result.
    pub fn reboot_requirement(&self) -> RebootRequirement {
        match self.host_reboot_required {
            Some(true) => RebootRequirement::Required,
            Some(false) => RebootRequirement::NotRequired,
            None => RebootRequirement::Unknown,
        }
    }
}
