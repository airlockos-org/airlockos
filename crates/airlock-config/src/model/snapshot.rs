//! Immutable output of finalization and its projection into dom0's dependency model.
use super::*;
use airlock_machine_core::{
    model::{GuestReferences, HostReferences, ProviderClaim},
    relationships::{Relationships, VmRelationships},
};

/// An owned view of VM configuration for inspection and Nix lowering.
/// Editing this value cannot mutate a declaration or its registered machine.
#[derive(Clone)]
pub struct VmSnapshot {
    /// Machine default for graphical sessions, before this VM's module overrides.
    pub keyboard_layout: String,
    /// Operating system and executable selection, independent of the service role.
    pub backend: GuestBackend,
    /// Validated Airlock identity, shared with the runtime's existing name type.
    pub name: VmName,
    /// Independent Rust-authored NixOS contributions composed for this VM.
    pub modules: Vec<NixosModule>,
    /// Carries the network/storage choices allowed for the VM role.
    pub role: Role<VmName>,
    /// Resource and presentation choices captured at finalization.
    pub settings: VmSettings,
    /// Additional Qubes features supplied through the validated VM handle.
    pub features: BTreeMap<String, String>,
    /// Resolved Qubes display preference: omit to inherit, null to disable, name to select.
    pub guivm: ReferenceSetting,
    /// Component-owned evidence inventory frozen with the VM configuration.
    pub diagnostic_sources: Vec<airlock_diagnostics::Source>,
}

impl VmSnapshot {
    /// The physical GUI needs a display-specific module and explicit device preferences.
    pub(crate) fn physical_gui_target(&self) -> Option<&VmName> {
        match &self.role {
            Role::Gui {
                display: GuiDisplay::PhysicalAmd,
                default_application,
            } => Some(default_application),
            _ => None,
        }
    }
}

/// Resolved host settings captured with the VM configurations.
#[derive(Clone)]
pub struct HostSnapshot {
    /// Selects physical boot composition or the nested bootstrap environment.
    pub platform: HostPlatform,
    /// Validated default GUI identity.
    pub gui: VmName,
    /// Validated default network identity.
    pub network: VmName,
    /// Validated pool-admission caller identity.
    pub controller: VmName,
    /// Linux service VM serving the development qrexec proxy, independently of the default NetVM.
    pub updates_proxy: Option<VmName>,
}

/// A validated machine configuration detached from all editable handles.
/// Only `Machine::finish` can construct it; consumers receive shared read-only views.
pub struct MachineSnapshot {
    /// Reviewed settings permissions for named readers and targets.
    pub(super) settings_reads: BTreeSet<Grant>,
    /// Identity of the builder that registered the captured declarations.
    pub(super) owner: Rc<()>,
    /// Complete VM configurations captured in registration order.
    pub(super) vms: Vec<VmSnapshot>,
    /// Host relationships, absent for partial models without configured host bindings.
    pub(super) host: Option<HostSnapshot>,
    /// Immutable capture relationships used by endpoint lowering and host policy.
    pub(super) captures: Vec<CaptureConnection>,
    /// Frozen clipboard membership shared by installed endpoints and policy.
    pub(super) clipboards: Vec<ClipboardConnection>,
    /// Validated diagnostic client and the exact installed endpoint inventory.
    pub(super) diagnostics: Option<crate::components::diagnostics::Access>,
}

impl MachineSnapshot {
    /// Selected readers and targets, filtered by the host's active boot profile during composition.
    pub(crate) fn settings_reads(&self) -> impl Iterator<Item = &Grant> {
        self.settings_reads.iter()
    }

    /// Borrow configured GUI clipboards with their exact admitted participants.
    pub fn clipboard_connections(&self) -> &[ClipboardConnection] {
        &self.clipboards
    }

    /// Borrow the frozen diagnostic relationship used by endpoint installation and Qubes policy.
    pub fn diagnostic_access(&self) -> Option<&crate::components::diagnostics::Access> {
        self.diagnostics.as_ref()
    }

    /// Check that a handle belongs to this snapshot, including snapshots made before later registrations.
    pub(crate) fn contains<R, B>(&self, handle: &VmHandle<R, B>) -> bool {
        handle
            .reference
            .definition
            .owner
            .get()
            .is_some_and(|owner| Rc::ptr_eq(owner, &self.owner))
            && self.vms.iter().any(|vm| &vm.name == handle.name())
    }

    /// Returns resolved capture connections, including the exact source and destination identities.
    pub fn capture_connections(&self) -> &[CaptureConnection] {
        &self.captures
    }

    /// Project frozen references into the same dependency semantics used by dom0.
    /// The returned view is independently owned; it cannot mutate this snapshot.
    pub fn relationships(&self) -> Relationships {
        let domains = self
            .vms
            .iter()
            .map(|vm| {
                let netvm = vm.role.uplink().map_or(ReferenceSetting::Disabled, |name| {
                    ReferenceSetting::Named(name.as_vm_name().clone())
                });

                (
                    vm.name.clone(),
                    VmRelationships {
                        netvm,
                        template: ReferenceSetting::Disabled,
                        prefs: GuestReferences {
                            guivm: vm.guivm.clone().into(),
                            ..GuestReferences::default()
                        },
                        service_providers: [
                            "airlock-clipboard-authority",
                            "airlock-clipboard-service",
                        ]
                        .iter()
                        .filter_map(|key| {
                            vm.features
                                .get(*key)
                                .map(|value| ProviderClaim::Named(value.clone()))
                        })
                        .collect(),
                        ..VmRelationships::default()
                    },
                )
            })
            .collect();

        let prefs = self
            .host
            .as_ref()
            .map_or_else(HostReferences::default, |host| HostReferences {
                default_guivm: ReferenceSetting::Named(host.gui.as_vm_name().clone()).into(),
                default_netvm: ReferenceSetting::Named(host.network.as_vm_name().clone()).into(),
                ..HostReferences::default()
            });

        Relationships { domains, prefs }
    }

    /// Visits the frozen VM definitions without allowing mutation of the snapshot.
    pub fn vms(&self) -> impl Iterator<Item = &VmSnapshot> {
        self.vms.iter()
    }

    /// Returns the frozen host defaults and admission relationship when configured.
    pub fn host(&self) -> Option<&HostSnapshot> {
        self.host.as_ref()
    }
}
