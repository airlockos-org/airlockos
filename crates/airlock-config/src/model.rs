//! Validates connected Qubes VMs, with role-specific network and storage choices.
//! The authoring profile lives in `profiles::usb_lab`; conversion to Nix lives in `lowering`.

// Reuse the runtime identity that excludes dom0 from VM targets.
use airlock_machine_core::{
    model::VmReference as ReferenceSetting,
    services::{CaptureConnection, ClipboardConnection},
};
use airlock_nix_core::identity::GuestName as VmName;
use rusix::{IntoRusixValue, nixos::NixosModule};
use std::collections::{BTreeMap, BTreeSet};

mod access;

mod declare;

mod error;

mod freeze;

mod role;

mod snapshot;

#[cfg(doctest)]
mod type_constraints;

pub(crate) use access::DiagnosticGrants;
use airlock_machine_core::settings::Grant;
pub use airlock_machine_core::settings::SettingsRead;
pub use error::AuthoringError;
pub use role::{
    Assistant, Command, Controller, Firewall, Gui, GuiDisplay, Isolated, NetworkDriver, Personal,
    ProvidesNetwork, Role, UsesGui,
};
pub use snapshot::{HostSnapshot, MachineSnapshot, VmSnapshot};

/// Editable native firewall resource settings, validated before topology generation.
pub use airlock_firewall_parameters::Document as FirewallParameters;

pub use airlock_nix_core::runtime::protocol::{FIREWALL_SETTINGS_FILE, FIREWALL_SETTINGS_SOURCE};

/// Reviewed native application profile shared with artifact admission.
pub use airlock_nix_core::hermit_artifact::Application as HermitApplication;

use std::{
    cell::{Cell, OnceCell, RefCell},
    marker::PhantomData,
    rc::{Rc, Weak},
};

/// Memory and root-image sizes use MiB, unlike Qubes private-volume sizes in bytes.
#[derive(Clone, Copy, Debug, PartialEq, Eq, IntoRusixValue)]
pub struct MiB(
    /// Count of 2^20-byte units, emitted directly for the builder's MiB fields.
    pub u32,
);

/// Private-volume capacity, kept distinct from the builder's MiB arguments.
#[derive(Clone, Copy)]
pub struct GiB(
    /// Count of 2^30-byte units; lowering converts this to Qubes' byte count.
    pub u32,
);

impl GiB {
    /// Converts private-volume capacity to the byte count expected by Qubes.
    pub fn bytes(self) -> i64 {
        i64::from(self.0) * (1 << 30)
    }
}

/// A typed reference to a VM declaration, usable before and after registration.
/// Clones share module, resource and display edits. Identity, role, network and
/// launch-target connections stay fixed.
#[derive(Clone)]
pub struct VmHandle<R, B = Nixos> {
    /// Shared declaration whose membership is established by `Machine::add`.
    reference: VmReference,
    /// Retains the constructor's role so Rust can check connection compatibility.
    role: PhantomData<fn() -> (R, B)>,
}

impl<R, B> VmHandle<R, B> {
    /// Borrows the validated external identity for service records and diagnostics.
    /// Identity is immutable; machine membership still uses the declaration itself.
    pub fn name(&self) -> &VmName {
        &self.reference.definition.name
    }

    /// Advertise an additional Qubes feature without replacing role or relationship invariants.
    /// Reject invalid setting names and feature keys owned by the machine's role implementation.
    pub fn set_feature(&self, name: &str, value: impl Into<String>) -> Result<(), AuthoringError> {
        if name.is_empty()
            || !name
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || b"_.:+-".contains(&byte))
            || [
                "airlock-role",
                "airlock-backend",
                "airlock-hermit-scratch",
                "airlock-network-provider",
                "airlock-managed",
                "airlock-clipboard-authority",
                "airlock-clipboard-service",
                airlock_firewall_parameters::FEATURE,
                "gui",
                "servicevm",
            ]
            .contains(&name)
        {
            return Err(AuthoringError::InvalidFeature {
                vm: self.name().to_string(),
                name: name.to_owned(),
            });
        }

        self.reference
            .definition
            .features
            .borrow_mut()
            .insert(name.to_owned(), value.into());
        Ok(())
    }

    /// Sets boot and maximum memory; `finish` checks positivity and ordering.
    pub fn set_memory(&self, memory: Memory) {
        let mut settings = self.reference.definition.settings.get();
        settings.memory = memory;
        self.reference.definition.settings.set(settings);
    }

    /// Override the role's boot-start preference without changing its dependency relationships.
    pub fn set_autostart(&self, enabled: bool) {
        let mut settings = self.reference.definition.settings.get();
        settings.autostart = Some(enabled);
        self.reference.definition.settings.set(settings);
    }

    /// Sets the virtual CPU count; `finish` rejects zero CPUs.
    pub fn set_vcpus(&self, count: u16) {
        let mut settings = self.reference.definition.settings.get();
        settings.vcpus = count;
        self.reference.definition.settings.set(settings);
    }
}

impl<R> VmHandle<R, Nixos> {
    /// Register a component-owned evidence source; finalization checks duplicate and unsafe declarations.
    pub fn add_diagnostic_source(&self, source: airlock_diagnostics::Source) {
        self.reference
            .definition
            .diagnostic_sources
            .borrow_mut()
            .push(source);
    }

    /// Appends a NixOS contribution in authoring order, without changing VM membership.
    /// All handle clones and the registered machine observe the added module.
    pub fn add_module(&self, module: impl Into<VmModule>) {
        self.reference
            .definition
            .modules
            .borrow_mut()
            .push(module.into());
    }

    /// Set the capacity of the small VM boot filesystem; finalization rejects zero capacity.
    pub fn set_root_image(&self, size: MiB) {
        let mut settings = self.reference.definition.settings.get();
        settings.root_image = size;
        self.reference.definition.settings.set(settings);
    }
}

impl VmHandle<Firewall, Hermit> {
    /// Select startup settings from the machine's committed parameter document.
    pub fn set_firewall_parameters_json(&self, bytes: &[u8]) -> Result<(), AuthoringError> {
        let limits = airlock_firewall_parameters::decode(Some(bytes)).map_err(|_| {
            AuthoringError::InvalidResources {
                vm: self.name().to_string(),
                reason: "invalid firewall parameter document",
            }
        })?;
        self.set_firewall_parameters(*limits.document())
    }

    /// Select complete startup resource settings for the next normal VM start.
    /// Invalid settings fail authoring. A running firewall keeps its previous
    /// selection until the reviewed machine plan stops and starts that VM.
    pub fn set_firewall_parameters(
        &self,
        parameters: FirewallParameters,
    ) -> Result<(), AuthoringError> {
        let encoded = airlock_firewall_parameters::encode(parameters).map_err(|_| {
            AuthoringError::InvalidResources {
                vm: self.name().to_string(),
                reason: "unsupported native firewall resource parameters",
            }
        })?;
        self.reference
            .definition
            .features
            .borrow_mut()
            .insert(airlock_firewall_parameters::FEATURE.into(), encoded);
        Ok(())
    }
}

/// NixOS backend marker; only these handles accept Linux modules and root images.
#[derive(Clone)]
pub struct Nixos;

/// Hermit backend marker; these handles cannot acquire NixOS or qrexec services.
#[derive(Clone)]
pub struct Hermit;

/// A stateless system service, independent of its guest operating system.
#[derive(Clone)]
pub struct Service;

/// Guest implementation captured independently of identity and role.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum GuestBackend {
    /// Existing NixOS system and shared immutable store.
    Nixos,
    /// Native Hermit PVH application, without Linux guest storage.
    Hermit {
        /// Application source selection interpreted by the Hermit builder.
        application: HermitApplication,
        /// Optional bounded scratch capacity; its Qubes volume is encrypted and reset at every start.
        scratch: Option<MiB>,
    },
}

/// A NixOS contribution that keeps desktop capabilities and diagnostic sources beside configuration.
/// Ordinary Rusix modules convert directly; the GNOME contribution also
/// informs connection validation. Implementation imports belong to each module.
#[derive(Clone)]
pub struct VmModule {
    /// Settings compiled by Rusix in the order they were attached to the VM.
    module: NixosModule,
    /// Whether this contribution installs GNOME, checked when connecting capture services.
    gnome: bool,
    /// Fixed evidence declarations installed whenever this component is attached to a VM.
    diagnostic_sources: Vec<airlock_diagnostics::Source>,
}

impl From<NixosModule> for VmModule {
    /// Wraps a plain contribution without introducing additional VM relationships.
    fn from(module: NixosModule) -> Self {
        Self {
            module,
            gnome: false,
            diagnostic_sources: Vec::new(),
        }
    }
}

impl VmModule {
    /// Attach a component-owned source; machine finalization validates and freezes its reader.
    pub fn with_diagnostic_source(mut self, source: airlock_diagnostics::Source) -> Self {
        self.diagnostic_sources.push(source);
        self
    }

    /// Records that this contribution installs GNOME and its capture completion adapter.
    pub(crate) fn with_gnome(mut self) -> Self {
        self.gnome = true;
        self
    }
}

/// Destination identity retained without creating GUI/application ownership cycles.
struct CaptureTarget {
    /// Whether the sender may also open received captures.
    allow_open: bool,
    /// Exact unregistered or registered capture destination.
    target: DeferredReference,
}

impl VmHandle<Gui> {
    /// Connect this GUI session to one Hermit clipboard; finalization checks ownership.
    pub(crate) fn clipboard_service(&self, service: &VmHandle<Service, Hermit>) {
        *self.reference.definition.clipboard.borrow_mut() = Some(service.reference.clone());
    }

    /// Selects the personal VM receiving captures; finalization configures both endpoints.
    /// Reassignment replaces the previous connection for subsequent snapshots.
    pub(crate) fn capture_to(&self, target: &VmHandle<Personal>, allow_open: bool) {
        *self.reference.definition.capture.borrow_mut() = Some(CaptureTarget {
            allow_open,
            target: target.reference.deferred(),
        });
    }
}

/// Internal reference retaining the exact VM declaration used by a typed connection.
#[derive(Clone)]
struct VmReference {
    /// Keeps the referenced VM alive even before it is registered with a machine.
    definition: Rc<VmDefinition>,
}

impl VmReference {
    /// Returns the external Qubes identity for serialization or diagnostics.
    /// Membership checks use the declaration's owner, never a name lookup.
    pub fn name(&self) -> &str {
        self.definition.name.as_str()
    }

    /// Keep a diagnostic name even when an unregistered endpoint is dropped.
    fn deferred(&self) -> DeferredReference {
        DeferredReference {
            name: self.definition.name.clone(),
            definition: Rc::downgrade(&self.definition),
        }
    }

    /// Copies configuration with resolved identities and the validated display choice.
    /// The returned data contains no links to mutable declarations.
    fn snapshot(&self, guivm: ReferenceSetting, keyboard_layout: &str) -> VmSnapshot {
        let mut diagnostic_sources = self.definition.diagnostic_sources.borrow().clone();
        diagnostic_sources.extend(
            self.definition
                .modules
                .borrow()
                .iter()
                .flat_map(|module| module.diagnostic_sources.iter().cloned()),
        );

        VmSnapshot {
            keyboard_layout: keyboard_layout.to_owned(),
            name: self.definition.name.clone(),
            backend: self.definition.backend.clone(),
            role: self
                .definition
                .role
                .map_references(|reference| reference.definition.name.clone()),
            settings: self.definition.settings.get(),
            features: self.definition.features.borrow().clone(),
            modules: self
                .definition
                .modules
                .borrow()
                .iter()
                .map(|part| part.module.clone())
                .collect(),
            guivm,
            diagnostic_sources,
        }
    }
}

/// Shared authoring state with fixed network edges and editable display assignments.
struct VmDefinition {
    /// Backend fixed at declaration; handle clones cannot change guest ABI.
    backend: GuestBackend,
    /// Validated external identity, fixed when the VM is declared.
    name: VmName,
    /// Role and references to earlier declarations; edges cannot be replaced.
    role: Role<VmReference>,
    /// Set once on successful registration and retained after the owning machine drops.
    owner: OnceCell<Rc<()>>,
    /// Copyable resources allow edits without exposing a mutable borrow of topology.
    settings: Cell<VmSettings>,
    /// Additional author-selected Qubes features, excluding role-owned invariants.
    features: RefCell<BTreeMap<String, String>>,
    /// Ordered contributions; only short internal appends and snapshot reads borrow them.
    modules: RefCell<Vec<VmModule>>,
    /// Optional explicit display assignment, resolved only when the machine finishes.
    gui: RefCell<Option<DeferredReference>>,
    /// Optional capture destination resolved together with the machine configuration.
    capture: RefCell<Option<CaptureTarget>>,
    /// Hermit service selected by the GUI clipboard component.
    clipboard: RefCell<Option<VmReference>>,
    /// Evidence declarations supplied beside component configuration.
    diagnostic_sources: RefCell<Vec<airlock_diagnostics::Source>>,
}

/// A display or capture link can point back to its owner through the GUI's launch target.
struct DeferredReference {
    /// Useful for errors after an unregistered endpoint has been dropped.
    name: VmName,
    /// Break reference cycles while retaining declaration identity.
    definition: Weak<VmDefinition>,
}

impl DeferredReference {
    fn resolve(
        &self,
        machine: &Machine,
        vm: &str,
        relation: &'static str,
    ) -> Result<&VmName, AuthoringError> {
        let definition =
            self.definition
                .upgrade()
                .ok_or_else(|| AuthoringError::MissingDependency {
                    vm: vm.to_owned(),
                    relation,
                    target: self.name.to_string(),
                })?;
        machine.check_reference(vm, relation, &definition)?;
        Ok(&self.name)
    }
}

impl<R: UsesGui> VmHandle<R> {
    /// Selects an explicit GUI provider; `finish` checks its registration and ownership.
    /// Display links may be assigned after registration and do not affect network ordering.
    pub fn set_gui(&self, gui: &VmHandle<Gui>) {
        *self.reference.definition.gui.borrow_mut() = Some(gui.reference.deferred());
    }
}

/// Qubes labels used by the default machine.
#[derive(Clone, Copy, IntoRusixValue)]
pub enum Label {
    /// Default label for the network driver and build controller.
    Red,
    /// Default label for the firewall service VM.
    Green,
    /// Default label for personal application VMs.
    Khaki,
    /// Default label for the GUI infrastructure VM.
    Black,
    /// Default label for the interactive development VM.
    #[rusix(rename = "light-gray")]
    LightGray,
    /// Default label for the command-line VM.
    Yellow,
}

/// Xen VM modes used by this example; network PCI passthrough needs HVM here.
#[derive(Clone, Copy, IntoRusixValue)]
pub enum Virtualization {
    /// Hardware-assisted mode selected for the PCI-owning network driver.
    Hvm,
    /// PVH mode explicitly selected for the assistant VM in this profile.
    Pvh,
}

/// Boot memory and the largest amount Qubes may assign through memory balancing.
#[derive(Clone, Copy)]
pub enum Memory {
    /// Uses the same boot allocation and upper limit, with no balancing headroom.
    Fixed(
        /// Both the initial allocation and its upper limit, in MiB.
        MiB,
    ),
    /// Allows Qubes to increase memory from the initial allocation up to the maximum.
    Ballooned {
        /// Initial memory allocation at VM startup.
        initial: MiB,
        /// Maximum memory allocation after balancing.
        maximum: MiB,
    },
}

impl Memory {
    /// Returns initial and maximum memory in MiB, equal for a fixed allocation.
    pub fn bounds(self) -> (MiB, MiB) {
        match self {
            Self::Fixed(size) => (size, size),
            Self::Ballooned { initial, maximum } => (initial, maximum),
        }
    }
}

/// Choices that can be edited without invalidating existing VM connections.
#[derive(Clone, Copy)]
pub struct VmSettings {
    /// Optional explicit boot-start preference; otherwise the role supplies it.
    pub autostart: Option<bool>,
    /// Qubes window and management label.
    pub label: Label,
    /// Capacity of the VM's small boot filesystem, excluding its shared Nix store.
    pub root_image: MiB,
    /// Initial and maximum VM memory allocations.
    pub memory: Memory,
    /// Number of virtual CPUs exposed to the VM.
    pub vcpus: u16,
}

impl VmSettings {
    /// Native applications have no Linux boot filesystem or memory balloon.
    fn native(label: Label, memory: MiB) -> Self {
        Self {
            autostart: None,
            label,
            root_image: MiB(0),
            memory: Memory::Fixed(memory),
            vcpus: 1,
        }
    }

    /// Supplies personal-VM resource defaults that other application roles override.
    fn application() -> Self {
        Self {
            autostart: None,
            label: Label::Khaki,
            root_image: MiB(1024),
            memory: Memory::Ballooned {
                initial: MiB(2048),
                maximum: MiB(4096),
            },
            vcpus: 2,
        }
    }
}

/// Role constructors for independently declared VMs, configured through typed handles.
/// Declaration checks names and connection types; `Machine::add` establishes membership.
pub struct Vm;

/// Host relationships supplied through typed handles and checked at finalization.
struct HostBindings {
    /// Default display provider for applications without an explicit assignment.
    gui: VmReference,
    /// Default network provider for Qubes-created VMs.
    network: VmReference,
    /// Build controller authorized by the existing admission implementation.
    controller: VmReference,
}

/// Host environment whose boot and deployment configuration accompanies the VMs.
#[derive(Clone, Copy, Default)]
pub enum HostPlatform {
    /// Nested QEMU environment used for bootstrap and network validation.
    #[default]
    Bootstrap,
    /// Physical USB installation with normal, graphics-validation and recovery boots.
    UsbLab,
}

/// Editable machine assembly; network dependencies must be registered first.
/// GUI defaults resolve at finalization, allowing a display provider to launch its
/// own application without confusing that reference with a network startup cycle.
#[derive(Default)]
pub struct Machine {
    /// Single XKB layout inherited by graphical VMs unless their own module overrides it.
    keyboard_layout: Option<String>,
    /// Reviewed settings permissions for named readers and targets.
    settings_reads: BTreeSet<Grant>,
    /// Explicit (GUI, clipboard service, application) relationships.
    clipboard_members: BTreeSet<(VmName, VmName, VmName)>,
    /// Unique identity retained by registered declarations, even after this builder drops.
    owner: Rc<()>,
    /// Registered declarations, never exposed for mutation or unchecked export.
    vms: Vec<VmReference>,
    /// Typed host relationships resolved in the same snapshot as the VM settings.
    host: Option<HostBindings>,
    /// Explicit Linux proxy override; otherwise a Linux default firewall retains this service.
    updates_proxy: Option<VmReference>,
    /// Boot environment captured alongside the resolved host relationships.
    platform: HostPlatform,
    /// Replacing the observer also replaces every reader grant.
    diagnostics: Option<DiagnosticGrants>,
}

impl Machine {
    /// Set the machine's XKB layout code, for example `us` or `gb`. The default is `us`.
    /// A VM can override this through its `services.xserver.xkb.layout` setting.
    pub fn set_keyboard_layout(&mut self, layout: &str) -> Result<(), AuthoringError> {
        if layout.is_empty() || !layout.bytes().all(|byte| byte.is_ascii_lowercase()) {
            return Err(AuthoringError::InvalidKeyboardLayout {
                layout: layout.to_owned(),
            });
        }
        self.keyboard_layout = Some(layout.to_owned());
        Ok(())
    }

    /// Selects the host boot environment for subsequent snapshots.
    pub fn set_host_platform(&mut self, platform: HostPlatform) {
        self.platform = platform;
    }

    /// Registers a VM after its network or launch-target dependencies.
    /// Failure preserves existing membership and permits retry after adding a dependency.
    /// Display assignments are checked later by `finish`, because they can point back
    /// to the GUI that launches an application.
    pub fn add<R, B>(&mut self, vm: &VmHandle<R, B>) -> Result<(), AuthoringError> {
        let definition = &vm.reference.definition;
        if let Some(owner) = definition.owner.get() {
            return Err(if Rc::ptr_eq(owner, &self.owner) {
                AuthoringError::AlreadyRegistered {
                    name: definition.name.to_string(),
                }
            } else {
                AuthoringError::ForeignMachine {
                    vm: definition.name.to_string(),
                    relation: "registration",
                    target: definition.name.to_string(),
                }
            });
        }

        if self
            .vms
            .iter()
            .any(|existing| existing.name() == vm.reference.name())
        {
            return Err(AuthoringError::DuplicateName {
                name: definition.name.to_string(),
            });
        }

        if let Role::Gui {
            default_application,
            ..
        } = &definition.role
        {
            self.check_reference(
                vm.reference.name(),
                "launch target",
                &default_application.definition,
            )?;
        } else if let Role::Controller {
            worker_firewall, ..
        } = &definition.role
        {
            self.check_reference(
                vm.reference.name(),
                "worker firewall",
                &worker_firewall.definition,
            )?;
        } else if let Some(uplink) = definition.role.uplink() {
            self.check_reference(vm.reference.name(), "network", &uplink.definition)?;
        }

        definition
            .owner
            .set(Rc::clone(&self.owner))
            .expect("checked unregistered VM");
        self.vms.push(vm.reference.clone());

        Ok(())
    }

    /// Selects the host's GUI, network default and admission caller using role-checked handles.
    /// References may be assigned before registration; `finish` checks the actual declarations.
    pub fn set_host<B>(
        &mut self,
        gui: &VmHandle<Gui>,
        network: &VmHandle<Firewall, B>,
        controller: &VmHandle<Controller>,
    ) {
        self.host = Some(HostBindings {
            gui: gui.reference.clone(),
            network: network.reference.clone(),
            controller: controller.reference.clone(),
        });
    }

    /// Selects a Linux firewall's existing UpdatesProxy service separately from packet forwarding.
    /// Native Hermit handles cannot supply qrexec services. Finalization checks machine membership.
    pub fn set_updates_proxy(&mut self, proxy: &VmHandle<Firewall>) {
        self.updates_proxy = Some(proxy.reference.clone());
    }

    /// Rejects missing and foreign declarations with the relationship's full context.
    fn check_reference(
        &self,
        vm: &str,
        relation: &'static str,
        target: &VmDefinition,
    ) -> Result<(), AuthoringError> {
        match target.owner.get() {
            Some(owner) if Rc::ptr_eq(owner, &self.owner) => Ok(()),
            Some(_) => Err(AuthoringError::ForeignMachine {
                vm: vm.to_owned(),
                relation,
                target: target.name.to_string(),
            }),
            None => Err(AuthoringError::MissingDependency {
                vm: vm.to_owned(),
                relation,
                target: target.name.to_string(),
            }),
        }
    }
}
