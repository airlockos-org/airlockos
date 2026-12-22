//! Role-specific constructors for machine declarations.
use super::*;

impl Vm {
    /// Declare a stateless NixOS service using the existing Linux guest machinery.
    pub fn nixos(name: &str, memory: MiB) -> Result<VmHandle<Service>, AuthoringError> {
        Self::declare(
            name,
            Role::Service,
            VmSettings {
                memory: Memory::Fixed(memory),
                vcpus: 1,
                ..VmSettings::application()
            },
        )
    }

    /// Declare an isolated Hermit service with fixed memory and one virtual CPU.
    /// The application selection cannot enable the laboratory's dom0 authority.
    pub fn hermit(
        name: &str,
        memory: MiB,
        application: HermitApplication,
    ) -> Result<VmHandle<Service, Hermit>, AuthoringError> {
        Ok(Self::hermit_definition(
            Self::nixos(name, memory)?,
            memory,
            application,
            None,
        ))
    }

    /// Convert only a fresh declaration, before references can clone its definition.
    /// Both native profiles keep Linux volumes, modules and display capabilities absent.
    fn hermit_definition<R>(
        mut vm: VmHandle<R>,
        memory: MiB,
        application: HermitApplication,
        scratch: Option<MiB>,
    ) -> VmHandle<R, Hermit> {
        let definition =
            Rc::get_mut(&mut vm.reference.definition).expect("new declaration has no clones");
        definition.backend = GuestBackend::Hermit {
            application,
            scratch,
        };
        let mut settings = definition.settings.get();
        settings.root_image = MiB(0);
        settings.memory = Memory::Fixed(memory);
        settings.vcpus = 1;
        definition.settings.set(settings);
        VmHandle {
            reference: vm.reference,
            role: PhantomData,
        }
    }

    /// Declare a Hermit service with one encrypted, nonpersistent scratch disk.
    /// Capacity is validated at finalization; no Linux images or modules are enabled.
    pub fn hermit_with_scratch(
        name: &str,
        memory: MiB,
        application: HermitApplication,
        scratch: MiB,
    ) -> Result<VmHandle<Service, Hermit>, AuthoringError> {
        Ok(Self::hermit_definition(
            Self::nixos(name, memory)?,
            memory,
            application,
            Some(scratch),
        ))
    }

    /// Declare the bounded native dual-stack firewall with one explicit upstream.
    /// It supplies a typed network provider without granting Linux or clipboard APIs.
    pub fn hermit_firewall<R: ProvidesNetwork, B>(
        name: &str,
        uplink: &VmHandle<R, B>,
    ) -> Result<VmHandle<Firewall, Hermit>, AuthoringError> {
        let vm = Self::hermit_definition(
            Self::firewall(name, uplink)?,
            MiB(256),
            HermitApplication::Firewall,
            None,
        );
        vm.set_firewall_parameters(FirewallParameters::default())?;
        Ok(vm)
    }

    /// Creates shared configuration without claiming membership in any machine.
    /// Only role constructors call this helper; they must pair `R` with the matching
    /// `Role` variant. Resource bounds are checked after configuration by the machine.
    fn declare<R>(
        name: &str,
        role: Role<VmReference>,
        settings: VmSettings,
    ) -> Result<VmHandle<R>, AuthoringError> {
        let name = name
            .parse::<VmName>()
            .map_err(|error| AuthoringError::InvalidName {
                name: name.to_owned(),
                reason: error.to_string(),
            })?;

        let definition = Rc::new(VmDefinition {
            name,
            backend: GuestBackend::Nixos,
            role,
            owner: OnceCell::new(),
            settings: Cell::new(settings),
            features: RefCell::new(BTreeMap::new()),
            modules: RefCell::new(Vec::new()),
            gui: RefCell::new(None),
            capture: RefCell::new(None),
            clipboard: RefCell::new(None),
            diagnostic_sources: RefCell::new(Vec::new()),
        });

        Ok(VmHandle {
            reference: VmReference { definition },
            role: PhantomData,
        })
    }

    /// Declares a GUI VM that opens the supplied personal VM.
    /// Rejects invalid names. Add the personal VM to the machine before adding this GUI.
    pub fn gui(
        name: &str,
        default_application: &VmHandle<Personal>,
    ) -> Result<VmHandle<Gui>, AuthoringError> {
        let default_application = default_application.reference.clone();
        Self::declare(
            name,
            Role::Gui {
                default_application,
                display: GuiDisplay::Virtual,
            },
            VmSettings {
                autostart: None,
                label: Label::Black,
                root_image: MiB(512),
                memory: Memory::Ballooned {
                    initial: MiB(1024),
                    maximum: MiB(2048),
                },
                vcpus: 2,
            },
        )
    }

    /// Declares the USB lab GUI with a physical AMD display and fixed resources.
    /// The host must assign its GPU; Qubes GUI forwarding to dom0 is disabled.
    /// Rejects invalid names and requires the personal VM to be registered first.
    pub fn physical_gui(
        name: &str,
        default_application: &VmHandle<Personal>,
    ) -> Result<VmHandle<Gui>, AuthoringError> {
        Self::declare(
            name,
            Role::Gui {
                default_application: default_application.reference.clone(),
                display: GuiDisplay::PhysicalAmd,
            },
            VmSettings {
                autostart: None,
                label: Label::Black,
                root_image: MiB(512),
                memory: Memory::Fixed(MiB(4096)),
                vcpus: 4,
            },
        )
    }

    /// Declares a build controller with persistent state and the supplied uplink.
    /// Autostarts in the background, after the default assistant when present.
    /// Uses fixed memory and a larger boot filesystem.
    /// Rejects invalid names; registration checks the uplink's machine membership.
    pub fn controller<R: ProvidesNetwork, B>(
        name: &str,
        uplink: &VmHandle<R, B>,
        private_volume: GiB,
    ) -> Result<VmHandle<Controller>, AuthoringError> {
        let uplink = uplink.reference.clone();
        Self::declare(
            name,
            Role::Controller {
                uplink,
                private_volume,
            },
            VmSettings {
                autostart: None,
                label: Label::Red,
                root_image: MiB(2048),
                memory: Memory::Fixed(MiB(8192)),
                ..VmSettings::application()
            },
        )
    }

    /// Declares an interactive development VM with persistent workspace storage.
    /// Uses fixed memory for its development workload and the supplied provider.
    /// Rejects invalid names; registration checks the provider's machine membership.
    pub fn assistant<R: ProvidesNetwork, B>(
        name: &str,
        uplink: &VmHandle<R, B>,
        private_volume: GiB,
    ) -> Result<VmHandle<Assistant>, AuthoringError> {
        let uplink = uplink.reference.clone();
        Self::declare(
            name,
            Role::Assistant {
                uplink,
                private_volume,
            },
            VmSettings {
                label: Label::LightGray,
                memory: Memory::Fixed(MiB(8192)),
                ..VmSettings::application()
            },
        )
    }

    /// Declares a command-line VM with persistent files and the supplied uplink.
    /// Lowering preserves the bootstrap role's choice to leave this VM stopped at boot.
    /// Rejects invalid names; registration checks the uplink's machine membership.
    pub fn command<R: ProvidesNetwork, B>(
        name: &str,
        uplink: &VmHandle<R, B>,
        private_volume: GiB,
    ) -> Result<VmHandle<Command>, AuthoringError> {
        let uplink = uplink.reference.clone();
        Self::declare(
            name,
            Role::Command {
                uplink,
                private_volume,
            },
            VmSettings {
                label: Label::Yellow,
                ..VmSettings::application()
            },
        )
    }

    /// Declare an application VM with no uplink and no implicit GUI access.
    /// Additional Rust-authored modules select its applications and services.
    pub fn isolated(name: &str, private_volume: GiB) -> Result<VmHandle<Isolated>, AuthoringError> {
        Self::declare(
            name,
            Role::Isolated { private_volume },
            VmSettings {
                label: Label::Green,
                ..VmSettings::application()
            },
        )
    }

    /// Declares a PCI-owning network driver with persistent NetworkManager state.
    /// Rejects invalid names and returns an unregistered, network-capable handle.
    pub fn network(
        name: &str,
        private_volume: GiB,
    ) -> Result<VmHandle<NetworkDriver>, AuthoringError> {
        Self::declare(
            name,
            Role::NetworkDriver { private_volume },
            VmSettings {
                autostart: None,
                label: Label::Red,
                root_image: MiB(512),
                memory: Memory::Fixed(MiB(1024)),
                vcpus: 2,
            },
        )
    }

    /// Declares a firewall downstream of a network driver or another firewall.
    /// Rejects invalid names. The returned handle can supply other VMs; registration
    /// requires its provider to have been added to the same machine first.
    pub fn firewall<R: ProvidesNetwork, B>(
        name: &str,
        uplink: &VmHandle<R, B>,
    ) -> Result<VmHandle<Firewall>, AuthoringError> {
        let uplink = uplink.reference.clone();
        Self::declare(
            name,
            Role::Firewall { uplink },
            VmSettings {
                autostart: None,
                label: Label::Green,
                root_image: MiB(512),
                memory: Memory::Ballooned {
                    initial: MiB(512),
                    maximum: MiB(1024),
                },
                vcpus: 1,
            },
        )
    }

    /// Declares a personal VM with persistent files and the supplied uplink.
    /// Its handle can also select the GUI's default application. Rejects invalid
    /// names; registration checks the uplink's machine membership.
    pub fn personal<R: ProvidesNetwork, B>(
        name: &str,
        uplink: &VmHandle<R, B>,
        private_volume: GiB,
    ) -> Result<VmHandle<Personal>, AuthoringError> {
        let uplink = uplink.reference.clone();
        Self::declare(
            name,
            Role::Personal {
                uplink,
                private_volume,
            },
            VmSettings::application(),
        )
    }
}
