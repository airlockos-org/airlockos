//! Validate the assembled graph and freeze service grants and guest settings.
use super::*;

impl Machine {
    /// Validates the complete current assembly and captures it without mutable references.
    /// Resource errors, missing defaults and foreign links are reported structurally.
    /// The builder and handles remain editable for a later snapshot or a corrected retry;
    /// earlier snapshots are immutable and are the sole inputs to Nix generation.
    pub fn finish(&self) -> Result<MachineSnapshot, AuthoringError> {
        let host = self
            .host
            .as_ref()
            .map(|bindings| self.freeze_host(bindings))
            .transpose()?;
        let mut vms = Vec::with_capacity(self.vms.len());
        let mut captures = Vec::new();
        let mut clipboards = Vec::new();

        // Registration already established unique names and same-machine uplinks.
        let mut clients = BTreeMap::new();
        for vm in &self.vms {
            if let Some(provider) = vm.definition.role.uplink() {
                *clients.entry(provider.name()).or_insert(0usize) += 1;
            }
        }
        for vm in &self.vms {
            Self::check_resources(vm, clients.get(vm.name()).copied().unwrap_or_default())?;
            if let Some(capture) = self.capture(vm)? {
                captures.push(capture);
            }
            self.connect_clipboard(vm, &mut clipboards)?;
            vms.push(self.freeze_vm(vm, host.as_ref())?);
        }

        let publishers = self
            .vms
            .iter()
            .filter(|vm| {
                matches!(vm.definition.role, Role::Gui { .. })
                    && vm
                        .definition
                        .modules
                        .borrow()
                        .iter()
                        .any(|module| module.gnome)
            })
            .map(|vm| vm.definition.name.clone())
            .collect::<Vec<_>>();
        crate::components::preferences::configure(&mut vms, &publishers, host.as_ref());
        crate::components::screen_capture::configure(&mut vms, &captures);
        crate::components::clipboard::configure(&mut vms, &mut clipboards, host.as_ref())?;
        if let Some(observer) = &self.diagnostic_observer {
            self.check_reference("diagnostics", "observer", &observer.definition)?;
        }
        let diagnostics = crate::components::diagnostics::configure(
            &mut vms,
            self.diagnostic_observer.as_ref().map(VmReference::name),
            &self.diagnostic_grants,
            host.is_some(),
        )?;

        let snapshot = MachineSnapshot {
            settings_reads: self.settings_reads.clone(),
            owner: Rc::clone(&self.owner),
            vms,
            host,
            captures,
            clipboards,
            diagnostics,
        };
        snapshot.relationships().ordered().map_err(|error| {
            AuthoringError::InvalidDependencies {
                reason: error.to_string(),
            }
        })?;

        Ok(snapshot)
    }

    /// Resolves typed host references and enforces identities required by upstream policy.
    fn freeze_host(&self, bindings: &HostBindings) -> Result<HostSnapshot, AuthoringError> {
        let updates_proxy = self.updates_proxy.as_ref().or_else(|| {
            matches!(bindings.network.definition.backend, GuestBackend::Nixos)
                .then_some(&bindings.network)
        });
        for (relation, reference) in [
            ("default GUI", &bindings.gui),
            ("default network", &bindings.network),
            ("admission controller", &bindings.controller),
        ] {
            self.check_reference("host", relation, &reference.definition)?;
        }
        if let Some(proxy) = updates_proxy {
            self.check_reference("host", "updates proxy", &proxy.definition)?;
        }

        // Existing machine-deployment scripts/policy name the controller and GUI.
        // Network defaults are configurable; no fixed firewall name is imposed here.
        for (role, expected, reference) in [
            ("bootstrap GUI", "sys-gui", &bindings.gui),
            ("admission controller", "sys-ctrl", &bindings.controller),
        ] {
            if reference.name() != expected {
                return Err(AuthoringError::RequiredIdentity {
                    role,
                    expected,
                    actual: reference.name().to_owned(),
                });
            }
        }

        Ok(HostSnapshot {
            platform: self.platform,
            gui: bindings.gui.definition.name.clone(),
            network: bindings.network.definition.name.clone(),
            controller: bindings.controller.definition.name.clone(),
            updates_proxy: updates_proxy.map(|proxy| proxy.definition.name.clone()),
        })
    }

    /// Resolves display dependencies separately from network/launch-target ordering.
    /// Explicit links override host defaults; command VMs otherwise preserve Qubes inheritance.
    fn resolve_gui(
        &self,
        vm: &VmReference,
        host: Option<&HostSnapshot>,
    ) -> Result<ReferenceSetting, AuthoringError> {
        if let Some(gui) = vm.definition.gui.borrow().as_ref() {
            let definition =
                gui.definition
                    .upgrade()
                    .ok_or_else(|| AuthoringError::MissingDependency {
                        vm: vm.name().to_owned(),
                        relation: "GUI",
                        target: gui.name.to_string(),
                    })?;
            self.check_reference(vm.name(), "GUI", &definition)?;

            return Ok(ReferenceSetting::Named(gui.name.as_vm_name().clone()));
        }

        match &vm.definition.role {
            Role::Gui {
                display: GuiDisplay::PhysicalAmd,
                ..
            } => Ok(ReferenceSetting::Disabled),
            Role::Gui { .. } => Ok(ReferenceSetting::Named(
                "dom0".parse().expect("fixed host identity"),
            )),
            Role::Service
            | Role::Isolated { .. }
            | Role::NetworkDriver { .. }
            | Role::Firewall { .. } => Ok(ReferenceSetting::Disabled),
            role => {
                let host = host.ok_or_else(|| AuthoringError::MissingHostReference {
                    vm: vm.name().to_owned(),
                    relation: "default GUI",
                })?;
                if matches!(role, Role::Command { .. }) {
                    Ok(ReferenceSetting::Inherit)
                } else {
                    Ok(ReferenceSetting::Named(host.gui.as_vm_name().clone()))
                }
            }
        }
    }

    fn check_resources(vm: &VmReference, clients: usize) -> Result<(), AuthoringError> {
        let definition = &vm.definition;
        let settings = definition.settings.get();
        let (initial, maximum) = settings.memory.bounds();
        if initial.0 == 0
            || initial.0 > maximum.0
            || settings.vcpus == 0
            || (matches!(definition.backend, GuestBackend::Nixos) && settings.root_image.0 == 0)
            || definition
                .role
                .private_volume()
                .is_some_and(|size| size.0 == 0)
        {
            return Err(AuthoringError::InvalidResources {
                vm: vm.name().to_owned(),
                reason: "resources must be positive and initial memory must not exceed maximum",
            });
        }

        if let GuestBackend::Hermit {
            application,
            scratch,
        } = definition.backend
        {
            if !application.valid_memory(u64::from(initial.0))
                || !application.valid_links(
                    definition.role.uplink().is_some(),
                    matches!(definition.role, Role::Firewall { .. }),
                    clients,
                )
                || (application.networking() && scratch.is_some())
                || (!application.networking() && !matches!(definition.role, Role::Service))
            {
                return Err(AuthoringError::InvalidResources {
                    vm: vm.name().to_owned(),
                    reason: "Hermit application capabilities do not match its memory, network role, clients or scratch storage",
                });
            }

            if initial.0 != maximum.0
                || !(16..=256).contains(&initial.0)
                || settings.vcpus != 1
                || settings.root_image.0 != 0
                || !definition.modules.borrow().is_empty()
                || definition
                    .features
                    .borrow()
                    .iter()
                    .any(|(name, value)| !valid_feature(application, name, value))
                || definition.gui.borrow().is_some()
            {
                return Err(AuthoringError::InvalidResources {
                    vm: vm.name().to_owned(),
                    reason: "Hermit requires one CPU, fixed 16–256 MiB memory, and no Linux, GUI or persistent storage configuration",
                });
            }

            if let Some(size) = scratch
                && !(1..=256).contains(&size.0)
            {
                return Err(AuthoringError::InvalidResources {
                    vm: vm.name().to_owned(),
                    reason: "Hermit scratch disk must be between 1 and 256 MiB",
                });
            }
        }
        Ok(())
    }

    fn capture(&self, vm: &VmReference) -> Result<Option<CaptureConnection>, AuthoringError> {
        let definition = &vm.definition;
        if let Some(target) = definition.capture.borrow().as_ref() {
            let declaration =
                target
                    .definition
                    .upgrade()
                    .ok_or_else(|| AuthoringError::MissingDependency {
                        vm: vm.name().to_owned(),
                        relation: "capture destination",
                        target: target.name.to_string(),
                    })?;
            self.check_reference(vm.name(), "capture destination", &declaration)?;

            let gnome_components = definition
                .modules
                .borrow()
                .iter()
                .filter(|module| module.gnome)
                .count();
            if gnome_components != 1 {
                return Err(AuthoringError::InvalidCapture {
                    vm: vm.name().to_owned(),
                    reason: "screen capture requires exactly one GNOME component",
                });
            }

            return Ok(Some(CaptureConnection {
                allow_open: target.allow_open,
                source: definition.name.clone(),
                target: target.name.clone(),
            }));
        }

        Ok(None)
    }

    fn connect_clipboard(
        &self,
        vm: &VmReference,
        clipboards: &mut Vec<ClipboardConnection>,
    ) -> Result<(), AuthoringError> {
        let definition = &vm.definition;
        if let Some(service) = definition.clipboard.borrow().as_ref() {
            self.check_reference(vm.name(), "clipboard service", &service.definition)?;
            if clipboards.iter().any(|connection: &ClipboardConnection| {
                connection.service == service.definition.name
            }) {
                return Err(AuthoringError::InvalidClipboard {
                    reason: "a clipboard service must belong to exactly one GUI session".into(),
                });
            }
            clipboards.push(ClipboardConnection {
                gui: definition.name.clone(),
                service: service.definition.name.clone(),
                participants: self
                    .clipboard_members
                    .iter()
                    .filter(|(gui, selected, _)| {
                        gui == &definition.name && selected == &service.definition.name
                    })
                    .map(|(_, _, participant)| participant.clone())
                    .collect(),
            });
        }
        Ok(())
    }

    fn freeze_vm(
        &self,
        vm: &VmReference,
        host: Option<&HostSnapshot>,
    ) -> Result<VmSnapshot, AuthoringError> {
        let guivm = self.resolve_gui(vm, host)?;
        let mut snapshot = vm.snapshot(guivm, self.keyboard_layout.as_deref().unwrap_or("us"));
        if matches!(snapshot.role, Role::Gui { .. }) {
            let targets = self
                .settings_reads
                .iter()
                .filter(|grant| {
                    grant.reader == snapshot.name && grant.read == SettingsRead::Manager
                })
                .map(|grant| grant.target.to_string())
                .collect();
            snapshot
                .modules
                .push(crate::components::manager::widget(targets));
        }
        Ok(snapshot)
    }
}

/// Only native network settings understood by the selected application may cross this boundary.
fn valid_feature(application: HermitApplication, name: &str, value: &str) -> bool {
    application.networking()
        && match name {
            "ipv6" => matches!(value, "" | "1"),
            airlock_firewall_parameters::FEATURE => {
                airlock_firewall_parameters::decode(Some(value.as_bytes())).is_ok()
            }
            FIREWALL_SETTINGS_SOURCE => value == FIREWALL_SETTINGS_FILE,
            _ => false,
        }
}
