//! Check backend capabilities against the complete evaluated graph.
use super::*;

impl Topology {
    /// Reject unsupported topology versions, excessive guest counts and invalid kernel names.
    pub fn validate(&self) -> Result<()> {
        ensure!(
            self.schema == TOPOLOGY_SCHEMA,
            "unsupported topology schema"
        );
        ensure!(self.domains.len() <= 4096, "topology has too many domains");

        let counts = if self.domains.values().any(|d| d.backend.hermit().is_some()) {
            crate::relationships::Relationships::from(self).client_counts()?
        } else {
            BTreeMap::new()
        };

        for (name, d) in &self.domains {
            d.firewall_parameters()
                .with_context(|| format!("{name}: invalid firewall configuration"))?;
            if let Some(artifact) = d.backend.hermit() {
                self.validate_hermit(
                    name,
                    d,
                    artifact,
                    counts.get(name.as_str()).copied().unwrap_or_default(),
                )?;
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

    fn validate_hermit(
        &self,
        name: &GuestName,
        d: &Domain,
        artifact: &airlock_nix_core::hermit_artifact::Descriptor,
        clients: usize,
    ) -> Result<()> {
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
        self.check_network(name, d, artifact.application, clients)?;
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

        Ok(())
    }
    fn check_network(
        &self,
        name: &GuestName,
        d: &Domain,
        application: airlock_nix_core::hermit_artifact::Application,
        clients: usize,
    ) -> Result<()> {
        let upstream = match &d.netvm {
            VmReference::Named(provider) => {
                provider != name.as_vm_name()
                    && provider
                        .as_str()
                        .parse::<GuestName>()
                        .ok()
                        .and_then(|key| self.domains.get(&key))
                        .is_some_and(|domain| domain.prefs.provides_network())
            }
            _ => false,
        };
        ensure!(
            application.valid_links(upstream, d.prefs.provides_network(), clients),
            "{name}: undeclared Hermit networking capabilities"
        );
        if application.networking() {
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
        Ok(())
    }
}
