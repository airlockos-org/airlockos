//! Resolve reviewed network relationships from immutable generations.

use super::*;

/// Declared relationships read from the same immutable generation as the artifact.
/// These observations do not grant permission to start or attach a guest.
pub struct NetworkContract {
    /// Explicit reviewed upstream network provider.
    pub provider: airlock_nix_core::identity::GuestName,
    /// Exact bounded downstream VM names in the reviewed topology.
    pub clients: Vec<airlock_nix_core::identity::GuestName>,
    /// Explicit reviewed startup settings; absence preserves legacy defaults.
    pub parameters: Option<airlock_firewall_parameters::Document>,
}

/// Reuse a boot or candidate snapshot for an unchanged VM. Only paths produced
/// by the coordinator are eligible. The firewall's clients can change even
/// when its own domain definition remains the same.
pub fn matching_generation(
    machine: &Path,
    name: &airlock_nix_core::identity::GuestName,
    target: &airlock_machine_core::model::Topology,
    path: &Path,
) -> bool {
    use airlock_machine_core::{model::Topology, relationships::Relationships};

    let startup = Path::new("/run/airlock/startup");
    let candidate = path.parent().and_then(Path::parent)
        == Some(machine.join("candidates").as_path())
        && path.file_name().is_some_and(|file| file == "topology.json");
    if !(candidate
        || path == machine.join("baseline/topology.json")
        || path == startup.join("gui-topology.json")
        || path == startup.join("background-topology.json")
        || path == startup.join("topology.json"))
    {
        return false;
    }

    let matches = || -> Result<bool> {
        crate::state::trusted(path)?;
        let stored: Topology = crate::state::read(path)?;
        stored.validate()?;
        let domain = target.domains.get(name).context("missing target VM")?;
        if stored.domains.get(name) != Some(domain) {
            return Ok(false);
        }
        Ok(!domain
            .backend
            .hermit()
            .context("expected a Hermit VM")?
            .application
            .networking()
            || Relationships::from(&stored).network_clients(name)?
                == Relationships::from(target).network_clients(name)?)
    };
    matches().unwrap_or(false)
}

/// Resolve network capabilities from protected source, never from guest QubesDB values.
pub fn network_contract(
    name: &str,
    artifact: &Descriptor,
    generation: &str,
) -> Result<NetworkContract> {
    use airlock_machine_core::model::{Topology, VmReference};
    ensure!(
        artifact.application.networking(),
        "artifact is not a network provider"
    );
    // Boot publishes a root-owned snapshot under /run; deployment and rollback
    // may likewise use protected generation records outside the Nix store.
    // A feature names the generation but cannot make its contents trustworthy.
    // Retain the stronger immutable-content checks for store-backed inputs;
    // other records must pass the existing no-symlink, root-only writer boundary.
    let path = Path::new(generation);
    let topology: Topology = if fs::canonicalize(path)?.starts_with("/nix/store") {
        crate::state::immutable_configuration(path)?
    } else {
        crate::state::trusted(path)?;
        crate::state::read(path)?
    };
    topology.validate()?;
    let name = name.parse()?;
    let domain = topology
        .domains
        .get(&name)
        .context("firewall is outside its generation")?;
    ensure!(
        domain.backend.hermit() == Some(artifact),
        "network artifact differs from reviewed generation"
    );
    let VmReference::Named(provider) = &domain.netvm else {
        anyhow::bail!("firewall has no declared upstream");
    };
    let clients = airlock_machine_core::relationships::Relationships::from(&topology)
        .network_clients(&name)?;
    Ok(NetworkContract {
        provider: provider.clone().try_into()?,
        clients,
        parameters: if domain
            .features
            .contains_key(airlock_firewall_parameters::FEATURE)
        {
            domain.firewall_parameters()?
        } else {
            None
        },
    })
}
