//! Dependency semantics shared before and after Nix evaluation.
//! This projection needs VM references and defaults, without invented artifact paths.

use crate::model::{
    BusAssignment, BusAssignments, DeviceAssignments, Domain, GuestReferences, HostReferences,
    ProviderClaim, ProviderReference, Topology, VmReference,
};
use airlock_machine_planning::topology::{
    Declaration, Defaults, InvalidTopology, NamedGraph, Reference,
};
use airlock_nix_core::identity::GuestName;
use anyhow::{Context, Result};
use std::collections::{BTreeMap, BTreeSet};

/// References contributing to a VM's startup and lifecycle dependencies.
#[derive(Clone, Default)]
pub struct VmRelationships {
    /// Network provider, retaining omitted, null, empty and named settings.
    pub netvm: VmReference,
    /// Template provider with the same Qubes reference semantics.
    pub template: VmReference,
    /// Display, audio and disposable-VM references, including explicit reset values.
    pub prefs: GuestReferences,
    /// Qubes device assignments whose backend VMs supply startup dependencies.
    pub devices: Option<DeviceAssignments>,
    /// Explicit component service providers interpreted with the same checked reference rules.
    pub service_providers: Vec<ProviderClaim>,
}

impl From<&Domain> for VmRelationships {
    /// Project evaluated references without changing the runtime wire records.
    fn from(domain: &Domain) -> Self {
        Self {
            netvm: domain.netvm.clone(),
            template: domain.template.clone(),
            prefs: domain.prefs.references.clone(),
            devices: domain.devices.clone(),
            service_providers: domain.features.clipboard_providers().cloned().collect(),
        }
    }
}

/// Machine references sufficient to validate ordering before artifacts are evaluated.
#[derive(Default)]
pub struct Relationships {
    /// VM declarations whose references are interpreted together.
    pub domains: BTreeMap<GuestName, VmRelationships>,
    /// Host defaults inherited only when the VM omits the corresponding setting.
    pub prefs: HostReferences,
}

impl From<&Topology> for Relationships {
    /// Select the dependency-bearing part of an evaluated topology.
    fn from(topology: &Topology) -> Self {
        Self {
            domains: topology
                .domains
                .iter()
                .map(|(name, domain)| (name.clone(), VmRelationships::from(domain)))
                .collect(),
            prefs: topology.prefs.references.clone(),
        }
    }
}

impl Relationships {
    /// Select reviewed downstream clients using the same verified inheritance
    /// interpreter as lifecycle planning. Explicit null/empty settings never inherit.
    /// Wire projection and standard collection traversal remain adapter boundaries;
    /// this observation does not authorize an undeclared or changed live relationship.
    pub fn network_clients(&self, provider: &GuestName) -> Result<Vec<GuestName>> {
        let mut clients = Vec::new();
        self.visit_network(|client, target| {
            if target == provider.as_str() {
                clients.push(client.clone());
            }
        })?;
        Ok(clients)
    }

    /// Count every resolved link once, including inherited defaults.
    pub(crate) fn client_counts(&self) -> Result<BTreeMap<String, usize>> {
        let mut counts = BTreeMap::new();
        self.visit_network(|_, provider| *counts.entry(provider).or_default() += 1)?;
        Ok(counts)
    }

    fn visit_network(&self, mut visit: impl FnMut(&GuestName, String)) -> Result<()> {
        let default = self.defaults().netvm;

        for (name, domain) in &self.domains {
            let target = airlock_machine_planning::topology::resolve(
                &typed_reference(&domain.netvm),
                &default,
                name.as_str(),
            )
            .map_err(|error| relationship_error(name.as_str(), error))?;
            if let Some(provider) = target {
                visit(name, provider);
            }
        }
        Ok(())
    }

    /// Resolve all declared dependency kinds; optionally omit display-provider edges.
    /// References outside the declared set remain visible for lifecycle checks.
    pub fn dependencies(
        &self,
        omit_display: bool,
    ) -> Result<BTreeMap<GuestName, BTreeSet<GuestName>>> {
        dependencies(self, omit_display)
    }

    /// Order declared VMs after their dependencies, rejecting cycles.
    /// External references retain the runtime's existing treatment and are not ordered.
    pub fn ordered(&self) -> Result<Vec<GuestName>> {
        ordered(self)
    }
}

/// VM identities referenced by one domain.
type Names = BTreeSet<GuestName>;

/// Select dependency claims while preserving the runtime treatment of historical device containers.
fn device_dependencies(assignments: Option<&DeviceAssignments>) -> Vec<Reference> {
    let Some(assignments) = assignments else {
        return Vec::new();
    };
    let DeviceAssignments::Classes(classes) = assignments else {
        if matches!(assignments, DeviceAssignments::MalformedClasses(_)) {
            return vec![Reference::InvalidAssignments];
        }
        return Vec::new();
    };
    let mut devices = Vec::new();
    if let Some(pci) = &classes.pci {
        match pci {
            Some(rows) => devices.extend(
                rows.iter()
                    .map(|row| Reference::Named(row.backend.to_string())),
            ),
            None => devices.push(Reference::InvalidAssignments),
        }
    }
    for bus in classes.other.values() {
        match bus {
            BusAssignments::Rows(rows) => devices.extend(rows.iter().map(|row| match row {
                BusAssignment::Device {
                    backend: Some(backend),
                    ..
                } => provider_claim(backend),
                _ => Reference::Omitted,
            })),
            BusAssignments::Invalid(_) => devices.push(Reference::InvalidAssignments),
        }
    }
    devices
}

fn provider_claim(claim: &ProviderClaim) -> Reference {
    match claim {
        ProviderClaim::Named(name) => Reference::Named(name.clone()),
        ProviderClaim::Disabled => Reference::Disabled,
        ProviderClaim::Invalid(_) => Reference::Invalid,
    }
}

/// Preserve all four typed wire-reference cases for verified interpretation.
fn typed_reference(value: &VmReference) -> Reference {
    match value {
        VmReference::Inherit => Reference::Omitted,
        VmReference::Disabled => Reference::Disabled,
        VmReference::Empty => Reference::Named(String::new()),
        VmReference::Named(name) => Reference::Named(name.to_string()),
    }
}

fn preference_reference(value: &ProviderReference) -> Reference {
    value
        .reference()
        .map_or(Reference::Invalid, typed_reference)
}

impl Relationships {
    /// Decode the five host defaults; both disposable settings share default_dispvm.
    pub(crate) fn defaults(&self) -> Defaults {
        Defaults {
            netvm: preference_reference(&self.prefs.default_netvm),
            template: preference_reference(&self.prefs.default_template),
            guivm: preference_reference(&self.prefs.default_guivm),
            audiovm: preference_reference(&self.prefs.default_audiovm),
            dispvm: preference_reference(&self.prefs.default_dispvm),
        }
    }

    /// Decode fields without selecting effective providers or assigning graph indices.
    pub(crate) fn declarations(&self, omit_display: &Names) -> Vec<Declaration> {
        self.domains
            .iter()
            .map(|(name, d)| {
                let mut devices = device_dependencies(d.devices.as_ref());

                // The verified reference interpreter handles explicit providers without
                // inheritance. These service edges are not Qubes device assignments.
                devices.extend(d.service_providers.iter().map(provider_claim));
                Declaration {
                    name: name.to_string(),
                    netvm: typed_reference(&d.netvm),
                    template: typed_reference(&d.template),
                    guivm: preference_reference(&d.prefs.guivm),
                    audiovm: preference_reference(&d.prefs.audiovm),
                    dispvm: preference_reference(&d.prefs.dispvm),
                    default_dispvm: preference_reference(&d.prefs.default_dispvm),
                    devices,
                    omit_display: omit_display.contains(name),
                }
            })
            .collect()
    }

    /// Check the proposed lexical universe and compile original decoded relationships.
    fn indexed(&self, extra: &Names, omit_display: &Names) -> Result<NamedGraph> {
        let names = self.domains.keys().chain(extra).cloned().collect::<Names>();
        let graph = NamedGraph::new(
            strings(&names),
            &self.declarations(omit_display),
            &self.defaults(),
            &strings(extra),
        )
        .map_err(|error| relationship_error("machine", error))?;
        Ok(graph)
    }
}

/// Resolve dependencies through the same verified interpreter used by graph construction.
fn dependencies(t: &Relationships, omit_display: bool) -> Result<BTreeMap<GuestName, Names>> {
    let omitted = if omit_display {
        t.domains.keys().cloned().collect()
    } else {
        Names::new()
    };
    let defaults = t.defaults();
    t.declarations(&omitted)
        .iter()
        .map(|d| {
            let providers = airlock_machine_planning::topology::interpret(d, &defaults)
                .map_err(|error| relationship_error(&d.name, error))?;
            Ok((d.name.parse()?, guests(providers)?.into_iter().collect()))
        })
        .collect()
}

/// Retain actionable wire diagnostics without interpreting authority or altering rejection.
fn relationship_error(name: &str, error: InvalidTopology) -> anyhow::Error {
    match error {
        InvalidTopology::DeviceAssignments => anyhow::anyhow!("{name}: invalid device assignments"),
        InvalidTopology::Reference => anyhow::anyhow!("{name}: invalid VM reference"),
        InvalidTopology::Identity => {
            anyhow::anyhow!("{name}: invalid machine relationship identities")
        }
    }
}

/// Return dependency-first startup order for declared guests, rejecting dependency cycles.
fn ordered(t: &Relationships) -> Result<Vec<GuestName>> {
    guests(
        t.indexed(&Names::new(), &Names::new())?
            .ordered(&strings(&t.domains.keys().cloned().collect()), false)
            .context("VM dependency cycle")?,
    )
}

/// Cross the typed/string boundary without resolving names or assigning any graph positions.
pub(crate) fn strings(names: &Names) -> Vec<String> {
    names.iter().map(ToString::to_string).collect()
}

/// Restore ordinary validated wire types after verified named planning.
pub(crate) fn guests(names: Vec<String>) -> Result<Vec<GuestName>> {
    names.into_iter().map(|name| Ok(name.parse()?)).collect()
}
