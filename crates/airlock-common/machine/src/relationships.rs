//! Dependency semantics shared before and after Nix evaluation.
//! This projection needs VM references and defaults, without invented artifact paths.

use crate::model::{
    Domain, GuestReferences, HostReferences, ProviderClaim, ProviderReference, Topology,
    VmReference,
};
use airlock_machine_planning::topology::{
    Declaration, Defaults, InvalidTopology, NamedGraph, Reference,
};
use airlock_nix_core::identity::GuestName;
use anyhow::{Context, Result};
use serde::Deserialize;
use serde_json::Value;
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
    pub devices: Value,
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
        let default = self.defaults().netvm;
        let mut clients = Vec::new();
        for (name, domain) in &self.domains {
            let target = airlock_machine_planning::topology::resolve(
                &typed_reference(&domain.netvm),
                &default,
                name.as_str(),
            )
            .map_err(|error| relationship_error(name.as_str(), error))?;
            if target.as_deref() == Some(provider.as_str()) {
                clients.push(name.clone());
            }
        }

        Ok(clients)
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

/// Decode JSON shape without interpreting inheritance, names or relationships.
#[derive(Deserialize)]
#[serde(untagged)]
enum DeviceClass {
    Assignments(
        // Devices assigned to this VM under one Qubes bus class.
        Vec<DeviceAssignment>,
    ),
    // An explicit non-array class is malformed.
    Invalid(serde::de::IgnoredAny),
}

#[derive(Deserialize)]
#[serde(untagged)]
enum DeviceAssignment {
    Device {
        // VM hosting the device, if explicitly declared.
        #[serde(default, deserialize_with = "present_backend")]
        backend: Option<ProviderClaim>,
    },
    // A legacy row without an assignment object contributes no provider.
    Other(serde::de::IgnoredAny),
}

fn present_backend<'de, D: serde::Deserializer<'de>>(
    decoder: D,
) -> std::result::Result<Option<ProviderClaim>, D::Error> {
    ProviderClaim::deserialize(decoder).map(Some)
}

fn device_classes(value: &Value) -> BTreeMap<String, DeviceClass> {
    BTreeMap::deserialize(value).unwrap_or_default()
}

pub(crate) fn has_pci_assignments(value: &Value) -> bool {
    matches!(device_classes(value).remove("pci"), Some(DeviceClass::Assignments(rows)) if !rows.is_empty())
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
                let mut devices = Vec::new();
                // Preserve the existing wire semantics: non-object containers and absent
                // backend fields contribute nothing; a non-array assignment list is invalid.
                for assignments in device_classes(&d.devices).into_values() {
                    match assignments {
                        DeviceClass::Assignments(rows) => {
                            devices.extend(rows.iter().map(|row| match row {
                                DeviceAssignment::Device {
                                    backend: Some(backend),
                                } => provider_claim(backend),
                                _ => Reference::Omitted,
                            }))
                        }
                        DeviceClass::Invalid(_) => devices.push(Reference::InvalidAssignments),
                    }
                }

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
