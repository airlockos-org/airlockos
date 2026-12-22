//! Check only sources named by the typed topology and host contracts.
use super::{Component, io};
use airlock_nix_core::configuration::{
    system::{Dom0, SourceDescriptor, SystemConfiguration, activation_path, direct_path},
    topology::EvaluatedTopology,
};
use anyhow::{Result, ensure};
use std::{os::unix::fs::PermissionsExt, path::Path};

/// The evaluator emits separate topology and host documents. Host decisions consume the shared schema.
pub(super) enum EvaluatedConfiguration {
    /// Evaluated integration fields with source descriptors checked at the reference boundary.
    Topology(Box<EvaluatedTopology>),
    /// Checked schema for the emitted host declarations and plan.
    System(Box<SystemConfiguration>),
}

impl EvaluatedConfiguration {
    /// Decode the schema selected by the evaluator invocation before considering any source builds.
    pub(super) fn decode(path: &Path, component: Component) -> Result<Self> {
        match component {
            Component::System => Ok(Self::System(Box::new(io::read(path)?))),
            Component::Topology => Ok(Self::Topology(Box::new(io::read(path)?))),
        }
    }

    /// Select only declared source references from the decoded document.
    pub(super) fn references(&self) -> Result<Vec<String>> {
        let mut output = Vec::new();
        match self {
            Self::Topology(topology) => {
                for source in topology.declarations.sources() {
                    add_reference(source, &mut output)?;
                }
            }
            Self::System(system) => {
                for (_, source) in system.dom0.sources() {
                    add_reference(source, &mut output)?;
                }
            }
        }
        Ok(output)
    }
}

/// Validate that the reference is unambiguous and use only its checked Nix attribute.
fn add_reference(source: &SourceDescriptor, output: &mut Vec<String>) -> Result<()> {
    source.direct()?;
    if let Some(reference) = &source.source_ref {
        let (attr, _) = reference.selection()?;
        output.push(attr.into());
    }
    Ok(())
}

/// Reject unsafe/missing direct host sources without executing their activation programs.
pub(super) fn direct_sources(dom0: &Dom0, worktree: &Path) -> Result<()> {
    for (component, descriptor) in dom0.sources() {
        let Some(source) = descriptor.direct()? else {
            continue;
        };
        let resolved = direct_path(worktree, source)?;
        ensure!(
            resolved.exists(),
            "direct system source is missing for {component}: {source}"
        );
        let activation = match component {
            "dom0.profile" => Some(activation_path(
                &resolved,
                dom0.profile
                    .as_ref()
                    .and_then(|profile| profile.activation_command.as_deref()),
            )?),
            "dom0.nixos.system" => Some(resolved.join("bin/switch-to-configuration")),
            _ => None,
        };
        if let Some(activation) = activation {
            ensure!(
                resolved.is_dir()
                    && activation
                        .metadata()
                        .is_ok_and(|metadata| metadata.is_file()
                            && metadata.permissions().mode() & 0o111 != 0),
                "direct system activation command is missing or not executable for {component}"
            );
        }
    }
    Ok(())
}
