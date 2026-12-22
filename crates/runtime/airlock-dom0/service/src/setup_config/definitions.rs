//! Project the complete declared VM namespace into immutable configuration inputs.
//! Boot and administration use the supplied snapshot. Deployment also authenticates
//! reuse of an unchanged Hermit generation before publication.

use super::wire::{QubesScalar, SetupBackend, TopologyDomains};
use crate::{model::VmReference, process::Runner};
use airlock_deployment_core::configuration::{Definition, Helper, Setting};
use airlock_nix_core::identity::GuestName;
use anyhow::{Context, Result, ensure};
use serde::Deserialize;
use std::{collections::BTreeMap, path::Path};

/// The configuration portion of a topology, including supported partial setup inputs.
#[derive(Deserialize)]
struct DeclaredDomain {
    /// Known backend, or an older non-native VM declaration.
    #[serde(default)]
    backend: Option<SetupBackend<serde::de::IgnoredAny>>,
    /// Qubes class override. Omission uses the setup default for the backend.
    #[serde(rename = "class")]
    class_name: Option<String>,
    /// Optional Qubes label.
    label: Option<String>,
    /// Scalar property requests, including explicit clears.
    #[serde(default)]
    prefs: BTreeMap<String, QubesScalar>,
    /// Scalar feature requests, including explicit clears.
    #[serde(default)]
    features: BTreeMap<String, QubesScalar>,
    /// Boolean Qubes service selections.
    #[serde(default)]
    services: BTreeMap<String, bool>,
    /// Optional NetVM override, with distinct inherit and disable forms.
    #[serde(default)]
    netvm: VmReference,
    /// Optional template supplied when creating the VM.
    #[serde(default)]
    template: VmReference,
}

/// Preserve the existing argument grammar for dynamic Qubes setting names.
fn settings<T>(
    values: &BTreeMap<String, T>,
    render: impl Fn(&T) -> String,
) -> Result<Vec<Setting>> {
    values
        .iter()
        .map(|(key, value)| {
            ensure!(
                !key.is_empty()
                    && !key.starts_with('-')
                    && key
                        .bytes()
                        .all(|byte| byte.is_ascii_alphanumeric() || b"._-".contains(&byte)),
                "invalid Qubes setting name"
            );
            Ok(Setting {
                name: key.clone(),
                value: render(value),
            })
        })
        .collect()
}

const HERMIT_GENERATION: &str = "airlock-hermit-generation";

/// Retain an existing protected snapshot only for an unchanged Hermit guest whose
/// executable, configuration and network relationships still match the release.
pub(crate) fn deployment_definitions(
    runner: &Runner,
    machine: &Path,
    release: &crate::state::Release,
    plan: &crate::model::Plan,
) -> Result<Vec<Definition>> {
    resolve(
        TopologyDomains::<DeclaredDomain>::deserialize(release.setup_topology())?,
        release.manifest.setup.as_str(),
        &release.path.join("topology.json"),
        |name, proposed| {
            if plan.changed.contains(name)
                || release
                    .topology
                    .domains
                    .get(name)
                    .context("missing deployment domain")?
                    .backend
                    .hermit()
                    .is_none()
            {
                return Ok(None);
            }
            let Some(current) = super::runtime::setting_value(
                runner,
                airlock_deployment_core::configuration::Kind::Feature,
                name.as_str(),
                HERMIT_GENERATION,
            )?
            else {
                return Ok(None);
            };
            Ok((current != proposed
                && crate::hermit::matching_generation(
                    machine,
                    name,
                    &release.topology,
                    Path::new(&current),
                ))
            .then_some(current))
        },
    )
}

/// Decode the complete definition set from the same immutable release as plan binding.
/// This is a trusted wire adapter; request selection and argv construction are verified.
pub(crate) fn definitions<'de>(
    topology: impl serde::Deserializer<'de, Error = serde_json::Error>,
    program: &str,
    path: &Path,
) -> Result<Vec<Definition>> {
    resolve(
        TopologyDomains::<DeclaredDomain>::deserialize(topology)?,
        program,
        path,
        |_, _| Ok(None),
    )
}

fn resolve(
    topology: TopologyDomains<DeclaredDomain>,
    program: &str,
    path: &Path,
    retained_generation: impl Fn(&GuestName, &str) -> Result<Option<String>>,
) -> Result<Vec<Definition>> {
    let proposed = path.to_str().context("non-UTF8 topology path")?;
    topology
        .domains
        .into_iter()
        .map(|(name, domain)| {
            domain.definition(&name, program, proposed, || {
                retained_generation(&name, proposed)
            })
        })
        .collect()
}

impl DeclaredDomain {
    fn native(&self) -> bool {
        matches!(self.backend, Some(SetupBackend::Native(_)))
    }

    fn definition(
        &self,
        name: &GuestName,
        program: &str,
        proposed: &str,
        retained: impl FnOnce() -> Result<Option<String>>,
    ) -> Result<Definition> {
        let native = self.native();
        let class =
            self.class_name
                .as_deref()
                .unwrap_or(if native { "StandaloneVM" } else { "AppVM" });
        let label = self
            .label
            .as_deref()
            .unwrap_or(if native { "green" } else { "red" });
        ensure!(
            !native || class == "StandaloneVM",
            "nix-closure requires StandaloneVM"
        );

        let properties = self.properties(label)?;
        let mut features = self.declared_features()?;
        if let Some(SetupBackend::Hermit(backend)) = &self.backend {
            ensure!(
                class == "HermitVM",
                "Hermit backend requires HermitVM class"
            );
            hermit_features(backend, &mut features, proposed, retained)?;
        }
        let template = self
            .template
            .as_deref()
            .filter(|reference| !reference.is_empty() && *reference != "none")
            .map(str::to_owned);
        Ok(Definition {
            name: name.to_string(),
            class: class.into(),
            label: label.into(),
            template,
            properties,
            features,
            services: settings(&self.services, |enabled| {
                if *enabled { "on" } else { "off" }.into()
            })?,

            helper: Some(Helper {
                program: program.into(),
                topology: proposed.into(),
            }),
        })
    }

    /// Only storage writes the root installation identity and its pending marker.
    fn declared_features(&self) -> Result<Vec<Setting>> {
        use airlock_deployment_core::storage::root_import;
        ensure!(
            ![root_import::BEGIN, root_import::FINISH]
                .iter()
                .any(|key| self.features.contains_key(*key)),
            "root import boot identity is owned by storage"
        );
        ensure!(
            self.features
                .get(root_import::FEATURE)
                .is_none_or(|value| value.render() != root_import::PENDING),
            "reserved Airlock root import prohibition"
        );
        let mut features = settings(&self.features, QubesScalar::render)?;
        if self.native() {
            // Only the root installer publishes these observations. Older topologies can
            // repeat them as features, including values left over from an earlier release.
            features.retain(|s| {
                !matches!(
                    s.name.as_str(),
                    "airlock-root-source" | "airlock-root-artifact"
                )
            });
        }

        Ok(features)
    }

    /// Apply boot-sensitive preferences first and defer native kernel selection to storage.
    fn properties(&self, label: &str) -> Result<Vec<Setting>> {
        let mut properties = vec![Setting {
            name: "label".into(),
            value: label.into(),
        }];
        let mut prefs = settings(&self.prefs, QubesScalar::render)?;
        let order = [
            "virt_mode",
            "kernel",
            "kernelopts",
            "memory",
            "maxmem",
            "qrexec_timeout",
            "default_user",
        ];
        prefs.sort_by_key(|s| {
            order
                .iter()
                .position(|key| *key == s.name)
                .unwrap_or(order.len())
        });
        properties.extend(
            prefs
                .into_iter()
                .filter(|s| !self.native() || !matches!(s.name.as_str(), "kernel" | "kernelopts")),
        );
        if !self.netvm.is_inherited() {
            let reference = self.netvm.as_deref().unwrap_or("none");
            properties.push(Setting {
                name: "netvm".into(),
                value: if ["", "none", "None", "null"].contains(&reference) {
                    "none".into()
                } else {
                    reference.into()
                },
            });
        }

        Ok(properties)
    }
}

/// A retained generation must describe the same admitted Hermit backend.
fn hermit_features(
    backend: &super::wire::HermitDeclaration,
    features: &mut Vec<Setting>,
    proposed: &str,
    retained: impl FnOnce() -> Result<Option<String>>,
) -> Result<()> {
    let artifact = &backend.guest.artifact;
    artifact.validate(false)?;
    ensure!(
        !features.iter().any(|setting| matches!(
            setting.name.as_str(),
            "airlock-hermit-artifact"
                | HERMIT_GENERATION
                | "airlock-system-source"
                | "airlock-hermit-scratch"
        )),
        "Hermit artifact feature is derived from the admitted backend"
    );

    features.push(Setting {
        name: HERMIT_GENERATION.into(),
        value: retained()?.unwrap_or_else(|| proposed.into()),
    });
    features.push(Setting {
        name: "airlock-system-source".into(),
        value: backend.system.source.to_string(),
    });
    features.push(Setting {
        name: "airlock-hermit-scratch".into(),
        value: backend
            .guest
            .scratch
            .as_ref()
            .map(serde_json::to_string)
            .transpose()?
            .unwrap_or_default(),
    });
    features.push(Setting {
        name: "airlock-hermit-artifact".into(),
        value: serde_json::to_string(artifact)?,
    });

    Ok(())
}
