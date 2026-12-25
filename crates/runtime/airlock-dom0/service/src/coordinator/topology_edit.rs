//! Apply constrained edits to the lossless topology used for release fingerprints.

use crate::model::{Domain, GenerationInfo, Topology};
use airlock_firewall_parameters::Document;
use airlock_nix_core::identity::GuestName;
use anyhow::{Context, Result};
use serde::Serialize;
use serde_json::Value;
use std::collections::BTreeSet;

fn domain<'a>(raw: &'a mut Value, name: &GuestName) -> Result<&'a mut Value> {
    raw.get_mut("domains")
        .and_then(|domains| domains.get_mut(name.as_str()))
        .filter(|domain| domain.is_object())
        .context("validated guest is missing from the topology document")
}

/// Update only the selected Linux guest's immutable source coordinates.
pub(super) fn guest_sources(
    raw: &Value,
    name: &GuestName,
    before: &Domain,
    info: &GenerationInfo,
) -> Result<Value> {
    #[derive(Serialize)]
    struct Source<'a, T> {
        /// Admitted immutable source to replace.
        source: &'a T,
    }

    #[derive(Serialize)]
    struct LinuxSources<'a> {
        /// NixOS system closure selected for this guest.
        system: Source<'a, airlock_nix_core::store_path::StorePath>,
        /// Immutable root image belonging to this system.
        root: Source<'a, airlock_nix_core::store_path::StoreFile>,
        /// Store descriptor serving the selected closure.
        store: Source<'a, airlock_nix_core::store_path::StoreArtifact>,
    }

    #[derive(Serialize)]
    struct CommandLine<'a> {
        /// Existing Linux command line with its system token updated.
        kernelopts: &'a str,
    }

    #[derive(Serialize)]
    struct GuestEdit<'a> {
        /// Replace only the three source paths in the backend.
        backend: LinuxSources<'a>,
        /// Include a command line edit only when the original declared one.
        #[serde(skip_serializing_if = "Option::is_none")]
        prefs: Option<CommandLine<'a>>,
    }

    let mut updated = before.clone();
    updated.update_linux_sources(info)?;
    // An application-only update retains the NixOS system and root but
    // selects a new store. A different receipt alone is never a change.
    anyhow::ensure!(
        updated.backend != before.backend,
        "admitted guest software is already selected"
    );
    let backend = updated.backend.nixos()?;
    let edit = GuestEdit {
        backend: LinuxSources {
            system: Source {
                source: &updated.backend.system.source,
            },
            root: Source {
                source: &backend.root.source,
            },
            store: Source {
                source: &backend.store.source,
            },
        },
        prefs: updated
            .prefs
            .kernel_options()?
            .map(|kernelopts| CommandLine { kernelopts }),
    };

    let mut raw = raw.clone();
    // Merge the typed projection into the lossless form. Re-encoding the entire
    // topology would normalize omitted defaults and change the release identity.
    apply_edit(domain(&mut raw, name)?, serde_json::to_value(edit)?)?;

    Ok(raw)
}

/// Apply a typed projection without recreating any of the containing objects.
fn apply_edit(original: &mut Value, edit: Value) -> Result<()> {
    if let Value::Object(fields) = edit {
        let document = original
            .as_object_mut()
            .context("topology edit requires an object")?;
        for (field, replacement) in fields {
            let current = document
                .get_mut(&field)
                .with_context(|| format!("topology edit target has no {field}"))?;
            apply_edit(current, replacement)?;
        }
    } else {
        *original = edit;
    }
    Ok(())
}

/// Replace the reviewed native firewall's settings and preserve the other features.
pub(super) fn firewall_settings(
    raw: &Value,
    name: &GuestName,
    settings: Document,
) -> Result<Value> {
    let encoded = airlock_firewall_parameters::encode(settings)
        .map_err(|error| anyhow::anyhow!("invalid firewall settings: {error:?}"))?;
    let mut raw = raw.clone();
    domain(&mut raw, name)?["features"][airlock_firewall_parameters::FEATURE] =
        Value::from(encoded);
    Ok(raw)
}

/// Declared resources that belong to a single setup invocation.
struct BootScope {
    /// Guests requested by the foreground or background boot selection.
    domains: BTreeSet<GuestName>,
    /// Preferences pointing to declared providers outside this invocation.
    excluded_providers: BTreeSet<&'static str>,
    /// Kernel bundles referenced by a guest or the host default.
    kernels: BTreeSet<String>,
    /// Templates referenced by the selected guests.
    templates: BTreeSet<String>,
}

impl BootScope {
    fn select(topology: &Topology, names: &[GuestName]) -> Result<Self> {
        let domains: BTreeSet<_> = names.iter().cloned().collect();
        let excluded_providers = topology
            .prefs
            .references
            .declarations()
            .into_iter()
            .filter_map(|(field, reference)| {
                let target = reference.string_claim().ok().flatten()?;
                topology
                    .domains
                    .keys()
                    .any(|name| name.as_str() == target && !domains.contains(name))
                    .then_some(field)
            })
            .collect();
        let mut kernels = BTreeSet::new();
        let mut templates = BTreeSet::new();
        for name in &domains {
            let guest = topology
                .domains
                .get(name)
                .context("boot scope names an undeclared guest")?;
            if let Ok(linux) = guest.backend.nixos() {
                kernels.insert(linux.kernel.name.clone());
            }
            if let Some(kernel) = guest.prefs.kernel_name() {
                kernels.insert(kernel.into());
            }
            if let Some(template) = guest.template.as_deref() {
                templates.insert(template.to_owned());
            }
        }
        if let Some(kernel) = topology.prefs.default_kernel_name() {
            kernels.insert(kernel.into());
        }
        Ok(Self {
            domains,
            excluded_providers,
            kernels,
            templates,
        })
    }

    fn apply(self, raw: &Value) -> Result<Value> {
        let mut raw = raw.clone();
        raw["domains"]
            .as_object_mut()
            .context("invalid topology domains")?
            .retain(|name, _| self.domains.iter().any(|guest| guest.as_str() == name));
        if let Some(prefs) = raw.get_mut("prefs").and_then(Value::as_object_mut) {
            for field in self.excluded_providers {
                prefs.remove(field);
            }
        }
        if let Some(catalog) = raw.get_mut("kernels").and_then(Value::as_object_mut) {
            catalog.retain(|name, _| self.kernels.contains(name));
        }
        if let Some(catalog) = raw.get_mut("templates").and_then(Value::as_object_mut) {
            catalog.retain(|name, _| self.templates.contains(name));
        }
        Ok(raw)
    }
}

/// Project only the selected scope while preserving settings the coordinator does not interpret.
pub(super) fn scoped_boot(raw: &Value, topology: &Topology, names: &[GuestName]) -> Result<Value> {
    BootScope::select(topology, names)?.apply(raw)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde::Deserialize;
    use serde_json::json;

    /// A Linux source update preserves sparse declarations and unrelated wire fields.
    #[test]
    fn guest_update_changes_only_the_selected_paths_and_kernel_system() -> Result<()> {
        let old_system = "/nix/store/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa-system";
        let new_system = "/nix/store/bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb-system";
        let new_root = "/nix/store/bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb-root/root.img";
        let new_store = "/nix/store/bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb-store";
        let original = json!({"domains": {"usr-home":{
            "class":"StandaloneVM",
            "prefs":{"kernelopts":format!("quiet airlock.system={old_system}"),"unmanaged":null},
            "backend":{
                "type":"nix-closure", "system":{"source":old_system,"source_ref":null},
                "root":{"source":"/nix/store/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa-root/root.img"},
                "kernel":{"name":"linux"}, "store":{"source":"/nix/store/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa-store",
                "mode":"shared-closure","mountpoint":"/nix/store","device":"/dev/xvde",
                "blobDevice":"/dev/xvdf","viewBackend":"erofs-objectmap"}
            }
        },"untouched":{"vendor":null}}});
        let mut info: GenerationInfo = serde_json::from_value(json!({
            "schema":"airlock.closure-store.generation-info.v1", "status":"passed",
            "domain":"usr-home-runtime-store", "generation":1, "manifest":"/pool/generation.json",
            "system":new_system,"root_source":new_root,"closure_source":new_store,"kernel_name":"linux",
            "store":{"mode":"shared-closure","closure_hash":"c".repeat(64),"mountpoint":"/nix/store",
                "device":"/dev/xvde","blob_device":"/dev/xvdf","view_backend":"erofs-objectmap"},
            "verification":{"status":"passed"},"selected":false
        }))?;
        let before = Domain::deserialize(&original["domains"]["usr-home"])?;
        let mut expected = original.clone();
        let guest = &mut expected["domains"]["usr-home"];
        guest["prefs"]["kernelopts"] = json!(format!("quiet airlock.system={new_system}"));
        guest["backend"]["system"]["source"] = json!(new_system);
        guest["backend"]["root"]["source"] = json!(new_root);
        guest["backend"]["store"]["source"] = json!(new_store);
        assert_eq!(
            guest_sources(&original, &"usr-home".parse()?, &before, &info)?,
            expected
        );
        let name = "usr-home".parse()?;
        info.system = before.backend.system.source.clone();
        info.root_source = before.backend.nixos()?.root.source.clone();
        let mut only_store = original.clone();
        only_store["domains"]["usr-home"]["backend"]["store"]["source"] = json!(new_store);
        assert_eq!(guest_sources(&original, &name, &before, &info)?, only_store);
        info.closure_source = before.backend.nixos()?.store.source.clone();
        assert!(guest_sources(&original, &name, &before, &info).is_err());
        Ok(())
    }
}
