//! Qubes gives each VM a label, a kernel bundle and storage volumes. Validate
//! those declarations before its offline API writes the initial machine state.

use airlock_machine_core::model::guest_store_layout;
use airlock_machine_core::model::{KernelPreference, ProviderReference, VmReference};
use airlock_nix_core::{configuration::topology::QubesScalar, identity::GuestName};
use anyhow::{Result, ensure};
use serde::Deserialize;
use std::{collections::BTreeMap, path::PathBuf};

#[derive(Deserialize)]
pub(crate) struct Topology {
    // VM definitions keyed by their installed Qubes name.
    pub(crate) domains: BTreeMap<String, Domain>,
    // Kernel bundles copied into the offline Qubes pool.
    pub(super) kernels: BTreeMap<String, Kernel>,
    // Machine-level Qubes properties applied after all VM references exist.
    #[serde(default)]
    pub(super) prefs: BTreeMap<String, QubesScalar>,
}

#[derive(Deserialize)]
pub(super) struct Kernel {
    // Immutable kernel bundle supplied by the image build.
    pub(super) source: PathBuf,
}

#[derive(Deserialize)]
pub(crate) struct Domain {
    // Initial images support standalone VMs only, never templates or dom0.
    pub(super) class: String,
    // Existing Qubes label or one managed custom label.
    #[serde(default = "green")]
    pub(super) label: String,
    // Network provider assigned only after all VMs have been created.
    #[serde(default)]
    pub(super) netvm: VmReference,
    // Upstream VM preferences, with kernel and providers handled separately.
    #[serde(default)]
    pub(super) prefs: ImagePreferences,
    // Airlock and upstream flags converted to Qubes string feature values.
    #[serde(default)]
    pub(super) features: BTreeMap<String, QubesScalar>,
    // Qubes service flags become features prefixed with "service.".
    #[serde(default)]
    pub(super) services: BTreeMap<String, bool>,
    // Immutable software and initial state selected for this VM.
    pub(super) backend: Backend,
}

#[derive(Default, Deserialize)]
pub(super) struct ImagePreferences {
    // GUI override applied after the provider VMs have been created.
    #[serde(default)]
    pub(super) guivm: ProviderReference,
    // Linux guest command line, when overridden by the image declaration.
    #[serde(default)]
    kernelopts: Option<KernelPreference>,
    // Upstream properties applied directly or interpreted by the kernel adapter.
    #[serde(flatten)]
    pub(super) other: BTreeMap<String, QubesScalar>,
}

use airlock_machine_core::model::Backend;

fn green() -> String {
    "green".into()
}

fn safe_component(name: &str) -> Result<()> {
    ensure!(
        !name.is_empty()
            && name != "."
            && name != ".."
            && name
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"-_.".contains(&b)),
        "invalid runtime path component: {name:?}"
    );
    Ok(())
}

pub(crate) fn feature(value: &QubesScalar) -> Result<String> {
    match value {
        QubesScalar::Flag(true) => Ok("1".into()),
        QubesScalar::Flag(false) => Ok(String::new()),
        QubesScalar::Text(s) => Ok(s.clone()),
        QubesScalar::Number(n) => Ok(n.to_string()),
        QubesScalar::Clear => anyhow::bail!("features must be strings, numbers or booleans"),
    }
}

pub(crate) fn custom_color(domain: &Domain) -> Result<Option<String>> {
    let Some(color) = domain.features.get("airlock-label-color") else {
        return Ok(None);
    };
    let QubesScalar::Text(text) = color else {
        anyhow::bail!("invalid managed custom label");
    };
    ensure!(
        matches!(domain.label.as_str(), "khaki" | "light-gray")
            && text.len() == 8
            && text.starts_with("0x")
            && text[2..].bytes().all(|b| b.is_ascii_hexdigit()),
        "invalid managed custom label"
    );
    Ok(Some(text.clone()))
}

pub(crate) fn kernelopts(domain: &Domain) -> Result<String> {
    let initial = domain
        .prefs
        .kernelopts
        .as_ref()
        .map(KernelPreference::command_line)
        .transpose()?
        .flatten()
        .filter(|text| !text.is_empty())
        .unwrap_or("console=hvc0 init=/sbin/init");
    let mut words: Vec<String> = initial.split_whitespace().map(str::to_owned).collect();

    for (key, value) in [
        ("init", "/sbin/init"),
        ("airlock.system", domain.backend.system.source.as_str()),
        ("airlock.storedev", guest_store_layout::DEVICE),
        ("airlock.storefmt", guest_store_layout::FILESYSTEM),
        ("airlock.storeblobdev", guest_store_layout::BLOB_DEVICE),
    ] {
        ensure!(
            !value.is_empty() && !value.chars().any(char::is_whitespace),
            "invalid kernel option value: {key}"
        );
        let matches: Vec<_> = words
            .iter()
            .filter_map(|word| word.split_once('='))
            .filter(|(k, _)| *k == key)
            .collect();
        ensure!(
            matches.iter().all(|(_, v)| *v == value),
            "conflicting kernel option: {key}"
        );
        if matches.is_empty() {
            words.push(format!("{key}={value}"));
        }
    }

    Ok(words.join(" "))
}

/// Check offline Qubes property/storage mapping after `BootInputs` has validated
/// the unchanged declaration's application capabilities and provider graph.
/// Keep those shared checks authoritative for both initial images and deployment.
pub(crate) fn validate(topology: &Topology) -> Result<()> {
    for key in topology.prefs.keys() {
        ensure!(
            !matches!(
                key.as_str(),
                "offline_mode" | "events_enabled" | "pools" | "domains" | "labels" | "store"
            ) && !key.starts_with('_'),
            "machine preference may not override offline runtime state: {key}"
        );
    }
    let mut labels = BTreeMap::new();
    for (name, domain) in &topology.domains {
        let _: GuestName = name.parse()?;
        for key in domain.prefs.other.keys() {
            ensure!(
                !matches!(
                    key.as_str(),
                    "name"
                        | "uuid"
                        | "qid"
                        | "label"
                        | "dir_path"
                        | "volume_config"
                        | "events_enabled"
                        | "storage"
                        | "app"
                ) && !key.starts_with('_'),
                "VM preference may not override managed identity or storage: {key}"
            );
        }
        if let Some(artifact) = domain.backend.hermit() {
            artifact.validate(false)?;
            ensure!(
                domain.class == "HermitVM",
                "Hermit backend requires HermitVM"
            );
            continue;
        }
        ensure!(
            domain.class == "StandaloneVM" && domain.backend.hermit().is_none(),
            "unsupported prepared domain: {name}"
        );

        let color = custom_color(domain)?;
        if let Some(previous) = labels.insert(&domain.label, color.clone()) {
            ensure!(previous == color, "conflicting custom label declarations");
        }

        kernelopts(domain)?;
        safe_component(&domain.backend.nixos()?.kernel.name)?;
        ensure!(
            topology
                .kernels
                .contains_key(&domain.backend.nixos()?.kernel.name),
            "missing kernel bundle for {name}"
        );

        if let Some(netvm) = domain.netvm.as_deref() {
            ensure!(
                topology.domains.contains_key(netvm),
                "missing network provider {netvm}"
            );
        }
        if let Some(gui) = domain.prefs.guivm.reference()?.as_deref() {
            ensure!(
                gui == "dom0" || topology.domains.contains_key(gui),
                "missing GUI provider for {name}"
            );
        }
        for value in domain.features.values() {
            feature(value)?;
        }
    }

    for name in topology.kernels.keys() {
        safe_component(name)?;
    }
    Ok(())
}

#[cfg(test)]
mod tests;
