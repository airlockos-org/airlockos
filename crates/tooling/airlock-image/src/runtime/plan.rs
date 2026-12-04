//! An admitted software view is a verified, immutable set of packages. Connect
//! each VM to its view before upstream Qubes creates the initial disks.

use super::{
    POOL,
    model::{Domain, custom_color, feature, kernelopts},
};
use crate::support::{input_json, output};
use airlock_machine_core::model::guest_store_layout;
use airlock_machine_core::model::{
    BuilderVolumeDeclarations, GenerationObservation, ImmutableVolumeDeclaration,
    PreparedImageInspection, VmReference,
};
use airlock_nix_core::configuration::topology::QubesScalar;
use anyhow::{Context, Result, ensure};
use serde::{Serialize, de::DeserializeOwned};
use sha1::{Digest, Sha1};
use std::{
    collections::BTreeMap,
    path::{Path, PathBuf},
    process::Command,
};

#[derive(Serialize)]
pub(super) struct VmPlan {
    // Backend-specific Qubes class sharing the same identity and lifecycle graph.
    pub(super) class: String,
    // Validated Qubes VM name, used for paths and cross-VM references.
    pub(super) name: String,
    // Deterministic namespace UUID so identical images preserve VM identity.
    pub(super) uuid: String,
    // Label name whose custom color has already been validated.
    pub(super) label: String,
    // Custom label color, if this VM declares a managed label.
    pub(super) color: Option<String>,
    // VM properties excluding separately managed providers and kernel options.
    pub(super) prefs: BTreeMap<String, QubesScalar>,
    // Selected bundle installed under the offline kernel pool.
    pub(super) kernel: String,
    // Validated immutable-store boot parameters.
    pub(super) kernelopts: String,
    // Fully constructed feature map passed directly to upstream Qubes.
    pub(super) features: BTreeMap<String, String>,
    // Physical seed used only by the build's sparse root copy.
    pub(super) root_image: Option<PathBuf>,
    // Sparse private-volume capacity; None delegates the default to Qubes.
    pub(super) private_size: Option<u64>,
    // Native storage configurations registered through the upstream driver.
    pub(super) volumes: Vec<ImmutableVolumeDeclaration>,
    // Runtime provider declaration; omission inherits Qubes defaults after temporary isolation.
    pub(super) netvm: VmReference,
    // GUI override applied after providers exist. Omission retains the upstream default.
    pub(super) guivm: VmReference,
    // Prepared source used when verifying the reloaded Qubes snapshot.
    pub(super) source: String,
}

fn vm_uuid(name: &str) -> String {
    let mut hash = Sha1::new();
    hash.update([
        0x6b, 0xa7, 0xb8, 0x11, 0x9d, 0xad, 0x11, 0xd1, 0x80, 0xb4, 0x00, 0xc0, 0x4f, 0xd4, 0x30,
        0xc8,
    ]);
    hash.update(format!("airlock-image:{name}"));
    let mut data = hash.finalize();
    data[6] = (data[6] & 0x0f) | 0x50;
    data[8] = (data[8] & 0x3f) | 0x80;
    let hex: String = data[..16].iter().map(|b| format!("{b:02x}")).collect();
    format!(
        "{}-{}-{}-{}-{}",
        &hex[..8],
        &hex[8..12],
        &hex[12..16],
        &hex[16..20],
        &hex[20..]
    )
}

pub(super) fn storage<T: DeserializeOwned>(
    arguments: &[&str],
    request: &impl Serialize,
) -> Result<T> {
    input_json(
        Command::new("airlock-dom0-service")
            .arg("storage")
            .args(arguments),
        request,
    )
}

pub(super) fn plan(name: &str, domain: &Domain, pool: &Path) -> Result<VmPlan> {
    let system = &domain.backend.system.source;
    if let Some(artifact) = domain.backend.hermit() {
        artifact.validate(false)?;
        let mut features: BTreeMap<_, _> = domain
            .features
            .iter()
            .map(|(key, value)| Ok((key.clone(), feature(value)?)))
            .collect::<Result<_>>()?;
        features.insert(
            "airlock-hermit-artifact".into(),
            serde_json::to_string(artifact)?,
        );
        features.insert("airlock-system-source".into(), system.to_string());
        features.insert("airlock-hermit-generation".into(), "image-boot".into());
        return Ok(VmPlan {
            class: domain.class.clone(),
            name: name.into(),
            uuid: vm_uuid(name),
            label: domain.label.clone(),
            color: custom_color(domain)?,
            prefs: domain
                .prefs
                .other
                .iter()
                .filter(|(key, _)| !matches!(key.as_str(), "netvm" | "kernelopts" | "kernel"))
                .map(|(key, value)| (key.clone(), value.clone()))
                .collect(),
            kernel: String::new(),
            kernelopts: String::new(),
            features,
            root_image: None,
            private_size: None,
            volumes: Vec::new(),
            netvm: domain.netvm.clone(),
            guivm: domain.prefs.guivm.reference()?.clone(),
            source: system.to_string(),
        });
    }
    let backend = domain.backend.nixos()?;
    let request = PreparedImageInspection {
        descriptor: Path::new(backend.store.source.as_str()).join("prepared.json"),
        physical_pool: pool.to_path_buf(),
        pool_root: PathBuf::from(POOL),
        domain: name.parse()?,
        system: system.clone(),
        root_source: backend.root.source.to_string(),
        kernel_name: backend.kernel.name.clone(),
    };
    let GenerationObservation {
        receipt: admission,
        view_size,
        root_image,
        root_artifact,
    } = storage(&["image", "inspect-prepared", "--request", "-"], &request)?;
    request.check(&admission)?;
    let root_image = root_image.context("missing root image")?;
    let root_artifact = root_artifact.context("missing root artifact")?;
    root_artifact.validate()?;
    let [metadata, data]: [ImmutableVolumeDeclaration; 2] = storage(
        &[
            "domain",
            "image-volumes",
            name,
            "--admission",
            "-",
            "--pool-root",
            POOL,
            "--metadata-size",
            &view_size.to_string(),
        ],
        &admission,
    )?;
    ensure!(
        metadata.name == "store" && data.name == "store-data",
        "guest response names the wrong volume slots"
    );
    let mut volumes = vec![metadata, data];
    if matches!(name, "usr-assistant" | "sys-ctrl") {
        let builders: BuilderVolumeDeclarations = serde_json::from_str(&output(
            Command::new("airlock-dom0-service")
                .args(["storage", "builder", "volumes", "--pool-root"])
                .arg(pool)
                .args([
                    "--logical-root",
                    POOL,
                    "--pool-name",
                    "airlock-closure",
                    "--domain",
                    name,
                ]),
        )?)?;
        volumes.extend(builders.into_pair()?);
    }
    for volume in &volumes {
        volume.clone().into_definition()?;
    }

    let mut features = BTreeMap::new();
    for (key, value) in &domain.features {
        features.insert(key.clone(), feature(value)?);
    }
    for (key, value) in &domain.services {
        features.insert(
            format!("service.{key}"),
            feature(&QubesScalar::Flag(*value))?,
        );
    }

    let mut add = |key: &str, value: String| {
        features.insert(key.into(), value);
    };
    for (key, value) in [
        ("airlock-backend", "nix-closure"),
        ("airlock-root-source", backend.root.source.as_str()),
        ("airlock-system-source", system.as_str()),
        ("airlock-store-source", backend.store.source.as_str()),
        ("airlock-store-mode", guest_store_layout::MODE),
        ("airlock-store-view-backend", guest_store_layout::BACKEND),
        ("airlock-store-filesystem", guest_store_layout::FILESYSTEM),
        ("airlock-store-blob-volume", "store-data"),
        ("airlock-store-mountpoint", guest_store_layout::MOUNTPOINT),
        ("airlock-store-device", guest_store_layout::DEVICE),
        ("airlock-store-blob-device", guest_store_layout::BLOB_DEVICE),
        ("airlock-store-read-only", "True"),
    ] {
        add(key, value.into());
    }
    add("airlock-root-artifact", root_artifact.sha256);
    add("airlock-store-closure-hash", admission.closure_hash);
    add(
        "airlock-store-view-image",
        admission
            .view_image
            .context("missing prepared view image")?,
    );
    add(
        "airlock-store-blob-map",
        admission
            .blob_map
            .to_str()
            .context("non-UTF-8 prepared map path")?
            .into(),
    );
    add(
        "airlock-store-generation",
        admission.identity.generation.to_string(),
    );

    let prefs = domain
        .prefs
        .other
        .iter()
        .filter(|(key, _)| !matches!(key.as_str(), "netvm" | "kernelopts" | "kernel"))
        .map(|(k, v)| (k.clone(), v.clone()))
        .collect();

    Ok(VmPlan {
        class: domain.class.clone(),
        name: name.into(),
        uuid: vm_uuid(name),
        label: domain.label.clone(),
        color: custom_color(domain)?,
        prefs,
        kernel: backend.kernel.name.clone(),
        kernelopts: kernelopts(domain)?,
        features,
        root_image: Some(root_image),
        private_size: backend
            .state
            .as_ref()
            .and_then(|state| state.minimum_size())
            .filter(|size| *size > 0),
        volumes,
        netvm: domain.netvm.clone(),
        guivm: domain.prefs.guivm.reference()?.clone(),
        source: backend.store.source.to_string(),
    })
}
