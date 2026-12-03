//! Translate storage wire records once and require a checked request at installation.
//! Decimal identifiers, JSON encoding and filesystem authentication are adapter duties;
//! the deployment core owns pair selection and writable-state preservation decisions.

use super::{Snapshot, Target, WorkerRequest, generations, snapshot::Volume};
use airlock_deployment_core::attachment::{
    self, AttachmentPlan, CheckedInstallation, Definition, Generation, Pool, Slot, StorePair,
    WritablePair,
};
use airlock_nix_core::identity::{ClosureHash, GuestName, StoreNamespace};
use anyhow::{Context, Result, ensure};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::{fs, num::NonZeroU64, path::Path};

/// Immutable generation loaded through the existing committed-record validator.
pub(super) struct CommittedGeneration {
    // Authenticated receipt used only to derive the checked software-volume pair.
    receipt: crate::model::GenerationReceipt,
}

impl CommittedGeneration {
    /// The caller holds the pool admission lock across loading and installation.
    pub(super) fn load(target: &Target, generation: u64) -> Result<Self> {
        Ok(Self {
            receipt: generations::load(
                &target.pool_root,
                &target.pool_root,
                &super::super::runtime_namespace(target.domain.as_str()),
                generation,
            )?,
        })
    }

    pub(super) fn definitions(&self, target: &Target) -> Result<Vec<WireDefinition>> {
        project(target, &self.receipt, None)
    }
}

/// Validate the typed volume-pair projection for image construction or authenticated attachment.
pub(super) fn project(
    target: &Target,
    receipt: &crate::model::GenerationReceipt,
    metadata_size: Option<u64>,
) -> Result<Vec<WireDefinition>> {
    ensure!(
        receipt.identity.view_backend == "erofs-objectmap",
        "unsupported store view backend"
    );
    ensure!(
        receipt.identity.device == target.device
            && receipt.identity.blob_device == target.blob_device
            && receipt.identity.mountpoint == target.mountpoint,
        "store generation frontend binding mismatch"
    );
    let metadata = receipt
        .metadata_image
        .to_str()
        .context("non-UTF-8 metadata image")?
        .to_owned();
    let metadata_size = match metadata_size {
        Some(size) => size,
        None => fs::metadata(&metadata)?.len(),
    };
    let pair = StorePair::new(
        target.domain.as_str(),
        target.pool_name.clone(),
        Generation {
            domain: receipt.domain.to_string(),
            number: receipt.identity.generation.get(),
            closure_hash: receipt.closure_hash.clone(),
            manifest: receipt
                .manifest
                .to_str()
                .context("non-UTF-8 manifest")?
                .into(),
            metadata,
            metadata_size,
            data: receipt
                .blob_map
                .to_str()
                .context("non-UTF-8 blob map")?
                .into(),
            data_size: receipt.blob_logical_size,
        },
    )
    .context("invalid or mismatched storage generation projection")?;
    pair.definitions()
        .iter()
        .map(WireDefinition::encode)
        .collect()
}

/// Canonical driver identity; numeric rendering is kept at this wire boundary.
fn vid(definition: &Definition) -> String {
    format!(
        "domains/{domain}/generations/{generation}/{name}",
        domain = definition.domain,
        generation = definition.generation,
        name = definition.slot.name(),
    )
}

/// View layout selected by an immutable slot's definition.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "kebab-case")]
pub(in crate::store) enum ViewFormat {
    /// The EROFS metadata device serves its own backing image.
    MetadataImage,
    /// The data device maps a checked set of immutable byte ranges.
    ErofsBlobMap,
}

/// The accepted wire vocabulary is closed: extra storage effects cannot be silently discarded.
#[derive(Clone, Debug, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(in crate::store) struct WireDefinition {
    // Immutable slot decoded through the core's exhaustive selector.
    pub(in crate::store) name: String,
    // Requested Qubes storage pool.
    pub(super) pool: String,
    // Canonical driver identity compared with the typed coordinates below.
    pub(super) vid: String,
    // Requested write access, rejected by the core when true.
    rw: bool,
    // Retention of this immutable view after shutdown.
    save_on_stop: bool,
    // Qubes snapshot derivation, forbidden for immutable views.
    snap_on_start: bool,
    // Parent-volume derivation is forbidden at this boundary.
    source: Option<Value>,
    // Qubes-managed revisions are unsupported for these immutable views.
    revisions_to_keep: u64,
    // Storage namespace, distinct from the consuming VM for both runtime and build views.
    domain_name: StoreNamespace,
    // Canonical positive decimal generation as persisted by Qubes.
    pub(super) generation: String,
    // Closure identity common to the complete pair.
    pub(super) closure_hash: ClosureHash,
    // Manifest common to the complete pair.
    manifest_path: String,
    // Requested logical volume size.
    pub(super) size: u64,
    // Metadata-image and external-data views have distinct field requirements.
    pub(super) view_kind: ViewFormat,
    // Metadata image, present only on metadata slots.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(super) view_path: Option<String>,
    // Filtered external map, present only on data slots.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(super) blob_map_path: Option<String>,
    // Data address space must agree with the Qubes volume size.
    #[serde(skip_serializing_if = "Option::is_none")]
    blob_logical_size: Option<u64>,
}

impl WireDefinition {
    /// Encode the immutable Qubes fields selected by a semantic volume definition.
    pub(in crate::store) fn encode(definition: &Definition) -> Result<Self> {
        let metadata = matches!(definition.slot, Slot::Store | Slot::BuilderStore);
        Ok(Self {
            name: definition.slot.name().to_owned(),
            pool: definition.pool.clone(),
            vid: vid(definition),
            rw: definition.writable,
            save_on_stop: definition.persistent,
            snap_on_start: definition.snap_on_start,
            source: None,
            revisions_to_keep: 0,
            domain_name: definition.domain.parse()?,
            generation: definition.generation.to_string(),
            closure_hash: definition.closure_hash.parse()?,
            manifest_path: definition.manifest.clone(),
            size: definition.size,
            view_kind: if metadata {
                ViewFormat::MetadataImage
            } else {
                ViewFormat::ErofsBlobMap
            },
            view_path: metadata.then(|| definition.path.clone()),
            blob_map_path: (!metadata).then(|| definition.path.clone()),
            blob_logical_size: (!metadata).then_some(definition.size),
        })
    }

    pub(super) fn into_definition(self) -> Result<Definition> {
        let wire = self;
        let generation: NonZeroU64 = wire.generation.parse()?;
        ensure!(
            generation.to_string() == wire.generation,
            "noncanonical storage generation"
        );
        ensure!(
            wire.source.is_none() && wire.revisions_to_keep == 0,
            "unsupported storage derivation or revisions"
        );
        let slot = Slot::parse(&wire.name)
            .context("attachment cannot replace writable or unknown volume slots")?;
        let path = match slot {
            Slot::Store | Slot::BuilderStore => {
                ensure!(
                    wire.view_kind == ViewFormat::MetadataImage
                        && wire.blob_map_path.is_none()
                        && wire.blob_logical_size.is_none(),
                    "invalid metadata volume definition"
                );
                wire.view_path.context("missing metadata image")?
            }
            Slot::StoreData | Slot::BuilderData => {
                ensure!(
                    wire.view_kind == ViewFormat::ErofsBlobMap
                        && wire.view_path.is_none()
                        && wire.blob_logical_size == Some(wire.size),
                    "invalid data volume definition"
                );
                wire.blob_map_path.context("missing external-data map")?
            }
        };
        super::super::qubes_inspect::absolute(Path::new(&path))?;
        super::super::qubes_inspect::absolute(Path::new(&wire.manifest_path))?;
        let definition = Definition {
            slot,
            pool: wire.pool,
            domain: wire.domain_name.to_string(),
            generation: generation.get(),
            closure_hash: wire.closure_hash.into(),
            manifest: wire.manifest_path,
            path,
            size: wire.size,
            writable: wire.rw,
            persistent: wire.save_on_stop,
            snap_on_start: wire.snap_on_start,
        };
        ensure!(
            wire.vid == vid(&definition),
            "storage backing identity differs from its generation"
        );
        Ok(definition)
    }
}

/// Closed pool declaration shared by the launcher and the isolated worker.
#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(in crate::store) struct WirePool {
    // Upstream name shared by both immutable volumes.
    name: String,
    // Path to the pool's retained generations.
    root_dir: String,
    // Only Airlock's immutable closure driver is accepted.
    driver: String,
    // Upstream revisions are unsupported for an immutable pool.
    revisions_to_keep: u64,
}

impl WirePool {
    pub(super) fn new(name: &str, root: &str) -> Self {
        Self {
            name: name.into(),
            root_dir: root.into(),
            driver: "airlock-closure".into(),
            revisions_to_keep: 0,
        }
    }

    pub(super) fn into_pool(self) -> Result<Pool> {
        super::super::qubes_inspect::absolute(Path::new(&self.root_dir))?;
        ensure!(
            self.driver == "airlock-closure" && self.revisions_to_keep == 0,
            "unsupported attachment pool"
        );
        Pool::new(self.name, self.root_dir).context("missing attachment pool identity")
    }
}

/// Checked request retained across the isolated worker's serialized transport.
pub(super) struct Installation<'a> {
    // Semantic request consumed directly by typed dispatch inside the worker.
    checked: CheckedInstallation,
    // Exact observed state retained for Qubes' locked compare-and-swap.
    before: &'a Snapshot,
}

impl<'a> Installation<'a> {
    pub(super) fn new(
        domain: &GuestName,
        before: &'a Snapshot,
        pool: WirePool,
        configs: &[WireDefinition],
    ) -> Result<Self> {
        let definitions = configs
            .iter()
            .cloned()
            .map(WireDefinition::into_definition)
            .collect::<Result<Vec<_>>>()?;
        Ok(Self {
            checked: checked(domain, before, pool.into_pool()?, definitions)?,
            before,
        })
    }

    pub(super) fn wire(&self) -> Result<WorkerRequest<&Snapshot>> {
        let pool = self.checked.pool();
        Ok(WorkerRequest::Install {
            domain: self.checked.plan().target().parse()?,
            expected: self.before,
            pool: WirePool::new(pool.name(), pool.root()),
            volumes: self
                .checked
                .plan()
                .definitions()
                .iter()
                .map(WireDefinition::encode)
                .collect::<Result<_>>()?,
        })
    }

    pub(super) fn check_after(&self, after: &Snapshot) -> Result<()> {
        check_after(&self.checked, after)
    }
}

/// Validate typed declarations against the fresh locked observation, producing no JSON authority.
pub(super) fn checked(
    domain: &GuestName,
    before: &Snapshot,
    pool: Pool,
    definitions: Vec<Definition>,
) -> Result<CheckedInstallation> {
    before.validate(domain)?;
    super::super::qubes_inspect::absolute(Path::new(pool.root()))?;
    before.verify_pool_identity(pool.name(), pool.root())?;
    let (root, private, references) = before.writable()?;
    for definition in &definitions {
        let id = vid(definition);
        for writable in [&root, &private] {
            ensure!(
                definition.pool != writable.backing.pool || id != writable.backing.vid,
                "immutable volume aliases writable backing"
            );
        }
    }
    let plan = AttachmentPlan::new(
        domain.to_string(),
        &before.klass,
        before.power(),
        before.running,
        WritablePair { root, private },
        &references,
        definitions,
    )
    .context(
        "attachment requires an isolated, halted standalone VM and one immutable generation pair",
    )?;
    let names = plan
        .definitions()
        .iter()
        .map(|definition| definition.slot.name());
    before.frontends(names, &frontends(plan.definitions()))?;
    CheckedInstallation::new(plan, pool).context("attachment volume names another pool")
}

/// Check post-installation evidence using the same opaque plan selected before dispatch.
pub(super) fn check_after(checked: &CheckedInstallation, after: &Snapshot) -> Result<()> {
    let plan = checked.plan();
    after.validate(&plan.target().parse()?)?;
    let (root, private, references) = after.writable()?;
    ensure!(
        !after.running && after.power().is_halted(),
        "VM is not halted after storage installation"
    );
    ensure!(
        plan.preserves(&root, &private) && attachment::isolation(&root, &private, &references),
        "storage installation changed or shared writable root/private state"
    );
    let configs = plan
        .definitions()
        .iter()
        .map(WireDefinition::encode)
        .collect::<Result<Vec<_>>>()?;
    ensure!(
        after.matches(&configs),
        "installed Qubes volumes differ from requested configuration"
    );
    after.frontends([], &frontends(plan.definitions()))
}

/// Fixed Xen slots for immutable views; writable disks keep their upstream assignments.
fn frontends(definitions: &[Definition]) -> Vec<(&str, &str)> {
    definitions
        .iter()
        .map(|definition| {
            let frontend = match definition.slot {
                Slot::Store => "xvde",
                Slot::StoreData => "xvdf",
                Slot::BuilderStore => "xvdg",
                Slot::BuilderData => "xvdh",
            };
            (definition.slot.name(), frontend)
        })
        .collect()
}

/// Observe one complete writable-volume definition without discarding driver-specific fields.
pub(super) fn writable(volume: &Volume) -> Result<attachment::WritableVolume> {
    Ok(attachment::WritableVolume {
        backing: attachment::Backing {
            pool: volume.identity.pool.clone(),
            vid: volume.identity.vid.clone(),
        },
        writable: volume.rw,
        persistent: volume.save_on_stop,
        snap_on_start: volume.snap_on_start,
        source: volume.source.as_ref().map(|source| attachment::Backing {
            pool: source.pool.clone(),
            vid: source.vid.clone(),
        }),
        record: serde_json::to_string(volume)?,
    })
}
