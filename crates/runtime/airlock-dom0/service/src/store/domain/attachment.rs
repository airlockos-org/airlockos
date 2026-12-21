//! Translate storage wire records once and require a checked request at installation.
//! Decimal identifiers, JSON encoding and filesystem authentication are adapter duties;
//! the deployment core owns pair selection and writable-state preservation decisions.

use super::{Snapshot, Target, WorkerRequest, generations, snapshot::Volume};
use airlock_deployment_core::attachment::{
    self, AttachmentPlan, CheckedInstallation, Definition, Generation, Pool, Slot, StorePair,
    WritablePair,
};
use airlock_machine_core::model::{
    ImmutableVolumeDeclaration, guest_store_layout, immutable_volume_id,
};
use airlock_nix_core::identity::GuestName;
use anyhow::{Context, Result, ensure};
use serde::{Deserialize, Serialize};
use std::{fs, path::Path};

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

    pub(super) fn definitions(&self, target: &Target) -> Result<Vec<ImmutableVolumeDeclaration>> {
        project(target, &self.receipt, None)
    }
}

/// Validate the typed volume-pair projection for image construction or authenticated attachment.
pub(super) fn project(
    target: &Target,
    receipt: &crate::model::GenerationReceipt,
    metadata_size: Option<u64>,
) -> Result<Vec<ImmutableVolumeDeclaration>> {
    ensure!(
        receipt.identity.view_backend == guest_store_layout::BACKEND,
        "unsupported store view backend"
    );
    ensure!(
        receipt.identity.device == target.device
            && receipt.identity.blob_device == target.blob_device
            && receipt.identity.mountpoint == target.mountpoint
            && guest_store_layout::supported(
                receipt.identity.mode.as_str(),
                &receipt.identity.device,
                &receipt.identity.blob_device,
                &receipt.identity.mountpoint,
                &receipt.identity.view_backend,
            ),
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
        .map(ImmutableVolumeDeclaration::encode)
        .collect()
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
        configs: &[ImmutableVolumeDeclaration],
    ) -> Result<Self> {
        let definitions = configs
            .iter()
            .cloned()
            .map(ImmutableVolumeDeclaration::into_definition)
            .collect::<Result<Vec<_>>>()?;
        Ok(Self {
            checked: checked(domain, before, pool.into_pool()?, definitions)?,
            before,
        })
    }

    pub(super) fn wire(&self) -> Result<WorkerRequest<&'a Snapshot>> {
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
                .map(ImmutableVolumeDeclaration::encode)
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
        let id = immutable_volume_id(definition);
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
        .map(ImmutableVolumeDeclaration::encode)
        .collect::<Result<Vec<_>>>()?;
    ensure!(
        after.matches(&configs),
        "installed Qubes volumes differ from requested configuration"
    );
    after.frontends([], &frontends(plan.definitions()))
}

/// Fixed Xen slots for immutable views; writable disks keep their upstream assignments.
fn frontend(slot: &Slot) -> (&str, &'static str) {
    let device = match slot {
        Slot::Store => guest_store_layout::DEVICE,
        Slot::StoreData => guest_store_layout::BLOB_DEVICE,
        Slot::BuilderStore => "xvdg",
        Slot::BuilderData => "xvdh",
    };
    (slot.name(), device)
}

pub(super) fn builder_frontends() -> [(&'static str, &'static str); 2] {
    [frontend(&Slot::BuilderStore), frontend(&Slot::BuilderData)]
}

fn frontends(definitions: &[Definition]) -> Vec<(&str, &str)> {
    definitions
        .iter()
        .map(|definition| frontend(&definition.slot))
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
