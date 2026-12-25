//! Attach committed immutable generations using upstream Qubes storage objects.
//! A running VM keeps its existing boot identity; additive builder handoffs wait
//! until it stops, and qubesd is restored even when an offline update fails.

pub(super) mod attachment;

pub(super) mod snapshot;

use self::{attachment::WirePool, snapshot::Snapshot};
use super::{
    builder,
    domain_cli::{Ensure, Target},
    fs::*,
    generations::{self, Admission},
    pool_cli, prepared, records, runtime_namespace,
};
use crate::model::{
    GenerationReceipt, ImmutableVolumeDeclaration, InstallationObservations, InstallationSchema,
    InstalledStorageReceipt, StorageIdentity, guest_store_layout,
};
use crate::{DaemonAction, DaemonCommand};
use airlock_machine_core::qubes_snapshot::SnapshotCheck;
use airlock_nix_core::{
    build_cache::BuilderDescriptor,
    identity::{ClosureHash, GenerationId, GuestName},
};
use anyhow::{Context, Result, anyhow, ensure};
use serde::{Deserialize, Serialize};
#[cfg(feature = "qubes")]
use serde_json::Value;
use std::{
    fs,
    path::{Path, PathBuf},
};

/// Wire declarations shared by the launcher and the locked Qubes worker.
#[derive(Deserialize, Serialize)]
#[serde(tag = "operation", rename_all = "kebab-case", deny_unknown_fields)]
pub(super) enum WorkerRequest<Observation> {
    /// Inspect the named domain without changing its configuration.
    Snapshot {
        // Guest identity that the reply must match.
        domain: GuestName,
    },
    /// Install immutable volumes only after their original observation matches a fresh read.
    Install {
        // Consuming VM checked against the locked observation.
        domain: GuestName,
        // Exact immutable pool to authenticate before using it.
        pool: WirePool,
        // Complete proposed volumes, in boot order.
        volumes: Vec<ImmutableVolumeDeclaration>,
        // Keep upstream fields verbatim during the worker's compare-and-swap.
        expected: Observation,
    },
}

fn bridge(request: &WorkerRequest<&Snapshot>) -> Result<Snapshot> {
    let output = super::exec::qubes_objects(request)?;
    let snapshot: Snapshot = serde_json::from_slice(&output)?;
    let domain = match request {
        WorkerRequest::Snapshot { domain } | WorkerRequest::Install { domain, .. } => domain,
    };
    snapshot.validate(domain)?;
    Ok(snapshot)
}

fn snapshot(domain: &GuestName) -> Result<Snapshot> {
    bridge(&WorkerRequest::Snapshot {
        domain: domain.clone(),
    })
}

/// Reject shared or derived writable state before importing a root image.
pub(super) fn verify_native(domain: &GuestName) -> Result<()> {
    snapshot(domain)?.verify_isolation()
}

/// Check the image constructor's reloaded Qubes objects without contacting a daemon.
pub(super) fn verify_snapshot(domain: &GuestName, request: SnapshotCheck) -> Result<()> {
    let SnapshotCheck {
        snapshot,
        volumes: configs,
        source,
    } = request;
    let snapshot = Snapshot(snapshot);
    snapshot.validate(domain)?;
    snapshot.verify_isolation()?;
    for config in &configs {
        config.clone().into_definition()?;
    }
    let metadata = configs
        .iter()
        .find(|config| config.name == "store")
        .context("missing expected metadata volume")?;
    let data = configs
        .iter()
        .find(|config| config.name == "store-data")
        .context("missing expected external-data volume")?;
    for (feature, value) in [
        (
            "airlock-store-generation",
            Some(metadata.generation.as_str()),
        ),
        (
            "airlock-store-closure-hash",
            Some(metadata.closure_hash.as_str()),
        ),
        ("airlock-store-view-image", metadata.view_path.as_deref()),
        ("airlock-store-blob-map", data.blob_map_path.as_deref()),
    ] {
        ensure!(
            value == Some(snapshot.feature(feature)),
            "prepared store feature binding mismatch: {feature}"
        );
    }

    ensure!(
        snapshot.matches(&configs),
        "prepared store would require boot-time mutation: {domain}"
    );
    ensure!(
        snapshot.feature("airlock-store-source") == source
            && snapshot.feature("airlock-store-mode") == guest_store_layout::MODE
            && snapshot.feature("airlock-store-view-backend") == guest_store_layout::BACKEND,
        "prepared store feature mismatch"
    );
    let mut expected = vec![
        ("store", guest_store_layout::DEVICE),
        ("store-data", guest_store_layout::BLOB_DEVICE),
    ];
    if ["usr-assistant", "sys-ctrl"].contains(&domain.as_str()) {
        expected.extend(attachment::builder_frontends());
    }
    snapshot.frontends([], &expected)
}

fn load(target: &Target, generation: u64) -> Result<GenerationReceipt> {
    let _lock = PoolLock::acquire(&target.pool_root.join("admission.lock"))?;
    generations::load(
        &target.pool_root,
        &target.pool_root,
        &runtime_namespace(target.domain.as_str()),
        generation,
    )
}

/// Describe the immutable volume pair; offline callers supply its physical image size.
pub(super) fn shared_configs(
    target: &Target,
    admission: &GenerationReceipt,
    metadata_size: Option<u64>,
) -> Result<Vec<ImmutableVolumeDeclaration>> {
    attachment::project(target, admission, metadata_size)
}

fn check_features(target: &Target, vm: &Snapshot) -> Result<Option<GenerationReceipt>> {
    let generation = vm.feature("airlock-store-generation");
    if generation.is_empty() {
        return Ok(None);
    }
    let admission = load(target, generation.parse()?)?;
    let source = vm.feature("airlock-store-source");
    ensure!(
        source.is_empty()
            || admission.identity.source == source
            || admission.approval_source.as_deref() == Some(source),
        "Nix-native store feature/source mismatch"
    );
    for (feature, actual) in [
        (
            "airlock-store-closure-hash",
            admission.closure_hash.as_str(),
        ),
        (
            "airlock-store-view-image",
            admission
                .metadata_image
                .to_str()
                .context("metadata image path")?,
        ),
        (
            "airlock-store-blob-map",
            admission.blob_map.to_str().context("blob map path")?,
        ),
    ] {
        let expected = vm.feature(feature);
        ensure!(
            expected.is_empty() || actual == expected,
            "Nix-native store feature/{feature} mismatch"
        );
    }
    Ok(Some(admission))
}

fn boot_matches(admission: &GenerationReceipt, args: &Ensure) -> bool {
    admission.identity.system == args.system
        && admission.identity.root_source == args.root
        && admission.identity.kernel_name == args.kernel
}

/// A retained request keeps its authenticated receipt and original target until dispatch.
struct Retained<'a> {
    // Exact target whose committed records were validated.
    target: &'a Target,
    // Private receipt cannot be replaced by an independently supplied generation.
    receipt: GenerationReceipt,
    // Verus-checked complete boot identity.
    selected: airlock_deployment_core::boot::SelectedGeneration,
}

impl Retained<'_> {
    fn install(
        &self,
        observed: &Snapshot,
        source: &str,
        daemon: DaemonCommand,
    ) -> Result<InstalledStorageReceipt> {
        let actual = super::handoff::observed(&self.receipt)?;
        ensure!(
            self.selected.setup(&actual).is_some(),
            "retained receipt changed before attachment"
        );
        install_shared(self.target, &self.receipt, observed, source, daemon)
    }
}

fn staged(args: &Ensure) -> Result<Option<Retained<'_>>> {
    let supplied = match std::env::var_os("AIRLOCK_STAGED_GENERATIONS") {
        Some(path) => {
            let mapping: std::collections::BTreeMap<GuestName, GenerationId> =
                read(Path::new(&path))?;
            mapping.get(&args.target.domain).copied()
        }
        None => None,
    };
    if let (Some(expected), Some(supplied)) = (args.generation, supplied) {
        ensure!(
            expected == supplied,
            "staged generation differs from request"
        );
    }
    let Some(generation) = args.generation.or(supplied) else {
        return Ok(None);
    };
    let admission = load(&args.target, generation.get())?;
    let wanted = StorageIdentity {
        generation,
        system: args.system.clone(),
        root_source: args.root.clone(),
        source: args
            .artifact
            .to_str()
            .context("non-UTF-8 store source")?
            .into(),
        kernel_name: args.kernel.clone(),
        mode: args.mode,
        device: args.target.device.clone(),
        blob_device: args.target.blob_device.clone(),
        mountpoint: args.target.mountpoint.clone(),
        view_backend: args.view_backend.clone(),
    }
    .into_selection(&args.target.domain);
    let observed = super::handoff::observed(&admission)?;
    let selected = airlock_deployment_core::boot::SelectedGeneration::check(wanted, &observed)
        .context("staged generation identity mismatch")?;
    ensure!(
        admission.approval_source.as_deref() == Some(args.source.as_str()),
        "staged generation approval source mismatch"
    );
    Ok(Some(Retained {
        target: &args.target,
        receipt: admission,
        selected,
    }))
}

fn admit(args: &Ensure) -> Result<GenerationReceipt> {
    let target = &args.target;
    let _lock = PoolLock::acquire(&target.pool_root.join("admission.lock"))?;
    if args.artifact.join("prepared.json").try_exists()? {
        let generation = prepared::verify_prepared(&prepared::Verification::try_from(args)?)?
            .context("prepared descriptor disappeared")?;
        return generations::load(
            &target.pool_root,
            &target.pool_root,
            generation.namespace(),
            generation.number(),
        );
    }

    let physical = pool_cli::physical_store();
    let source_identity = args.artifact.to_str().context("non-UTF-8 closure source")?;
    let source = if source_identity.starts_with("/nix/store/") {
        physical.join(entry(source_identity)?)
    } else {
        args.artifact.clone()
    };
    ensure!(
        !args.require_retained,
        "reviewed deployment requires a retained or prepared generation; refusing implicit admission"
    );
    generations::guest_receipt(generations::admit(&Admission {
        pool: &target.pool_root,
        domain: &runtime_namespace(target.domain.as_str()),
        system: &args.system,
        source: &source,
        source_identity,
        root_source: &args.root,
        kernel: &args.kernel,
        physical: &physical,
        segment_target: pool_cli::target(None)?,
        verification: &args.verify_mode,
        approved_by: "dom0",
        approval_source: &args.source,
        activate: false,
        retain: true,
        previous_index: None,
        device: &target.device,
        blob_device: &target.blob_device,
        mountpoint: &target.mountpoint,
    })?)
}

/// Reuse the exact current boot identity or attach an approved successor to a stopped VM.
pub(super) fn ensure(args: &Ensure, daemon: DaemonCommand) -> Result<InstalledStorageReceipt> {
    let target = &args.target;
    ensure!(
        guest_store_layout::supported(
            args.mode.as_str(),
            &target.device,
            &target.blob_device,
            &target.mountpoint,
            &args.view_backend,
        ),
        "unsupported Nix-native store layout for {domain}",
        domain = target.domain
    );
    // An explicit retained selection must validate before any Qubes observation or fallback decision.
    let staged = staged(args)?;
    let vm = snapshot(&target.domain)?;
    vm.verify_isolation()?;
    vm.verify_pool(target)?;
    let mut frontends = vec![
        ("store", target.device.as_str()),
        ("store-data", target.blob_device.as_str()),
    ];
    if ["usr-assistant", "sys-ctrl"].contains(&target.domain.as_str()) {
        if let Some((configs, descriptor)) = builder_configs(target)? {
            check_builder(target, &vm, &configs, &descriptor)?;
            frontends.extend(attachment::builder_frontends());
        } else {
            ensure!(
                !vm.volumes
                    .iter()
                    .any(|volume| volume.name.starts_with("builder-")),
                "attached builder volumes have no authenticated descriptor"
            );
        }
    }
    vm.frontends(frontends.iter().map(|&(name, _)| name), &frontends)?;

    let source_current = vm.feature("airlock-store-source") == args.source
        && vm.feature("airlock-store-mode") == guest_store_layout::MODE
        && vm.feature("airlock-store-view-backend") == args.view_backend;
    let current = if source_current {
        check_features(target, &vm)?
    } else {
        None
    };
    let reusable = current.as_ref().filter(|admission| {
        boot_matches(admission, args)
            && staged.as_ref().is_none_or(|requested| {
                requested.receipt.identity.generation == admission.identity.generation
            })
    });
    let unchanged = if let Some(admission) = reusable {
        let configured = if vm.running {
            crate::applications::configured(
                &target.pool_root,
                &runtime_namespace(target.domain.as_str()),
                admission.identity.generation,
            )?
        } else {
            None
        };
        let actual;
        let declared = if let Some(id) = configured {
            actual = load(target, id.get())?;
            &actual
        } else {
            admission
        };
        vm.matches(&shared_configs(target, declared, None)?)
            && (vm.running
                || !crate::applications::needs_reconciliation(
                    &target.pool_root,
                    &runtime_namespace(target.domain.as_str()),
                )?)
    } else {
        false
    };

    let mut result = if unchanged {
        vm.frontends(
            [],
            &[
                ("store", &target.device),
                ("store-data", &target.blob_device),
            ],
        )?;
        let admission = reusable.context("missing reusable generation")?;
        let admission = staged
            .as_ref()
            .map_or(admission, |retained| &retained.receipt);
        receipt(target, admission, &args.source, Attachment::default())
    } else {
        ensure!(
            !vm.running,
            "shared store source changed but domain is running: {}",
            target.domain
        );
        match staged {
            Some(retained) => retained.install(&vm, &args.source, daemon)?,
            None => {
                // Only the separately selected manual policy can reach admission.
                let admission = match reusable {
                    Some(admission) => admission.clone(),
                    None => admit(args)?,
                };
                install_shared(target, &admission, &vm, &args.source, daemon)?
            }
        }
    };

    if ["usr-assistant", "sys-ctrl"].contains(&target.domain.as_str()) {
        let builder = ensure_builder(target, daemon)?;
        result.qubesd_restarted |= builder.restarted;
        result.qubesd_restart_required =
            (result.qubesd_restart_required || builder.changed) && !result.qubesd_restarted;
        let observations = &mut result.observations;
        *observations.metadata_changed.get_or_insert(false) |= builder.changed;
        *observations.qubesd_was_active.get_or_insert(false) |= builder.was_active;
        result.volume_created |= !builder.created.is_empty();
        result
            .volumes_created
            .get_or_insert_default()
            .extend(builder.created);
    }
    Ok(result)
}

/// Select and attach an existing committed generation without admitting new package bytes.
pub(super) fn switch(
    target: &Target,
    generation: u64,
    daemon: DaemonCommand,
) -> Result<InstalledStorageReceipt> {
    let admission = load(target, generation)?;
    let vm = snapshot(&target.domain)?;
    ensure!(
        !vm.running,
        "shared store generation switch requested but domain is running: {}",
        target.domain
    );
    install_shared(target, &admission, &vm, &admission.identity.source, daemon)
}

fn install(
    target: &Target,
    before: &Snapshot,
    configs: &[ImmutableVolumeDeclaration],
) -> Result<Snapshot> {
    before.verify_pool(target)?;
    let root = target
        .pool_root
        .to_str()
        .context("non-UTF-8 attachment pool")?;
    let pool = WirePool::new(&target.pool_name, root);
    let request = attachment::Installation::new(&target.domain, before, pool, configs)?;
    let result = bridge(&request.wire()?)?;
    request.check_after(&result)?;

    // Reload after save: the in-memory objects alone do not establish persistence.
    let persisted = snapshot(&target.domain)?;
    persisted.verify_pool(target)?;
    request.check_after(&persisted)?;
    Ok(persisted)
}

/// Expected worker observation with all canonical fields present.
#[cfg(feature = "qubes")]
#[derive(Deserialize)]
#[serde(try_from = "Value")]
pub(super) struct ExactObservation(
    // Canonical snapshot retained after comparing the complete wire shape.
    airlock_machine_core::qubes_snapshot::Snapshot,
);

#[cfg(feature = "qubes")]
impl TryFrom<Value> for ExactObservation {
    type Error = anyhow::Error;

    fn try_from(document: Value) -> Result<Self> {
        let observation = airlock_machine_core::qubes_snapshot::Snapshot::deserialize(&document)?;
        ensure!(
            serde_json::to_value(&observation)? == document,
            "incomplete or unknown fields in the expected Qubes observation"
        );
        Ok(Self(observation))
    }
}

/// Decode serialized worker declarations once; this never creates installation authority.
#[cfg(feature = "qubes")]
pub(crate) fn objects_request(bytes: &[u8]) -> Result<airlock_qubes::storage::Request> {
    objects_from_wire(airlock_nix_core::runtime::decode(bytes)?)
}

/// Map decoded worker inputs to untrusted declarations for the locked adapter.
#[cfg(feature = "qubes")]
pub(super) fn objects_from_wire(
    wire: WorkerRequest<ExactObservation>,
) -> Result<airlock_qubes::storage::Request> {
    use airlock_qubes::storage::{InstallInput, Request};
    Ok(match wire {
        WorkerRequest::Snapshot { domain } => Request::Snapshot {
            target: domain.to_string(),
        },
        WorkerRequest::Install {
            domain,
            pool,
            volumes,
            expected,
        } => Request::Install(InstallInput {
            target: domain.to_string(),
            pool: pool.into_pool()?,
            definitions: volumes
                .into_iter()
                .map(ImmutableVolumeDeclaration::into_definition)
                .collect::<Result<_>>()?,
            expected: Box::new(expected.0),
        }),
    })
}

/// Installed policy supplied directly to the Qubes adapter; the plugin JSON dispatcher is separate.
#[cfg(feature = "qubes")]
pub(crate) struct ObjectsPolicy;

#[cfg(feature = "qubes")]
impl airlock_qubes::storage::Policy for ObjectsPolicy {
    fn authorize(
        &self,
        input: airlock_qubes::storage::InstallInput,
        observed: &airlock_machine_core::qubes_snapshot::Snapshot,
    ) -> Result<airlock_deployment_core::attachment::CheckedInstallation> {
        ensure!(
            observed == input.expected.as_ref(),
            "Qubes storage changed since it was inspected"
        );
        let before = Snapshot(observed.clone());
        attachment::checked(
            &input.target.parse()?,
            &before,
            input.pool,
            input.definitions,
        )
    }

    fn verify(
        &self,
        installation: &airlock_deployment_core::attachment::CheckedInstallation,
        observed: &airlock_machine_core::qubes_snapshot::Snapshot,
    ) -> Result<()> {
        let after = Snapshot(observed.clone());
        attachment::check_after(installation, &after)
    }
}

/// Repeat semantic checks while Qubes holds its database lock and return only checked fields.
pub(super) fn authorize_install<'a>(
    domain: &GuestName,
    pool: WirePool,
    volumes: &[ImmutableVolumeDeclaration],
    observed: &'a Snapshot,
) -> Result<WorkerRequest<&'a Snapshot>> {
    attachment::Installation::new(domain, observed, pool, volumes)?.wire()
}

/// Refuse database publication if the adapter changed either writable volume or its isolation.
pub(super) fn verify_installed(
    domain: &GuestName,
    pool: WirePool,
    volumes: &[ImmutableVolumeDeclaration],
    before: &Snapshot,
    after: &Snapshot,
) -> Result<()> {
    attachment::Installation::new(domain, before, pool, volumes)?.check_after(after)
}

fn install_shared(
    target: &Target,
    admission: &GenerationReceipt,
    inspected: &Snapshot,
    source: &str,
    daemon: DaemonCommand,
) -> Result<InstalledStorageReceipt> {
    let configs = shared_configs(target, admission, None)?;
    let frontends = [
        ("store", target.device.as_str()),
        ("store-data", target.blob_device.as_str()),
    ];
    inspected.frontends(
        configs.iter().map(|config| config.name.as_str()),
        &frontends,
    )?;
    let created = configs
        .iter()
        .map(|config| config.name.as_str())
        .filter(|name| inspected.volume(name).is_none())
        .map(str::to_owned)
        .collect();
    let pool_created = !inspected.pools.contains_key(&target.pool_name);
    let ((), restarted, was_active) = with_qubesd_stopped(&integration_root(), daemon, || {
        let _lock = PoolLock::acquire(&target.pool_root.join("admission.lock"))?;
        let retained =
            attachment::CommittedGeneration::load(target, admission.identity.generation.get())?;
        ensure!(
            retained.definitions(target)? == configs,
            "generation changed before attachment"
        );
        let before = snapshot(&target.domain)?;
        ensure!(
            &before == inspected,
            "Qubes storage changed before installation"
        );
        ensure!(
            !before.running,
            "domain started before storage installation"
        );
        let persisted = install(target, &before, &configs)?;
        persisted.frontends([], &frontends)?;
        crate::applications::offline(
            &target.pool_root,
            &runtime_namespace(target.domain.as_str()),
        )?;

        generations::switch(
            &target.pool_root,
            &runtime_namespace(target.domain.as_str()),
            admission.identity.generation.get(),
            false,
        )?;
        Ok(())
    })?;
    Ok(receipt(
        target,
        admission,
        source,
        Attachment {
            changed: true,
            pool_created,
            created,
            restarted,
            was_active,
        },
    ))
}

#[derive(Default)]
struct Attachment {
    // Whether the Qubes definition changed during this invocation.
    changed: bool,
    // Whether this invocation registered the immutable closure pool.
    pool_created: bool,
    // Volume keys absent before the update; replacements are not creations.
    created: Vec<String>,
    // Whether qubesd was restored after an offline configuration update.
    restarted: bool,
    // Whether the daemon was active before this invocation stopped it.
    was_active: bool,
}

fn receipt(
    target: &Target,
    admission: &GenerationReceipt,
    source: &str,
    outcome: Attachment,
) -> InstalledStorageReceipt {
    let mut identity = admission.identity.clone();
    identity.source = source.into();
    let observations = InstallationObservations {
        volume: Some("store".into()),
        read_only: Some(true),
        metadata_changed: Some(outcome.changed),
        qubesd_was_active: Some(outcome.was_active),
        pool: Some(target.pool_name.clone()),
        pool_created: Some(outcome.pool_created),
        pool_root: Some(target.pool_root.clone()),
        manifest: Some(admission.manifest.clone()),
        metadata_image: Some(admission.metadata_image.clone()),
        blob_logical_size: Some(admission.blob_logical_size),
        approval_source: Some(admission.approval_source.clone()),
        engine_current_generation: outcome.changed.then_some(identity.generation),
    };
    InstalledStorageReceipt {
        schema: InstallationSchema::V1,
        domain: target.domain.clone(),
        identity,
        qubesd_restart_required: outcome.changed && !outcome.restarted,
        qubesd_restarted: outcome.restarted,
        volume_created: !outcome.created.is_empty(),
        volumes_created: Some(outcome.created),
        view_created: admission.view_created,
        closure_hash: Some(admission.closure_hash.clone()),
        view_image: admission.view_image.clone(),
        image: admission.image.clone(),
        blob_map: Some(admission.blob_map.to_string_lossy().into_owned()),
        blob_volume: admission.blob_volume.clone(),
        observations,
        measurements: admission.measurements.clone(),
        evidence: admission.evidence.clone(),
    }
}

/// Recheck the installed Qubes pair and the selected software separately. The
/// caller holds the admission lock and has authenticated both generation IDs.
pub(crate) fn application_receipt(
    root: &Path,
    guest: GuestName,
    configured: GenerationId,
    selected: GenerationId,
) -> Result<InstalledStorageReceipt> {
    let target = Target {
        domain: guest,
        pool_name: "airlock-closure".into(),
        pool_root: root.into(),
        device: guest_store_layout::DEVICE.into(),
        blob_device: guest_store_layout::BLOB_DEVICE.into(),
        mountpoint: guest_store_layout::MOUNTPOINT.into(),
    };
    let namespace = runtime_namespace(target.domain.as_str());
    let vm = snapshot(&target.domain)?;
    vm.verify_isolation()?;
    vm.verify_pool(&target)?;
    vm.frontends(
        [],
        &[
            ("store", &target.device),
            ("store-data", &target.blob_device),
        ],
    )?;
    let declaration = generations::load(root, root, &namespace, configured.get())?;
    ensure!(
        vm.running && vm.matches(&shared_configs(&target, &declaration, None)?),
        "running Qubes boot declaration changed"
    );
    let active = generations::load(root, root, &namespace, selected.get())?;
    Ok(receipt(
        &target,
        &active,
        &active.identity.source,
        Attachment::default(),
    ))
}

fn builder_configs(
    target: &Target,
) -> Result<Option<([ImmutableVolumeDeclaration; 2], BuilderDescriptor)>> {
    let _lock = PoolLock::acquire(&target.pool_root.join("admission.lock"))?;
    builder::volume_configs(
        &target.pool_root,
        &target.pool_root,
        &target.pool_name,
        target.domain.as_str(),
    )
}

fn check_builder(
    target: &Target,
    vm: &Snapshot,
    configs: &[ImmutableVolumeDeclaration],
    descriptor: &BuilderDescriptor,
) -> Result<bool> {
    for volume in &vm.volumes {
        ensure!(
            !volume.name.starts_with("builder-")
                || attachment::builder_frontends()
                    .iter()
                    .any(|&(name, _)| name == volume.name),
            "unsupported builder volume: {}",
            volume.name
        );
    }
    let attached = configs
        .iter()
        .filter(|config| vm.volume(&config.name).is_some())
        .count();
    ensure!(
        attached == 0 || attached == configs.len(),
        "incomplete persistent builder volume configuration"
    );
    if attached == 0 || vm.matches(configs) {
        return Ok(attached != 0);
    }

    // A changed pair must be one complete, authenticated predecessor. Matching
    // its generation/digest alone must not excuse writable or redirected volumes.
    let current = &vm
        .volume(airlock_deployment_core::attachment::Slot::BuilderStore.name())
        .context("missing builder metadata")?
        .config;
    #[derive(Deserialize)]
    struct PreviousCoordinates {
        // Qubes persists generations as decimal text.
        generation: String,
        // Closure identity checked against the descriptor's authorized history.
        closure_hash: ClosureHash,
    }

    let coordinates = PreviousCoordinates::deserialize(current)?;
    let generation: GenerationId = coordinates.generation.parse()?;
    let predecessor = descriptor
        .identity
        .predecessors()
        .iter()
        .find(|old| old.generation == generation && old.closure_hash == coordinates.closure_hash)
        .context("unapproved persistent builder base transition")?;
    let _lock = PoolLock::acquire(&target.pool_root.join("admission.lock"))?;
    let domain = format!("{domain}-build-store", domain = target.domain);
    let manifest = records::load_generation(&target.pool_root, &domain, generation.get())?;
    let base = manifest
        .details
        .builder
        .as_ref()
        .context("missing builder predecessor")?;
    ensure!(
        predecessor.closure_hash == base.identity.closure_hash
            && predecessor.registration_sha256 == base.identity.registration_sha256,
        "builder predecessor registration binding mismatch"
    );
    let previous = builder::configs_for_generation(
        &target.pool_root,
        &target.pool_root,
        &target.pool_name,
        &domain,
        &manifest,
    )?;
    ensure!(
        vm.matches(&previous),
        "builder volumes do not match one complete immutable predecessor"
    );
    Ok(true)
}

fn ensure_builder(target: &Target, daemon: DaemonCommand) -> Result<Attachment> {
    let prepared = builder_configs(target)?;
    let vm = snapshot(&target.domain)?;
    let Some((configs, descriptor)) = prepared else {
        ensure!(
            !vm.volumes
                .iter()
                .any(|volume| volume.name.starts_with("builder-")),
            "attached builder volumes have no authenticated descriptor"
        );
        return Ok(Attachment::default());
    };
    let attached = check_builder(target, &vm, &configs, &descriptor)?;
    let frontends = attachment::builder_frontends();
    vm.frontends(
        configs.iter().map(|config| config.name.as_str()),
        &frontends,
    )?;
    let unchanged = vm.matches(&configs);
    if attached && vm.running {
        return Ok(Attachment::default());
    }
    if unchanged {
        let _lock = PoolLock::acquire(&target.pool_root.join("admission.lock"))?;
        // The image already attached this exact successor. Releasing old pool pins
        // changes no Qubes configuration and must not interrupt unrelated RPCs.
        let current = snapshot(&target.domain)?;
        ensure!(
            current.matches(&configs),
            "builder volumes changed before completing handoff"
        );
        current.frontends([], &frontends)?;
        if !current.running {
            builder::release_predecessors(&target.pool_root, target.domain.as_str(), &descriptor)?;
        }
        return Ok(Attachment::default());
    }
    ensure!(
        !vm.running,
        "stop {} before attaching its persistent builder base",
        target.domain
    );

    let created = configs
        .iter()
        .filter(|config| vm.volume(&config.name).is_none())
        .map(|config| config.name.clone())
        .collect();
    let ((), restarted, was_active) = with_qubesd_stopped(&integration_root(), daemon, || {
        let _lock = PoolLock::acquire(&target.pool_root.join("admission.lock"))?;
        let (current, current_descriptor) = builder::volume_configs(
            &target.pool_root,
            &target.pool_root,
            &target.pool_name,
            target.domain.as_str(),
        )?
        .context("builder base disappeared before attachment")?;
        ensure!(current == configs, "builder base changed before attachment");
        ensure!(
            current_descriptor == descriptor,
            "builder descriptor changed before attachment"
        );
        let before = snapshot(&target.domain)?;
        ensure!(
            before == vm,
            "Qubes storage changed before builder installation"
        );
        ensure!(
            !before.running,
            "builder started before completing its handoff"
        );
        let persisted = install(target, &before, &configs)?;
        persisted.frontends([], &frontends)?;

        builder::release_predecessors(&target.pool_root, target.domain.as_str(), &descriptor)?;
        Ok(())
    })?;
    Ok(Attachment {
        changed: true,
        created,
        restarted,
        was_active,
        ..Default::default()
    })
}

/// One host-wide namespace serializes qubesd updates across every closure pool.
pub(super) fn integration_root() -> PathBuf {
    std::env::var_os("AIRLOCK_QUBES_STORAGE_STATE")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("/var/lib/airlock/qubes-storage"))
}

#[derive(PartialEq, Eq)]
enum DaemonState {
    // Neither an inactive nor a failed service is serving the Qubes database.
    Offline,
    // Startup completed and the daemon is available to its clients.
    Active,
    // A start, stop, reload or maintenance transition has not completed.
    Changing,
}

fn daemon_state() -> Result<DaemonState> {
    match super::exec::qubesd_state()?.trim() {
        "inactive" | "failed" => Ok(DaemonState::Offline),
        "active" => Ok(DaemonState::Active),
        "activating" | "deactivating" | "reloading" | "maintenance" | "refreshing" => {
            Ok(DaemonState::Changing)
        }
        state => Err(anyhow!("unknown qubesd service state: {state:?}")),
    }
}

fn active() -> Result<bool> {
    if let Ok(forced) = std::env::var("AIRLOCK_NIX_DOMAIN_STORAGE_QUBESD_ACTIVE") {
        return match forced.as_str() {
            "1" | "true" | "yes" => Ok(true),
            "0" | "false" | "no" => Ok(false),
            _ => Err(anyhow!("invalid qubesd state override")),
        };
    }
    Ok(daemon_state()? != DaemonState::Offline)
}

fn systemctl(request: DaemonAction, daemon: DaemonCommand) -> Result<()> {
    let [action, service] = request.arguments();
    #[derive(Serialize)]
    struct ServiceEvent<'a> {
        /// Phase of the systemd command.
        event: &'static str,
        /// Service whose state is being transitioned.
        service: &'static str,
        /// Requested systemctl subcommand.
        action: &'a str,
    }

    let mut event = ServiceEvent {
        event: "service-command-start",
        service,
        action,
    };
    eprintln!("{}", serde_json::to_string(&event)?);
    let result = daemon(request);
    event.event = if result.is_ok() {
        "service-command-finish"
    } else {
        "service-command-error"
    };
    eprintln!("{}", serde_json::to_string(&event)?);
    result?;
    let expected = if matches!(request, DaemonAction::Stop) {
        DaemonState::Offline
    } else {
        DaemonState::Active
    };
    ensure!(
        daemon_state()? == expected,
        "qubesd did not reach its requested {action} state"
    );
    Ok(())
}

#[derive(Deserialize, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
struct RestartIntent {
    // Systemd unit to restore after interruption.
    service: String,
    // Whether recovery must start the unit.
    restore: bool,
}

impl RestartIntent {
    fn qubesd() -> Self {
        Self {
            service: "qubesd.service".into(),
            restore: true,
        }
    }
}

/// Restore a daemon left stopped by an interrupted storage update, even on a no-op retry.
pub(super) fn restore_daemon(state_root: &Path, daemon: DaemonCommand) -> Result<()> {
    let pending = state_root.join("qubesd-restart.json");
    if !pending.try_exists()? {
        return Ok(());
    }
    let intent: RestartIntent = crate::state::read(&pending)?;
    ensure!(
        intent == RestartIntent::qubesd(),
        "invalid qubesd restart intent"
    );
    systemctl(DaemonAction::Start, daemon)?;
    fs::remove_file(&pending)?;
    sync_dir(pending.parent().context("restart record has no parent")?)
}

fn with_qubesd_stopped<T>(
    state_root: &Path,
    daemon: DaemonCommand,
    operation: impl FnOnce() -> Result<T>,
) -> Result<(T, bool, bool)> {
    let pending = state_root.join("qubesd-restart.json");
    let was_active = active()?;
    let interrupted = pending.try_exists()?;
    if !was_active && !interrupted {
        return operation().map(|result| (result, false, false));
    }
    // Persist restart intent before stopping the daemon, so a retried operation
    // also restores it after a previous process was interrupted.
    write(&pending, &RestartIntent::qubesd(), 0o600)?;
    let stopped = if was_active {
        systemctl(DaemonAction::Stop, daemon)
    } else {
        Ok(())
    };
    // Even a failed or timed-out stop may have taken effect. Always request start.
    let result = stopped.and_then(|()| operation());
    let restarted = systemctl(DaemonAction::Start, daemon).and_then(|()| {
        fs::remove_file(&pending)?;
        sync_dir(pending.parent().context("restart record has no parent")?)
    });
    match (result, restarted) {
        (Ok(value), Ok(())) => Ok((value, true, true)),
        (Err(error), Ok(())) => Err(error),
        (Ok(_), Err(error)) => {
            Err(error.context("storage updated but qubesd could not be restored"))
        }
        (Err(error), Err(restart)) => Err(anyhow!(
            "{error:#}; additionally could not restore qubesd: {restart:#}"
        )),
    }
}
