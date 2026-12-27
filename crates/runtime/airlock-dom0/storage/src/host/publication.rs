//! Host publication owns a retained generation until every requested boot
//! record is visible. A retry must authenticate the same intent and generation.

use super::*;
use airlock_nix_core::identity::FileHash;
use records::transaction::{PoolTransaction, Status};
use serde::Deserialize;

/// Admit a builder registration with no boot selection rights.
pub(crate) fn admit_registered(
    root: &Path,
    domain: &str,
    system: &str,
    registration: &str,
    incremental: bool,
    previous: Option<&ViewBinding>,
) -> Result<generations::AdmittedGeneration> {
    let paths = registered_paths(system, registration)?;
    admit(
        root,
        domain,
        system,
        Registered {
            text: registration,
            paths,
            boot: None,
        },
        incremental,
        previous,
    )
}

fn registered_paths(system: &str, registration: &str) -> Result<Vec<String>> {
    let paths = crate::registration::parse(registration)?;
    ensure!(
        paths.contains_key(system),
        "system missing from host/builder registration"
    );
    Ok(paths.into_keys().collect())
}

struct Registered<'a> {
    // Exact dump that supplied this inventory.
    text: &'a str,
    // Sorted object roots from the validated registration.
    paths: Vec<String>,
    // Only a dom0 publication can create boot choices.
    boot: Option<&'a BootPlan>,
}

fn admit(
    root: &Path,
    domain: &str,
    system: &str,
    input: Registered<'_>,
    incremental: bool,
    previous: Option<&ViewBinding>,
) -> Result<generations::AdmittedGeneration> {
    let Registered {
        text: registration,
        paths,
        boot,
    } = input;
    generations::admit_paths(
        &Admission {
            pool: root,
            domain,
            system,
            source: Path::new("/nix/store"),
            source_identity: "host-publication",
            root_source: "",
            kernel: "",
            physical: Path::new("/nix/store"),
            segment_target: SEGMENT_TARGET,
            verification: if incremental { "incremental" } else { "tree" },
            approved_by: "dom0",
            approval_source: "host-publication",
            activate: false,
            retain: true,
            previous_index: previous,
            device: guest_store_layout::DEVICE,
            blob_device: guest_store_layout::BLOB_DEVICE,
            mountpoint: guest_store_layout::MOUNTPOINT,
        },
        paths,
        Some(registration),
        boot,
    )
}

/// All systems that must be bootable from one registered host view.
#[derive(Clone, Deserialize, Serialize, PartialEq, Eq)]
pub(crate) struct BootPlan {
    // Primary owner of this publication.
    system: StorePath,
    // Complete deduplicated inventory, including the primary.
    choices: BTreeSet<StorePath>,
    // Registration authenticated before reserving any storage.
    registration_sha256: FileHash,
}

#[derive(Deserialize, Serialize)]
struct Pending {
    // Approved boot set for this specific generation.
    plan: BootPlan,
    // Owning generation admission journal.
    transaction: String,
    // Positive number reserved by that journal.
    generation: u64,
}

impl BootPlan {
    fn path(&self, root: &Path) -> Result<PathBuf> {
        let name = entry(self.system.as_str())?;
        let path = root.join("host/pending").join(format!("{name}.json"));
        pool_path(root, &path)?;
        Ok(path)
    }

    /// Bind the retry record before the generation decision becomes irreversible.
    pub(crate) fn reserve(
        &self,
        root: &Path,
        id: &str,
        generation: u64,
        registration: &FileHash,
    ) -> Result<()> {
        ensure!(
            registration == &self.registration_sha256,
            "registration changed during admission"
        );
        let path = self.path(root)?;
        ensure!(!path.try_exists()?, "host publication already pending");
        write(
            &path,
            &Pending {
                plan: self.clone(),
                transaction: id.to_owned(),
                generation,
            },
            0o600,
        )
    }

    fn clear(&self, root: &Path) -> Result<()> {
        let path = self.path(root)?;
        if path.try_exists()? {
            remove(&path)?;
            sync_dir(path.parent().context("missing intent directory")?)?;
        }
        Ok(())
    }

    fn resume(&self, root: &Path) -> Result<Option<u64>> {
        let path = self.path(root)?;
        if !path.try_exists()? {
            return Ok(None);
        }
        let pending: Pending = read(&path)?;
        let id = component(&pending.transaction)?;
        let journal = root.join("transactions").join(format!("{id}.json"));
        let mut tx = PoolTransaction::read(root, &journal)?;
        let number = pending.generation;
        tx.check_generation(id, "dom0", number)?;
        ensure!(
            pending.plan.system == self.system,
            "wrong host publication owner"
        );
        let protected = records::current(root, "dom0")? == Some(number)
            || records::running_refs(root)?
                .iter()
                .any(|(_, r)| r.domain == "dom0" && r.generation.get() == number);
        let mut repair = records::GenerationRecovery::inspect(root, &tx, protected)?;
        if tx.status == Status::Committed {
            ensure!(
                &pending.plan == self,
                "interrupted host publication differs from request"
            );
            repair.finish(root, &journal, &mut tx)?;
            return Ok(Some(number));
        }
        if tx.status == Status::Preparing {
            repair.cancel(&journal, &mut tx)?;
        }
        ensure!(
            repair.step() == airlock_deployment_core::storage::generation::Step::Discard,
            "host generation cannot be discarded"
        );
        if repair.directory()?.try_exists()? {
            records::forget(root, "dom0", number, "interrupted-host")?;
        }
        self.clear(root)?;
        Ok(None)
    }

    fn verify(&self, root: &Path) -> Result<ValidatedHost> {
        let checked = validate(root, root, self.system.as_str(), false)?;
        let expected = checked.receipt();
        let pending = self.path(root)?;
        if pending.try_exists()? {
            let saved: Pending = read(&pending)?;
            let manifest: GenerationManifest = read(&expected.manifest)?;
            ensure!(
                saved.plan == *self
                    && saved.generation == expected.generation.get()
                    && saved.transaction == manifest.transaction,
                "boot record differs from pending publication"
            );
        }

        self.check_choices(root, &checked)?;
        sync_dir(&root.join("host/boots"))?;
        sync_dir(&root.join("host"))?;
        self.clear(root)?;
        Ok(checked)
    }

    fn check_choices(&self, root: &Path, checked: &ValidatedHost) -> Result<()> {
        let mut expected = checked.receipt().clone();
        ensure!(
            expected.registration_sha256 == self.registration_sha256,
            "published registration differs from request"
        );
        for choice in &self.choices {
            ensure!(
                checked.paths.contains(choice.as_str()),
                "boot choice outside host inventory"
            );
            let path = boot_record_path(root, choice.as_str())?;
            let saved = read_boot_record(root, &path)?;
            expected.system = choice.clone();
            ensure!(
                saved.binding()? == expected.binding()?,
                "inconsistent host boot set"
            );
        }
        Ok(())
    }

    fn expose(&self, root: &Path, mut record: HostReceipt) -> Result<()> {
        let host = root.join("host");
        let boots = host.join("boots");
        if self.choices.len() == 1 {
            write(
                &boot_record_path(root, self.system.as_str())?,
                &record,
                0o644,
            )?;
        } else {
            // A fresh image is the only multi-choice producer. Stage siblings
            // beside the final directory and expose the set with one rename.
            let stage = tempfile::tempdir_in(&host)?;
            fs::set_permissions(
                stage.path(),
                std::os::unix::fs::PermissionsExt::from_mode(0o755),
            )?;
            for choice in &self.choices {
                record.system = choice.clone();
                let name = entry(choice.as_str())?;
                write(&stage.path().join(format!("{name}.json")), &record, 0o644)?;
                failpoint("host-after-staged-choice")?;
            }
            sync_dir(stage.path())?;
            fs::rename(stage.path(), &boots)?;
            sync_dir(&host)?;
        }
        failpoint("host-after-boot-record")
    }
}

/// Resume a matching host intent or publish a new retained boot set.
pub(crate) fn publish(
    root: &Path,
    system: &str,
    registration: &str,
    systems: &[String],
    incremental: bool,
) -> Result<ValidatedHost> {
    let paths = registered_paths(system, registration)?;
    let choices = systems
        .iter()
        .map(String::as_str)
        .chain(std::iter::once(system))
        .map(str::parse)
        .collect::<Result<BTreeSet<StorePath>, _>>()?;
    ensure!(
        choices.iter().all(|choice| paths
            .binary_search_by(|p| p.as_str().cmp(choice.as_str()))
            .is_ok()),
        "host boot choice absent from admitted closure"
    );
    let plan = BootPlan {
        system: system.parse()?,
        choices,
        registration_sha256: hex(&Sha256::digest(registration)).parse()?,
    };
    let boots = root.join("host/boots");
    pool_path(root, &boots)?;
    let primary = boot_record_path(root, system)?;
    pool_path(root, &primary)?;
    if primary.try_exists()? {
        return plan.verify(root);
    }
    ensure!(
        plan.choices.len() == 1 || children(&boots)?.is_empty(),
        "cannot replace existing host boot set"
    );

    let number = match plan.resume(root)? {
        Some(number) => number,
        None => {
            let running = root.join("host/running.json");
            let previous = if running.try_exists()? {
                let running: HostReceipt = read(&running)?;
                let old = validate(root, root, running.system.as_str(), false)?;
                ensure!(
                    running.binding()? == old.receipt().binding()?,
                    "running host receipt differs from its retained record"
                );
                Some(
                    read::<GenerationManifest>(&old.receipt().manifest)?
                        .store
                        .binding,
                )
            } else {
                None
            };

            admit(
                root,
                "dom0",
                system,
                Registered {
                    text: registration,
                    paths,
                    boot: Some(&plan),
                },
                incremental,
                previous.as_ref(),
            )?
            .identity
            .generation
            .get()
        }
    };
    let manifest = records::load_generation(root, "dom0", number)?;
    let generation = manifest.generation;
    let manifest_path = records::manifest_path(root, "dom0", number)?;
    let registration_path = manifest_path.with_file_name("registration");
    pool_path(root, &registration_path)?;
    ensure!(
        manifest.system == plan.system
            && manifest.details.registration_sha256.as_ref() == Some(&plan.registration_sha256)
            && hash(&registration_path)? == plan.registration_sha256.as_str()
            && manifest.retention.as_ref().is_some_and(|pin| pin.retain),
        "host generation differs from publication intent"
    );
    let store = manifest.store;
    let metadata_image = store
        .binding
        .canonical_metadata_image
        .context("host metadata image missing")?;
    let blob_map = store.binding.canonical_blob_map;
    let record = HostReceipt {
        schema: airlock_machine_core::host_store::HostSchema::V1,
        system: system.parse()?,
        generation,
        manifest: manifest_path.clone(),
        registration: manifest_path
            .parent()
            .context("missing manifest parent")?
            .join("registration"),
        registration_sha256: plan.registration_sha256.clone(),
        metadata_image_sha256: hash(&metadata_image)?.parse()?,
        metadata_image,
        blob_map_sha256: hash(&blob_map)?.parse()?,
        blob_map,
        closure_hash: store
            .closure_hash
            .context("host closure identity missing")?,
        retired: None,
        timings: None,
        extensions: BTreeMap::new(),
    };

    records::running(root, "dom0", generation.get(), "host-retained", true)?;
    let map: views::MapRows = read(&record.blob_map)?;
    let mut durable: BTreeSet<PathBuf> =
        map.extents.iter().map(|e| e.segment_blob.clone()).collect();
    durable.extend([
        record.registration.clone(),
        record.metadata_image.clone(),
        record.blob_map.clone(),
    ]);
    for path in durable {
        File::open(path)?.sync_all()?;
    }
    failpoint("host-before-boot-record")?;
    plan.expose(root, record)?;
    plan.verify(root)
}

/// Authenticate the entire installed boot set against one retained primary.
/// Sibling records must be identical except for the selected system.
pub(crate) fn verified_seed(root: &Path) -> Result<ValidatedHost> {
    let aliases = root.join("host/aliases.json");
    pool_path(root, &aliases)?;
    let aliases: HostAliases = read(&aliases)?;
    let paths = children(&root.join("host/boots"))?;
    let first = read_boot_record(root, paths.first().context("empty host boot set")?)?;
    let manifest = records::load_generation(root, "dom0", first.generation.get())?;
    let system = manifest.system;
    let choices = boot_choices(system.as_str(), &aliases)?;
    ensure!(
        paths.len() == choices.len() && children(&root.join("host/pending"))?.is_empty(),
        "incomplete host boot publication"
    );
    let plan = BootPlan {
        system,
        choices,
        registration_sha256: manifest
            .details
            .registration_sha256
            .context("unregistered host publication")?,
    };
    let checked = validate(root, Path::new(POOL), plan.system.as_str(), false)?;
    plan.check_choices(root, &checked)?;
    Ok(checked)
}

/// Derive every bootable system from specialisations of the exact primary.
pub(crate) fn boot_choices(system: &str, choices: &HostAliases) -> Result<BTreeSet<StorePath>> {
    for alias in choices.keys() {
        let specialisation = alias
            .strip_prefix(system)
            .and_then(|suffix| suffix.strip_prefix("/specialisation/"))
            .context("boot alias must belong to the configured host system")?;
        component(specialisation)?;
    }
    let mut systems: BTreeSet<_> = choices.values().cloned().collect();
    systems.insert(system.parse()?);
    Ok(systems)
}
