//! Validate the complete input set before constructing the builder image.
//! Publication orders durable metadata, the generation manifest and every
//! consumer pin before the shared descriptor becomes discoverable.
use super::{bound_base, descriptor_path};
use crate::{fs::*, records, records::manifest::GenerationManifest, registration};
use airlock_nix_core::{
    build_cache::{
        BuilderDescriptor, BuilderIdentity, BuilderPredecessor, BuilderSchema, BuilderSeed,
        OfflineInputs,
    },
    builder_store::{DOMAIN, Role},
    identity::FileHash,
    store_path::StorePath,
};
use anyhow::{Context, Result, ensure};
use sha2::{Digest, Sha256};
use std::{
    collections::{BTreeMap, BTreeSet},
    fs::{self, File},
    os::unix::fs::PermissionsExt,
    path::Path,
};

/// Capture both files from one source. The seed describes the original
/// registration, which later extensions can grow without editing either file.
pub(super) struct Metadata {
    // Original image roots and provenance.
    seed: Option<BuilderSeed>,
    // Exact flake input bytes covered by the builder identity.
    offline: Option<Vec<u8>>,
}

impl Metadata {
    pub(super) fn load(directory: &Path) -> Result<Self> {
        let offline = directory.join("flake-inputs.json");
        Ok(Self {
            seed: crate::state::optional(&directory.join("build-seed.json"))?,
            offline: offline
                .try_exists()?
                .then(|| fs::read(offline))
                .transpose()?,
        })
    }

    pub(super) fn offline_hash(&self) -> Result<Option<FileHash>> {
        Ok(self
            .offline
            .as_ref()
            .map(|bytes| hex(&Sha256::digest(bytes)).parse())
            .transpose()?)
    }

    pub(super) fn matches(&self, directory: &Path) -> Result<bool> {
        let old = Self::load(directory)?;
        Ok(self.offline == old.offline
            && serde_json::to_value(&self.seed)? == serde_json::to_value(&old.seed)?)
    }

    fn validate(&self, expected: &BTreeSet<&str>) -> Result<()> {
        if let Some(seed) = &self.seed {
            ensure!(
                !seed.inputs.roots.is_empty()
                    && seed
                        .inputs
                        .roots
                        .iter()
                        .all(|path| expected.contains(path.as_str())),
                "seed inputs are absent from builder registration"
            );
        }
        let offline = self
            .offline
            .as_deref()
            .map(serde_json::from_slice::<OfflineInputs>)
            .transpose()?;
        let frozen = self
            .seed
            .as_ref()
            .and_then(|seed| seed.inputs.provenance.offline_inputs.as_ref());
        if let Some(inputs) = frozen {
            ensure!(
                inputs == &offline,
                "evaluation seed differs from frozen builder inputs"
            );
        }
        if let Some(manifest) = offline {
            ensure!(!manifest.inputs.is_empty(), "empty offline inputs");
            if let Some(output) = &manifest.evaluation_seed {
                ensure!(
                    frozen.is_some()
                        && self
                            .seed
                            .as_ref()
                            .is_some_and(|seed| seed.inputs.roots.contains(output)),
                    "evaluation seed is not a frozen builder root"
                );
            }
            for source in manifest.inputs.values() {
                ensure!(
                    expected.contains(source.object().as_str()),
                    "offline input absent from builder base"
                );
            }
        }

        Ok(())
    }
}

/// A new image establishes its consumers. A successor must retain all of them.
enum Origin<'a> {
    Initial(&'a BTreeSet<Role>),
    Successor(&'a BuilderDescriptor),
}

pub(crate) fn prepare(
    root: &Path,
    path: &Path,
    source: &Path,
    consumers: &BTreeSet<Role>,
) -> Result<BuilderDescriptor> {
    publish(
        root,
        path,
        source,
        Metadata::load(source)?,
        Origin::Initial(consumers),
    )
}

pub(super) fn successor(
    root: &Path,
    path: &Path,
    metadata: Metadata,
    previous: &BuilderDescriptor,
) -> Result<BuilderDescriptor> {
    let directory = path.parent().context("missing new builder directory")?;
    publish(root, path, directory, metadata, Origin::Successor(previous))
}

fn history(
    root: &Path,
    previous: &BuilderDescriptor,
    registered: &BTreeMap<String, registration::Registration>,
) -> Result<Vec<BuilderPredecessor>> {
    previous.identity.check()?;
    let old = records::load_generation(root, DOMAIN, previous.identity.generation.get())?;
    ensure!(
        bound_base(&old)? == previous,
        "builder predecessor differs from committed base"
    );
    let old_path = &previous.metadata_image;
    pool_path(root, old_path)?;
    let old_registration = fs::read_to_string(
        old_path
            .parent()
            .context("missing builder parent")?
            .join("registration"),
    )?;
    crate::registration::require_extension(&old_registration, registered)?;
    let mut history = previous.identity.predecessors().to_vec();
    history.push(BuilderPredecessor {
        generation: previous.identity.generation,
        closure_hash: previous.identity.closure_hash.clone(),
        registration_sha256: previous.identity.registration_sha256.clone(),
        extra: BTreeMap::new(),
    });

    Ok(history)
}

/// Only these checked bytes can be written into either copy of the metadata.
struct Checked {
    // Complete, reference-closed Nix dump.
    registration: Vec<u8>,
    // Identity bound to the registration, manifest and predecessor chain.
    identity: BuilderIdentity,
    // Frozen image metadata checked against the same registration.
    metadata: Metadata,
}

impl Checked {
    fn new(
        root: &Path,
        manifest: &GenerationManifest,
        source: &Path,
        metadata: Metadata,
        origin: &Origin<'_>,
    ) -> Result<Self> {
        let registration_bytes = fs::read(source.join("registration"))?;
        let registration_text = std::str::from_utf8(&registration_bytes)?;
        let registered = registration::parse(registration_text)?;
        let expected: BTreeSet<_> = manifest
            .store
            .paths
            .as_ref()
            .context("missing builder paths")?
            .iter()
            .map(StorePath::as_str)
            .collect();
        ensure!(
            registered
                .keys()
                .map(String::as_str)
                .collect::<BTreeSet<_>>()
                == expected,
            "builder registration differs from frozen view"
        );
        if let Some(expected) = &manifest.details.registration_sha256 {
            ensure!(
                hex(&Sha256::digest(&registration_bytes)) == expected.as_str(),
                "builder registration changed after admission"
            );
        }

        metadata.validate(&expected)?;
        let predecessors = match origin {
            Origin::Initial(_) => None,
            Origin::Successor(previous) => Some(history(root, previous, &registered)?),
        };
        let identity = BuilderIdentity {
            schema: BuilderSchema::Shared,
            domain: DOMAIN.parse()?,
            generation: manifest.generation,
            closure_hash: manifest
                .store
                .closure_hash
                .clone()
                .context("missing builder closure hash")?,
            registration_sha256: hex(&Sha256::digest(&registration_bytes)).parse()?,

            flake_inputs_sha256: metadata.offline_hash()?,
            predecessors,
            extra: BTreeMap::new(),
        };
        Ok(Self {
            registration: registration_bytes,
            identity,
            metadata,
        })
    }

    fn write_inputs(&self, directory: &Path, mode: u32) -> Result<()> {
        atomic(&directory.join("registration"), &self.registration, mode)?;
        if let Some(bytes) = &self.metadata.offline {
            atomic(&directory.join("flake-inputs.json"), bytes, mode)?;
        }
        if let Some(seed) = &self.metadata.seed {
            write(&directory.join("build-seed.json"), seed, 0o444)?;
        }
        Ok(())
    }

    fn seal(
        &self,
        root: &Path,
        directory: &Path,
        manifest: &GenerationManifest,
        consumers: &BTreeSet<Role>,
    ) -> Result<BuilderDescriptor> {
        let image = directory.join("builder-store.erofs");
        fs::copy(
            manifest
                .store
                .binding
                .canonical_metadata_image
                .as_deref()
                .context("missing canonical metadata image")?,
            &image,
        )?;
        fs::set_permissions(&image, fs::Permissions::from_mode(0o644))?;
        let temporary = tempfile::tempdir_in(root.join("tmp"))?;
        fs::set_permissions(temporary.path(), fs::Permissions::from_mode(0o755))?;
        let metadata = temporary.path().join(".airlock-builder");
        mkdir(&metadata)?;

        self.write_inputs(&metadata, 0o644)?;
        write(&metadata.join("identity.json"), &self.identity, 0o644)?;
        mkdir(temporary.path().join(".links"))?;
        crate::exec::image::builder(&image, temporary.path())?;
        fs::set_permissions(&image, fs::Permissions::from_mode(0o444))?;
        File::open(&image)?.sync_all()?;
        let descriptor = BuilderDescriptor {
            consumers: consumers.clone(),
            identity: self.identity.clone(),
            metadata_image_sha256: hash(&image)?.parse()?,
            metadata_image: image,
        };

        Ok(descriptor)
    }
}

fn publish(
    root: &Path,
    path: &Path,
    source: &Path,
    metadata: Metadata,
    origin: Origin<'_>,
) -> Result<BuilderDescriptor> {
    let consumers = match &origin {
        Origin::Initial(roles) => *roles,
        Origin::Successor(previous) => &previous.consumers,
    };
    pool_path(root, path)?;
    let mut manifest: GenerationManifest = read(path)?;
    let domain = manifest.domain.clone();
    let generation = manifest.generation;
    ensure!(
        domain == DOMAIN && !consumers.is_empty(),
        "invalid shared builder seed"
    );
    ensure!(
        path == records::manifest_path(root, &domain, generation.get())?
            && records::checked_commit(root, &manifest)?,
        "builder generation is not committed"
    );

    let checked = Checked::new(root, &manifest, source, metadata, &origin)?;
    let directory = path.parent().context("missing builder directory")?;
    let descriptor = checked.seal(root, directory, &manifest, consumers)?;
    checked.write_inputs(directory, 0o444)?;
    manifest.details.builder = Some(descriptor.clone());
    manifest.details.build_seed = checked.metadata.seed;
    write(path, &manifest, 0o644)?;
    // Publish the pointer only once every independent consumer pin is durable.
    for role in consumers {
        records::running(root, &domain, generation.get(), role.pin(), true)?;
    }
    write(&descriptor_path(root), &descriptor, 0o644)?;
    Ok(descriptor)
}
