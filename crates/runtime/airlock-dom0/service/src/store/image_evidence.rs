//! Keep authenticated image inputs alive through the actual upstream builder invocation.
//! Verus checks completeness and binding; filesystem observations and faithful builder execution
//! remain trusted. File stamps detect changes between verification and launch, not future health.

use crate::store::HostReceiptExt;

use super::{
    ValidatedHost, builder, fs::*, host, prepared, records, records::manifest::GenerationManifest,
};
use airlock_deployment_core::boot::artifacts::{CheckedImage, Identity, Profile};
use airlock_machine_core::boot::artifacts::SelectedBoot;
use airlock_nix_core::admission::CheckStatus;
use anyhow::{Context, Result, ensure};
use serde::Serialize;
use std::{
    collections::BTreeMap,
    ffi::{OsStr, OsString},
    fs,
    os::unix::fs::MetadataExt,
    path::{Component, Path, PathBuf},
    process::Command,
};

#[derive(PartialEq, Eq)]
struct Stamp {
    // Filesystem and inode distinguish replaced objects with identical sizes.
    device: u64,
    // Identity within the original filesystem.
    inode: u64,
    // Length checked alongside the image fingerprint.
    bytes: u64,
    // Last content change, retaining subsecond precision.
    modified: (i64, i64),
    // Metadata changes catch renames, replacements and timestamp restoration.
    changed: (i64, i64),
    // File kind and permissions observed during verification.
    mode: u32,
}

/// Observe the same file identity before validation and immediately before execution.
fn stamp(path: &Path) -> Result<Stamp> {
    let m = fs::symlink_metadata(path)
        .with_context(|| format!("observe image input {path}", path = path.display()))?;
    Ok(Stamp {
        device: m.dev(),
        inode: m.ino(),
        bytes: m.len(),
        modified: (m.mtime(), m.mtime_nsec()),
        changed: (m.ctime(), m.ctime_nsec()),
        mode: m.mode(),
    })
}

/// Record all seed entries, including root disks deliberately excluded from duplicate byte hashing.
fn observations(
    seed: &Path,
    fingerprints: &prepared::Fingerprints,
) -> Result<BTreeMap<PathBuf, Stamp>> {
    let pool = seed.join("pool");
    ensure!(!fingerprints.is_empty(), "empty image integrity inventory");
    for relative in fingerprints.keys() {
        let relative = Path::new(relative);
        ensure!(
            !relative.is_absolute() && !relative.components().any(|c| c == Component::ParentDir),
            "image integrity path escapes seed"
        );
        let path = pool.join(relative);
        ensure!(
            fs::canonicalize(&path)?.starts_with(seed),
            "image input symlink escapes seed"
        );
    }
    std::iter::once(seed.to_owned())
        .chain(descendants(seed)?)
        .map(|path| {
            let observed = stamp(&path)?;
            Ok((path, observed))
        })
        .collect()
}

/// Canonical digest input for the integrity inventory and its ordered host bindings.
#[derive(Serialize)]
struct SeedManifestBinding<'a> {
    /// Pool file fingerprints verified against the seed.
    fingerprints: &'a prepared::Fingerprints,
    /// Exact host receipt bindings in boot-record enumeration order.
    hosts: Vec<String>,
}

/// Bind immutable wire inputs and authenticated host records without serializing evidence itself.
fn identity(
    seed: &Path,
    selection: &SelectedBoot,
    fingerprints: &prepared::Fingerprints,
    hosts: &[ValidatedHost],
) -> Result<Identity> {
    let records = hosts
        .iter()
        .map(|view| view.receipt().binding().map(|binding| binding.to_string()))
        .collect::<Result<Vec<_>>>()?;
    Ok(Identity {
        profile: selection.profile(),
        topology: crate::state::digest(selection.inputs().raw())?,
        seed: seed.to_str().context("non-UTF-8 image seed")?.into(),
        host: selection.system().to_string(),
        manifest: crate::state::digest_record(&SeedManifestBinding {
            fingerprints,
            hosts: records,
        })?,
    })
}

/// Diagnostic coordinates emitted after verifying a prepared image seed.
#[derive(Debug, Serialize)]
pub struct VerifiedImageReport {
    /// Version of the image verification reply.
    schema: &'static str,
    /// Successful verification of the selected boot profile.
    status: CheckStatus,
    /// Canonical seed path used for verification.
    seed: String,
    /// Exact selected host system path.
    host: String,
    /// Digest of the complete selected topology document.
    topology: String,
    /// Digest of the integrity inventory and host bindings.
    manifest: String,
    /// Selected normal or independent recovery boot profile.
    profile: &'static str,
    /// Number of guest boot requirements checked.
    guests: usize,
}

/// An exact seed and selected boot profile whose complete packaged inventory passed validation.
/// This is compatibility evidence, not deployment approval or a proof of future boot success.
/// Assembly relies on Nix keeping the seed immutable while the upstream builder runs.
///
/// ```compile_fail
/// use airlock_dom0_service::VerifiedImageSeed;
/// /// A saved success receipt cannot authorize assembly in a later process.
/// fn bypass() {
///     fn deserialize<T: serde::de::DeserializeOwned>() {}
///     deserialize::<VerifiedImageSeed>();
/// }
/// ```
pub struct VerifiedImageSeed {
    // Canonical source whose file identities were checked before launch.
    seed: PathBuf,
    // Complete original topology, explicit profile and selected host generation.
    selection: SelectedBoot,
    // The executable Verus gate retains all declarations and their exact binding.
    evidence: CheckedImage,
    // Authenticated host observations remain owned until the builder exits.
    hosts: Vec<ValidatedHost>,
    // File observations prevent reusing evidence after changes before launch.
    observed: BTreeMap<PathBuf, Stamp>,
}

impl VerifiedImageSeed {
    /// Authenticate the packaged files, retained host view and every selected guest's host requirements.
    /// Missing records, mismatched inventories or changing inputs reject the seed before execution.
    pub fn verify(seed: &Path, selection: SelectedBoot) -> Result<Self> {
        let seed = fs::canonicalize(seed)?;
        let pool = seed.join("pool");
        let fingerprints: prepared::Fingerprints = read(&seed.join("pool-fingerprints.json"))?;
        let observed = observations(&seed, &fingerprints)?;
        let mut hosts = Vec::new();
        for path in children(&pool.join("host/boots"))? {
            let view = host::validate_record(&pool, Path::new(host::POOL), &path, false)?;
            ensure!(
                view.pool() == pool,
                "validated host belongs to another image pool"
            );
            for record in [
                &path,
                &pool.join(view.receipt().manifest.strip_prefix(host::POOL)?),
                &pool.join(view.receipt().registration.strip_prefix(host::POOL)?),
                &pool.join(view.receipt().metadata_image.strip_prefix(host::POOL)?),
                &pool.join(view.receipt().blob_map.strip_prefix(host::POOL)?),
            ] {
                ensure!(
                    fingerprints.contains_key(
                        record
                            .strip_prefix(&pool)?
                            .to_str()
                            .context("non-UTF-8 host record")?
                    ),
                    "host evidence is absent from the image integrity inventory: {path}",
                    path = record.display()
                );
            }
            hosts.push(view);
        }
        let selected = hosts
            .iter()
            .find(|view| view.receipt().system == *selection.system())
            .context("selected host is absent from the image boot records")?;
        let requirements = selection.inputs().requirements()?;
        // Diagnostics retain the missing guest and path; the verified complete-set
        // decision below independently rejects an omitted requirement.
        for guest in requirements.guests() {
            if let Some(path) = guest.host_root() {
                ensure!(
                    selected.paths().contains(path),
                    "{name}: boot artifact absent from packaged host store: {path}",
                    name = guest.name()
                );
            }
        }
        let paths = selected.paths().iter().cloned().collect::<Vec<_>>();
        let evidence = requirements
            .check_image(identity(&seed, &selection, &fingerprints, &hosts)?, &paths)?;
        prepared::verify_files(&pool, &fingerprints, false)?;
        for path in records::manifests(&pool)? {
            let manifest: GenerationManifest = read(&path)?;
            records::verified_root_image(&pool, manifest.details.root.as_ref())?;
        }
        for role in ["usr-assistant", "sys-ctrl"] {
            if selection
                .inputs()
                .topology()
                .domains
                .keys()
                .any(|name| name.as_str() == role)
            {
                builder::volume_configs(&pool, Path::new(host::POOL), "airlock-closure", role)?;
            }
        }
        let verified = Self {
            seed,
            selection,
            evidence,
            hosts,
            observed,
        };
        verified.ensure_current()?;
        Ok(verified)
    }

    /// Report the checked coordinates for diagnostics.
    pub fn report(&self) -> VerifiedImageReport {
        let binding = self.evidence.identity();
        VerifiedImageReport {
            schema: "airlock.unified-seed-check.v2",
            status: CheckStatus::Passed,
            seed: binding.seed.clone(),
            host: binding.host.clone(),
            topology: binding.topology.clone(),
            manifest: binding.manifest.clone(),
            profile: profile(binding.profile),
            guests: self.evidence.requirements().guests().len(),
        }
    }

    /// Refuse evidence reuse after a seed file or binding changes.
    fn ensure_current(&self) -> Result<()> {
        let fingerprints: prepared::Fingerprints = read(&self.seed.join("pool-fingerprints.json"))?;
        let current_files = observations(&self.seed, &fingerprints)?;
        for (path, expected) in &self.observed {
            ensure!(
                current_files.get(path) == Some(expected),
                "verified image input changed: {path}",
                path = path.display()
            );
        }
        ensure!(
            current_files.len() == self.observed.len(),
            "verified image file set changed"
        );
        let current = identity(&self.seed, &self.selection, &fingerprints, &self.hosts)?;
        ensure!(
            self.evidence.matches(&current),
            "verified image binding changed"
        );
        Ok(())
    }

    /// Execute upstream assembly only while owning the checked seed and its unchanged binding.
    pub fn assemble(self, program: &OsStr, arguments: &[OsString]) -> Result<VerifiedImageReport> {
        self.ensure_current()?;
        let binding = self.evidence.identity();
        let status = Command::new(program)
            .args(arguments)
            .env("AIRLOCK_VERIFIED_IMAGE_SEED", &self.seed)
            .env("AIRLOCK_VERIFIED_IMAGE_HOST", &binding.host)
            .env("AIRLOCK_VERIFIED_IMAGE_TOPOLOGY", &binding.topology)
            .env("AIRLOCK_VERIFIED_IMAGE_PROFILE", profile(binding.profile))
            .status()
            .context("run upstream image assembly")?;
        ensure!(status.success(), "upstream image assembly failed: {status}");
        Ok(self.report())
    }
}

/// Encode the explicit selection only at the process/report boundary.
fn profile(profile: Profile) -> &'static str {
    match profile {
        Profile::Normal => "normal",
        Profile::Recovery => "recovery",
    }
}
