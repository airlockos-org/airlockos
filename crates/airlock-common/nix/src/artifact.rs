//! Transfer a frozen Nix closure to dom0 without giving the sender pool authority.
//! Peers negotiate missing objects, then exchange checksummed tar fragments and a bound manifest.

mod packing;
mod reuse;
mod root;

pub mod configuration;

/// Single-pass validation and reusable file metadata for package fragments.
pub mod fragment;

/// Reproducible package fragments and logical indexes cached by image builds.
pub mod cache;

/// Transport generated candidate source across the existing validation boundary.
pub mod prepared;

pub mod protocol;

mod util;

pub use root::{RootDescriptor, decode as decode_root, encode as encode_root};

pub use airlock_store_packer::{create_tar_fragment, tree_hash, validate_store_path};
pub use util::{component, entry, hex};

use crate::runtime::{process::OwnedChild, progress};
use crate::{
    admission::AdmissionReceipt,
    identity::SourceIdentity,
    path_info::{NarMetadata, PathInfo},
    store_path::StorePath,
};
use anyhow::{Context, Result, ensure};
use protocol::{
    Manifest, ManifestIdentity, MissingObjects, Object, ObjectIdentity, OfferedSource, Probe,
    ReceiverReply, Schema,
};
use serde::de::DeserializeOwned;
use std::{
    collections::{BTreeMap, BTreeSet},
    fs::{self, File},
    io::{BufRead, BufReader, Read, Write},
    path::{Path, PathBuf},
    process::{Command, Stdio},
};

/// Full artifact encoding accepted without an initial negotiation message.
pub const FULL_SCHEMA: &str = "airlock.pool-artifact.full.v2";

/// Inventory and payload encoding used for missing-object negotiation.
pub const INCREMENTAL_SCHEMA: &str = "airlock.pool-artifact.v4";

/// Request asking whether an exact previously admitted generation can be reused.
pub const PROBE_SCHEMA: &str = "airlock.pool-generation-probe.v1";

/// Receiver response specifying the package fragments and root payload still needed.
pub const REQUEST_SCHEMA: &str = "airlock.pool-artifact-request.v2";

/// Failure response delivered over the same channel as negotiation and receipts.
pub const ERROR_SCHEMA: &str = "airlock.pool-artifact-error.v1";

/// Upper bound on one protocol JSON message, checked before allocating its contents.
pub const MAX_MESSAGE: usize = 64 * 1024 * 1024;

/// Frozen source and provenance for a configuration transferred to an admission receiver.
#[derive(Clone)]
pub struct Source {
    /// VM namespace named by the already authorized deployment.
    pub domain: String,
    /// Logical NixOS system root included in the frozen closure.
    pub system: String,
    /// Logical closureInfo source containing its complete store-path list.
    pub closure_source: String,
    /// Optional immutable guest boot-disk source.
    pub root_source: String,
    /// Qubes kernel selection attached to this configuration.
    pub kernel_name: String,
    /// Committed source revision submitted for human review.
    pub source_revision: String,
    /// Dependency lock digest submitted for human review.
    pub lock_hash: String,
    /// Local directory supplying the builder's package bytes.
    pub physical_store_root: PathBuf,
    /// Nix executable used only to query existing path metadata.
    pub nix: String,
    /// Optional Nix store URI containing the frozen configuration.
    pub nix_store: Option<String>,
    /// Optional cached metadata; may contain a union of several machine closures.
    pub path_info: Option<PathInfo<NarMetadata>>,
}

/// Reject uncommitted or malformed source provenance before requesting package bytes.
pub fn validate_provenance(revision: &str, lock: &str) -> Result<()> {
    ensure!(
        [40, 64].contains(&revision.len())
            && revision
                .bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)),
        "artifact requires a committed hexadecimal revision"
    );
    ensure!(
        lock.len() == 64
            && lock
                .bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)),
        "invalid artifact lock digest"
    );
    Ok(())
}

/// Read one bounded newline-delimited protocol message without consuming following payload bytes.
pub fn read_message<T: DeserializeOwned>(input: &mut dyn BufRead) -> Result<T> {
    let mut data = Vec::new();
    let size = input
        .take(MAX_MESSAGE as u64 + 1)
        .read_until(b'\n', &mut data)?;
    ensure!(
        size <= MAX_MESSAGE && data.last() == Some(&b'\n'),
        "missing, truncated or oversized pool message"
    );
    Ok(crate::state::parse_json(
        &data,
        Path::new("pool protocol message"),
    )?)
}

/// Flush one bounded protocol message so a waiting peer can advance its state machine.
pub fn write_message(output: &mut dyn Write, value: &impl serde::Serialize) -> Result<()> {
    let mut data = serde_json::to_vec(value)?;
    data.push(b'\n');
    ensure!(data.len() <= MAX_MESSAGE, "pool message exceeds size limit");
    output.write_all(&data)?;
    output.flush()?;
    Ok(())
}

fn append<W: Write>(archive: &mut tar::Builder<W>, name: &str, path: &Path) -> Result<()> {
    let mut header = tar::Header::new_gnu();
    header.set_size(fs::metadata(path)?.len());
    header.set_mode(0o400);
    header.set_mtime(1);
    header.set_uid(0);
    header.set_gid(0);
    header.set_cksum();
    archive.append_data(&mut header, name, File::open(path)?)?;
    Ok(())
}

fn receiver_message<T: DeserializeOwned>(input: &mut dyn BufRead) -> Result<ReceiverReply<T>> {
    match read_message(input)? {
        ReceiverReply::Failure(failure) => {
            let error = failure.error;
            ensure!(
                !error.is_empty() && error.len() <= 4096,
                "invalid pool receiver error"
            );
            anyhow::bail!("pool receiver rejected admission: {error}");
        }
        message => Ok(message),
    }
}

impl Source {
    fn physical(&self, path: &str) -> Result<PathBuf> {
        // Closure descriptors and root disks may be children of store objects.
        // Package inventory roots are still checked separately by paths().
        let artifact: crate::store_path::StoreArtifact = path.parse()?;
        Ok(self
            .physical_store_root
            .join(Path::new(artifact.as_str()).strip_prefix("/nix/store")?))
    }

    fn paths(&self) -> Result<Vec<String>> {
        let source = if self.closure_source.starts_with("/nix/store/") {
            self.physical(&self.closure_source)?
        } else {
            PathBuf::from(&self.closure_source)
        };
        let path = if source.is_dir() {
            if source.join("store-paths").is_file() {
                source.join("store-paths")
            } else {
                source.join("closure/store-paths")
            }
        } else {
            source
        };
        let mut paths: Vec<_> = fs::read_to_string(path)?
            .lines()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_owned)
            .collect();
        paths.push(self.system.clone());
        paths.sort();
        paths.dedup();
        for path in &paths {
            validate_store_path(path)?;
        }
        Ok(paths)
    }

    fn root_path(&self) -> Result<Option<PathBuf>> {
        if self.root_source.is_empty() {
            return Ok(None);
        }
        let mut path = if self.root_source.starts_with("/nix/store/") {
            self.physical(&self.root_source)?
        } else {
            PathBuf::from(&self.root_source)
        };
        if path.is_dir() {
            path.push("root.img");
        }
        Ok(Some(path))
    }

    /// Decode the artifact coordinates once for probe, manifest and reuse checks.
    fn offer(&self) -> Result<OfferedSource<'_>> {
        validate_provenance(&self.source_revision, &self.lock_hash)?;
        Ok(OfferedSource {
            domain: self.domain.parse()?,
            system: self.system.parse()?,
            closure_source: self.closure_source.as_str().into(),
            root_source: self.root_source.as_str().into(),
            kernel_name: self.kernel_name.as_str().into(),
            source_revision: self.source_revision.as_str().into(),
            lock_hash: self.lock_hash.parse()?,
        })
    }

    /// Use caller-frozen build roots only on the protected build-publication channel.
    fn inventory_paths(
        &self,
        incremental: bool,
        build_paths: Option<&BTreeMap<StorePath, u64>>,
        declared: Option<&RootDescriptor>,
    ) -> Result<Manifest<'_>> {
        let source = self.offer()?;
        let paths = match build_paths {
            Some(paths) => paths.keys().cloned().collect::<Vec<_>>(),
            None => self
                .paths()?
                .into_iter()
                .map(|p| p.parse())
                .collect::<crate::Result<_>>()?,
        };
        let batches = if let Some(info) = &self.path_info {
            vec![info.clone()]
        } else {
            let mut batches = Vec::new();
            for chunk in paths.chunks(128) {
                let mut command = Command::new(&self.nix);
                if let Some(store) = &self.nix_store {
                    command.args(["--store", store]);
                }
                let output = crate::runtime::process::run(
                    command
                        .args(["path-info", "--json"])
                        .args(chunk.iter().map(StorePath::as_str)),
                    None,
                    Some(std::time::Duration::from_secs(120)),
                )?
                .checked("query artifact metadata")?;
                batches.push(crate::state::parse_json(
                    &output,
                    Path::new("nix path-info"),
                )?);
            }
            batches
        };
        let mut info = BTreeMap::new();
        for batch in batches {
            for (path, value) in batch.into_paths()? {
                ensure!(
                    info.insert(path, value).is_none(),
                    "duplicate path-info record"
                );
            }
        }
        // Both machine and single-guest deployments can seed the builder.
        // How the boot disk was identified is independent of package signatures.
        // Dom0 decides which newly admitted claims to verify after selection.
        let application_claims =
            incremental && build_paths.is_none() && paths.iter().any(StorePath::is_applications);
        let mut objects = Vec::new();
        for path in paths {
            let info = info
                .remove(&path)
                .context("closure path missing from path-info")?;
            ensure!(!info.nar_hash.is_empty(), "missing NAR hash");
            let name = entry(path.as_str())?.to_owned();
            objects.push(Object {
                identity: ObjectIdentity {
                    path,
                    fragment: format!("objects/{name}.tar"),
                    entry: name,
                    references: info.references,
                    nar_hash: info.nar_hash,
                    nar_size: info.size.nar_size,
                    signature: if application_claims {
                        protocol::binary_signature(info.signatures.as_deref()).map(str::to_owned)
                    } else {
                        None
                    },
                    extensions: BTreeMap::new(),
                },
                tree_hash: None,
                fragment_size: None,
                fragment_sha256: None,
            });
        }
        let paths: BTreeSet<_> = objects.iter().map(|object| &object.identity.path).collect();
        for object in &objects {
            ensure!(
                object
                    .identity
                    .references
                    .iter()
                    .all(|reference| paths.contains(reference)),
                "artifact closure is not reference complete"
            );
        }
        let root = if let Some(descriptor) = declared {
            ensure!(
                !self.root_source.is_empty() && build_paths.is_none(),
                "unexpected declared boot disk"
            );
            descriptor.validate()?;
            Some(descriptor.clone())
        } else {
            self.root_path()?
                .map(|path| encode_root(&path, None))
                .transpose()?
        };
        Ok(Manifest {
            identity: ManifestIdentity {
                schema: if incremental {
                    Schema::Incremental
                } else {
                    Schema::Full
                },
                source,
                root_artifact: root,
                object_count: objects.len() as u64,
                build_registration: None,
                extensions: BTreeMap::new(),
            },
            objects,
        })
    }

    fn payload<'a>(
        &self,
        output: &mut dyn Write,
        mut inventory: Manifest<'a>,
        request: Option<MissingObjects>,
    ) -> Result<Manifest<'a>> {
        let paths: BTreeSet<_> = inventory
            .objects
            .iter()
            .map(|object| object.identity.path.clone())
            .collect();
        let root_descriptor = &inventory.identity.root_artifact;
        let (missing, missing_root, reused) = if let Some(request) = request {
            ensure!(
                request.schema == Schema::Request,
                "invalid missing-object request schema"
            );
            let requested_count = request.missing.len();
            let missing: BTreeSet<_> = request.missing.into_iter().collect();
            ensure!(
                missing.len() == requested_count && missing.is_subset(&paths),
                "invalid missing-object request"
            );
            let missing_root = request.missing_root;
            ensure!(
                !missing_root || root_descriptor.is_some(),
                "unexpected root request"
            );
            let reused = request.reused_tree_hashes;
            ensure!(
                reused.keys().cloned().collect::<BTreeSet<_>>()
                    == paths.difference(&missing).cloned().collect(),
                "invalid reused-object identities"
            );
            (missing, missing_root, reused)
        } else {
            (paths, root_descriptor.is_some(), BTreeMap::new())
        };
        let mut payload_progress = progress::Span::start("sending_payload");
        let total = missing.len();
        let mut metrics = progress::Metrics::default();
        metrics.objects_total = Some(inventory.identity.object_count);
        metrics.objects_to_transfer = Some(total as u64);
        metrics.objects_reused = Some(reused.len() as u64);
        let mut objects_completed = 0;
        metrics.objects_completed = Some(objects_completed);
        payload_progress.update(metrics.clone());
        if inventory.identity.build_registration.is_some() && !reused.is_empty() {
            reuse::verify(self, &inventory.objects, &reused)?;
        }

        let temporary = tempfile::tempdir()?;
        let mut archive = tar::Builder::new(std::io::BufWriter::new(output));
        if missing_root {
            let path = temporary.path().join("root.sparse");
            let mut output = File::create(&path)?;
            ensure!(
                Some(encode_root(
                    &self.root_path()?.context("missing root source")?,
                    Some(&mut output)
                )?)
                .as_ref()
                    == root_descriptor.as_ref(),
                "root image changed during transfer"
            );
            output.flush()?;
            append(&mut archive, "root.sparse", &path)?;
            fs::remove_file(path)?;
        }
        let fragment = temporary.path().join("objects.tar");
        let mut remaining = inventory.objects.as_mut_slice();
        while let Some(object) = remaining.first_mut() {
            let path = &object.identity.path;
            if !missing.contains(path) {
                object.tree_hash = Some(reused[path].clone());
                remaining = &mut remaining[1..];
                continue;
            }

            let (mut file, lengths) = progress::phase("packing_objects", || {
                packing::pack(&self.physical_store_root, remaining, &missing, &fragment)
            })?;
            let (batch, rest) = remaining.split_at_mut(lengths.len());
            for (object, length) in batch.iter_mut().zip(lengths) {
                packing::send(&mut archive, object, &mut file, length)?;
                objects_completed += 1;
                metrics.objects_completed = Some(objects_completed);
                payload_progress.update(metrics.clone());
            }
            fs::remove_file(&fragment)?;
            remaining = rest;
        }
        let bytes = serde_json::to_vec(&inventory)?;
        ensure!(bytes.len() <= MAX_MESSAGE, "artifact manifest too large");
        let mut header = tar::Header::new_gnu();
        header.set_size(bytes.len() as u64);
        header.set_mode(0o400);
        header.set_mtime(1);
        header.set_uid(0);
        header.set_gid(0);
        header.set_cksum();
        archive.append_data(&mut header, "manifest.json", bytes.as_slice())?;
        archive.into_inner()?.flush()?;
        payload_progress.complete();
        Ok(inventory)
    }

    /// Write a complete streaming artifact without contacting dom0 or modifying a pool.
    pub fn write(&self, output: &mut dyn Write) -> Result<Manifest<'_>> {
        self.payload(output, self.inventory_paths(false, None, None)?, None)
    }

    /// Negotiate and transfer missing objects over an existing duplex admission channel.
    /// The returned receipt confirms retained admission; it never implies activation.
    pub fn transfer(
        &self,
        input: &mut dyn BufRead,
        output: &mut dyn Write,
        reuse_generation: bool,
    ) -> Result<AdmissionReceipt> {
        self.transfer_registered(
            input,
            output,
            Transfer::Guest {
                reuse_generation,
                declared: None,
            },
        )
    }

    /// Reuse missing-object negotiation while carrying exact Nix registration for a build publication.
    fn transfer_registered<T>(
        &self,
        input: &mut dyn BufRead,
        output: &mut dyn Write,
        transfer: Transfer<'_>,
    ) -> Result<T>
    where
        T: serde::de::DeserializeOwned + std::borrow::Borrow<AdmissionReceipt>,
    {
        component(&self.domain)?;
        validate_store_path(&self.system)?;
        validate_provenance(&self.source_revision, &self.lock_hash)?;

        if matches!(
            transfer,
            Transfer::Guest {
                reuse_generation: true,
                ..
            }
        ) {
            write_message(output, &Probe::new(self.offer()?))?;
            match receiver_message::<T>(input)? {
                ReceiverReply::Receipt(reply) => {
                    let receipt = self.validate_receipt(reply)?;
                    ensure!(
                        receipt.borrow().generation_reused == Some(true),
                        "invalid generation reuse response"
                    );
                    return Ok(receipt);
                }
                ReceiverReply::ProbeMiss(miss) => {
                    ensure!(!miss.reuse, "invalid generation reuse response");
                }
                _ => anyhow::bail!("invalid generation reuse response"),
            }
        }
        let (registration, build_paths, declared) = match transfer {
            Transfer::Guest { declared, .. } => (None, None, declared),
            Transfer::Build {
                request,
                registration,
            } => (Some(registration), Some(&request.paths), None),
        };
        let mut inventory = progress::phase("inventory", || {
            self.inventory_paths(true, build_paths, declared)
        })?;
        inventory.identity.build_registration = registration.map(str::to_owned);
        write_message(output, &inventory)?;
        let request = progress::phase("negotiating_objects", || -> Result<MissingObjects> {
            match receiver_message::<T>(input)? {
                ReceiverReply::Missing(request) => Ok(request),
                _ => anyhow::bail!("invalid missing-object response"),
            }
        })?;
        let manifest = self.payload(output, inventory, Some(request))?;
        output.flush()?;
        let receipt: T = progress::phase("awaiting_dom0_admission", || {
            match receiver_message::<T>(input)? {
                ReceiverReply::Receipt(reply) => self.validate_receipt(reply),
                _ => anyhow::bail!("invalid pool admission receipt"),
            }
        })?;
        ensure!(
            manifest.identity.root_artifact == receipt.borrow().root_artifact,
            "admission root identity differs from transferred artifact"
        );
        Ok(receipt)
    }

    fn validate_receipt<T>(&self, reply: T) -> Result<T>
    where
        T: std::borrow::Borrow<AdmissionReceipt>,
    {
        let receipt = reply.borrow();
        let expected = SourceIdentity {
            revision: self.source_revision.parse()?,
            lock_hash: self.lock_hash.parse()?,
        };
        receipt
            .check_transfer(&self.domain.parse()?, &expected)
            .context("invalid pool admission receipt")?;
        ensure!(
            receipt.system.as_str() == self.system
                && receipt.root_source.to_str() == Some(self.root_source.as_str())
                && receipt.kernel_name == self.kernel_name,
            "invalid pool admission receipt"
        );
        Ok(reply)
    }

    /// Send through policy-controlled qrexec and require both a valid receipt and successful exit.
    pub fn send(
        &self,
        qrexec: &str,
        admission: Option<&crate::identity::CandidateAdmissionId>,
        reuse_generation: bool,
    ) -> Result<AdmissionReceipt> {
        component(&self.domain)?;
        let service = if let Some(id) = admission {
            format!("airlock.Pool.AdmitCandidate+{id}.{}", self.domain)
        } else {
            format!("airlock.Pool.AdmitIncremental+{}", self.domain)
        };
        self.send_channel(
            qrexec,
            &service,
            Transfer::Guest {
                reuse_generation,
                declared: None,
            },
        )
    }

    /// Offer a known boot descriptor without scanning the image on the sender.
    /// Dom0 verifies a retained image or requests bytes, which must match the descriptor.
    pub fn send_guest(&self, qrexec: &str, declared: &RootDescriptor) -> Result<AdmissionReceipt> {
        component(&self.domain)?;
        let service = format!(
            "airlock.Pool.AdmitIncremental+{domain}",
            domain = self.domain
        );
        self.send_channel(
            qrexec,
            &service,
            Transfer::Guest {
                reuse_generation: false,
                declared: Some(declared),
            },
        )
    }

    /// Publish through the controller-only build channel using a protected preparation token.
    /// Bulk objects are negotiated against the shared pool, not dom0's runtime Nix store.
    pub fn send_build(
        &self,
        qrexec: &str,
        request: &crate::build_cache::Request,
        registration: &str,
    ) -> Result<crate::build_cache::BuildPublicationReceipt> {
        request.validate()?;
        request.check_registration(registration)?;
        ensure!(
            self.domain == crate::build_cache::DOMAIN
                && self.system == request.derivation.as_str()
                && self.closure_source == request.derivation.as_str()
                && self.root_source.is_empty()
                && self.kernel_name.is_empty(),
            "build artifact source differs from preparation"
        );
        let admission = request.fingerprint()?;
        let service = format!("airlock.Pool.AdmitBuild+{admission}");
        self.send_channel(
            qrexec,
            &service,
            Transfer::Build {
                request,
                registration,
            },
        )
    }

    /// Own the same qrexec child and validated admission receipt for both existing artifact uses.
    fn send_channel<T>(&self, qrexec: &str, service: &str, transfer: Transfer<'_>) -> Result<T>
    where
        T: serde::de::DeserializeOwned + std::borrow::Borrow<AdmissionReceipt>,
    {
        // Coreutils owns the finite channel deadline, including a receiver which
        // stops reading payload bytes. Killing qrexec closes both guarded pipes.
        let mut command = if matches!(transfer, Transfer::Build { .. }) {
            let mut command = Command::new("timeout");
            command.args(["--signal=TERM", "--kill-after=5s", "1800", qrexec]);
            command
        } else {
            Command::new(qrexec)
        };
        let child = command
            .args(["dom0", service])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()?;
        let mut child = OwnedChild(child);
        let mut input = BufReader::new(child.0.stdout.take().context("qrexec stdout unavailable")?);
        let mut output = child.0.stdin.take().context("qrexec stdin unavailable")?;
        let result = self.transfer_registered(&mut input, &mut output, transfer);
        drop(output);
        let receipt = result?;
        ensure!(child.0.wait()?.success(), "pool admission receiver failed");
        Ok(receipt)
    }
}

/// A guest can reuse its selected generation. Build admission sends the bound recipe registration.
enum Transfer<'a> {
    /// Ordinary admitted guest artifact.
    Guest {
        /// Independently measured by the receiver before reuse.
        declared: Option<&'a RootDescriptor>,
        /// Ask dom0 whether the exact admitted generation can be reused.
        reuse_generation: bool,
    },
    /// Build input publication on the controller-only channel.
    Build {
        /// Review-bound object inventory whose metadata dom0 already imported.
        request: &'a crate::build_cache::Request,
        /// Nix registration bytes checked against the protected request.
        registration: &'a str,
    },
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn application_claims_survive_both_guest_inventory_paths() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let disk = dir.path().join("root.img");
        let mut bytes = vec![0; 65536];
        bytes[1080..1082].copy_from_slice(&[0x53, 0xef]);
        fs::write(&disk, bytes)?;
        let root = encode_root(&disk, None)?;

        let system = format!("/nix/store/{}-system", "a".repeat(32));
        let profile = format!(
            "/nix/store/{}-{}",
            "b".repeat(32),
            crate::store_path::APPLICATIONS
        );
        let app = format!("/nix/store/{}-app", "c".repeat(32));
        let signature = format!("cache.nixos.org-1:{}==", "A".repeat(86));
        let paths = dir.path().join("store-paths");
        fs::write(&paths, format!("{profile}\n{app}\n"))?;
        let source = Source {
            domain: "usr-home".into(),
            system: system.clone(),
            closure_source: paths.display().to_string(),
            root_source: disk.display().to_string(),
            kernel_name: "kernel".into(),
            source_revision: "a".repeat(40),
            lock_hash: "b".repeat(64),
            physical_store_root: dir.path().into(),
            nix: String::new(),
            nix_store: None,
            path_info: Some(serde_json::from_value(json!({
                (system): {"narSize":1, "narHash":"system", "references":[]},
                (profile): {"narSize":2, "narHash":"profile", "references":[app]},
                (app.clone()): {"narSize":3, "narHash":"app", "references":[],
                    "signatures":["cache.nixos.org-1:invalid", signature]}
            }))?),
        };
        let guest = source.inventory_paths(true, None, Some(&root))?;
        let machine = source.inventory_paths(true, None, None)?;
        assert_eq!(
            serde_json::to_value(&machine)?,
            serde_json::to_value(&guest)?
        );
        let claims = machine
            .objects
            .iter()
            .filter_map(|o| {
                o.identity
                    .signature
                    .as_deref()
                    .map(|s| (o.identity.path.as_str(), s))
            })
            .collect::<Vec<_>>();
        assert_eq!(claims, [(app.as_str(), signature.as_str())]);

        let build = machine
            .objects
            .iter()
            .map(|o| (o.identity.path.clone(), o.identity.nar_size))
            .collect();
        for inventory in [
            source.inventory_paths(true, Some(&build), None)?,
            source.inventory_paths(false, None, None)?,
        ] {
            assert!(
                inventory
                    .objects
                    .iter()
                    .all(|o| o.identity.signature.is_none())
            );
        }
        Ok(())
    }
}
