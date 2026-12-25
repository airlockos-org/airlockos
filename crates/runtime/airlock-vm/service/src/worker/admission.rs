//! Validate the complete built guest before transferring it for inactive admission.
use super::{Request, private, read, text};
use airlock_nix_core::{
    admission::{AdmissionReceipt, ExpectedAdmission},
    identity::{GuestName, SourceIdentity},
    root_artifact::RootDescriptor,
    runtime::{decode, progress},
    store_path::{StoreArtifact, StoreFile, StorePath},
};
use anyhow::{Context, Result, ensure};
use serde::Serialize;
use std::{
    fs,
    io::{BufRead, BufReader},
    os::unix::fs::PermissionsExt,
    path::{Path, PathBuf},
    process::Command,
};

/// Immutable build outputs required for one bootable guest generation.
#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct GuestArtifacts {
    /// VM identity supplied by the selected configuration, not by the transport caller.
    domain: GuestName,
    /// NixOS system retained in the guest's runtime closure.
    system: StorePath,
    /// Immutable boot disk, transferred sparsely by the existing artifact protocol.
    root_source: StoreFile,
    /// Separate descriptor output produced alongside that disk.
    root_metadata: StoreFile,
    /// Nix-built closure inventory, retained as the generation's immutable source.
    closure_source: StoreArtifact,
    /// Qubes kernel paired with this configuration.
    kernel_name: String,
}

/// Map validated logical store identities into the worker's private build store.
fn physical(request: &Request, logical: &str) -> PathBuf {
    request.store.join(logical.trim_start_matches('/'))
}

/// Worker publication of an authenticated admission receipt and its local copy.
#[derive(Serialize)]
struct RecordedAdmission<'a> {
    /// The checked admission response, including its external diagnostics.
    #[serde(flatten)]
    receipt: AdmissionReceipt,
    /// Local path where the worker saved the receipt.
    receipt_path: &'a Path,
}

pub(super) fn expected(
    request: &Request,
    output: &StorePath,
    target: &GuestName,
    identity: &SourceIdentity,
) -> Result<ExpectedAdmission> {
    let artifacts: GuestArtifacts = read(&physical(request, output.as_str()))
        .context("guest build did not provide complete deployment artifacts")?;
    ensure!(
        &artifacts.domain == target,
        "built guest differs from admission target"
    );
    ensure!(
        !artifacts.kernel_name.is_empty(),
        "guest build is missing its Qubes kernel identity"
    );
    let root: RootDescriptor = read(&physical(request, artifacts.root_metadata.as_str()))
        .context("guest build is missing valid root-image metadata")?;
    root.validate()?;
    ensure!(
        physical(request, artifacts.root_source.as_str()).is_file(),
        "guest root image is missing"
    );
    let closure = physical(request, artifacts.closure_source.as_str());

    let paths = fs::File::open(closure.join("store-paths"))
        .context("guest build is missing its immutable closure inventory")?;
    let mut contains_system = false;
    for line in BufReader::new(paths).lines() {
        contains_system |= line?.parse::<StorePath>()? == artifacts.system;
    }
    ensure!(
        contains_system,
        "built system is absent from closure metadata"
    );
    Ok(ExpectedAdmission {
        domain: artifacts.domain,
        system: artifacts.system,
        closure_source: artifacts.closure_source,
        root_source: artifacts.root_source,
        kernel_name: artifacts.kernel_name,
        source_revision: identity.revision.clone(),
        lock_hash: identity.lock_hash.clone(),
        root_artifact: root,
    })
}

pub(super) fn admit(
    request: &Request,
    output: &StorePath,
    target: &GuestName,
    identity: &SourceIdentity,
) -> Result<()> {
    let artifacts = expected(request, output, target, identity)?;
    let admissions = request.state.join("admissions");
    private(&admissions)?;
    let transferring = progress::Span::start("transferring_guest");
    let receipt: AdmissionReceipt = decode(
        text(
            Command::new("airlock")
                .args(["artifact", "send", "--physical-store-root"])
                .arg(request.store.join("nix/store"))
                .args([
                    "--nix",
                    "airlock-config-nix",
                    "--domain",
                    target.as_str(),
                    "--system",
                    artifacts.system.as_str(),
                    "--closure-source",
                    artifacts.closure_source.as_str(),
                    "--root-source",
                    artifacts.root_source.as_str(),
                    "--kernel-name",
                    &artifacts.kernel_name,
                    "--source-revision",
                    identity.revision.as_str(),
                    "--lock-hash",
                    identity.lock_hash.as_str(),
                ]),
        )?
        .as_bytes(),
    )?;

    // Even a reused generation must correspond to this exact worker request.
    receipt.check_transfer(target, identity)?;
    receipt.check_expected(&artifacts)?;
    transferring.complete();
    publish(&admissions, receipt)
}

fn publish(admissions: &Path, mut receipt: AdmissionReceipt) -> Result<()> {
    let mut file = tempfile::Builder::new()
        .prefix(".pending-")
        .tempfile_in(admissions)?;
    let token = file
        .path()
        .file_name()
        .and_then(|name| name.to_str())
        .and_then(|name| name.strip_prefix(".pending-"))
        .context("missing receipt filename")?;
    let path = admissions.join(format!("admission.{token}.json"));
    receipt.diagnostics.remove("receipt_path");
    let record = RecordedAdmission {
        receipt,
        receipt_path: &path,
    };
    serde_json::to_writer_pretty(&mut file, &record)?;
    airlock_fs::publish_new(
        &path,
        airlock_fs::ParentSymlinks::Reject,
        fs::Permissions::from_mode(0o600),
        file.into_temp_path(),
    )?;
    println!("{record}", record = serde_json::to_string(&record)?);
    Ok(())
}
