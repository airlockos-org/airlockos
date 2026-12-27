//! Validate the complete built guest before transferring it for inactive admission.
use super::{Request, private, read};
use airlock_nix_core::{
    admission::{AdmissionReceipt, ExpectedAdmission},
    identity::{GuestName, SourceIdentity},
    root_artifact::RootDescriptor,
    runtime::{progress, protocol::worker::RetainedRoot},
    store_path::{StoreArtifact, StoreFile, StorePath},
};
use anyhow::{Context, Result, ensure};
use serde::Serialize;
use std::{
    fs,
    io::{BufRead, BufReader},
    os::unix::fs::PermissionsExt,
    path::{Path, PathBuf},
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
    /// Present for a full disk build. Otherwise require dom0's matching retained descriptor.
    root_metadata: Option<StoreFile>,
    /// Nix-built closure inventory, retained as the generation's immutable source.
    closure_source: StoreArtifact,
    /// Qubes kernel paired with this configuration.
    kernel_name: String,
}

impl GuestArtifacts {
    fn matches(&self, retained: &RetainedRoot) -> bool {
        self.domain == retained.domain
            && self.system == retained.system
            && self.root_source == retained.source
            && self.kernel_name == retained.kernel
    }
}

#[cfg(feature = "disposable")]
pub(super) fn matches_root(
    request: &Request,
    output: &StorePath,
    retained: &RetainedRoot,
) -> Result<bool> {
    let artifacts: GuestArtifacts = read(&physical(request, output.as_str()))?;
    ensure!(
        artifacts.root_metadata.is_none(),
        "unexpected boot disk in store-only result"
    );
    Ok(artifacts.matches(retained))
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
    retained: Option<&RetainedRoot>,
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
    let root: RootDescriptor = if let Some(metadata) = &artifacts.root_metadata {
        ensure!(
            physical(request, artifacts.root_source.as_str()).is_file(),
            "guest root image is missing"
        );
        read(&physical(request, metadata.as_str()))
            .context("guest build is missing valid root-image metadata")?
    } else {
        retained
            .filter(|root| artifacts.matches(root))
            .context("store-only result differs from retained boot identity")?
            .artifact
            .clone()
    };
    root.validate()?;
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
    retained: Option<&RetainedRoot>,
) -> Result<()> {
    let artifacts = expected(request, output, target, identity, retained)?;
    let admissions = request.state.join("admissions");
    private(&admissions)?;
    let transferring = progress::Span::start("transferring_guest");
    let source = airlock_nix_core::artifact::Source {
        physical_store_root: request.store.join("nix/store"),
        nix: "airlock-config-nix".into(),
        nix_store: std::env::var("AIRLOCK_POOL_NIX_STORE")
            .ok()
            .filter(|v| !v.is_empty()),
        domain: target.to_string(),
        system: artifacts.system.to_string(),
        closure_source: artifacts.closure_source.as_str().into(),
        root_source: artifacts.root_source.as_str().into(),
        kernel_name: artifacts.kernel_name.clone(),
        source_revision: identity.revision.to_string(),
        lock_hash: identity.lock_hash.to_string(),
        path_info: None,
    };
    let receipt = source.send_guest("qrexec-client-vm", &artifacts.root_artifact)?;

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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reuse_requires_all_installed_boot_coordinates() -> Result<()> {
        let root: RetainedRoot = serde_json::from_value(serde_json::json!({
            "domain":"usr-home",
            "system":"/nix/store/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa-system",
            "source":"/nix/store/bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb-root/root.img",
            "kernel":"linux",
            "artifact":{"schema":"airlock.root-artifact.v1","sha256":"a".repeat(64),
                "logical_bytes":1048576,"payload_bytes":4096,
                "format":"ext4","boot_abi":"airlock.nix-closure-root.v1"}
        }))?;
        let result: GuestArtifacts = serde_json::from_value(serde_json::json!({
            "domain":root.domain, "system":root.system, "root_source":root.source, "kernel_name":root.kernel,
            "root_metadata":null, "closure_source":"/nix/store/cccccccccccccccccccccccccccccccc-closure"
        }))?;
        root.artifact.validate()?;
        assert!(result.matches(&root));
        let mut changed = root.clone();
        changed.domain = "usr-work".parse()?;
        assert!(!result.matches(&changed));
        let mut changed = root.clone();
        changed.system = "/nix/store/dddddddddddddddddddddddddddddddd-system".parse()?;
        assert!(!result.matches(&changed));
        let mut changed = root.clone();
        changed.source = "/nix/store/ffffffffffffffffffffffffffffffff-root/root.img".parse()?;
        assert!(!result.matches(&changed));
        let mut changed = root;
        changed.kernel.push_str("-next");
        assert!(!result.matches(&changed));
        Ok(())
    }
}
