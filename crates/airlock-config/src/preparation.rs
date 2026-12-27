//! Capture indexed machine sources, emit generated artifacts and lease the resulting tree.
//!
//! [`prepare_leased`] and [`reuse_leased`] use Git and file inventories without running Nix.
//! [`components`] captures evaluation inputs only after approval. [`component_build`]
//! runs the evaluator and rechecks each realized output before recording completion.

pub mod cache;

pub mod components;

pub mod component_build;

mod compiler;

mod crates;

mod machine;

mod inputs;

mod packaged;

mod source;

mod tree;

pub use compiler::compile;
pub use machine::run_machine;

use airlock_nix_core::configuration::PreparedSourceReceipt;
use sha2::{Digest, Sha256};
use source::snapshot;
use std::{
    error::Error,
    fs,
    path::{Path, PathBuf},
    process::Command,
};
use tree::{Inventory, digest, mirror};

/// Errors from source capture, Rust compilation or artifact publication.
type Result<T> = std::result::Result<T, Box<dyn Error>>;

/// Run a source tool and retain its diagnostic output on failure.
fn output(command: &mut Command) -> Result<Vec<u8>> {
    let result = command.output()?;
    if !result.status.success() {
        return Err(format!(
            "source preparation failed: {command:?}\n{stderr}",
            stderr = String::from_utf8_lossy(&result.stderr),
        )
        .into());
    }

    Ok(result.stdout)
}

/// Capture indexed source, emit its Nix interface, and publish a content-addressed build tree.
/// The output contains no Git metadata. Use the returned directory with an explicit `path:` URL.
/// The receipt records source revision, working source contents and every prepared file digest.
/// Source changes during preparation fail before publication; existing artifacts are never replaced.
/// Checkout-local caches must be ignored by Git; external caches are also accepted.
/// The callback may compile Rust, but must not run Nix.
/// Successful preparation attempts automatic cache cleanup unless
/// `AIRLOCK_PREPARED_AUTO_PRUNE=0`. Use `prepare_leased` for protection throughout subsequent use.
pub fn prepare(
    source: &Path,
    cache: &Path,
    emit: impl FnOnce(&Path) -> Result<()>,
) -> Result<PathBuf> {
    let (tree, _lease) = prepare_leased(source, cache, emit)?;
    Ok(tree)
}

/// Prepare source and protect its published tree until the returned lease is dropped.
/// Cleanup runs after publication, with the current tree protected. It retains three
/// recently used disposable trees plus anything used within 24 hours, pins and active leases.
/// A busy cache skips cleanup; cleanup failures are reported on stderr without failing preparation.
/// Set `AIRLOCK_PREPARED_AUTO_PRUNE=0` to disable automatic cleanup.
pub fn prepare_leased(
    source: &Path,
    cache: &Path,
    emit: impl FnOnce(&Path) -> Result<()>,
) -> Result<(PathBuf, cache::Lease)> {
    let source = fs::canonicalize(source)?;
    fs::create_dir_all(cache)?;
    let cache = fs::canonicalize(cache)?;
    if cache.starts_with(&source)
        && !Command::new("git")
            .arg("-C")
            .arg(&source)
            .args(["check-ignore", "--quiet", "--"])
            .arg(cache.strip_prefix(&source)?)
            .status()?
            .success()
    {
        return Err("checkout-local prepared source cache must be ignored by Git".into());
    }

    let coordination = cache::coordination(&cache, false)?;
    let staging = tempfile::Builder::new()
        .prefix(".preparing-")
        .tempdir_in(&cache)?;
    let capture = snapshot(&source, staging.path())?;
    emit(staging.path())?;

    // The independent recapture includes each checkout's revision, timestamp and dirty state.
    if snapshot(&source, tempfile::tempdir_in(&cache)?.path())?.files != capture.files {
        return Err("source changed during preparation; retry from a stable checkout".into());
    }

    let artifacts = Inventory::read(staging.path())?;
    let artifact_hash = format!(
        "{hash:x}",
        hash = Sha256::digest(serde_json::to_vec(&artifacts.files)?)
    );
    let receipt = PreparedSourceReceipt {
        schema: PreparedSourceReceipt::SCHEMA.into(),
        compiler_sha256: Some(digest(&std::env::current_exe()?)?),
        revision: Some(capture.metadata.revision),
        dirty: capture.metadata.dirty,
        source_files: Some(capture.files),
        artifact_sha256: Some(artifact_hash),
        artifact_files: Some(artifacts.files),
        artifact_directories: Some(artifacts.directories),
    };
    let published = cache::publish(&cache, staging, receipt)?;
    drop(coordination);
    cache::automatic(&cache);
    Ok(published)
}

/// Recheck a specific preparation selected by the build that emitted it.
/// The caller must supply the original tree, never select a candidate by Git revision.
/// A changed checkout or damaged tree fails the build instead of switching snapshots.
pub fn reuse_leased(source: &Path, cache: &Path, tree: &Path) -> Result<cache::Lease> {
    let lease = cache::lease(cache, tree)?;
    let bytes = fs::read(tree.join("airlock-prepared.json"))?;
    let identity = format!("{hash:x}", hash = Sha256::digest(&bytes));
    if tree != fs::canonicalize(cache)?.join(identity) {
        return Err("prepared source differs from the selected identity".into());
    }
    let receipt: PreparedSourceReceipt = serde_json::from_slice(&bytes)?;
    if receipt.compiler_sha256 != Some(digest(&std::env::current_exe()?)?) {
        return Err("source compiler changed during the build".into());
    }
    // Snapshot includes Git metadata, tracked edits, modes, links and submodules.
    let verification = tempfile::tempdir_in(cache)?;
    if receipt.source_files != Some(snapshot(source, verification.path())?.files) {
        return Err("source changed since preparation; retry from a stable checkout".into());
    }
    Inventory::verify(tree, &receipt)?;
    Ok(lease)
}

/// Emit the application flake consumed by builds into an already captured source tree.
pub fn applications(directory: &Path) -> Result<()> {
    fs::create_dir_all(directory)?;
    crates::generate(directory)?;
    fs::write(
        directory.join("flake.nix"),
        crate::flake("applications")?.source,
    )?;
    Ok(())
}

/// Emit optional constructor catalogues for inspection and test fixtures.
/// Normal prepared build trees omit these exports because their flakes compose Rust constructors.
/// Use a separate directory or a test copy; adding files to a published tree invalidates its receipt.
pub fn inspection(directory: &Path) -> Result<()> {
    for (relative, generated) in [
        (
            "airlock-config/generated/packages.nix",
            crate::application_packages()?,
        ),
        (
            "airlock-config/generated/vm-builders.nix",
            crate::vm_builders()?,
        ),
        (
            "airlock-config/generated/modules.nix",
            crate::machine_modules()?,
        ),
        (
            "airlock-config/generated/displays.nix",
            crate::display_builders()?,
        ),
        (
            "runtime/airlock-sys-gui/service/generated/packages.nix",
            crate::gui_service_packages()?,
        ),
    ] {
        let path = directory.join(relative);
        fs::create_dir_all(path.parent().ok_or("artifact lacks parent")?)?;
        fs::write(path, generated.source)?;
    }

    Ok(())
}

/// Prepare the development flake and its complete machine and application source inputs.
/// Builds the source-owned machine compiler before exposing any flake to Nix.
pub fn development(source: &Path, cache: &Path) -> Result<PathBuf> {
    let (tree, _lease) = development_leased(source, cache)?;
    Ok(tree)
}

/// Prepare development input and acquire its usage lease before pruning can intervene.
/// Keep the returned lease alive until every consuming process has finished.
pub fn development_leased(source: &Path, cache: &Path) -> Result<(PathBuf, cache::Lease)> {
    prepare_leased(source, cache, |tree| {
        applications(&tree.join("crates"))?;
        let applications = source.join("crates");
        compile(
            &tree.join("airlock-machine"),
            &applications,
            &tree.join("airlock-machine"),
        )?;
        fs::write(tree.join("flake.nix"), crate::flake("development")?.source)?;

        Ok(())
    })
}
