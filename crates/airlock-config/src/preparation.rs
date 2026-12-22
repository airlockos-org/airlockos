//! Snapshot machine source and emit a complete, inspectable Nix input in an ignored build directory.
//! Preparation never evaluates Nix or authorizes a build or deployment.

pub mod cache;

pub mod components;

pub mod component_build;

mod packaged;

mod crates;

mod source;

mod tree;

use airlock_nix_core::configuration::PreparedSourceReceipt;
use source::snapshot;
use tree::{Inventory, digest, mirror};

use sha2::{Digest, Sha256};
use std::{
    error::Error,
    fs,
    path::{Path, PathBuf},
    process::{Command, Stdio},
};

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

/// Compile a machine-owned program against explicitly supplied application sources and vendor tree.
/// Cargo build output stays outside the prepared tree; its resulting program receives the export path.
/// A locked, stable source mirror preserves Cargo fingerprints across Nix-only edits and new snapshots.
/// Cargo still tracks real compiler inputs, including files explicitly embedded by Rust code.
/// Requires absolute `AIRLOCK_CARGO_VENDOR` and `CARGO_TARGET_DIR` paths supplied
/// by the workstation environment; missing configuration never selects checkout output.
pub fn compile(source: &Path, applications: &Path, destination: &Path) -> Result<()> {
    let vendor = std::env::var("AIRLOCK_CARGO_VENDOR")
        .map_err(|_| "set AIRLOCK_CARGO_VENDOR or invoke preparation through make")?;
    let target = PathBuf::from(
        std::env::var_os("CARGO_TARGET_DIR")
            .ok_or("set CARGO_TARGET_DIR or invoke preparation through make")?,
    );
    if !Path::new(&vendor).is_absolute() || !target.is_absolute() {
        return Err("authoring vendor and Cargo output directories must be absolute".into());
    }

    compile_in(source, applications, destination, &target, &vendor)
}

/// Serialize compiler mirror updates and execution while keeping emission tied to the fresh snapshot.
fn compile_in(
    source: &Path,
    applications: &Path,
    destination: &Path,
    target: &Path,
    vendor: &str,
) -> Result<()> {
    fs::create_dir_all(target)?;
    let target = fs::canonicalize(target)?;
    let lock = fs::OpenOptions::new()
        .create(true)
        .truncate(false)
        .read(true)
        .write(true)
        .open(target.join("airlock-machine-source.lock"))?;
    lock.lock()?;
    let compiler_source = target.join("airlock-machine-source");
    if compiler_source.starts_with(fs::canonicalize(source)?) {
        return Err("compiler mirror must be outside the captured source".into());
    }
    mirror(source, &compiler_source)?;

    let status = Command::new("cargo")
        .current_dir(source)
        .env("AIRLOCK_MACHINE_COMPILER_SOURCE", &compiler_source)
        .env(
            "AIRLOCK_PREPARED_APPLICATIONS",
            destination
                .parent()
                .ok_or("machine destination parent")?
                .join("crates"),
        )
        .args([
            "--config",
            &format!(
                "patch.crates-io.airlock-config.path={path:?}",
                path = applications.join("airlock-config")
            ),
            "--config",
            &format!("source.airlock-admitted.directory={vendor:?}"),
            "--config",
            &format!(
                "build.rustflags=[{mapping:?}]",
                mapping = format!(
                    "--remap-path-prefix={apps}/=",
                    apps = applications.display()
                )
            ),
            "run",
            "--manifest-path",
        ])
        .arg(compiler_source.join("Cargo.toml"))
        .args(["--locked", "--offline", "--target-dir"])
        .arg(&target)
        .args(["--", "--emit"])
        .arg(destination)
        .stdout(Stdio::null())
        .status()?;
    if !status.success() {
        return Err("Rust source compilation failed during preparation".into());
    }

    Ok(())
}

/// Run a machine checkout's preparation adapter with its physical configuration and pinned apps.
/// Accept `--emit DIRECTORY` or `prepare CACHE` from the process arguments. The nested validation
/// machine comes from Airlock's shared profile; emission never evaluates Nix or deploys a system.
/// Invalid arguments, source changes during preparation, or filesystem failures return an error.
pub fn run_machine(
    snapshot: &crate::model::MachineSnapshot,
    application_revision: &str,
) -> Result<()> {
    let arguments: Vec<_> = std::env::args_os().skip(1).collect();
    let emit = |directory: &Path| {
        // Check only when emitting: an image compiler with older inputs must
        // still be able to return its ordinary cache miss to the reviewed worker.
        if let Ok(selected) = std::env::var("AIRLOCK_APPLICATION_REVISION")
            && selected != application_revision
        {
            return Err(
                "selected application source differs from the machine application pin".into(),
            );
        }
        packaged::source(
            directory,
            &directory.join("generated/machine-compiler-source"),
        )?;
        // Installed machine inputs refer to an immutable application source. Capture
        // it alongside the generated graph so relative crate paths remain portable.
        // Development preparation already captures and generates that workspace.
        let applications = if let Some(prepared) = std::env::var_os("AIRLOCK_PREPARED_APPLICATIONS")
        {
            PathBuf::from(prepared)
        } else {
            let applications = std::env::var_os("AIRLOCK_APPS")
                .map(PathBuf::from)
                .unwrap_or_else(|| "/etc/airlock/config-inputs/airlock-apps".into());
            let applications = fs::canonicalize(applications)?;
            if !applications.starts_with("/nix/store") {
                return Err(
                    "installed preparation requires admitted store application sources".into(),
                );
            }
            applications
        };

        let captured = directory.join("generated/crate2nix");
        mirror(&applications, &captured)?;
        // Image inputs already include recipes. A newly fetched pinned source is
        // raw Git content: generate recipes only inside the captured writable tree,
        // using Cargo's locked resolution and the installed dependency vendor inputs.
        if ["", "tooling/airlock-store-packer"]
            .iter()
            .any(|workspace| {
                ["Cargo.nix", "airlock-crate-build.nix"]
                    .iter()
                    .any(|name| !captured.join(workspace).join(name).is_file())
            })
        {
            self::applications(&captured)?;
        }
        crate::export_machine(
            snapshot,
            &crate::profiles::bootstrap::machine()?,
            application_revision,
            directory,
        )
    };

    match arguments.as_slice() {
        [command, directory, metadata] if command == "package-compiler" => packaged::install(
            &std::env::current_dir()?,
            &PathBuf::from(directory),
            &PathBuf::from(metadata),
        ),
        [command, cache] if command == "prepare-installed" => {
            let executable = std::env::current_exe()?;
            let package = executable.parent().ok_or("compiler package directory")?;
            if packaged::matches(&std::env::current_dir()?, package)? {
                let tree = prepare(&std::env::current_dir()?, &PathBuf::from(cache), |tree| {
                    // Bind the binary to the captured bytes too, closing the check-to-snapshot race.
                    if !packaged::matches(tree, package)? {
                        return Err("compiler inputs changed during source capture".into());
                    }
                    emit(tree)
                })?;
                println!("path:{path}", path = tree.display());
            }
            // Empty output is an explicit cache miss. The worker then uses the checkout's Makefile.
            Ok(())
        }
        [command, directory] if command == "--emit" => emit(&PathBuf::from(directory)),
        [command, source, state, profile, nix, store, revision, lock]
            if command == "build-components" =>
        {
            let expected = airlock_nix_core::identity::SourceIdentity {
                revision: revision
                    .to_str()
                    .ok_or("non-UTF-8 reviewed revision")?
                    .parse()?,
                lock_hash: lock
                    .to_str()
                    .ok_or("non-UTF-8 reviewed lock hash")?
                    .parse()?,
            };
            let release = component_build::build(component_build::Request {
                source: Path::new(source),
                state: Path::new(state),
                profile: profile.to_str().ok_or("non-UTF-8 machine profile")?,
                nix: Path::new(nix),
                store: Path::new(store),
                expected: Some(&expected),
            })?;
            println!("{release}");
            Ok(())
        }
        [command, cache] if command == "prepare" => {
            let tree = prepare(&std::env::current_dir()?, &PathBuf::from(cache), emit)?;
            println!("path:{path}", path = tree.display());
            Ok(())
        }
        _ => Err("usage: airlock-machine-config prepare CACHE | --emit DIRECTORY".into()),
    }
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

#[cfg(test)]
mod tests {
    use super::*;

    /// Real Cargo reuses the compiler across snapshot paths while emission sees fresh Nix files.
    #[test]
    #[ignore = "requires explicitly prepared Cargo"]
    fn external_tool_nix_only_snapshots_reuse_rust_compiler() -> Result<()> {
        let temporary = tempfile::tempdir()?;
        let first = temporary.path().join("first");
        let second = temporary.path().join("second");
        let apps = temporary.path().join("apps");
        let target = temporary.path().join("target");
        let vendor = temporary.path().join("vendor");
        fs::create_dir_all(first.join("src"))?;
        fs::create_dir_all(first.join("vms"))?;
        fs::create_dir_all(apps.join("airlock-config/src"))?;
        fs::create_dir(&vendor)?;
        fs::write(
            apps.join("airlock-config/Cargo.toml"),
            r#"
            [package]
            name = "airlock-config"
            version = "0.1.0"
            edition = "2024"
            publish = false
        "#,
        )?;
        fs::write(apps.join("airlock-config/src/lib.rs"), "")?;
        fs::write(
            first.join("Cargo.toml"),
            r#"
            [package]
            name = "compiler-fixture"
            version = "0.1.0"
            edition = "2024"
            publish = false
        "#,
        )?;
        let program = r#"
            /// Export the current snapshot's module, leaving its contents outside compiler inputs.
            fn main() -> std::io::Result<()> {
                let destination = std::env::args_os().nth(2).unwrap();
                std::fs::create_dir_all(&destination)?;

                std::fs::write(
                    std::path::Path::new(&destination).join("result"),
                    std::fs::read("vms/home.nix")?,
                )
            }
        "#;
        fs::write(first.join("src/main.rs"), program)?;
        fs::write(first.join("vms/home.nix"), "first module")?;
        let patch = format!(
            "patch.crates-io.airlock-config.path={path:?}",
            path = apps.join("airlock-config")
        );
        assert!(
            Command::new("cargo")
                .current_dir(&first)
                .args(["--config", &patch, "generate-lockfile", "--offline"])
                .status()?
                .success()
        );
        compile_in(
            &first,
            &apps,
            &temporary.path().join("out-first"),
            &target,
            vendor.to_str().unwrap(),
        )?;
        let executable = target.join("debug/compiler-fixture");
        let modified = fs::metadata(&executable)?.modified()?;
        let bytes = fs::read(&executable)?;

        mirror(&first, &second)?;
        fs::write(second.join("vms/home.nix"), "second module")?;
        compile_in(
            &second,
            &apps,
            &temporary.path().join("out-second"),
            &target,
            vendor.to_str().unwrap(),
        )?;
        assert_eq!(fs::metadata(&executable)?.modified()?, modified);
        assert_eq!(fs::read(&executable)?, bytes);
        assert_eq!(
            fs::read_to_string(temporary.path().join("out-second/result"))?,
            "second module"
        );

        fs::write(
            second.join("src/main.rs"),
            program.replace("\"result\"", "\"changed-result\""),
        )?;
        compile_in(
            &second,
            &apps,
            &temporary.path().join("out-third"),
            &target,
            vendor.to_str().unwrap(),
        )?;
        assert_ne!(fs::read(&executable)?, bytes);
        assert!(temporary.path().join("out-third/changed-result").is_file());
        Ok(())
    }
}
