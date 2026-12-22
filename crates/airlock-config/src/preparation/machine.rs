//! Machine-owned command adapter. Selecting a compiler and emitting a snapshot have separate checks.
use super::{Result, component_build, crates, mirror, packaged, prepare};
use std::{
    fs,
    path::{Path, PathBuf},
};

fn application_source() -> Result<PathBuf> {
    // Installed machine inputs refer to an immutable application source. Capture
    // it alongside the generated graph so relative crate paths remain portable.
    // Development preparation already captures and generates that workspace.
    if let Some(prepared) = std::env::var_os("AIRLOCK_PREPARED_APPLICATIONS") {
        return Ok(PathBuf::from(prepared));
    }
    let applications = std::env::var_os("AIRLOCK_APPS")
        .map(PathBuf::from)
        .unwrap_or_else(|| "/etc/airlock/config-inputs/airlock-apps".into());
    let applications = fs::canonicalize(applications)?;
    if !applications.starts_with("/nix/store") {
        return Err("installed preparation requires admitted store application sources".into());
    }
    Ok(applications)
}

fn emit(
    snapshot: &crate::model::MachineSnapshot,
    application_revision: &str,
    directory: &Path,
) -> Result<()> {
    // Check only when emitting: an image compiler with older inputs must
    // still be able to return its ordinary cache miss to the reviewed worker.
    if let Ok(selected) = std::env::var("AIRLOCK_APPLICATION_REVISION")
        && selected != application_revision
    {
        return Err("selected application source differs from the machine application pin".into());
    }
    packaged::source(
        directory,
        &directory.join("generated/machine-compiler-source"),
    )?;
    let captured = directory.join("generated/crate2nix");
    mirror(&application_source()?, &captured)?;
    // Image inputs already include recipes. A newly fetched pinned source is
    // raw Git content: generate recipes only inside the captured writable tree,
    // using Cargo's locked resolution and the installed dependency vendor inputs.
    if !crates::has_recipes(&captured) {
        super::applications(&captured)?;
    }

    crate::export_machine(
        snapshot,
        &crate::profiles::bootstrap::machine()?,
        application_revision,
        directory,
    )
}

/// Run a machine checkout's preparation adapter with its physical configuration and pinned apps.
/// Select direct emission, cached preparation or a reviewed component build. The nested validation
/// machine comes from Airlock's shared profile; emission never evaluates Nix or deploys a system.
/// Invalid arguments, source changes during preparation, or filesystem failures return an error.
pub fn run_machine(
    snapshot: &crate::model::MachineSnapshot,
    application_revision: &str,
) -> Result<()> {
    let arguments: Vec<_> = std::env::args_os().skip(1).collect();
    let emit = |directory: &Path| emit(snapshot, application_revision, directory);

    match arguments.as_slice() {
        [command, directory, metadata] if command == "package-compiler" => packaged::install(
            &std::env::current_dir()?,
            Path::new(directory),
            Path::new(metadata),
        ),
        [command, cache] if command == "prepare-installed" => {
            let executable = std::env::current_exe()?;
            let package = executable.parent().ok_or("compiler package directory")?;
            if packaged::matches(&std::env::current_dir()?, package)? {
                let tree = prepare(&std::env::current_dir()?, Path::new(cache), |tree| {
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
        [command, directory] if command == "--emit" => emit(Path::new(directory)),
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
            let tree = prepare(&std::env::current_dir()?, Path::new(cache), emit)?;
            println!("path:{path}", path = tree.display());
            Ok(())
        }
        _ => Err("usage: airlock-machine-config prepare CACHE | --emit DIRECTORY | prepare-installed CACHE | package-compiler DIRECTORY METADATA | build-components SOURCE STATE PROFILE NIX STORE REVISION LOCK".into()),
    }
}
