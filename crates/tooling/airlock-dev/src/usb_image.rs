//! Keep the generated development flake alive from input discovery through image publication.

use crate::{repository, source, support};
use airlock_dev_paths::path;
use airlock_nix_core::runtime::{process, progress::phase};
use anyhow::{Context, Result};
use std::{
    path::{Path, PathBuf},
    process::Command,
};

#[derive(clap::Args)]
pub(crate) struct Args {
    /// Offline acceptance executable. Omit only for standalone input preparation.
    #[arg(long)]
    checker: Option<PathBuf>,
    /// Run both trials unconditionally and stop before assembly.
    #[arg(long, requires = "checker")]
    force: bool,
}

/// Every Nix invocation, including the one started by the acceptance checker,
/// uses the guarded store and the same local application Git redirect.
struct Build {
    /// Original checkout containing the committed machine gitlink.
    root: PathBuf,
    /// Exact cache identity chosen before archiving any flake inputs.
    tree: PathBuf,
    /// Keep the tree protected even between Nix children and throughout offline trials.
    _lease: airlock_config::preparation::cache::Lease,
    /// Shallow machine checkout used on first boot.
    seed: PathBuf,
    /// Pinned input locations resolved by the archive step.
    manifest: PathBuf,
}

impl Build {
    fn nix(&self) -> Result<Command> {
        let mut command = Command::new(std::env::current_exe()?);
        command
            .current_dir(&self.root)
            .arg("--repository-root")
            .arg(&self.root)
            .args(["nix", "--prepared-source"])
            .arg(&self.tree)
            .arg("--");
        Ok(command)
    }

    fn resolve(&self, arguments: &[&str]) -> Result<String> {
        let output = process::run_forwarded(
            self.nix()?
                .args(arguments)
                .env("AIRLOCK_MACHINE_SEED_ARCHIVE", &self.seed)
                .env("AIRLOCK_MACHINE_OFFLINE_INPUTS", &self.manifest),
            None,
            None,
        )?
        .checked("resolve USB image input")?;
        Ok(String::from_utf8(output)?.trim().to_owned())
    }
}

pub(crate) fn run(root: &Path, args: Args) -> Result<u8> {
    let temporary = path("AIRLOCK_TMPDIR", "tmp")?;
    std::fs::create_dir_all(&temporary)?;
    let inputs_owner = support::lock_file(&temporary.join(".airlock-usb-inputs.lock"))?;
    inputs_owner
        .try_lock()
        .context("another USB build owns these input files")?;
    let machine = repository::local(root)?.0;
    let seed = temporary.join("airlock-machine-seed.tar.gz");
    phase("source-seed", || source::seed(&machine, &seed, true))?;
    let (tree, lease) = phase("source-prepare", || repository::prepare_leased(root))?;
    let build = Build {
        root: root.to_owned(),
        tree,
        _lease: lease,
        seed,
        manifest: temporary.join("airlock-machine-offline-inputs.json"),
    };
    let archive = process::run_forwarded(
        build.nix()?.args([
            "flake",
            "archive",
            "--no-update-lock-file",
            "--json",
            "path:./airlock-machine",
        ]),
        None,
        None,
    )?
    .checked("archive USB machine inputs")?;
    support::atomic(
        &temporary.join("airlock-machine-flake-archive.json"),
        &archive,
    )?;
    let inputs = phase("offline-inputs", || {
        source::offline_archive(&machine, &build.manifest, &archive)
    })?;
    support::print(&inputs)?;
    let Some(checker) = args.checker else {
        return Ok(0);
    };

    let closure = build.resolve(&[
        "build",
        "--impure",
        ".#airlock-usb-builder-input-closure",
        "--no-link",
        "--print-out-paths",
    ])?;
    let nix = build.resolve(&[
        "eval",
        "--impure",
        "--raw",
        ".#airlock-usb-builder-nix.outPath",
    ])?;
    let store = if std::env::var("AIRLOCK_USE_HOST_NIX_STORE").as_deref() == Ok("1") {
        PathBuf::from("/")
    } else {
        path("AIRLOCK_NIX_ROOT", "nix-root")?
    };
    let data = airlock_dev_paths::root()?;
    let mut check = Command::new(checker);
    check
        .current_dir(root)
        .arg("--closure")
        .arg(closure)
        .arg("--machine")
        .arg(machine)
        .arg("--prepared-machine")
        .arg(build.tree.join("airlock-machine"))
        .arg("--manifest")
        .arg(&build.manifest)
        .arg("--seed-archive")
        .arg(&build.seed)
        .arg("--source-store-root")
        .arg(store)
        .arg("--nix-bin")
        .arg(Path::new(&nix).join("bin/nix"))
        .arg("--log-dir")
        .arg(path("AIRLOCK_LOG_DIR", "logs")?.join("offline-builder-gate"))
        .arg("--cache-dir")
        .arg(data.join("cache/offline-builder-gate"))
        .arg("--temporary-root")
        .arg(temporary);
    if args.force {
        check.arg("--force");
    } else {
        let nix = build.nix()?;
        check
            .arg("--usb-workspace")
            .arg(data.join("build/images/usb"))
            .arg("--image-command")
            .arg(nix.get_program())
            .args(nix.get_args())
            .args(["build", "--impure", ".#airlock-usb-image", "--out-link"])
            .arg(path("AIRLOCK_RESULT_LINK_DIR", "result-links")?.join("usb-image"))
            .arg("--print-build-logs");
    }
    Ok(check.status()?.code().unwrap_or(1).try_into()?)
}
