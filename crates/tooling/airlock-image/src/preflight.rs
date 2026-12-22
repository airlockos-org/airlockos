//! Inspect installed commands without executing them or borrowing the builder's command PATH.
//! Store membership is checked after every symlink, including interpreters and ELF dependencies.

mod commands;
mod elf;
mod entries;
mod units;
mod view;

use view::{RuntimePath, View, missing};

use airlock_nix_core::{command::Contract, runtime::process};
use anyhow::{Context, Result, bail, ensure};
use clap::Args;
use serde::Serialize;
use sha2::{Digest, Sha256};
use std::{
    collections::BTreeSet,
    fs,
    os::unix::fs::PermissionsExt,
    path::{Component, Path, PathBuf},
    process::Command,
    time::Duration,
};

/// Read-only inspection of an existing NixOS system and its exact guest store inventory.
#[derive(Args)]
pub(crate) struct Request {
    /// Logical NixOS system root, not an image or block device.
    #[arg(long)]
    system: PathBuf,
    /// Exact store-path inventory that will be exposed to this system.
    #[arg(long)]
    paths: PathBuf,
    /// Physical location of the logical /nix/store for offline inspection.
    #[arg(long, default_value = "/nix/store")]
    store_root: PathBuf,
    /// Reference native launcher from the same application build as the installed commands.
    #[arg(long)]
    launcher: PathBuf,
    /// ELF inspection tool; inspected programs are never executed.
    #[arg(long, default_value = "readelf")]
    readelf: PathBuf,
    /// Optional machine-readable evidence path, including failed inspections.
    #[arg(long)]
    report: Option<PathBuf>,
}

/// Evidence distinguishes inspected store commands from runtime-created wrapper paths.
#[derive(Serialize)]
pub(crate) struct Report {
    // Stable evidence format for image-build and diagnostic consumers.
    schema: &'static str,
    // Logical NixOS system whose installed entry points were inspected.
    system: PathBuf,
    // Unique executables, interpreters and libraries reached from installed entry points.
    checked: BTreeSet<PathBuf>,
    // Native command contracts decoded using the runtime launcher's own schema.
    contracts: BTreeSet<PathBuf>,
    // Explicit runtime-created executables which static store inspection cannot open.
    deferred: BTreeSet<PathBuf>,
    // Per-entry failures retained together so one problem cannot conceal the next.
    errors: Vec<String>,
}

impl Report {
    /// Fail the build while retaining every independently discovered entry-point failure.
    pub(crate) fn require_success(&self) -> Result<()> {
        ensure!(
            self.errors.is_empty(),
            "boot preflight for {system}:\n{errors}",
            system = self.system.display(),
            errors = self.errors.join("\n")
        );
        Ok(())
    }
}

/// Native launchers and scripts are followed once; directories are separately bounded.
struct Inspector<'a> {
    // Selected immutable store view, including virtual NixOS runtime aliases.
    view: View<'a>,
    // External readelf selected by the build recipe, never by an inspected command.
    readelf: &'a Path,
    // Trusted launcher's content digest, identifying renamed or copied native commands.
    launcher: &'a [u8],
    // Reference binary length avoids hashing unrelated large ELF programs.
    launcher_size: u64,
    // Programs always start an independent interpreter or executable.
    programs: BTreeSet<PathBuf>,
    // One library may have different inherited search paths in different programs.
    libraries: BTreeSet<(PathBuf, Vec<PathBuf>)>,
    // Visited /etc directory identities, preventing recursive alias loops.
    directories: BTreeSet<(PathBuf, entries::Role)>,
    // Enabled units and first-party helpers whose effective commands need inspection.
    units: BTreeSet<String>,
    // Unit dependency identities already traversed, including aliases and templates.
    visited_units: BTreeSet<String>,
    // Collected checks and failures for this selected system only.
    report: Report,
}

/// Captured evidence shared across system roots, with separate traversal state for each.
pub(crate) struct Inputs {
    // Exact set of store objects available to this guest.
    objects: BTreeSet<PathBuf>,
    // Identity and size come from one read of the trusted launcher.
    launcher: [u8; 32],
    // Skip hashing unrelated files of a different length.
    launcher_size: u64,
}

impl Inputs {
    pub(crate) fn new(paths: &[u8], launcher: &Path) -> Result<Self> {
        let objects = std::str::from_utf8(paths)?
            .lines()
            .map(|line| {
                let object: airlock_nix_core::store_path::StorePath = line.parse()?;
                Ok(PathBuf::from(object.as_str()))
            })
            .collect::<Result<BTreeSet<_>>>()?;
        ensure!(!objects.is_empty(), "invalid guest store-path inventory");

        let bytes = fs::read(launcher)?;
        Ok(Self {
            objects,
            launcher: Sha256::digest(&bytes).into(),
            launcher_size: bytes.len() as u64,
        })
    }

    /// Collect failures across all entry points before deciding whether to publish.
    pub(crate) fn check(&self, system: &Path, physical: &Path, readelf: &Path) -> Report {
        let mut inspector = Inspector {
            view: View {
                system,
                physical,
                objects: &self.objects,
            },
            readelf,
            launcher: &self.launcher,
            launcher_size: self.launcher_size,
            programs: BTreeSet::new(),
            libraries: BTreeSet::new(),
            directories: BTreeSet::new(),
            units: BTreeSet::new(),
            visited_units: BTreeSet::new(),
            report: Report {
                schema: "airlock.boot-preflight.v1",
                system: system.to_owned(),
                checked: BTreeSet::new(),
                contracts: BTreeSet::new(),
                deferred: BTreeSet::new(),
                errors: Vec::new(),
            },
        };
        eprintln!("Boot preflight: inspecting {}", system.display());
        for entry in ["activate", "init"] {
            if let Err(error) = inspector.executable(&system.join(entry)) {
                inspector.report.errors.push(format!("{entry}: {error:#}"));
            }
        }
        if let Err(error) = inspector.etc(&system.join("etc"), Path::new("")) {
            inspector.report.errors.push(format!("etc: {error:#}"));
        }
        for unit in inspector.units.clone() {
            if let Err(error) = inspector.unit(&unit, true) {
                inspector.report.errors.push(format!("{unit}: {error:#}"));
            }
        }
        eprintln!(
            "Boot preflight: {} commands/libraries, {} native contracts, {} failures",
            inspector.report.checked.len(),
            inspector.report.contracts.len(),
            inspector.report.errors.len()
        );
        inspector.report
    }
}

/// Emit diagnostic evidence without changing the selected store or any guest filesystem.
pub(crate) fn run(request: Request) -> Result<()> {
    let launcher = if request.launcher.starts_with("/nix/store") {
        request
            .store_root
            .join(request.launcher.strip_prefix("/nix/store")?)
    } else {
        request.launcher
    };
    let inputs = Inputs::new(&fs::read(request.paths)?, &launcher)?;
    let report = inputs.check(&request.system, &request.store_root, &request.readelf);
    if let Some(path) = request.report {
        crate::support::atomic(&path, &serde_json::to_vec_pretty(&report)?)?;
    }
    report.require_success()
}
