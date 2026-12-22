//! Inspect installed commands without executing them or borrowing the builder's command PATH.
//! Store membership is checked after every symlink, including interpreters and ELF dependencies.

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
    // Visited /etc directory identities, preventing recursive alias loops.
    directories: BTreeSet<PathBuf>,
    // Enabled units and first-party helpers whose effective commands need inspection.
    units: BTreeSet<String>,
    // Unit dependency identities already traversed, including aliases and templates.
    visited_units: BTreeSet<String>,
    // Collected checks and failures for this selected system only.
    report: Report,
}

/// Find literal store paths in script text and argv without interpreting shell syntax.
fn references(text: &str) -> BTreeSet<PathBuf> {
    text.match_indices("/nix/store/")
        .map(|(index, _)| {
            let tail = &text[index..];
            let end = tail
                .find(|ch: char| {
                    ch.is_whitespace()
                        || matches!(
                            ch,
                            '\'' | '"' | ':' | ';' | ',' | ')' | '}' | '$' | '`' | '\\'
                        )
                })
                .unwrap_or(tail.len());
            PathBuf::from(&tail[..end])
        })
        .collect()
}

impl Inspector<'_> {
    /// Check argv's immutable objects, recursively inspecting referenced executable files.
    fn text(&mut self, text: &str, search: &[PathBuf]) -> Result<()> {
        for path in references(text) {
            let physical = match self.view.resolve(&path) {
                Ok((_, physical)) => physical,
                Err(error)
                    if error
                        .downcast_ref::<std::io::Error>()
                        .is_some_and(|error| error.kind() == std::io::ErrorKind::NotFound) =>
                {
                    continue;
                }
                Err(error) if error.downcast_ref::<RuntimePath>().is_some() => {
                    self.report.deferred.insert(path);
                    continue;
                }
                Err(error) => return Err(error),
            };
            let metadata = fs::metadata(&physical)?;
            if metadata.is_file() && metadata.permissions().mode() & 0o111 != 0 {
                // An executable script may be passed as data to an explicit Python or
                // shell interpreter; its own shebang is not used in that invocation.
                let bytes = fs::read(&physical)?;
                if bytes.starts_with(b"\x7fELF") {
                    self.executable(&path, search)?;
                }
            }
        }
        Ok(())
    }

    /// Inspect an executable's interpreter, command contract and transitive dynamic dependencies.
    fn executable(&mut self, path: &Path, inherited: &[PathBuf]) -> Result<()> {
        self.inspect(path, inherited, true)
    }

    /// Libraries need readable ELF content; only programs require executable permission bits.
    fn inspect(&mut self, path: &Path, inherited: &[PathBuf], require_exec: bool) -> Result<()> {
        if path == Path::new("/run/wrappers/bin/sudo") {
            self.report.deferred.insert(path.to_owned());
            return Ok(());
        }
        let (logical, physical) = self.view.resolve(path)?;
        let metadata = fs::metadata(&physical)?;
        ensure!(
            metadata.is_file() && (!require_exec || metadata.permissions().mode() & 0o111 != 0),
            "installed command is not executable: {}",
            logical.display()
        );
        if !self.report.checked.insert(logical.clone()) {
            return Ok(());
        }
        let bytes = fs::read(&physical)?;
        if bytes.starts_with(b"#!") {
            return self.script(&bytes, inherited);
        }
        ensure!(
            bytes.starts_with(b"\x7fELF"),
            "unrecognised executable format: {}",
            logical.display()
        );
        if metadata.len() == self.launcher_size
            && Sha256::digest(&bytes).as_slice() == self.launcher
        {
            self.launcher_contract(&logical, inherited)?;
        }
        self.elf(&logical, &physical, inherited)
    }

    fn script(&mut self, bytes: &[u8], inherited: &[PathBuf]) -> Result<()> {
        let line = bytes
            .split(|byte| *byte == b'\n')
            .next()
            .context("empty shebang")?;
        let line = std::str::from_utf8(line)?;
        let interpreter = line[2..]
            .split_whitespace()
            .next()
            .context("missing script interpreter")?;
        self.executable(Path::new(interpreter), inherited)?;
        let script = std::str::from_utf8(bytes)?;
        self.text(script, inherited)?;
        for line in script.lines().skip(1) {
            // Nix makeWrapper uses exec -a "$0" PROGRAM. Tokenization handles
            // quoted names without evaluating shell expansions or running code.
            let mut words = shlex::Shlex::new(line.trim());
            let Some(mut program) = words.next() else {
                continue;
            };
            if program == "exec" {
                while let Some(word) = words.next() {
                    match word.as_str() {
                        "-a" => {
                            words.next();
                        }
                        "-c" | "-l" => {}
                        "--" => {
                            program = words.next().unwrap_or_default();
                            break;
                        }
                        _ => {
                            program = word;
                            break;
                        }
                    }
                }
            }
            if program.starts_with("/nix/store/")
                && !program
                    .chars()
                    .any(|ch| matches!(ch, '$' | '*' | '?' | '['))
            {
                self.executable(Path::new(&program), inherited)?;
            }
        }
        Ok(())
    }

    fn launcher_contract(&mut self, logical: &Path, inherited: &[PathBuf]) -> Result<()> {
        let mut name = logical
            .file_name()
            .context("launcher filename")?
            .to_os_string();
        name.push(".json");
        let (_, contract_path) = self.view.resolve(&logical.with_file_name(name))?;
        let contract = Contract::read_path(&contract_path)?;
        self.report.contracts.insert(logical.to_path_buf());
        ensure!(
            Path::new(&contract.program).is_absolute(),
            "native command program must be absolute: {}",
            logical.display()
        );
        self.executable(Path::new(&contract.program), inherited)?;
        for value in &contract.args {
            // A complete immutable argv path is an installed resource, unlike
            // optional PATH directories or partial paths inside shell text.
            let path = value
                .split_once('=')
                .map_or(value.as_str(), |(_, value)| value);
            if path.starts_with("/nix/store/")
                && !path
                    .chars()
                    .any(|ch| ch.is_whitespace() || matches!(ch, '$' | '\'' | '"' | ';'))
            {
                self.view.resolve(Path::new(path))?;
            }
            self.text(value, inherited)?;
        }
        for value in contract.env.values().chain(contract.prefix_env.values()) {
            self.text(value, inherited)?;
        }
        Ok(())
    }

    fn elf(&mut self, logical: &Path, physical: &Path, inherited: &[PathBuf]) -> Result<()> {
        let output = process::run(
            Command::new(self.readelf)
                .args(["--wide", "--program-headers", "--dynamic"])
                .arg(physical)
                .env("LC_ALL", "C"),
            None,
            Some(Duration::from_secs(15)),
        )?
        .checked("inspect executable dependencies")?;
        let output = std::str::from_utf8(&output)?;
        let mut search = inherited.to_vec();
        let mut needed = Vec::new();
        for line in output.lines() {
            if let Some((_, value)) = line.split_once("Requesting program interpreter: ") {
                let interpreter = PathBuf::from(value.trim_end_matches(']').trim());
                self.executable(&interpreter, inherited)?;
                search.push(
                    interpreter
                        .parent()
                        .context("interpreter directory")?
                        .to_owned(),
                );
            }
            let Some((_, value)) = line.split_once('[') else {
                continue;
            };
            let value = value.split(']').next().context("ELF dependency value")?;
            if line.contains("(NEEDED)") {
                needed.push(value.to_owned());
            } else if line.contains("(RPATH)") || line.contains("(RUNPATH)") {
                for directory in value.split(':') {
                    let parent = logical
                        .parent()
                        .context("executable directory")?
                        .to_string_lossy();
                    let directory = directory
                        .replace("${ORIGIN}", &parent)
                        .replace("$ORIGIN", &parent);
                    ensure!(
                        !directory.contains('$'),
                        "unsupported dynamic library search token: {directory}"
                    );
                    search.insert(0, PathBuf::from(directory));
                }
            }
        }
        for name in needed {
            let candidate = search
                .iter()
                .map(|directory| directory.join(&name))
                .find(|candidate| self.view.resolve(candidate).is_ok())
                .with_context(|| {
                    format!(
                        "{binary}: missing dynamic library {name} in declared search paths",
                        binary = logical.display()
                    )
                })?;
            self.inspect(&candidate, &search, false)?;
        }
        Ok(())
    }

    /// Inspect the actual /etc source tree and reject native binaries requested as runtime copies.
    fn etc(&mut self, path: &Path, relative: &Path) -> Result<()> {
        let entrypoint = [
            "qubes-rpc",
            "NetworkManager/dispatcher.d",
            "X11/xinit",
            "init.d",
        ]
        .iter()
        .any(|prefix| relative.starts_with(prefix));
        let (logical, physical) = match self.view.resolve(path) {
            Ok(value) => value,
            Err(error)
                if relative.starts_with("qubes-rpc")
                    && error.downcast_ref::<RuntimePath>().is_some_and(|target| {
                        target
                            .path
                            .extension()
                            .is_some_and(|extension| extension == "sock")
                    }) =>
            {
                self.report.deferred.insert(
                    error
                        .downcast_ref::<RuntimePath>()
                        .context("socket target")?
                        .path
                        .clone(),
                );
                return Ok(());
            }
            Err(error) if !entrypoint && error.downcast_ref::<RuntimePath>().is_some() => {
                self.report.deferred.insert(
                    error
                        .downcast_ref::<RuntimePath>()
                        .context("runtime path")?
                        .path
                        .clone(),
                );
                return Ok(());
            }
            Err(error) => return Err(error),
        };
        let metadata = fs::metadata(&physical)?;
        if metadata.is_dir() {
            if !self.directories.insert(logical) {
                return Ok(());
            }
            ensure!(
                self.directories.len() <= 10_000,
                "too many installed /etc directories"
            );
            let mut children = fs::read_dir(&physical)?.collect::<std::io::Result<Vec<_>>>()?;
            children.sort_by_key(|entry| entry.file_name());
            for child in children {
                let key = relative.join(child.file_name());
                if key == Path::new("static") {
                    continue;
                }
                if let Err(error) = self.etc(&path.join(child.file_name()), &key) {
                    ensure!(
                        self.report.errors.len() < 128,
                        "too many boot preflight failures"
                    );
                    self.report
                        .errors
                        .push(format!("/etc/{key}: {error:#}", key = key.display()));
                }
            }
        } else if metadata.is_file()
            && entrypoint
            && (relative.starts_with("qubes-rpc") || metadata.permissions().mode() & 0o111 != 0)
            && path.extension().is_none_or(|extension| {
                !["mode", "uid", "gid"]
                    .iter()
                    .any(|suffix| extension == *suffix)
            })
        {
            let bytes = fs::read(&physical)?;
            if !bytes.starts_with(b"#!") && !bytes.starts_with(b"\x7fELF") {
                // Qubes also supports socket service descriptors rather than executables.
                let target = std::str::from_utf8(&bytes)?.trim();
                ensure!(
                    relative.starts_with("qubes-rpc")
                        && target.starts_with('/')
                        && target.ends_with(".sock"),
                    "unrecognised executable entry point: {}",
                    relative.display()
                );
                self.report.deferred.insert(PathBuf::from(target));
                return Ok(());
            }
            if metadata.len() == self.launcher_size
                && Sha256::digest(fs::read(&physical)?).as_slice() == self.launcher
            {
                let mode = path.with_file_name(format!(
                    "{name}.mode",
                    name = path.file_name().context("entry name")?.to_string_lossy()
                ));
                if let Some((_, mode)) = self.view.optional(&mode)? {
                    let mode = fs::read_to_string(mode)?;
                    ensure!(
                        matches!(mode.trim(), "symlink" | "direct-symlink"),
                        "native launcher would be copied without its adjacent JSON (mode {mode})",
                        mode = mode.trim()
                    );
                }
            }
            self.executable(path, &[])?;
        } else if relative.starts_with("systemd/system") && metadata.is_file() {
            let unit = fs::read_to_string(&physical)?;
            self.text(&unit, &[])?;
            if let Some(name) = relative.file_name().and_then(|name| name.to_str())
                && name.ends_with(".service")
                && (name.starts_with("airlock-")
                    || relative
                        .parent()
                        .and_then(Path::extension)
                        .is_some_and(|value| value == "wants" || value == "requires"))
            {
                self.units.insert(name.into());
            }
        }
        Ok(())
    }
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
            if let Err(error) = inspector.executable(&system.join(entry), &[]) {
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
