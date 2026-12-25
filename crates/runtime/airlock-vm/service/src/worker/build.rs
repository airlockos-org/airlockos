//! Retain selected application inputs through evaluation and realization.
use super::{Request, applications, private, read, source::clean, text};
use airlock_nix_core::{
    build_cache::OfflineInputs,
    flake_lock::FlakeLock,
    identity::{GitRevision, GuestName, SourceIdentity},
    runtime::{
        nix_build_output, nix_single_build_output, progress,
        protocol::{deployment::ReleaseProfile, identity},
    },
    store_path::{StoreArtifact, StorePath},
};
use anyhow::{Context, Result, ensure};
use serde::Serialize;
use std::{path::Path, process::Command};

/// Checked build inputs retained together so a successful preflight cannot be replaced by stale strings.
pub(super) struct Prepared {
    /// Retain selected source and its temporary Nix GC root throughout this operation.
    applications: applications::Selected,
    /// Exact prepared-source reference returned by the existing authoring command.
    source: String,
    /// True only when the installed compiler matched and emitted this capture.
    installed_compiler: bool,
    /// Optional offline override argv validated against the checkout lock hash.
    overrides: Vec<(String, String)>,
    /// Reviewed checkout identity carried through build and admission.
    pub(super) identity: SourceIdentity,
    /// Free bytes in the selected writable worker filesystem.
    available: u64,
    /// Whether the pinned inputs were evaluable without network access.
    offline_ready: bool,
}

/// Construct a worker Nix invocation without shell-owned option arrays.
fn nix(action: &str, prepared: &Prepared, offline: bool) -> Command {
    let mut command = Command::new("airlock-config-nix");
    command.args([
        "--extra-experimental-features",
        "nix-command",
        "--extra-experimental-features",
        "flakes",
        action,
    ]);
    if action == "flake" {
        command.arg("metadata");
    }
    command.arg("--no-write-lock-file");
    if offline {
        command.arg("--offline");
    }
    for (name, reference) in &prepared.overrides {
        command.args(["--override-input", name, reference]);
    }
    command
}

/// Validate source, capacity and pinned input availability before any build or admission.
pub(super) fn preflight(
    request: &Request,
    offline: bool,
    expected: Option<&SourceIdentity>,
) -> Result<Prepared> {
    clean(&request.repo)?;
    private(&request.state)?;
    // The builder service owns the mount hierarchy. Its root stays root-owned
    // and non-writable while Nix writes through the admitted overlay backend.
    ensure!(
        request.store.is_dir(),
        "private Nix store root is missing or not a directory: {store}",
        store = request.store.display()
    );
    let stat = rustix::fs::statvfs(&request.store)?;
    let available = stat
        .f_bavail
        .checked_mul(stat.f_frsize)
        .context("worker free-space count overflow")?;
    ensure!(
        available >= 4 * 1024 * 1024 * 1024,
        "private Nix store needs at least 4 GiB free; available={available}"
    );
    let original = airlock_nix_core::runtime::protocol::identity(&request.repo)?;
    ensure!(
        expected.is_none_or(|expected| expected == &original),
        "worker checkout differs from reviewed source"
    );
    let applications = progress::phase("selecting_application_source", || {
        applications::select(request, offline)
    })?;
    let preparation = progress::Span::start("preparing_inputs");
    let (source, installed_compiler) = prepare_source(request, &applications)?;
    ensure!(
        airlock_nix_core::runtime::protocol::identity(&request.repo)? == original,
        "machine source changed during application selection or preparation"
    );
    preparation.complete();
    let evaluation = progress::Span::start("evaluating_inputs");
    let mut prepared = Prepared {
        applications,
        source,
        installed_compiler,
        overrides: if offline {
            offline_inputs(request, &original)?
        } else {
            Vec::new()
        },
        identity: original,
        available,
        offline_ready: false,
    };
    let metadata = |offline| -> Result<()> {
        text(
            nix("flake", &prepared, offline)
                .arg(&prepared.source)
                .arg("--json"),
        )?;
        Ok(())
    };
    let ready = metadata(true).is_ok();
    if offline {
        ensure!(ready, "pinned flake inputs cannot be evaluated offline");
    } else {
        metadata(false)?;
    }
    prepared.offline_ready = ready;
    evaluation.complete();
    Ok(prepared)
}

/// Use the same installed or Cargo-built compiler that prepared this reviewed source.
/// The helper returns only a build result; the controller still checks its manifest
/// and owns publication, plan review and activation.
pub(super) fn build_machine(
    request: &Request,
    profile: &str,
    expected: &SourceIdentity,
    cache: Option<&str>,
) -> Result<StorePath> {
    ensure!(
        matches!(profile, "usb-lab" | "qemu-lab"),
        "unsupported machine build profile"
    );
    let prepared = preflight(request, cache.is_some(), Some(expected))?;
    let source = Path::new(
        prepared
            .source
            .strip_prefix("path:")
            .context("expected a prepared source path")?,
    );
    ensure!(
        source.is_absolute(),
        "prepared machine source must be absolute"
    );
    let nix = std::env::split_paths(&std::env::var_os("PATH").unwrap_or_default())
        .filter(|directory| directory.is_absolute())
        .map(|directory| directory.join("airlock-config-nix"))
        .find(|path| path.is_file())
        .context("installed private Nix wrapper is unavailable")?;
    let mut command = if prepared.installed_compiler {
        let mut command = prepared.applications.command(&request.compiler);
        command
            .arg("build-components")
            .arg(source)
            .arg(&request.state)
            .arg(profile)
            .arg(&nix)
            .arg(&request.store)
            .arg(prepared.identity.revision.as_str())
            .arg(prepared.identity.lock_hash.as_str());
        command
    } else {
        let mut command = prepared.applications.command("make");
        command
            .args(["--silent", "component-build"])
            .env("AIRLOCK_COMPONENT_SOURCE", source)
            .env("AIRLOCK_COMPONENT_STATE", &request.state)
            .env("AIRLOCK_COMPONENT_PROFILE", profile)
            .env("AIRLOCK_COMPONENT_NIX", &nix)
            .env("AIRLOCK_COMPONENT_STORE", &request.store)
            .env(
                "AIRLOCK_COMPONENT_REVISION",
                prepared.identity.revision.as_str(),
            )
            .env(
                "AIRLOCK_COMPONENT_LOCK",
                prepared.identity.lock_hash.as_str(),
            );
        command
    };
    if let Some(url) = cache {
        use_cache(&mut command, url);
        command.env(
            "AIRLOCK_COMPONENT_PINNED_INPUTS",
            serde_json::to_string(&prepared.overrides)?,
        );
    }
    let release: StorePath = text(command.current_dir(&request.repo))?.parse()?;
    clean(&request.repo)?;
    let observed = airlock_nix_core::runtime::protocol::identity(&request.repo)?;
    ensure!(
        &observed == expected,
        "machine source changed during component assembly"
    );
    Ok(release)
}

/// Build prerequisites observed by the worker before starting a build.
#[derive(Serialize)]
struct PreflightReport<'a> {
    /// Version of the build preflight reply.
    schema: &'static str,
    /// Checkout inspected on the worker.
    repo: &'a Path,
    /// Exact prepared checkout identity.
    #[serde(flatten)]
    identity: &'a SourceIdentity,
    /// Private writable Nix store root used for capacity checks.
    store_root: &'a Path,
    /// Free bytes in the private store filesystem.
    available_bytes: u64,
    /// Whether the pinned inputs could be evaluated offline.
    offline_inputs_ready: bool,
    /// Application commit selected for the machine build.
    application_revision: &'a GitRevision,
    /// Absolute source tree selected for the machine build.
    application_source: &'a Path,
    /// Whether the image supplied the selected application source.
    application_source_from_image: bool,
}

fn prepare_source(
    request: &Request,
    applications: &applications::Selected,
) -> Result<(String, bool)> {
    let installed = if request.compiler.is_file() {
        text(
            applications
                .command(&request.compiler)
                .current_dir(&request.repo)
                .arg("prepare-installed")
                .arg(request.state.join("prepared")),
        )?
    } else {
        String::new()
    };
    let installed_compiler = !installed.is_empty();
    let source = if !installed_compiler {
        text(
            applications
                .command("make")
                .args(["--silent", "-C"])
                .arg(&request.repo)
                .arg("prepare")
                .arg(format!(
                    "AIRLOCK_PREPARED_CACHE={state}/prepared",
                    state = request.state.display()
                )),
        )?
    } else {
        installed
    };
    Ok((source, installed_compiler))
}

/// A plain path override loses the Git revision consumed by the machine's
/// integration checks. Keep the hash on the whole checkout, even when the
/// selected flake is a subdirectory. Never put unchecked lock text in a URL.
fn offline_reference(lock: &FlakeLock, name: &str, path: &StoreArtifact) -> Result<String> {
    ensure!(
        !path.as_str().contains(['?', '#', '%']),
        "invalid offline path"
    );
    let mut node = lock.root.as_str();
    for component in name.split('/') {
        node = lock.direct_input(node, component)?.0;
    }
    let input = lock
        .nodes
        .get(node)
        .and_then(|node| node.locked.as_ref())
        .context("unlocked offline input")?;
    if input.kind.as_deref() != Some("git") {
        return Ok(format!("path:{path}"));
    }

    let root = path.object();
    let revision = input.git_revision()?;
    let hash = input
        .nar_hash
        .as_deref()
        .context("missing Git input hash")?;
    ensure!(
        hash.starts_with("sha256-")
            && hash
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"-+/=".contains(&b)),
        "invalid Git input hash"
    );
    let hash = hash.replace('+', "%2B").replace('=', "%3D");
    let mut reference = format!("path:{root}?rev={revision}&narHash={hash}");
    if let Some(dir) = input.dir.as_ref().filter(|dir| !dir.is_empty()) {
        ensure!(
            path.as_str() == format!("{root}/{dir}")
                && dir
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b"-._/".contains(&b)),
            "offline Git input directory mismatch"
        );
        reference.push_str(&format!("&dir={dir}"));
    } else {
        ensure!(
            root.as_str() == path.as_str(),
            "expected a whole Git checkout"
        );
    }
    Ok(reference)
}

fn offline_inputs(request: &Request, identity: &SourceIdentity) -> Result<Vec<(String, String)>> {
    let mut overrides = Vec::new();

    let manifest: OfflineInputs = read(&request.offline_inputs)?;
    ensure!(
        manifest.lock_hash == identity.lock_hash,
        "checkout flake.lock differs from the image offline inputs"
    );
    let lock: FlakeLock = read(&request.repo.join("flake.lock"))?;
    for (name, path) in manifest.inputs {
        ensure!(
            request
                .store
                .join(path.as_str().trim_start_matches('/'))
                .is_dir(),
            "missing or invalid pinned offline source: {name}"
        );
        let reference = offline_reference(&lock, &name, &path)?;
        overrides.push((name, reference));
    }
    ensure!(!overrides.is_empty(), "offline input manifest is empty");
    Ok(overrides)
}

pub(super) fn report(request: &Request, offline: bool) -> Result<()> {
    let prepared = preflight(request, offline, None)?;
    let record = serde_json::to_value(PreflightReport {
        schema: "airlock.sys-agent-machine-build-preflight.v1",
        repo: &request.repo,
        identity: &prepared.identity,
        store_root: &request.store,
        available_bytes: prepared.available,
        offline_inputs_ready: prepared.offline_ready,
        application_revision: &prepared.applications.revision,
        application_source: &prepared.applications.path,
        application_source_from_image: prepared.applications.image,
    })?;
    println!("{record}");
    Ok(())
}

// Only the guest's loopback listener can serve additional signed substitutes.
// Keep the immutable image's overrides even when substitution is enabled.
fn use_cache(command: &mut Command, url: &str) {
    let settings = std::env::var("NIX_CONFIG").unwrap_or_default();
    command.env(
        "NIX_CONFIG",
        format!("{settings}\nsubstitute = true\nsubstituters = {url}\nrequire-sigs = true\n"),
    );
}

impl Prepared {
    #[cfg(feature = "disposable")]
    pub(super) fn realize_cached(&self, suffix: &str, url: &str) -> Result<StorePath> {
        let mut command = nix("build", self, false);
        use_cache(&mut command, url);
        self.build(command, suffix)
    }

    pub(super) fn realize(&self, suffix: &str, offline: bool) -> Result<StorePath> {
        self.build(nix("build", self, offline), suffix)
    }

    fn build(&self, mut command: Command, suffix: &str) -> Result<StorePath> {
        let results = text(
            command
                .arg(format!("{source}{suffix}", source = self.source))
                .args(["--no-link", "--json"]),
        )?;
        nix_build_output(results.as_bytes()).context("worker system build output")
    }
}

/// Evaluate exactly one application derivation, without reconstructing boot
/// disks. Nix exposes the roots as a list, not as a flake attribute set.
pub(super) fn application_profile(
    request: &Request,
    profile: ReleaseProfile,
    target: &GuestName,
    source: &SourceIdentity,
) -> Result<StorePath> {
    ensure!(
        matches!(target.as_str(), "usr-home" | "usr-work"),
        "expected a personal VM"
    );
    let prefix = match profile {
        ReleaseProfile::QemuLab => "airlock-qemu-lab-domain",
        ReleaseProfile::UsbLab => "airlock-domain",
    };
    let prepared = preflight(request, true, Some(source))?;
    let roots = format!(
        "{flake}#nixosConfigurations.{prefix}-{target}.config.system.build.airlockApplicationRoots",
        flake = prepared.source
    );
    let drv: StorePath = text(nix("eval", &prepared, true).arg(roots).args([
        "--raw",
        "--apply",
        "roots: assert builtins.length roots == 1; (builtins.head roots).drvPath",
    ]))?
    .parse()?;
    ensure!(
        drv.as_str().ends_with(".drv"),
        "expected an application derivation"
    );
    let results = text(
        Command::new("airlock-config-nix")
            .args([
                "--extra-experimental-features",
                "nix-command",
                "build",
                "--offline",
                "--no-link",
                "--json",
            ])
            .arg(format!("{drv}^out")),
    )?;
    let profile = nix_single_build_output(results.as_bytes())?;
    ensure!(profile.is_applications(), "unexpected application profile");
    ensure!(
        &identity(&request.repo)? == source,
        "worker checkout changed during build"
    );
    Ok(profile)
}
