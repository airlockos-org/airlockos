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
    /// Installed runtime descriptors, available only with matching offline inputs.
    evaluation_seed: Option<StorePath>,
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
    let pinned = if offline || (expected.is_some() && request.offline_inputs.is_file()) {
        offline_inputs(request, &original, offline)?
    } else {
        Pinned::default()
    };
    let mut prepared = Prepared {
        applications,
        source,
        installed_compiler,
        overrides: pinned.overrides,
        evaluation_seed: pinned.seed,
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
    runtime_only: bool,
) -> Result<StorePath> {
    ensure!(
        matches!(profile, "usb-lab" | "qemu-lab"),
        "unsupported machine build profile"
    );
    let prepared = preflight(request, false, Some(expected))?;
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
    // Publishing requires the original derivation graph. A runtime reference
    // is useful only to a matching installed compiler preparing a deployment.
    command
        .env_remove("AIRLOCK_COMPONENT_SEED")
        .env_remove("AIRLOCK_COMPONENT_PINNED_INPUTS");
    if runtime_only
        && prepared.installed_compiler
        && let Some(seed) = &prepared.evaluation_seed
    {
        command.env("AIRLOCK_COMPONENT_SEED", seed.as_str());
    }
    if !prepared.overrides.is_empty() {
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

/// A bare path drops the source revision and date, producing a different
/// NixOS system even for byte-identical inputs. Bind the whole checkout
/// before selecting any flake subdirectory. Only use checked URL fields.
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
    if !matches!(input.kind.as_deref(), Some("git" | "github")) {
        return Ok(format!("path:{path}"));
    }

    let root = path.object();
    let revision = input.git_revision()?;
    let mut reference = format!("path:{root}?rev={revision}");
    // Some upstream GitHub pins omit narHash. Their archived store path
    // is still bound by the image's input manifest and checkout lock hash.
    // Direct Git pins require the hash of the entire checkout.
    if let Some(hash) = input.nar_hash.as_deref() {
        ensure!(
            hash.starts_with("sha256-")
                && hash
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b"-+/=".contains(&b)),
            "invalid Git input hash"
        );
        let hash = hash.replace('+', "%2B").replace('=', "%3D");
        reference.push_str(&format!("&narHash={hash}"));
    } else {
        ensure!(
            input.kind.as_deref() == Some("github"),
            "missing Git input hash"
        );
    }
    if let Some(timestamp) = input.last_modified {
        reference.push_str(&format!("&lastModified={timestamp}"));
    }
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

#[derive(Default)]
struct Pinned {
    /// Overrides from one matching lock, in deterministic name order.
    overrides: Vec<(String, String)>,
    /// Optional immutable image baseline paired with precisely these overrides.
    seed: Option<StorePath>,
}

fn offline_inputs(request: &Request, identity: &SourceIdentity, required: bool) -> Result<Pinned> {
    let mut overrides = Vec::new();

    let manifest: OfflineInputs = read(&request.offline_inputs)?;
    if !required && manifest.lock_hash != identity.lock_hash {
        return Ok(Pinned::default());
    }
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
    Ok(Pinned {
        overrides,
        seed: manifest.evaluation_seed,
    })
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

impl Prepared {
    pub(super) fn realize(&self, suffix: &str, offline: bool) -> Result<StorePath> {
        let results = text(
            nix("build", self, offline)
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
        airlock_machine_core::model::APPLICATION_GUESTS.contains(&target.as_str()),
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn offline_inputs_preserve_locked_host_and_subdirectory_identity() -> Result<()> {
        let revision = "a".repeat(40);
        let root = format!("/nix/store/{}-source", "b".repeat(32));
        let mut data = serde_json::json!({
            "root":"root", "nodes":{
                "root":{"inputs":{"nixpkgs":"upstream", "apps":"git"}},
                "upstream":{"locked":{"type":"github","rev":revision,
                    "lastModified":1788531059,"narHash":"sha256-a+b="}},
                "git":{"locked":{"type":"git","rev":revision,"dir":"crates",
                    "lastModified":1798377624,"narHash":"sha256-a+b="}}
            }
        });
        let lock = serde_json::from_value(data.clone())?;
        let prefix = format!("path:{root}?rev={revision}&narHash=sha256-a%2Bb%3D");
        assert_eq!(
            offline_reference(&lock, "nixpkgs", &root.parse()?)?,
            format!("{prefix}&lastModified=1788531059")
        );
        let apps = format!("{root}/crates").parse()?;
        assert_eq!(
            offline_reference(&lock, "apps", &apps)?,
            format!("{prefix}&lastModified=1798377624&dir=crates")
        );
        assert!(offline_reference(&lock, "nixpkgs", &apps).is_err());
        for node in ["upstream", "git"] {
            data["nodes"][node]["locked"]
                .as_object_mut()
                .unwrap()
                .remove("narHash");
        }
        let without_hash = serde_json::from_value(data.clone())?;
        assert_eq!(
            offline_reference(&without_hash, "nixpkgs", &root.parse()?)?,
            format!("path:{root}?rev={revision}&lastModified=1788531059")
        );
        assert!(offline_reference(&without_hash, "apps", &apps).is_err());
        data["nodes"]["upstream"]["locked"]["lastModified"] = serde_json::json!("1&dir=other");
        assert!(serde_json::from_value::<FlakeLock>(data).is_err());
        Ok(())
    }
}
