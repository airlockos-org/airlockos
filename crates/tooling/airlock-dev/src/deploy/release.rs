//! Own the Nix root and source evidence until the checked release is transferred.

use super::*;
use airlock_machine_core::development::{DevelopmentSnapshot, RepairSnapshot};
use airlock_nix_core::{
    identity::GitRevision, runtime::nix_single_build_output, store_path::StorePath,
};
use std::path::PathBuf;

/// Exact clean source coordinates recorded before the build and checked after it.
#[derive(Serialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
struct CheckoutRevisions {
    /// Application repository revision.
    dev_revision: GitRevision,
    /// Machine configuration repository revision.
    os_revision: GitRevision,
}

/// Output identity used by both the workstation deploy command and its build report.
#[derive(Serialize)]
pub(super) struct BuiltRelease {
    /// Immutable machine release tree.
    pub(super) release: StorePath,
    /// Source revisions bound to this output.
    #[serde(flatten)]
    revisions: CheckoutRevisions,
    // Keep the GC root and its evidence together through the transfer.
    #[serde(skip)]
    _owner: fs::File,
}

#[derive(Serialize)]
struct ProfileBuild<'a> {
    /// Immutable output and its source provenance.
    #[serde(flatten)]
    build: &'a BuiltRelease,
    /// Machine profile used for the release build.
    profile: &'static str,
}

#[derive(Serialize)]
struct RepairBuild<'a> {
    /// Immutable output of the repair build.
    release: &'a StorePath,
    /// Previously observed host state and the pinned repair inputs.
    snapshot: &'a RepairSnapshot,
}

fn clean(root: &Path) -> Result<CheckoutRevisions> {
    ensure!(
        git(root, &["status", "--porcelain"])?.is_empty(),
        "commit repository changes before deployment (including new files)"
    );
    let (_, machine) = repository::local(root)?;
    Ok(CheckoutRevisions {
        dev_revision: git(root, &["rev-parse", "HEAD"])?.parse()?,
        os_revision: machine.parse()?,
    })
}

impl BuiltRelease {
    pub(super) fn verify(&self, manifest: &ReleaseLaunch, profile: Profile) -> Result<()> {
        ensure!(
            manifest.revision == self.revisions.os_revision
                && manifest.profile.as_str() == profile.name(),
            "built release provenance does not match the requested commit/profile"
        );
        Ok(())
    }
}

struct Build {
    // One immutable checkout identity for both Nix execution and publication.
    revisions: CheckoutRevisions,
    // Per-revision launch evidence.
    logs: PathBuf,
    // Held before invalidating previous evidence and retained with the release.
    owner: fs::File,
}

impl Build {
    fn begin(root: &Path, operation: &str) -> Result<Self> {
        let revisions = clean(root)?;
        let logs = airlock_dev_paths::path("AIRLOCK_LOG_DIR", "logs")?
            .join(operation)
            .join(revisions.dev_revision.as_str());
        fs::create_dir_all(&logs)?;
        let owner = fs::File::open(&logs)?;
        owner
            .try_lock()
            .context("another deployment build owns the release evidence")?;
        support::invalidate(&logs.join("build.json"))?;
        Ok(Self {
            revisions,
            logs,
            owner,
        })
    }

    fn run(
        self,
        root: &Path,
        installable: &str,
        snapshot: Option<&RepairSnapshot>,
    ) -> Result<BuiltRelease> {
        let link = self.logs.join("release");
        let mut args = vec!["build"];
        if snapshot.is_some() {
            args.push("--impure");
        }
        args.extend([
            installable,
            "--json",
            "--out-link",
            link.to_str().context("release link")?,
        ]);
        let (mut command, _source) = repository::command(root, &args)?;
        command.current_dir(root);
        let path = self.logs.join("snapshot.json");
        let repair = if let Some(snapshot) = snapshot {
            let bytes = serde_json::to_vec_pretty(snapshot)?;
            support::atomic(&path, &bytes)?;
            command.env("AIRLOCK_HOST_REPAIR_SNAPSHOT", &path);
            Some((&snapshot.revision, support::digest(&bytes)))
        } else {
            None
        };
        let release = nix_single_build_output(&support::output(&mut command)?)?;
        airlock_fs::sync_published_parent(&link)?;
        ensure!(
            fs::read_link(&link)? == Path::new(release.as_str()),
            "Nix release link differs from the build result"
        );
        ensure!(
            clean(root)? == self.revisions,
            "repository changed during build; retry from a clean commit"
        );
        let mut revisions = self.revisions;
        if let Some((revision, expected)) = repair {
            ensure!(
                support::hash(&path)? == expected,
                "repair snapshot changed during build"
            );
            revisions.os_revision = revision.clone();
        }
        Ok(BuiltRelease {
            release,
            revisions,
            _owner: self.owner,
        })
    }
}

pub(super) fn build(root: &Path, profile: Profile) -> Result<BuiltRelease> {
    let attempt = Build::begin(root, "machine-deploy")?;
    let report = attempt.logs.join("build.json");
    let installable = format!(
        "{}/airlock-machine#airlock-machine-release-{}",
        root.display(),
        profile.name()
    );
    let build = attempt.run(root, &installable, None)?;
    support::record(
        &report,
        &ProfileBuild {
            build: &build,
            profile: profile.name(),
        },
    )?;
    Ok(build)
}

pub(super) fn coordinator(root: &Path) -> Result<BuiltRelease> {
    Build::begin(root, "machine-coordinator-build")?.run(
        root,
        &format!("{}/airlock-machine#airlock-dom0-service", root.display()),
        None,
    )
}

fn repair_snapshot(root: &Path, profile: Profile, session: &mut Session) -> Result<RepairSnapshot> {
    let snapshot: DevelopmentSnapshot = airlock_nix_core::runtime::decode(
        session
            .command(&[
                "/run/current-system/sw/bin/airlock-dom0-service",
                "development-snapshot",
            ])?
            .as_bytes(),
    )?;
    ensure!(
        snapshot.dev_mode && snapshot.profile.as_str() == profile.name(),
        "host repair requires the matching development boot profile"
    );
    snapshot.check_topology()?;
    let revision: GitRevision = if let Some(manifest) = &snapshot.manifest {
        ensure!(
            manifest.profile == snapshot.profile,
            "selected release differs from the boot profile"
        );
        manifest.revision.clone()
    } else {
        repository::pinned(root, snapshot.boot.revision.as_str())?.parse()?
    };
    let lock = support::output(
        Command::new("git")
            .arg("-C")
            .arg(root.join("airlock-machine"))
            .args(["show", &format!("{revision}:flake.lock")]),
    )?;
    let hash = support::digest(&lock).parse()?;
    ensure!(
        snapshot
            .manifest
            .as_ref()
            .is_none_or(|manifest| manifest.lock_hash == hash),
        "selected machine lock differs from its committed source"
    );
    let baseline_flake = format!(
        "git+{}?rev={revision}",
        repository::file_uri(&root.join("airlock-machine"))?
    );
    Ok(RepairSnapshot {
        host: snapshot.host,
        profile: snapshot.profile,
        boot: snapshot.boot,
        topology: snapshot.topology,
        topology_hash: snapshot.topology_hash,
        revision,
        lock_hash: hash,
        baseline_flake,
        repair_revision: git(&root.join("airlock-machine"), &["rev-parse", "HEAD"])?.parse()?,
    })
}

pub(super) fn repair(root: &Path, profile: Profile, session: &mut Session) -> Result<BuiltRelease> {
    let attempt = Build::begin(root, "machine-host-repair")?;
    let snapshot = repair_snapshot(root, profile, session)?;
    ensure!(
        attempt.revisions.os_revision == snapshot.repair_revision,
        "repair source changed during inspection"
    );
    let report = attempt.logs.join("build.json");
    let build = attempt.run(
        root,
        &format!("{}#airlock-machine-host-repair", root.display()),
        Some(&snapshot),
    )?;
    support::record(
        &report,
        &RepairBuild {
            release: &build.release,
            snapshot: &snapshot,
        },
    )?;
    Ok(build)
}
