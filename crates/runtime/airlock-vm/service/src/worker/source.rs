//! Import and seed checked machine sources before they become build inputs.
use super::{Request, Source, private, read, text};
use airlock_nix_core::{
    identity::{GitRevision, LockHash, SourceIdentity},
    runtime::source::{MachineSeedManifest, SourceBundleManifest},
};
use anyhow::{Context, Result, ensure};
use flate2::read::GzDecoder;
use serde::Serialize;
use std::{
    collections::BTreeSet,
    fs::{self, File},
    io::Read,
    path::Path,
    process::Command,
};

/// Run Git without changing the service's own working directory.
fn git(repo: &Path, args: &[&str]) -> Result<String> {
    text(Command::new("git").arg("-C").arg(repo).args(args))
}

fn hash(path: &Path) -> Result<String> {
    Ok(airlock_nix_core::configuration::file_hash(path)?.to_string())
}

/// Observed checkout identity, including diagnostics from the local Git configuration.
#[derive(Serialize)]
struct SourceCheckout {
    /// Current Git commit and digest of the checked-out flake lock.
    #[serde(flatten)]
    identity: SourceIdentity,
    /// Seed commit recorded in Git configuration, or empty when unset.
    seed_revision: String,
    /// Seed lock digest recorded in Git configuration, or empty when unset.
    seed_lock_hash: String,
    /// Number of porcelain status rows reported for the checkout.
    dirty_paths: usize,
}

impl SourceCheckout {
    fn read(repo: &Path) -> Result<Self> {
        Ok(Self {
            identity: SourceIdentity {
                revision: git(repo, &["rev-parse", "HEAD"])?.parse()?,
                lock_hash: hash(&repo.join("flake.lock"))?.parse()?,
            },
            seed_revision: git(repo, &["config", "--get", "airlock.seedRevision"])
                .unwrap_or_default(),
            seed_lock_hash: git(repo, &["config", "--get", "airlock.seedLockHash"])
                .unwrap_or_default(),
            dirty_paths: git(repo, &["status", "--porcelain"])?.lines().count(),
        })
    }
}

/// Flat worker source reply. Checkout fields are omitted when the source is absent.
#[derive(Serialize)]
struct SourceStatus<'a> {
    /// Version of the machine source reply.
    schema: &'static str,
    /// Whether the checkout exists and could be inspected.
    present: bool,
    /// Configured checkout location.
    repo: &'a Path,
    /// Git identity and diagnostics for a present checkout.
    #[serde(flatten)]
    checkout: Option<SourceCheckout>,
}

impl<'a> SourceStatus<'a> {
    fn new(repo: &'a Path, checkout: Option<SourceCheckout>) -> Self {
        Self {
            schema: "airlock.sys-agent-machine-source-status.v1",
            present: checkout.is_some(),
            repo,
            checkout,
        }
    }
}

/// Report imported source identity without treating a missing checkout as an error.
fn status(repo: &Path) -> Result<SourceStatus<'_>> {
    let checkout = repo
        .join(".git")
        .is_dir()
        .then(|| SourceCheckout::read(repo))
        .transpose()?;
    Ok(SourceStatus::new(repo, checkout))
}

/// Require the exact repository root and a clean checkout before replacing source or building.
pub(super) fn clean(repo: &Path) -> Result<()> {
    ensure!(
        repo.is_dir()
            && Path::new(&git(repo, &["rev-parse", "--show-toplevel"])?) == fs::canonicalize(repo)?,
        "missing Git checkout or wrong repository root"
    );
    ensure!(
        repo.join("flake.lock").is_file(),
        "checkout is missing flake.lock"
    );
    ensure!(
        git(repo, &["status", "--porcelain"])?.is_empty(),
        "checkout has local edits; commit or stash them first"
    );
    Ok(())
}

/// Bind archive metadata and bundle contents before touching the existing checkout.
fn import(
    request: &Request,
    revision: &GitRevision,
    lock: &LockHash,
    input: impl Read,
) -> Result<SourceCheckout> {
    private(&request.cache)?;
    private(&request.state)?;
    fs::create_dir_all(request.repo.parent().context("checkout parent")?)?;
    let temporary = tempfile::Builder::new()
        .prefix("import.")
        .tempdir_in(&request.cache)?;
    let manifest = unpack(temporary.path(), input)?;
    ensure!(
        &manifest.revision == revision && &manifest.lock_hash == lock,
        "archive identity differs from requested source"
    );
    let staged = stage(temporary.path(), manifest)?;
    install(request, &staged, revision.as_str(), lock.as_str())
}

/// Keep the disposable's bounded archive on the same import path as a normal submission.
#[cfg(feature = "disposable")]
pub(super) fn import_job(
    request: &Request,
    source: &SourceIdentity,
    bytes: impl Read,
) -> Result<()> {
    let checkout = import(request, &source.revision, &source.lock_hash, bytes)?;
    ensure!(
        checkout.identity == *source && checkout.dirty_paths == 0,
        "worker checkout mismatch"
    );
    Ok(())
}

fn unpack(directory: &Path, input: impl Read) -> Result<SourceBundleManifest> {
    let archive_path = directory.join("source.tar.gz");
    let copied = std::io::copy(
        &mut input.take(8 * 1024 * 1024 * 1024 + 1),
        &mut File::create(&archive_path)?,
    )?;
    ensure!(
        copied > 0 && copied <= 8 * 1024 * 1024 * 1024,
        "source archive is empty or exceeds size limit"
    );
    let mut archive = tar::Archive::new(GzDecoder::new(File::open(&archive_path)?));
    let mut seen = BTreeSet::new();
    let mut total = 0u64;
    for entry in archive.entries()? {
        let mut entry = entry?;
        let name = entry.path()?.into_owned();
        let spelling = name.to_str().context("archive path is not UTF-8")?;
        ensure!(
            spelling == "manifest.json"
                || spelling == "repo.bundle"
                || (spelling.starts_with("submodules/")
                    && spelling.ends_with(".bundle")
                    && name
                        .components()
                        .all(|component| matches!(component, std::path::Component::Normal(_)))),
            "unexpected source archive member"
        );
        ensure!(
            entry.header().entry_type().is_file() && seen.insert(name.clone()),
            "non-regular or duplicate source archive member"
        );
        total = total
            .checked_add(entry.size())
            .context("source archive size overflow")?;
        ensure!(
            total <= 8 * 1024 * 1024 * 1024,
            "source archive decoded size exceeds limit"
        );
        let target = directory.join(name);
        fs::create_dir_all(target.parent().unwrap())?;
        std::io::copy(&mut entry, &mut File::create(target)?)?;
    }
    read(&directory.join("manifest.json"))
}

fn stage(directory: &Path, manifest: SourceBundleManifest) -> Result<std::path::PathBuf> {
    let revision = manifest.revision.as_str();
    let lock = manifest.lock_hash.as_str();
    let staged = directory.join("repo");
    let bundle = directory.join("repo.bundle");
    let shallow = manifest.shallow;
    ensure!(
        shallow.iter().collect::<BTreeSet<_>>().len() == shallow.len(),
        "duplicate shallow source boundary"
    );
    text(Command::new("git").args(["init", "--quiet"]).arg(&staged))?;

    // A bundle omits Git's shallow metadata. Install validated object IDs before
    // fetching so Git checks the supplied graph against its declared boundary.
    // Only the private staging repository receives untrusted boundary metadata.
    if !shallow.is_empty() {
        let mut contents = shallow
            .iter()
            .map(GitRevision::as_str)
            .collect::<Vec<_>>()
            .join("\n");
        contents.push('\n');
        fs::write(staged.join(".git/shallow"), contents)?;
    }
    text(
        Command::new("git")
            .arg("-C")
            .arg(&staged)
            .args(["fetch", "--no-tags"])
            .arg(&bundle)
            .arg(revision),
    )?;
    git(&staged, &["checkout", "--detach", revision])?;
    for boundary in &shallow {
        ensure!(
            git(&staged, &["cat-file", "-t", boundary.as_str()])? == "commit",
            "shallow source boundary is not a commit"
        );
        git(
            &staged,
            &["merge-base", "--is-ancestor", boundary.as_str(), revision],
        )
        .context("shallow source boundary is not reachable from requested revision")?;
    }
    git(&staged, &["fsck", "--strict", "--no-reflogs"])?;
    ensure!(
        hash(&staged.join("flake.lock"))? == lock,
        "checked-out flake.lock differs from requested lock hash"
    );
    Ok(staged)
}

fn install(request: &Request, staged: &Path, revision: &str, lock: &str) -> Result<SourceCheckout> {
    if request.repo.symlink_metadata().is_ok() {
        clean(&request.repo)?;
        text(
            Command::new("git")
                .arg("-C")
                .arg(&request.repo)
                .args(["fetch", "--no-tags", "--update-shallow"])
                .arg(staged)
                .arg(revision),
        )?;
        git(&request.repo, &["checkout", "--detach", revision])?;
    } else {
        fs::rename(staged, &request.repo)?;
    }
    git(&request.repo, &["config", "airlock.seedRevision", revision])?;
    git(&request.repo, &["config", "airlock.seedLockHash", lock])?;
    SourceCheckout::read(&request.repo)
}

/// Seed only an absent checkout; the admitted archive remains a trusted immutable source artifact.
pub(super) fn seed(request: &Request, archive: &Path, user: &str, group: &str) -> Result<()> {
    if request.repo.symlink_metadata().is_ok() {
        return Ok(());
    }
    private(request.cache.parent().context("seed cache parent")?)?;
    private(&request.cache)?;
    fs::create_dir_all(request.repo.parent().context("seed checkout parent")?)?;
    // The root boot service may create these parents before the user has logged in.
    // Owning only the scratch child would leave a root-owned 0700 cache inaccessible.
    text(
        Command::new("chown")
            .arg(format!("{user}:{group}"))
            .arg(request.cache.parent().context("seed cache parent")?)
            .arg(&request.cache)
            .arg(request.repo.parent().context("seed checkout parent")?),
    )?;
    let temporary = tempfile::Builder::new()
        .prefix("seed.")
        .tempdir_in(&request.cache)?;
    let mut archive = tar::Archive::new(GzDecoder::new(File::open(archive)?));
    for entry in archive.entries()? {
        let mut entry = entry?;
        let name = entry.path()?.into_owned();
        ensure!(
            name == Path::new("manifest.json") || name.starts_with("repo"),
            "unexpected seed archive member"
        );
        ensure!(
            entry.unpack_in(temporary.path())?,
            "seed archive escaped its temporary directory"
        );
    }
    let repo = temporary.path().join("repo");
    let manifest: MachineSeedManifest = read(&temporary.path().join("manifest.json"))?;
    ensure!(repo.join(".git").is_dir(), "invalid machine seed");
    let revision = manifest.revision.as_str();
    let lock = manifest.lock_hash.as_str();
    ensure!(
        git(&repo, &["rev-parse", "HEAD"])? == revision
            && git(&repo, &["rev-parse", "--is-shallow-repository"])? == "true"
            && hash(&repo.join("flake.lock"))? == lock,
        "seed contents differ from declared identity"
    );
    git(&repo, &["config", "airlock.seedRevision", revision])?;
    git(&repo, &["config", "airlock.seedLockHash", lock])?;
    text(
        Command::new("chown")
            .args(["-R", &format!("{user}:{group}")])
            .arg(&repo),
    )?;
    fs::rename(repo, &request.repo)?;
    Ok(())
}

pub(super) fn execute(request: &Request, action: &Source) -> Result<()> {
    let record = match action {
        Source::Status => status(&request.repo)?,
        Source::Import {
            revision,
            lock_hash,
        } => SourceStatus::new(
            &request.repo,
            Some(import(
                request,
                revision,
                lock_hash,
                std::io::stdin().lock(),
            )?),
        ),
    };
    println!("{record}", record = serde_json::to_value(record)?);
    Ok(())
}
