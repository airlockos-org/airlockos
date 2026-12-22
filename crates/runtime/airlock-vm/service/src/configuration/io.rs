//! Inert archive handling and bounded helper execution for VM-local configuration protocols.

use airlock_nix_core::{
    configuration::{
        CandidateDocuments, CandidateFiles, CandidateManifest, SubmittedConfiguration,
        ValidatedConfiguration, file_hash,
    },
    identity::GitRevision,
    runtime::process,
};
use anyhow::{Context, Result, ensure};
use std::{
    fs::{self, File},
    io::{Read, Write},
    os::unix::fs::PermissionsExt,
    path::{Path, PathBuf},
    process::Command,
    time::Duration,
};

pub(super) use airlock_nix_core::artifact::configuration::{ARCHIVE_LIMIT, unpack};

/// Read a nonempty path override, retaining installed defaults without changing process-global environment.
pub(super) fn path(key: &str, fallback: &Path) -> PathBuf {
    std::env::var_os(key)
        .filter(|value| !value.is_empty())
        .map_or_else(|| fallback.to_owned(), PathBuf::from)
}

/// Read bounded, duplicate-key-free JSON from a regular protocol artifact.
pub(super) fn read<T: serde::de::DeserializeOwned>(path: &Path) -> Result<T> {
    Ok(airlock_nix_core::state::read_json(path, 16 * 1024 * 1024)?)
}

/// Durably replace a JSON receipt within its existing parent directory.
pub(crate) fn save(path: &Path, value: &impl serde::Serialize) -> Result<()> {
    let mut bytes = serde_json::to_vec_pretty(value)?;
    bytes.push(b'\n');
    replace(path, &bytes, 0o600)
}

/// Durably replace one complete file in the caller's directory.
pub(super) fn replace(path: &Path, bytes: &[u8], mode: u32) -> Result<()> {
    publish(path, mode, |file| file.write_all(bytes))
}

/// Stream an archive member into a durable replacement with the source's access permissions.
pub(super) fn copy_record(source: &Path, destination: &Path) -> Result<()> {
    let mut source = File::open(source)
        .with_context(|| format!("open archive member {path}", path = source.display()))?;
    let mode = source.metadata()?.permissions().mode() & 0o777;
    publish(destination, mode, |file| {
        std::io::copy(&mut source, file)?;
        Ok(())
    })
}

fn publish(
    path: &Path,
    mode: u32,
    write: impl FnOnce(&mut File) -> std::io::Result<()>,
) -> Result<()> {
    airlock_fs::replace(
        path,
        airlock_fs::ParentSymlinks::Follow,
        fs::Permissions::from_mode(mode),
        write,
        || Ok(()),
    )?;
    Ok(())
}

/// Run a bounded local tool, keeping diagnostics off binary protocol stdout.
pub(super) fn run(command: &mut Command) -> Result<Vec<u8>> {
    Ok(
        process::run(command, None, Some(Duration::from_secs(3600)))?
            .checked("configuration helper")?,
    )
}

/// Run one Git command under an explicit repository path without changing this process's cwd.
pub(super) fn git(repo: &Path, args: &[&str]) -> Result<String> {
    let output = run(Command::new("git").arg("-C").arg(repo).args(args))?;
    Ok(String::from_utf8(output)?.trim_end_matches('\n').into())
}

/// Commit only staged changes, retaining the caller's existing vault/staging identity.
pub(super) fn commit(repo: &Path, message: &str, name: &str, email: &str) -> Result<bool> {
    let output = process::run(
        Command::new("git")
            .arg("-C")
            .arg(repo)
            .args(["diff", "--cached", "--quiet"]),
        None,
        Some(Duration::from_secs(60)),
    )?;
    match output.status.code() {
        Some(0) => Ok(false),
        Some(1) => {
            git(
                repo,
                &[
                    "-c",
                    &format!("user.name={name}"),
                    "-c",
                    &format!("user.email={email}"),
                    "commit",
                    "-m",
                    message,
                ],
            )?;
            Ok(true)
        }
        _ => {
            output.checked("git staged diff")?;
            anyhow::bail!("unexpected staged diff status")
        }
    }
}

/// Receive a bounded archive into owned temporary storage before inspecting any paths.
pub(super) fn receive(directory: &Path) -> Result<PathBuf> {
    let archive = directory.join("received.tar");
    let copied = std::io::copy(
        &mut std::io::stdin().lock().take(ARCHIVE_LIMIT + 1),
        &mut File::create(&archive)?,
    )?;
    ensure!(
        copied <= ARCHIVE_LIMIT,
        "configuration input archive exceeds its limit"
    );
    Ok(archive)
}

/// Send only the fixed selected member set as a binary protocol response.
pub(super) fn export(directory: &Path, members: &[&str]) -> Result<()> {
    let mut archive = tar::Builder::new(std::io::stdout().lock());
    for member in members {
        archive.append_path_with_name(directory.join(member), member)?;
    }
    archive.finish()?;
    Ok(())
}

/// Measure the submitted artifacts before a local validator receives the archive.
pub(super) fn submission(path: &Path, commit: GitRevision) -> Result<SubmittedConfiguration> {
    Ok(SubmittedConfiguration {
        commit,
        bundle: file_hash(&path.join("config.bundle"))?,
        manifest: file_hash(&path.join("manifest.json"))?,
    })
}

/// Both archive consumers require the same complete evidence and document identities.
pub(super) fn checked_candidate(path: &Path) -> Result<ValidatedConfiguration> {
    let submitted = submission(path, bundle(path)?.commit)?;
    let prepared = path.join("prepared-source.tar");
    Ok(ValidatedConfiguration::check(
        &submitted,
        read(&path.join("validation.json"))?,
        CandidateDocuments::read(path)?,
        CandidateFiles {
            bundle_commit: submitted.commit.clone(),
            bundle: submitted.bundle.clone(),
            prepared: prepared
                .try_exists()?
                .then(|| file_hash(&prepared))
                .transpose()?,
        },
    )?)
}

/// Verify a bundle independently of any staging/vault repository and bind it to the manifest commit.
pub(super) fn bundle(directory: &Path) -> Result<CandidateManifest> {
    let manifest: CandidateManifest = read(&directory.join("manifest.json"))?;
    let repo = directory.join("verify.git");
    run(Command::new("git")
        .args(["init", "--bare", "-b", "main"])
        .arg(&repo))?;
    let bundle = directory.join("config.bundle");
    let bundle = bundle.to_str().context("candidate bundle path")?;
    let verification = git(&repo, &["bundle", "verify", bundle])?;
    fs::write(directory.join("bundle-verify.log"), verification)?;
    let heads = git(&repo, &["bundle", "list-heads", bundle])?;
    ensure!(
        heads.split_whitespace().next() == Some(manifest.commit.as_str()),
        "candidate bundle commit does not match manifest commit"
    );
    Ok(manifest)
}

/// Clone the selected revision and return its exact source tree for observation or archival.
pub(super) fn clone(directory: &Path, target: &Path, commit: &GitRevision) -> Result<()> {
    let output = run(Command::new("git")
        .arg("clone")
        .arg(directory.join("config.bundle"))
        .arg(target))?;
    fs::write(directory.join("snapshot-git-clone.log"), output)?;
    let output = git(target, &["checkout", "--detach", commit.as_str()])?;
    fs::write(directory.join("snapshot-git-checkout.log"), output)?;
    ensure!(
        git(target, &["rev-parse", "HEAD"])? == commit.as_str(),
        "cloned commit does not match candidate commit"
    );
    Ok(())
}

/// Run a file-backed import without buffering its NAR input or allowing unbounded diagnostics.
/// The VM helper supervisor bounds both outputs and tears down the private process group.
pub(super) fn files(
    command: &mut Command,
    input: &Path,
    output: &Path,
    errors: &Path,
) -> Result<()> {
    let status = airlock_vm_service::support::run_files(
        command,
        File::open(input)?,
        &File::create(output)?,
        &File::create(errors)?,
        Duration::from_secs(3600),
    )?;
    ensure!(status.success(), "configuration import failed: {status}");
    Ok(())
}
