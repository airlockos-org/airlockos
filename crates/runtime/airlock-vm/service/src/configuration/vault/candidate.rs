//! Bind the extracted bundle, documents and optional prepared source before publication.
use super::*;
use airlock_nix_core::configuration::{
    CANDIDATE_MEMBERS, CandidateDocuments, CandidateFiles, REQUIRED_CANDIDATE_MEMBERS,
    SubmittedConfiguration, ValidatedConfiguration, ValidationSchema,
    vault::{CandidateArchiveReceipt, CandidateArchiveSchema, CandidateArchiveStatus},
};

/// Coordinates recorded alongside the archived candidate artifacts.
#[derive(Serialize)]
struct ArchivedCandidate<'a> {
    /// Version of the vault candidate metadata record.
    schema: &'static str,
    /// Commit proven by the archived bundle and validation.
    candidate_commit: &'a GitRevision,
    /// Version of the retained candidate manifest.
    manifest_schema: CandidateSchema,
    /// Version of the content-bound validation retained with the candidate.
    validation_schema: ValidationSchema,
    /// Version of the evaluated host contract.
    system_schema: &'static str,
    /// Retained checkout of the validated source.
    snapshot: PathBuf,
    /// Evaluated topology artifact.
    topology: PathBuf,
    /// Evaluated host contract artifact.
    system: PathBuf,
    /// Role whose submission was archived.
    archived_by: &'static str,
}

struct Candidate {
    // Owned extraction directory retained until the full archive is published.
    source: tempfile::TempDir,
    // Revision authenticated by the manifest, bundle, checkout and validation receipt.
    revision: GitRevision,
    // Exact selected archive members including the prepared tree only when validated.
    members: &'static [&'static str],
}

impl Candidate {
    fn receive() -> Result<Self> {
        let temporary = tempfile::tempdir()?;
        let archive = io::receive(temporary.path())?;
        io::unpack(
            &archive,
            temporary.path(),
            CANDIDATE_MEMBERS,
            REQUIRED_CANDIDATE_MEMBERS,
        )?;
        let path = temporary.path();
        let revision = io::bundle(path)?.commit;
        let validation: ValidationRecord = io::read(&path.join("validation.json"))?;
        let source = SubmittedConfiguration {
            commit: revision.clone(),
            bundle: file_hash(&path.join("config.bundle"))?,
            manifest: file_hash(&path.join("manifest.json"))?,
        };
        let prepared = path.join("prepared-source.tar");
        let has_prepared = prepared.try_exists()?;
        ValidatedConfiguration::check(
            &source,
            validation,
            CandidateDocuments::read(path)?,
            CandidateFiles {
                bundle_commit: revision.clone(),
                bundle: source.bundle.clone(),
                prepared: if has_prepared {
                    Some(file_hash(&prepared)?)
                } else {
                    None
                },
            },
        )?;
        let snapshot = temporary.path().join("snapshot");
        io::clone(temporary.path(), &snapshot, &revision)?;
        fs::remove_dir_all(snapshot.join(".git"))?;
        Ok(Self {
            source: temporary,
            revision,
            members: if has_prepared {
                CANDIDATE_MEMBERS
            } else {
                REQUIRED_CANDIDATE_MEMBERS
            },
        })
    }

    fn publish(&self, repo: &Path) -> Result<()> {
        let revision = &self.revision;
        let snapshot = self.source.path().join("snapshot");
        let destination = repo.join("candidates").join(revision.as_str());
        fs::create_dir_all(repo.join("candidates"))?;
        publish_tree(&destination, Publication::Candidate, |staged| {
            fs::create_dir(staged)?;
            for file in self.members.iter().chain(
                [
                    "bundle-verify.log",
                    "snapshot-git-clone.log",
                    "snapshot-git-checkout.log",
                ]
                .iter(),
            ) {
                let source = self.source.path().join(file);
                fs::copy(source, staged.join(file))?;
            }

            io::run(
                Command::new("cp")
                    .arg("-a")
                    .arg(snapshot)
                    .arg(staged.join("snapshot")),
            )?;
            io::save(
                &staged.join("metadata.json"),
                &serde_json::to_value(ArchivedCandidate {
                    schema: "airlock.config-candidate-archive-record.v1",
                    candidate_commit: revision,
                    manifest_schema: CandidateSchema::V1,
                    validation_schema: ValidationSchema::V2,
                    system_schema: airlock_nix_core::configuration::system::SCHEMA,
                    snapshot: destination.join("snapshot"),
                    topology: destination.join("topology.json"),
                    system: destination.join("system.json"),
                    archived_by: "dom0",
                })?,
            )
        })
    }
}

pub(super) fn archive(config: &Config) -> Result<()> {
    let candidate = Candidate::receive()?;
    let repo = io::path("AIRLOCK_CONFIG_ARCHIVE_PATH", &config.archive);
    if !repo.join(".git").is_dir() {
        init(config)?;
    }
    let _writer = writer(&repo)?;
    candidate.publish(&repo)?;
    let revision = candidate.revision;
    save_pointer(&repo, "latest-candidate", &revision)?;
    io::git(
        &repo,
        &["add", &format!("candidates/{revision}"), "latest-candidate"],
    )?;
    let changed = io::commit(
        &repo,
        &format!("archive candidate {revision}"),
        "Airlock dom0 archive",
        "airlock-dom0@localhost",
    )?;
    let receipt = CandidateArchiveReceipt {
        schema: CandidateArchiveSchema::V1,
        status: CheckStatus::Passed,
        archive_status: if changed {
            CandidateArchiveStatus::Archived
        } else {
            CandidateArchiveStatus::Current
        },
        candidate_commit: revision,
        vault_commit: io::git(&repo, &["rev-parse", "HEAD"])?.parse()?,
        archive_repo: repo,
    };
    println!("{receipt}", receipt = serde_json::to_string(&receipt)?);
    Ok(())
}
