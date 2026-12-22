//! Build the validator receipt in check order and retain the first failed reason.
use airlock_nix_core::{
    admission::CheckStatus,
    configuration::{
        ArtifactHashes, CheckKind, CheckOutcome, PreparedArchive, PreparedSource, ValidationCheck,
        ValidationCheckEvidence, ValidationRecord, ValidationSchema, ValidatorRole, file_hash,
    },
    identity::GitRevision,
};
use anyhow::Result;
use std::path::{Path, PathBuf};

/// Captured validation evidence and first failure, kept distinct from the archive payload.
pub(super) struct Validation {
    /// Candidate source identity checked against the Git bundle and checkout.
    pub(super) commit: GitRevision,
    /// First failure, retained as independent checks finish.
    failure: Option<String>,
    /// Existing check records consumed by dom0 and local staging validation.
    checks: Vec<ValidationCheck>,
}

impl Validation {
    /// Only called after verifying the manifest, bundle and cloned commit.
    pub(super) fn cloned(commit: GitRevision, directory: &Path) -> Self {
        Self {
            commit,
            failure: None,
            checks: [
                (
                    CheckKind::Manifest,
                    ValidationCheckEvidence {
                        manifest: Some(Some(directory.join("manifest.json"))),
                        ..ValidationCheckEvidence::default()
                    },
                ),
                (
                    CheckKind::Bundle,
                    ValidationCheckEvidence {
                        log: Some(Some(directory.join("bundle-verify.log"))),
                        ..ValidationCheckEvidence::default()
                    },
                ),
                (
                    CheckKind::Clone,
                    ValidationCheckEvidence {
                        log: Some(Some(directory.join("snapshot-git-clone.log"))),
                        ..ValidationCheckEvidence::default()
                    },
                ),
            ]
            .into_iter()
            .map(|(name, evidence)| ValidationCheck {
                name,
                status: CheckOutcome::Passed,
                evidence,
                details: Default::default(),
            })
            .collect(),
        }
    }

    /// Publish the shared receipt shape; only successful evaluation can supply complete content hashes.
    pub(super) fn record(
        self,
        directory: &Path,
        archive: Option<PathBuf>,
    ) -> Result<ValidationRecord> {
        let (status, reason) = match self.failure {
            Some(reason) => (CheckStatus::Failed, reason),
            None if ValidationCheck::complete(&self.checks) => {
                (CheckStatus::Passed, "validation passed".into())
            }
            None => (CheckStatus::Failed, "incomplete validation evidence".into()),
        };

        Ok(ValidationRecord {
            schema: ValidationSchema::V2,
            status,
            reason,
            validator_role: ValidatorRole::Validator,
            commit: self.commit,
            artifacts: if status == CheckStatus::Passed {
                Some(ArtifactHashes::read(directory)?)
            } else {
                None
            },
            prepared_source: if let Some(archive) = archive {
                Some(PreparedSource {
                    archive: PreparedArchive::Source,
                    sha256: file_hash(&archive)?,
                })
            } else {
                None
            },
            checks: self.checks,
        })
    }

    /// Add one check and preserve the first failed reason while continuing independent checks.
    pub(super) fn check(
        &mut self,
        name: CheckKind,
        result: Result<()>,
        reason: &str,
        mut evidence: ValidationCheckEvidence,
    ) -> bool {
        let status = match result {
            Ok(()) => CheckOutcome::Passed,
            Err(error) => {
                evidence.error = Some(Some(format!("{error:#}")));
                self.failure.get_or_insert_with(|| reason.into());
                CheckOutcome::Failed
            }
        };
        self.checks.push(ValidationCheck {
            name,
            status,
            evidence,
            details: Default::default(),
        });
        status == CheckOutcome::Passed
    }

    /// Record a deliberately skipped dependent check without granting it success.
    pub(super) fn skip(&mut self, name: CheckKind, log: &Path, reason: &str) -> Result<()> {
        std::fs::write(log, reason)?;
        self.checks.push(ValidationCheck {
            name,
            status: CheckOutcome::Skipped,
            evidence: ValidationCheckEvidence {
                log: Some(Some(log.to_owned())),
                ..ValidationCheckEvidence::default()
            },
            details: Default::default(),
        });
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn incomplete_or_failed_checks_never_produce_success_artifacts() -> Result<()> {
        let directory = tempfile::tempdir()?;
        let cloned = || Validation::cloned("a".repeat(40).parse().unwrap(), directory.path());
        let incomplete = cloned().record(directory.path(), None)?;
        assert_eq!(incomplete.status, CheckStatus::Failed);
        assert!(incomplete.artifacts.is_none());

        let mut failed = cloned();
        for reason in ["first", "later"] {
            failed.check(
                CheckKind::Clean,
                Err(anyhow::anyhow!(reason)),
                reason,
                Default::default(),
            );
        }
        let record = failed.record(directory.path(), None)?;
        assert_eq!(record.reason, "first");
        assert_eq!(record.status, CheckStatus::Failed);
        assert!(record.artifacts.is_none());
        Ok(())
    }
}
