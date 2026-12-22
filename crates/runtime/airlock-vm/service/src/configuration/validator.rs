//! Evaluate source only in the existing validator role and return checked contracts as inert artifacts.

use super::{Config, io};
use airlock_nix_core::{
    admission::CheckStatus,
    configuration::{
        ArtifactHashes, CANDIDATE_MEMBERS, CheckKind, CheckOutcome, PreparedArchive,
        PreparedSource, REQUIRED_CANDIDATE_MEMBERS, ValidationCheck, ValidationCheckEvidence,
        ValidationRecord, ValidationSchema, ValidatorRole, file_hash,
        system::{Dom0, SourceDescriptor, SystemConfiguration, activation_path, direct_path},
        topology::EvaluatedTopology,
    },
    identity::GitRevision,
    runtime::process,
};
use anyhow::{Result, ensure};
use std::{
    fs::{self, File},
    os::unix::fs::PermissionsExt,
    path::{Path, PathBuf},
    process::Command,
    time::Duration,
};

/// Captured validation evidence and first failure, kept distinct from the archive payload.
struct Validation {
    /// Candidate source identity checked against the Git bundle and checkout.
    commit: GitRevision,
    /// First failure, retained as independent checks finish.
    failure: Option<String>,
    /// Existing check records consumed by dom0 and local staging validation.
    checks: Vec<ValidationCheck>,
}

impl Validation {
    /// Only called after verifying the manifest, bundle and cloned commit.
    fn cloned(commit: GitRevision, directory: &Path) -> Self {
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
    fn record(self, directory: &Path, archive: Option<PathBuf>) -> Result<ValidationRecord> {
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
    fn check(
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
    fn skip(&mut self, name: CheckKind, log: &Path) {
        self.checks.push(ValidationCheck {
            name,
            status: CheckOutcome::Skipped,
            evidence: ValidationCheckEvidence {
                log: Some(Some(log.to_owned())),
                ..ValidationCheckEvidence::default()
            },
            details: Default::default(),
        });
    }
}

/// Run the existing private-store Nix command with fixed offline/evaluation flags.
fn nix(
    config: &Config,
    worktree: &Path,
    args: &[String],
    output: Option<&Path>,
    log: &Path,
) -> Result<()> {
    let result = process::run(
        Command::new(&config.nix)
            .current_dir(worktree)
            .args([
                "--extra-experimental-features",
                "nix-command",
                "--extra-experimental-features",
                "flakes",
            ])
            .args(args),
        None,
        Some(Duration::from_secs(3600)),
    )?;
    fs::write(log, &result.stderr)?;
    if let Some(output) = output {
        fs::write(output, &result.stdout)?;
    } else {
        use std::io::Write;
        fs::OpenOptions::new()
            .append(true)
            .open(log)?
            .write_all(&result.stdout)?;
    }
    result.checked("configuration Nix validation")?;
    Ok(())
}

/// The evaluator emits separate topology and host documents. Host decisions consume the shared schema.
enum EvaluatedConfiguration {
    /// Evaluated integration fields with source descriptors checked at the reference boundary.
    Topology(Box<EvaluatedTopology>),
    /// Checked schema for the emitted host declarations and plan.
    System(Box<SystemConfiguration>),
}

impl EvaluatedConfiguration {
    /// Decode the schema selected by the evaluator invocation before considering any source builds.
    fn decode(path: &Path, component: Component) -> Result<Self> {
        if matches!(component, Component::System) {
            let system = airlock_nix_core::state::read_json(path, 16 * 1024 * 1024)?;
            return Ok(Self::System(Box::new(system)));
        }
        let topology = airlock_nix_core::state::read_json(path, 16 * 1024 * 1024)?;
        Ok(Self::Topology(Box::new(topology)))
    }

    /// Select only declared source references from the decoded document.
    fn references(&self) -> Result<Vec<String>> {
        let mut output = Vec::new();
        match self {
            Self::Topology(topology) => {
                for source in topology.declarations.sources() {
                    add_reference(source, &mut output)?;
                }
            }
            Self::System(system) => {
                for (_, source) in system.dom0.sources() {
                    add_reference(source, &mut output)?;
                }
            }
        }
        Ok(output)
    }
}

/// Validate that the reference is unambiguous and use only its checked Nix attribute.
fn add_reference(source: &SourceDescriptor, output: &mut Vec<String>) -> Result<()> {
    source.direct()?;
    if let Some(reference) = &source.source_ref {
        let (attr, _) = reference.selection()?;
        output.push(attr.into());
    }
    Ok(())
}

/// Reject unsafe/missing direct host sources without executing their activation programs.
fn direct_sources(dom0: &Dom0, worktree: &Path) -> Result<()> {
    for (component, descriptor) in dom0.sources() {
        let Some(source) = descriptor.direct()? else {
            continue;
        };
        let resolved = direct_path(worktree, source)?;
        ensure!(
            resolved.exists(),
            "direct system source is missing for {component}: {source}"
        );
        let activation = match component {
            "dom0.profile" => Some(activation_path(
                &resolved,
                dom0.profile
                    .as_ref()
                    .and_then(|profile| profile.activation_command.as_deref()),
            )?),
            "dom0.nixos.system" => Some(resolved.join("bin/switch-to-configuration")),
            _ => None,
        };
        if let Some(activation) = activation {
            ensure!(
                resolved.is_dir()
                    && activation
                        .metadata()
                        .is_ok_and(|metadata| metadata.is_file()
                            && metadata.permissions().mode() & 0o111 != 0),
                "direct system activation command is missing or not executable for {component}"
            );
        }
    }
    Ok(())
}

/// Dry-run every declared source build using the selected generated flake.
fn source_checks(
    config: &Config,
    worktree: &Path,
    document: &EvaluatedConfiguration,
    log: &Path,
) -> Result<()> {
    fs::write(log, [])?;
    let temporary = tempfile::tempdir()?;
    for (index, attr) in document.references()?.iter().enumerate() {
        let action_log = temporary.path().join(format!("ref-{index}.log"));
        let result = nix(
            config,
            worktree,
            &[
                "build".into(),
                "--impure".into(),
                "--offline".into(),
                "--no-write-lock-file".into(),
                "--dry-run".into(),
                "--no-link".into(),
                "--show-trace".into(),
                format!("path:{worktree}#{attr}", worktree = worktree.display()),
            ],
            None,
            &action_log,
        );
        use std::io::Write;
        fs::OpenOptions::new()
            .append(true)
            .open(log)?
            .write_all(&fs::read(&action_log)?)?;
        result?;
    }
    if let EvaluatedConfiguration::System(system) = document {
        direct_sources(&system.dom0, worktree)?;
    }
    Ok(())
}

/// Receive only the staged inputs and bind further validation to their exact revision.
fn checkout(directory: &Path) -> Result<(GitRevision, PathBuf)> {
    let input = io::receive(directory)?;
    io::unpack(
        &input,
        directory,
        &["config.bundle", "manifest.json"],
        &["config.bundle", "manifest.json"],
    )?;
    let revision = io::bundle(directory)?.commit;
    let worktree = directory.join("worktree");
    io::clone(directory, &worktree, &revision)?;
    ensure!(
        io::git(&worktree, &["rev-parse", "HEAD"])? == revision.as_str(),
        "cloned commit does not match candidate commit"
    );
    Ok((revision, worktree))
}

/// Evaluate the checkout directly or capture the generated source for downstream consumers.
struct Source {
    /// Source tree used by every Nix invocation.
    root: PathBuf,
    /// Exact prepared archive whose hash will accompany the evaluated artifacts.
    archive: Option<PathBuf>,
}

fn prepare(worktree: PathBuf, directory: &Path, validation_dir: &Path) -> Result<Source> {
    if !worktree.join("Cargo.toml").is_file() {
        return Ok(Source {
            root: worktree,
            archive: None,
        });
    }
    let prepared = io::run(
        Command::new("make")
            .current_dir(&worktree)
            .args(["--silent", "prepare"])
            .arg(format!(
                "AIRLOCK_PREPARED_CACHE={cache}",
                cache = validation_dir.join("sources").display()
            )),
    )?;
    let prepared = String::from_utf8(prepared)?;
    let worktree = PathBuf::from(
        prepared
            .trim()
            .strip_prefix("path:")
            .unwrap_or(prepared.trim()),
    );
    ensure!(
        worktree.is_absolute() && worktree.is_dir(),
        "candidate prepare did not return an existing absolute source path"
    );
    let archive = directory.join("prepared-source.tar");
    let mut tar = tar::Builder::new(File::create(&archive)?);
    tar.append_dir_all(".", &worktree)?;
    tar.finish()?;
    drop(tar);
    Ok(Source {
        root: worktree,
        archive: Some(archive),
    })
}

#[derive(Clone, Copy)]
enum Component {
    Topology,
    System,
}

/// One offline evaluation context for the candidate and its diagnostics.
struct Evaluation<'a> {
    /// Validator role and pinned evaluator settings.
    config: &'a Config,
    /// Candidate output directory.
    directory: &'a Path,
    /// Persistent per-revision diagnostic logs.
    logs: &'a Path,
    /// Selected source shared by flake checks, evaluation and reference checks.
    worktree: &'a Path,
}

impl Evaluation<'_> {
    fn flake_checks(&self, validation: &mut Validation, full: bool) -> Result<()> {
        let Self {
            config,
            worktree,
            logs,
            ..
        } = *self;
        let revision = validation.commit.clone();
        let flake = format!("path:{path}", path = worktree.display());
        let flake_log = logs.join(format!("flake-check-{revision}.log"));
        let flake_result = if worktree.join("flake.nix").is_file() {
            nix(
                config,
                worktree,
                &[
                    "flake".into(),
                    "check".into(),
                    "--impure".into(),
                    "--offline".into(),
                    "--no-write-lock-file".into(),
                    "--no-build".into(),
                    flake.clone(),
                ],
                None,
                &flake_log,
            )
        } else {
            fs::write(&flake_log, "flake.nix is missing\n")?;
            Err(anyhow::anyhow!("flake.nix is missing"))
        };
        let flake_ok = validation.check(
            CheckKind::Flake,
            flake_result,
            "nix flake check --no-build failed",
            ValidationCheckEvidence {
                log: Some(Some(flake_log)),
                ..ValidationCheckEvidence::default()
            },
        );
        let full_log = logs.join(format!("flake-check-build-{revision}.log"));
        if flake_ok && full {
            let result = nix(
                config,
                worktree,
                &[
                    "flake".into(),
                    "check".into(),
                    "--impure".into(),
                    "--offline".into(),
                    "--no-write-lock-file".into(),
                    flake.clone(),
                ],
                None,
                &full_log,
            );
            validation.check(
                CheckKind::FullBuild,
                result,
                "nix flake check failed",
                ValidationCheckEvidence {
                    log: Some(Some(full_log)),
                    ..ValidationCheckEvidence::default()
                },
            );
        } else {
            fs::write(&full_log, "full flake build skipped\n")?;
            validation.skip(CheckKind::FullBuild, &full_log);
        }

        Ok(())
    }

    fn evaluate(&self, validation: &mut Validation, kind: Component) -> Result<()> {
        let Self {
            config,
            worktree,
            logs,
            directory,
        } = *self;
        let revision = validation.commit.clone();
        let flake = format!("path:{path}", path = worktree.display());
        let (component, eval_name, schema_name, refs_name) = match kind {
            Component::Topology => (
                "topology",
                CheckKind::TopologyEval,
                CheckKind::TopologySchema,
                CheckKind::TopologyReferences,
            ),
            Component::System => (
                "system",
                CheckKind::SystemEval,
                CheckKind::SystemSchema,
                CheckKind::SystemReferences,
            ),
        };
        let output = directory.join(format!("{component}.json"));
        let log = logs.join(format!("nix-eval-{component}-{revision}.log"));
        let result = nix(
            config,
            worktree,
            &[
                "eval".into(),
                "--impure".into(),
                "--offline".into(),
                "--no-write-lock-file".into(),
                format!("{flake}#airlock.{component}"),
                "--json".into(),
            ],
            Some(&output),
            &log,
        );
        let passed = validation.check(
            eval_name,
            result,
            &format!("nix eval .#airlock.{component} failed"),
            ValidationCheckEvidence {
                attr: Some(Some(format!("airlock.{component}"))),
                output: Some(Some(format!("{component}.json").into())),
                log: Some(Some(log)),
                ..ValidationCheckEvidence::default()
            },
        );
        let schema_log = logs.join(format!("{component}-json-{revision}.log"));
        let refs_log = logs.join(format!("{component}-source-refs-{revision}.log"));
        if passed {
            let document = EvaluatedConfiguration::decode(&output, kind);
            let schema = document
                .as_ref()
                .map(|_| ())
                .map_err(|error| anyhow::anyhow!("{error:#}"));
            fs::write(
                &schema_log,
                match &schema {
                    Ok(()) => "schema accepted".into(),
                    Err(error) => format!("{error:#}"),
                },
            )?;
            validation.check(
                schema_name,
                schema,
                &format!("evaluated airlock.{component} JSON validation failed"),
                ValidationCheckEvidence {
                    path: Some(Some(format!("{component}.json").into())),
                    log: Some(Some(schema_log)),
                    ..ValidationCheckEvidence::default()
                },
            );
            let refs =
                document.and_then(|document| source_checks(config, worktree, &document, &refs_log));
            validation.check(
                refs_name,
                refs,
                if matches!(kind, Component::System) {
                    "system source reference dry-run failed"
                } else {
                    "template source reference dry-run failed"
                },
                ValidationCheckEvidence {
                    log: Some(Some(refs_log)),
                    ..ValidationCheckEvidence::default()
                },
            );
        } else {
            validation.skip(schema_name, &schema_log);
            validation.skip(refs_name, &refs_log);
        }

        Ok(())
    }
}

/// Validate a staged bundle, retain each check, and export only a completely passing result.
pub(super) fn execute(config: &Config) -> Result<()> {
    let full = std::env::var("AIRLOCK_CONFIG_VALIDATION_BUILD").unwrap_or_else(|_| "0".into());
    ensure!(
        matches!(full.as_str(), "0" | "1"),
        "AIRLOCK_CONFIG_VALIDATION_BUILD must be 0 or 1"
    );
    let temporary = tempfile::tempdir()?;
    let directory = temporary.path();

    let (revision, worktree) = checkout(directory)?;
    let dirty = io::git(&worktree, &["status", "--porcelain"])?;
    let validation_dir = io::path("AIRLOCK_CONFIG_VALIDATION_DIR", &config.validation);
    let logs = validation_dir.join("logs");
    fs::create_dir_all(&logs)?;
    let mut validation = Validation::cloned(revision.clone(), directory);
    validation.check(
        CheckKind::Clean,
        if dirty.is_empty() {
            Ok(())
        } else {
            Err(anyhow::anyhow!("validated candidate worktree is dirty"))
        },
        "validated candidate worktree is dirty",
        ValidationCheckEvidence {
            details: Some(Some(dirty.clone())),
            ..ValidationCheckEvidence::default()
        },
    );
    if !dirty.is_empty() {
        let record = validation.record(directory, None)?;
        io::save(&validation_dir.join(format!("{revision}.json")), &record)?;
        anyhow::bail!("validated candidate worktree is dirty");
    }

    let source = prepare(worktree, directory, &validation_dir)?;
    let evaluation = Evaluation {
        config,
        directory,
        logs: &logs,
        worktree: &source.root,
    };
    evaluation.flake_checks(&mut validation, full == "1")?;
    for component in [Component::Topology, Component::System] {
        evaluation.evaluate(&mut validation, component)?;
    }

    let record = validation.record(directory, source.archive)?;
    io::save(&validation_dir.join(format!("{revision}.json")), &record)?;
    io::save(&directory.join("validation.json"), &record)?;
    ensure!(
        record.status == CheckStatus::Passed,
        "candidate validation failed: {record}",
        record = serde_json::to_string(&record)?
    );
    let members = if record.prepared_source.is_some() {
        CANDIDATE_MEMBERS
    } else {
        REQUIRED_CANDIDATE_MEMBERS
    };
    io::export(directory, members)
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
