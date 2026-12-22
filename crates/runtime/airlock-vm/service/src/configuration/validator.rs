//! Evaluate source only in the validator role and export a complete, checked candidate.

mod evidence;
mod sources;

use super::{Config, io};
use airlock_nix_core::{
    admission::CheckStatus,
    configuration::{
        CANDIDATE_MEMBERS, CheckKind, REQUIRED_CANDIDATE_MEMBERS, ValidationCheckEvidence,
    },
    identity::GitRevision,
    runtime::process,
};
use anyhow::{Result, ensure};
use evidence::Validation;
use sources::EvaluatedConfiguration;
use std::{
    fs::{self, File},
    io::Write,
    path::{Path, PathBuf},
    process::Command,
    time::Duration,
};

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
    nix: &'a Path,
    /// Candidate output directory.
    directory: &'a Path,
    /// Persistent per-revision diagnostic logs.
    logs: &'a Path,
    /// Selected source shared by flake checks, evaluation and reference checks.
    worktree: &'a Path,
}

fn logged(path: PathBuf) -> ValidationCheckEvidence {
    ValidationCheckEvidence {
        log: Some(Some(path)),
        ..Default::default()
    }
}

impl Evaluation<'_> {
    /// Apply the same offline and lockfile restrictions to every evaluator action.
    fn nix(
        &self,
        operation: &[&str],
        args: &[&str],
        output: Option<&Path>,
        log: &mut File,
    ) -> Result<()> {
        let result = process::run(
            Command::new(self.nix)
                .current_dir(self.worktree)
                .args([
                    "--extra-experimental-features",
                    "nix-command",
                    "--extra-experimental-features",
                    "flakes",
                ])
                .args(operation)
                .args(["--impure", "--offline", "--no-write-lock-file"])
                .args(args),
            None,
            Some(Duration::from_secs(3600)),
        )?;
        log.write_all(&result.stderr)?;
        if let Some(output) = output {
            fs::write(output, &result.stdout)?;
        } else {
            log.write_all(&result.stdout)?;
        }
        result.checked("configuration Nix validation")?;
        Ok(())
    }

    fn flake_checks(&self, validation: &mut Validation, full: bool) -> Result<()> {
        let revision = &validation.commit;
        let flake = format!("path:{path}", path = self.worktree.display());
        let flake_log = self.logs.join(format!("flake-check-{revision}.log"));
        let full_log = self.logs.join(format!("flake-check-build-{revision}.log"));
        let check = |args: &[&str], path: &Path| {
            self.nix(&["flake", "check"], args, None, &mut File::create(path)?)
        };
        let result = if self.worktree.join("flake.nix").is_file() {
            check(&["--no-build", &flake], &flake_log)
        } else {
            fs::write(&flake_log, "flake.nix is missing\n")?;
            Err(anyhow::anyhow!("flake.nix is missing"))
        };
        let passed = validation.check(
            CheckKind::Flake,
            result,
            "nix flake check --no-build failed",
            logged(flake_log),
        );
        if full && passed {
            validation.check(
                CheckKind::FullBuild,
                check(&[&flake], &full_log),
                "nix flake check failed",
                logged(full_log),
            );
        } else {
            validation.skip(
                CheckKind::FullBuild,
                &full_log,
                "full flake build skipped\n",
            )?;
        }
        Ok(())
    }

    fn source_checks(&self, document: &EvaluatedConfiguration, log: &Path) -> Result<()> {
        let mut log = File::create(log)?;
        for attr in document.references()? {
            let source = format!("path:{path}#{attr}", path = self.worktree.display());
            self.nix(
                &["build"],
                &["--dry-run", "--no-link", "--show-trace", &source],
                None,
                &mut log,
            )?;
        }
        if let EvaluatedConfiguration::System(system) = document {
            sources::direct_sources(&system.dom0, self.worktree)?;
        }
        Ok(())
    }

    fn evaluate(&self, validation: &mut Validation, kind: Component) -> Result<()> {
        let revision = &validation.commit;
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

        let filename = format!("{component}.json");
        let output = self.directory.join(&filename);
        let log = self
            .logs
            .join(format!("nix-eval-{component}-{revision}.log"));
        let schema_log = self.logs.join(format!("{component}-json-{revision}.log"));
        let refs_log = self
            .logs
            .join(format!("{component}-source-refs-{revision}.log"));
        let attr = format!("airlock.{component}");
        let target = format!("path:{path}#{attr}", path = self.worktree.display());
        let result = self.nix(
            &["eval"],
            &[&target, "--json"],
            Some(&output),
            &mut File::create(&log)?,
        );
        if !validation.check(
            eval_name,
            result,
            &format!("nix eval .#{attr} failed"),
            ValidationCheckEvidence {
                attr: Some(Some(attr.clone())),
                output: Some(Some(filename.clone().into())),
                ..logged(log)
            },
        ) {
            validation.skip(schema_name, &schema_log, "evaluation failed\n")?;
            validation.skip(refs_name, &refs_log, "evaluation failed\n")?;
            return Ok(());
        }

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
            &format!("evaluated {attr} JSON validation failed"),
            ValidationCheckEvidence {
                path: Some(Some(filename.into())),
                ..logged(schema_log)
            },
        );

        let refs = match document {
            Ok(document) => self.source_checks(&document, &refs_log),
            Err(error) => {
                fs::write(&refs_log, format!("{error:#}"))?;
                Err(error)
            }
        };
        validation.check(
            refs_name,
            refs,
            match kind {
                Component::System => "system source reference dry-run failed",
                Component::Topology => "template source reference dry-run failed",
            },
            logged(refs_log),
        );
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
        nix: &config.nix,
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
    use airlock_nix_core::configuration::CheckOutcome;

    #[test]
    fn failed_evaluation_replaces_stale_logs_and_skips_only_dependent_checks() -> Result<()> {
        let root = tempfile::tempdir()?;
        let directory = root.path();
        let revision: GitRevision = "a".repeat(40).parse()?;
        let stale = directory.join(format!("topology-json-{revision}.log"));
        fs::write(&stale, "schema accepted")?;
        let mut validation = Validation::cloned(revision, directory);
        let evaluation = Evaluation {
            nix: &directory.join("missing"),
            directory,
            logs: directory,
            worktree: directory,
        };
        evaluation.flake_checks(&mut validation, true)?;
        for component in [Component::Topology, Component::System] {
            evaluation.evaluate(&mut validation, component)?;
        }
        let record = validation.record(directory, None)?;
        assert!(record.artifacts.is_none());
        assert_eq!(fs::read_to_string(stale)?, "evaluation failed\n");
        use CheckOutcome::{Failed, Skipped};
        let checks: Vec<_> = record
            .checks
            .iter()
            .skip(3)
            .map(|check| (check.name, check.status))
            .collect();
        assert_eq!(
            checks,
            [
                (CheckKind::Flake, Failed),
                (CheckKind::FullBuild, Skipped),
                (CheckKind::TopologyEval, Failed),
                (CheckKind::TopologySchema, Skipped),
                (CheckKind::TopologyReferences, Skipped),
                (CheckKind::SystemEval, Failed),
                (CheckKind::SystemSchema, Skipped),
                (CheckKind::SystemReferences, Skipped),
            ]
        );
        Ok(())
    }
}
