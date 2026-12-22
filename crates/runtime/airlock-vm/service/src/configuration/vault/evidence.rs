//! Receive a complete, consistent deployment before taking the vault writer lock.
use super::*;

/// Required deployment documents already accepted by the vault protocol.
const DOCUMENTS: &[(&str, Option<&str>)] = &[
    ("deployment.json", None),
    ("apply.json", None),
    ("archive.json", None),
    ("setup.json", None),
    ("topology.json", Some("airlock.qubes-topology.v1")),
    ("validated-topology.json", Some("airlock.qubes-topology.v1")),
    (
        "template-builds.json",
        Some(SourceBuildSchema::Template.as_str()),
    ),
    (
        "nix-domain-builds.json",
        Some(SourceBuildSchema::LinuxDomain.as_str()),
    ),
    (
        "nix-domain-materializations.json",
        Some("airlock.nix-domain-materializations.v1"),
    ),
    (
        "unsupported-domain-backends.json",
        Some("airlock.unsupported-domain-backends.v1"),
    ),
    ("domain-references.json", None),
    ("system.json", Some("airlock.system.v1")),
    ("resolved-system.json", Some("airlock.system.v1")),
    ("system-plan.json", None),
    ("system-apply.json", None),
    (
        "system-builds.json",
        Some(SourceBuildSchema::System.as_str()),
    ),
    ("systemd-actions.json", Some("airlock.systemd-actions.v1")),
    ("validation.json", None),
    ("manifest.json", None),
];

/// Fixed diagnostic names accepted below the logs directory, never arbitrary archive paths.
const LOGS: &[&str] = &[
    "apply.commands.log",
    "archive.stdout.log",
    "archive.stderr.log",
    "setup.stdout.log",
    "setup.stderr.log",
    "template-builds.log",
    "nix-domain-builds.log",
    "system-builds.log",
    "system-apply.log",
    "profile-activation.log",
    "host-system-activation.log",
    "systemd-actions.log",
    "clone.log",
    "checkout.log",
];

/// Validation receipts accepted as archival evidence.
#[derive(Deserialize)]
#[serde(untagged)]
enum DeploymentValidation {
    /// Content-bound validation also used by the current candidate protocol.
    Current(ValidationRecord),
    /// Identity and outcome of an older validation record, kept as evidence only.
    Historical(HistoricalValidation),
}

/// Only this module constructs evidence, keeping the validated bytes alive through publication.
pub(super) struct Evidence {
    /// Private unpack directory owning all files in the inventory.
    pub(super) source: tempfile::TempDir,
    /// Exact validated deployment attempt.
    pub(super) attempt: DeploymentAttempt,
    /// Members to compare or retain on replay.
    pub(super) files: Vec<String>,
}

pub(super) fn receive() -> Result<Evidence> {
    #[derive(Deserialize)]
    struct ArchiveHeader {
        /// Artifact kind retained verbatim with the accompanying diagnostic payload.
        schema: String,
    }

    let temporary = tempfile::tempdir()?;
    let archive = io::receive(temporary.path())?;

    let mut files = DOCUMENTS
        .iter()
        .map(|(name, _)| name.to_string())
        .collect::<Vec<_>>();
    files.extend(LOGS.iter().map(|name| format!("logs/{name}")));
    let mut allowed = files.iter().map(String::as_str).collect::<Vec<_>>();
    let required = allowed.len();
    allowed.push("resolution.json");
    io::unpack(&archive, temporary.path(), &allowed, &allowed[..required])?;
    if temporary.path().join("resolution.json").try_exists()? {
        files.push("resolution.json".into());
    }
    for (file, schema) in DOCUMENTS {
        if let Some(schema) = schema {
            let header: ArchiveHeader = io::read(&temporary.path().join(file))?;
            ensure!(
                header.schema == *schema,
                "unsupported deployment artifact schema: {file}"
            );
        }
    }

    let attempt = check_attempt(temporary.path())?;
    Ok(Evidence {
        source: temporary,
        attempt,
        files,
    })
}

fn validation(path: &Path) -> Result<(GitRevision, CheckStatus)> {
    let validation: DeploymentValidation = io::read(&path.join("validation.json"))?;
    Ok(match validation {
        DeploymentValidation::Current(validation) => {
            let resolution: airlock_nix_core::configuration::ResolutionRecord =
                io::read(&path.join("resolution.json"))?;
            ensure!(
                resolution.input == validation.identity()?,
                "resolution refers to a different validated candidate"
            );
            (validation.commit, validation.status)
        }
        DeploymentValidation::Historical(validation) => (validation.commit, validation.status),
    })
}

fn check_attempt(path: &Path) -> Result<DeploymentAttempt> {
    let (validated_commit, validated_status) = validation(path)?;
    let record: DeploymentAttempt = io::read(&path.join("deployment.json"))?;
    ensure!(
        record.schema == AttemptSchema::Deployment,
        "unsupported deployment artifact schema: deployment.json"
    );
    let id = identity(&record.deployment_id)?;
    let status = record.status;
    let revision = &record.candidate_commit;
    let archived: ArchiveSummary = io::read(&path.join("archive.json"))?;
    ensure!(
        archived.candidate_commit == *revision,
        "archived candidate differs from deployment"
    );
    let apply: ApplyAttempt = io::read(&path.join("apply.json"))?;
    ensure!(
        apply.schema == AttemptSchema::Apply
            && apply.status == status
            && apply.deployment_id == id
            && apply.candidate_commit.as_ref() == Some(revision),
        "apply outcome or identity differs from deployment"
    );
    ensure!(
        archived.status == CheckStatus::Passed,
        "deployment artifact did not pass: archive.json"
    );
    ensure!(
        validated_status == CheckStatus::Passed,
        "deployment artifact did not pass: validation.json"
    );
    let references: ReferenceReport = io::read(&path.join("domain-references.json"))?;
    ensure!(
        references.passed(),
        "deployment artifact did not pass: domain-references.json"
    );
    // A failed attempt is diagnostic evidence, never a new current baseline. Keep unknown outcomes
    // distinct from success while allowing failures before a helper could publish its receipt.
    let host: ApplyReceipt = io::read(&path.join("system-apply.json"))?;
    ensure!(
        host.status == ApplyStatus::Passed || status == CheckStatus::Failed,
        "host activation outcome differs from deployment"
    );
    let setup: SetupSummary = io::read(&path.join("setup.json"))?;
    ensure!(
        setup.status == ApplyStatus::Passed || status == CheckStatus::Failed,
        "setup outcome differs from deployment"
    );
    ensure!(
        validated_commit == *revision,
        "validation commit differs from deployment"
    );

    Ok(record)
}
