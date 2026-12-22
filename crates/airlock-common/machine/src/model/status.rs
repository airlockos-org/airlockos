//! Read-only machine status and journal observations.
use super::*;

/// Deployment phase reported by machine status, including baseline and older display labels.
#[derive(Serialize)]
#[serde(untagged)]
pub enum MachineStatusPhase {
    /// Phase corresponding to the checked coordinator journal.
    Deployment(Phase),
    /// Display label outside a recorded deployment, with no completion guarantee.
    Other(String),
}

impl<'de> Deserialize<'de> for MachineStatusPhase {
    fn deserialize<D: serde::Deserializer<'de>>(decoder: D) -> Result<Self, D::Error> {
        use serde::de::value::{Error, StrDeserializer};

        let label = String::deserialize(decoder)?;
        Ok(
            match Phase::deserialize(StrDeserializer::<Error>::new(&label)) {
                Ok(phase) => Self::Deployment(phase),
                Err(_) => Self::Other(label),
            },
        )
    }
}

/// Observed installed source and host identity for the first boot.
#[derive(Deserialize, Serialize)]
pub struct ImageBaselineSummary {
    /// Baseline source category displayed to observation clients.
    pub kind: String,
    /// Whether successful setup has recorded an image release.
    pub initialized: bool,
    /// Saved release location, when setup has published one.
    pub release: Option<std::path::PathBuf>,
    /// Effective source revision at the baseline.
    pub revision: GitRevision,
    /// Dependency lock paired with the revision.
    pub lock_hash: LockHash,
    /// Expected host closure supplying the baseline.
    pub host: StorePath,
    /// Machine profile that produced the baseline.
    pub profile: MachineProfile,
    /// Whether the saved baseline corresponds to the running host.
    pub host_matches_baseline: Option<bool>,
    /// Whether saved source identity agrees with the immutable host declaration.
    pub source_matches_image: Option<bool>,
}

/// Live observations accompanying the recorded deployment phase.
#[derive(Deserialize, Serialize)]
pub struct MachineStatusObservations {
    /// Selected machine generation, or null on an unmodified image.
    #[serde(
        default,
        deserialize_with = "journal::present",
        skip_serializing_if = "Option::is_none"
    )]
    pub selection: Option<Option<Selection>>,
    /// Current machine lock holder when a writer owns the lock.
    #[serde(
        default,
        deserialize_with = "journal::present",
        skip_serializing_if = "Option::is_none"
    )]
    pub lock: Option<Option<crate::lock_status::HeldLockStatus>>,
    /// Host system currently observed by dom0.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub host_running_now: Option<StorePath>,
    /// Progress measured for the current deployment.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub progress: Option<ReviewProgress>,
    /// Failure when reading the current deployment progress.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub progress_error: Option<String>,
    /// Dependency lock reported by the image baseline.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub lock_hash: Option<LockHash>,
    /// Baseline host match, including null before initial setup.
    #[serde(
        default,
        deserialize_with = "journal::present",
        skip_serializing_if = "Option::is_none"
    )]
    pub host_matches_baseline: Option<Option<bool>>,
    /// Booted image information before any reviewed deployment.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub baseline: Option<ImageBaselineSummary>,
    /// Current firewall parameter view, including null when unavailable by design.
    #[serde(
        default,
        deserialize_with = "journal::present",
        skip_serializing_if = "Option::is_none"
    )]
    pub firewall_parameters: Option<
        Option<BTreeMap<GuestName, airlock_nix_core::runtime::protocol::FirewallParameterStatus>>,
    >,
    /// Failure when collecting the firewall parameter view.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub firewall_parameters_error: Option<String>,
}

/// Published fields from the latest deployment journal, independent of live measurements.
#[derive(Default, Deserialize, Serialize)]
pub struct MachineStatusJournal {
    /// Identity of the latest deployment transaction.
    #[serde(skip_serializing_if = "Option::is_none")]
    id: Option<TransactionId>,
    /// Host boot under which the journal was written.
    #[serde(skip_serializing_if = "Option::is_none")]
    boot_id: Option<BootId>,
    /// Release addressed by the deployment.
    #[serde(skip_serializing_if = "Option::is_none")]
    release: Option<ReleasePath>,
    /// Original rollback release.
    #[serde(skip_serializing_if = "Option::is_none")]
    previous: Option<ReleasePath>,
    /// Recorded machine effects.
    #[serde(skip_serializing_if = "Option::is_none")]
    plan: Option<Plan>,
    /// Last per-guest observations recorded by the deployment.
    #[serde(skip_serializing_if = "Option::is_none")]
    observed: Option<BTreeMap<GuestName, Observation>>,
    /// Host closure observed when the deployment was verified.
    #[serde(
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    host_running: Option<Option<StorePath>>,
    /// Host closure selected by the deployment.
    #[serde(
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    host_selected: Option<Option<StorePath>>,
    /// Time when the deployed state was verified.
    #[serde(
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    verified_at: Option<Option<f64>>,
    /// Time when the selected machine generation was verified.
    #[serde(
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    generation_verified_at: Option<Option<f64>>,
    /// Native journal version and release bindings.
    #[serde(flatten)]
    origin: Option<NativeJournal>,
    /// Durable authorization-to-execution handoff required at publication.
    #[serde(
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    operation: Option<DeploymentOperation>,
    /// Original target selections, retained unchanged when recovering either endpoint.
    #[serde(
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    guest_generations: Option<Vec<GuestGenerationSnapshot>>,
    /// GUI-provider and guest boot identities captured before disruption.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    gui_preserved: Option<BTreeMap<GuestName, GuiSnapshot>>,
    /// Original transaction this recovery attempt continues or rolls back.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    recovery_of: Option<TransactionId>,
    /// Whether this attempt used the administrative path. Recovery checks development mode again.
    #[serde(
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    administrative: Option<bool>,
    /// Recovery outcomes and diagnostic fields declared by the journal model.
    #[serde(flatten, deserialize_with = "status_journal_details")]
    details: ProgressDetails,
}

fn status_journal_details<'de, D: serde::Deserializer<'de>>(
    decoder: D,
) -> std::result::Result<ProgressDetails, D::Error> {
    let mut details = ProgressDetails::deserialize(decoder)?;
    details.extra.clear();
    Ok(details)
}

impl From<Record> for MachineStatusJournal {
    fn from(record: Record) -> Self {
        let Record { intent, progress } = record;
        let mut details = progress.details;
        details.extra.clear();
        Self {
            id: Some(intent.id),
            boot_id: Some(intent.boot_id),
            release: Some(intent.release),
            previous: Some(intent.previous),
            plan: Some(intent.plan),
            observed: Some(progress.observed),
            host_running: Some(progress.host_running),
            host_selected: Some(progress.host_selected),
            verified_at: Some(progress.verified_at),
            generation_verified_at: Some(progress.generation_verified_at),
            origin: Some(NativeJournal {
                native_coordinator: intent.native_coordinator,
                release_fingerprint: intent.release_fingerprint,
                previous_fingerprint: intent.previous_fingerprint,
            }),
            operation: Some(intent.operation),
            guest_generations: Some(intent.guest_generations),
            gui_preserved: intent.gui_preserved,
            recovery_of: intent.recovery_of,
            administrative: intent.administrative,
            details,
        }
    }
}

/// Status fields shared by dom0 and the controller when recording observed selections.
#[derive(Deserialize, Serialize)]
pub struct MachineStatus {
    /// Current phase reported by the machine coordinator.
    pub phase: MachineStatusPhase,
    /// Source identity observed for the relevant generation, if available.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub revision: Option<GitRevision>,
    /// Whether the host currently runs the selected deployment, or none without a selection.
    pub host_matches_selection: Option<bool>,
    /// Typed live measurements reported by the status endpoint.
    #[serde(flatten)]
    pub observations: MachineStatusObservations,
    /// Recorded deployment details, empty before the first deployment.
    #[serde(flatten)]
    pub journal: MachineStatusJournal,
}

impl MachineStatus {
    /// Identify observations eligible for the controller's current-generation status file.
    pub fn selection_is_current(&self) -> bool {
        matches!(self.phase, MachineStatusPhase::Deployment(Phase::Complete))
            && self.host_matches_selection == Some(true)
    }
}
