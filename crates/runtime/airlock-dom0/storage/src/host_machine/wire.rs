//! Decode boot snapshots at the filesystem edge; no untyped field grants restoration.

use crate::model::{GenerationId, Phase, Record, ReleaseFingerprint, Selection, StorePath};
use crate::state;
use airlock_deployment_core::host::{Observation, boot};
use airlock_nix_core::identity::{GuestName, LockHash};
use anyhow::{Context, Result, ensure};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::BTreeMap;

/// Canonical guest namespace; names exclude dom0 and generations exclude zero.
pub(super) type Generations = BTreeMap<GuestName, GenerationId>;

/// Versioned boot snapshot containing the complete host and release identities.
#[derive(Serialize, Deserialize)]
#[serde(tag = "schema", deny_unknown_fields)]
pub(super) enum BootBinding {
    /// Current bindings retain full host receipt and release content identity.
    #[serde(rename = "airlock.host-machine.v2")]
    Current {
        /// Immutable system selected by the boot entry.
        system: StorePath,
        /// Positive host storage generation whose directory owns this binding.
        generation: GenerationId,
        /// Digest of the complete authenticated host receipt.
        host_record: LockHash,
        /// Nullable but mandatory selected transaction; null means an image snapshot.
        #[serde(deserialize_with = "selection")]
        selection: Option<Selection>,
        /// Manifest/topology digest, present exactly when a release is selected.
        #[serde(deserialize_with = "fingerprint")]
        release_fingerprint: Option<ReleaseFingerprint>,
        /// Complete guest-generation snapshot, never inferred from a nonempty subset.
        staged: Generations,
    },
}

/// Require the nullable field to exist; omission cannot silently select image restoration.
fn selection<'de, D: serde::Deserializer<'de>>(decoder: D) -> Result<Option<Selection>, D::Error> {
    Option::deserialize(decoder)
}

/// Require an explicit nullable release fingerprint in the current wire protocol.
fn fingerprint<'de, D: serde::Deserializer<'de>>(
    decoder: D,
) -> Result<Option<ReleaseFingerprint>, D::Error> {
    Option::deserialize(decoder)
}

impl BootBinding {
    /// Borrow the original selection for loading independent release and journal evidence.
    pub(super) fn selection(&self) -> Option<&Selection> {
        let Self::Current { selection, .. } = self;
        selection.as_ref()
    }

    /// Retain host identity and canonical documents in the executable verified representation.
    pub(super) fn verified(&self) -> Result<boot::Binding> {
        let Self::Current {
            system,
            generation,
            host_record,
            selection,
            release_fingerprint,
            staged,
        } = self;
        ensure!(
            selection.is_some() == release_fingerprint.is_some(),
            "incomplete boot release binding"
        );
        let host = Observation {
            system: system.to_string(),
            generation: generation.to_string(),
            record: host_record.to_string(),
        };
        let selection = selection
            .as_ref()
            .map(|s| -> Result<_> {
                Ok(boot::Selection {
                    release: s.release.to_string(),
                    previous: s.previous.to_string(),
                    attempt: s.transaction.as_str().into(),
                    profile: s.profile.to_string(),
                    document: serde_json::to_string(s)?,
                    fingerprint: release_fingerprint
                        .as_ref()
                        .context("missing boot release fingerprint")?
                        .to_string(),
                })
            })
            .transpose()?;

        Ok(boot::Binding {
            digest: state::digest_record(self)?,
            host,
            selection,
            guests: guests(staged)?,
        })
    }
}

/// One projection creates both the canonical guest document and its mathematical entries.
pub(super) fn guests(map: &Generations) -> Result<boot::Guests> {
    Ok(boot::Guests {
        entries: map
            .iter()
            .map(|(name, generation)| boot::Guest {
                domain: name.to_string(),
                generation: generation.get(),
            })
            .collect(),
        document: serde_json::to_string(map)?,
    })
}

/// Read the shared journal projection while keeping the complete restoration document.
pub(super) struct JournalEvidence {
    // Known deployment identity and phase checked for boot selection.
    record: Record,
    // Complete journal JSON in the spelling used by boot restoration.
    document: String,
}

impl<'de> Deserialize<'de> for JournalEvidence {
    fn deserialize<D: serde::Deserializer<'de>>(decoder: D) -> std::result::Result<Self, D::Error> {
        let document = Value::deserialize(decoder)?;
        let record = Record::deserialize(&document).map_err(serde::de::Error::custom)?;
        let document = serde_json::to_string(&document).map_err(serde::de::Error::custom)?;
        Ok(Self { record, document })
    }
}

impl JournalEvidence {
    /// Check the journal fingerprint before exposing its restoration evidence.
    pub(super) fn checked(self, fingerprint: &ReleaseFingerprint) -> Result<boot::Status> {
        let Self { record, document } = self;
        ensure!(
            &record.intent.release_fingerprint == fingerprint,
            "boot journal fingerprint differs from the selected release"
        );
        Ok(boot::Status {
            selected_host: record
                .progress
                .host_selected
                .map(|system| system.to_string()),
            attempt: record.intent.id.as_str().into(),
            release: record.intent.release.to_string(),
            previous: record.intent.previous.to_string(),
            phase: match record.progress.phase {
                Phase::HostBootSelection => boot::Phase::Selecting,
                Phase::Complete => boot::Phase::Complete,
                Phase::RebootRequired => boot::Phase::RebootRequired,
                _ => boot::Phase::Incomplete,
            },
            superseded: record.progress.details.recovered_by.is_some(),
            verified: record.progress.verified_at.is_some(),
            approved_binding: record
                .progress
                .details
                .boot_binding
                .map(|hash| hash.to_string()),
            document,
        })
    }
}

/// Preserve extension fields during repair and project the exact resulting document through
/// the normal journal decoder. Check its on-disk size before a deployment promotes the binding.
pub(super) fn rebooted(release: &boot::Release, host: &StorePath) -> Result<boot::Status> {
    let mut document: Value = serde_json::from_str(&release.status.document)?;
    document["phase"] = serde_json::to_value(Phase::RebootRequired)?;
    document["host_selected"] = serde_json::to_value(host)?;
    let journal: JournalEvidence = serde_json::from_value(document)?;
    ensure!(
        (journal.document.len() as u64) < state::LIMIT,
        "recovered boot journal exceeds its read limit"
    );
    journal.checked(&release.fingerprint.parse()?)
}
