//! Durable pool commands shared by admission, compaction, recovery, and collection.

use super::super::fs::{component, now, pool_path, read};
use airlock_deployment_core::retention::relocation::Phase;
use airlock_deployment_core::storage::generation::{self, Key};
use airlock_nix_core::identity::GenerationId;
use anyhow::{Context, Result, ensure};
use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};

/// Wire format accepted for pool transactions.
#[derive(Deserialize, Serialize)]
enum Schema {
    /// Durable admission or compaction.
    #[serde(rename = "airlock.closure-store.transaction.v1")]
    V1,
}

/// Legacy generation transactions omit the type marker.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum Kind {
    /// Reposition immutable extents without admitting a generation.
    Compaction,
}

/// Phase persisted for both generation admission and compaction.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum Status {
    /// Durable intent exists and can still be interrupted.
    Preparing,
    /// The effect is committed, even if further recovery must finalize its manifest.
    Committed,
    /// Recovery or the original worker aborted the unfinished intent.
    Aborted,
}

impl From<Status> for Phase {
    fn from(value: Status) -> Self {
        match value {
            Status::Preparing => Self::Preparing,
            Status::Committed => Self::Committed,
            Status::Aborted => Self::Aborted,
        }
    }
}

/// Record accepted after checking its filename, kind, and generation identity.
#[derive(Deserialize, Serialize)]
pub(crate) struct PoolTransaction {
    /// Supported pool transaction version.
    schema: Schema,
    /// Exact transaction name tied to the file stem.
    pub(crate) id: String,
    /// Explicit marker identifying compaction.
    #[serde(rename = "type", default, skip_serializing_if = "Option::is_none")]
    pub(crate) kind: Option<Kind>,
    /// Existing logical pool namespace for a generation admission.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) domain: Option<String>,
    /// Allocated generation that remains reserved even after abort.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) generation: Option<GenerationId>,
    /// Durable transaction state.
    pub(crate) status: Status,
    /// Logical or physical committed manifest path kept for recovery.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) manifest: Option<PathBuf>,
    /// Selection intent recorded before admission starts.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    activation_requested: Option<bool>,
    /// Outcome of the writer's activation request, when recorded.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    activated: Option<bool>,
    /// Timestamp of publication of the initial intent.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    created_at: Option<String>,
    /// Timestamp of the durable committed journal write.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    committed_at: Option<String>,
    /// Timestamp of cancellation of the unfinished intent.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    aborted_at: Option<String>,
    /// Observations from the admission or compaction protocol.
    #[serde(flatten)]
    observations: TransactionObservations,
}

#[derive(Default, Deserialize, Serialize)]
struct TransactionObservations {
    /// Transfer source marker recorded before artifact admission.
    #[serde(
        default,
        deserialize_with = "super::manifest::present",
        skip_serializing_if = "Option::is_none"
    )]
    kind: Option<Option<String>>,
    /// Segments selected for a compaction attempt.
    #[serde(
        default,
        deserialize_with = "super::manifest::present",
        skip_serializing_if = "Option::is_none"
    )]
    candidate_segments: Option<Option<Vec<String>>>,
    /// Objects successfully relocated by compaction.
    #[serde(
        default,
        deserialize_with = "super::manifest::present",
        skip_serializing_if = "Option::is_none"
    )]
    objects_moved: Option<Option<usize>>,
    /// Physical bytes copied by compaction.
    #[serde(
        default,
        deserialize_with = "super::manifest::present",
        skip_serializing_if = "Option::is_none"
    )]
    bytes_copied: Option<Option<u64>>,
}

impl PoolTransaction {
    /// Load and authenticate one transaction under the existing pool exclusion.
    pub(crate) fn read(root: &Path, path: &Path) -> Result<Self> {
        pool_path(root, path)?;
        let tx: Self = read(path)?;
        ensure!(
            path.file_stem().and_then(|stem| stem.to_str()) == Some(component(&tx.id)?),
            "transaction filename differs from identity"
        );
        if let Some(domain) = &tx.domain {
            component(domain)?;
        }
        ensure!(
            (tx.activated.is_none() || tx.status == Status::Committed)
                && (tx.activated != Some(true) || tx.activation_requested == Some(true)),
            "invalid generation activation outcome"
        );
        match tx.kind {
            Some(Kind::Compaction) => ensure!(
                tx.domain.is_none()
                    && tx.generation.is_none()
                    && tx.manifest.is_none()
                    && tx.activation_requested.is_none()
                    && tx.activated.is_none(),
                "compaction cannot own a generation"
            ),
            None => {
                ensure!(
                    tx.domain.is_some() && tx.generation.is_some(),
                    "generation transaction is missing its identity"
                );
                if tx.status == Status::Committed {
                    ensure!(
                        tx.manifest.is_some(),
                        "committed generation is missing its manifest"
                    );
                }
            }
        }
        Ok(tx)
    }

    fn preparing(id: &str) -> Self {
        Self {
            schema: Schema::V1,
            id: id.into(),
            kind: None,
            domain: None,
            generation: None,
            status: Status::Preparing,
            manifest: None,
            activation_requested: None,
            activated: None,
            created_at: Some(now()),
            committed_at: None,
            aborted_at: None,
            observations: TransactionObservations::default(),
        }
    }

    /// Reserve the exact generation before publishing its artifacts.
    pub(super) fn generation_intent(
        id: &str,
        domain: &str,
        generation: u64,
        transferred: bool,
        requested: bool,
    ) -> Result<Self> {
        let mut tx = Self::preparing(id);
        tx.domain = Some(component(domain)?.into());
        tx.generation = Some(GenerationId::try_from(generation)?);
        tx.activation_requested = Some(requested);
        if transferred {
            tx.observations.kind = Some(Some("transferred-artifact".into()));
        }
        Ok(tx)
    }

    /// Publish initial compaction intent before copying any extents.
    pub(crate) fn compaction_intent(id: &str, candidates: Vec<String>) -> Self {
        let mut tx = Self::preparing(id);
        tx.kind = Some(Kind::Compaction);
        tx.observations.candidate_segments = Some(Some(candidates));
        tx
    }

    /// Mark the already reserved generation committed with its exact manifest.
    pub(super) fn commit_generation(&mut self, path: &Path) -> Result<()> {
        ensure!(
            self.kind.is_none() && self.status == Status::Preparing,
            "no pending generation transaction"
        );
        self.manifest = Some(path.to_owned());
        self.activated = (self.activation_requested == Some(false)).then_some(false);
        self.created_at = None;
        self.observations = TransactionObservations::default();
        self.status = Status::Committed;
        self.committed_at = Some(now());
        Ok(())
    }

    /// Only an unconfirmed selection request can receive a new observation.
    pub(crate) fn activation_pending(&self) -> bool {
        self.status == Status::Committed
            && self.activation_requested == Some(true)
            && self.activated.is_none()
    }

    /// Save one observation. Later explicit switches cannot rewrite the result.
    pub(crate) fn record_activation(&mut self, observed: Option<u64>) -> Result<()> {
        ensure!(self.activation_pending(), "no pending activation");
        let number = self.generation.context("missing generation")?.get();
        self.activated = Some(generation::selected(number, observed));
        Ok(())
    }

    /// Record completion of a compaction after publication and view refresh.
    pub(crate) fn commit_compaction(&mut self, moved: usize, copied: u64) -> Result<()> {
        ensure!(
            self.kind == Some(Kind::Compaction) && self.status == Status::Preparing,
            "no pending compaction transaction"
        );
        self.created_at = None;
        self.observations = TransactionObservations {
            objects_moved: Some(Some(moved)),
            bytes_copied: Some(Some(copied)),
            ..TransactionObservations::default()
        };
        self.status = Status::Committed;
        self.committed_at = Some(now());
        Ok(())
    }

    /// Abort an unfinished transaction and preserve its observation history.
    pub(crate) fn abort(&mut self) -> Result<()> {
        ensure!(
            self.status == Status::Preparing,
            "only a pending transaction can be aborted"
        );
        self.status = Status::Aborted;
        self.aborted_at = Some(now());
        Ok(())
    }

    /// Require the transaction to name this exact generation and namespace.
    pub(crate) fn check_generation(&self, id: &str, domain: &str, generation: u64) -> Result<()> {
        let owner = Key {
            domain: self
                .domain
                .as_deref()
                .context("missing generation namespace")?,
            number: self.generation.context("missing generation")?.get(),
            transaction: &self.id,
        };
        ensure!(
            self.kind.is_none()
                && owner.matches(Key {
                    domain,
                    number: generation,
                    transaction: id
                }),
            "generation transaction identity mismatch"
        );
        Ok(())
    }

    /// Obtain the committed generation's recorded location for recovery.
    pub(crate) fn manifest(&self) -> Result<&Path> {
        self.manifest
            .as_deref()
            .context("transaction is missing its generation manifest")
    }
}
