//! A transport release carries host files and receipts for already admitted guests.
//! Importing it grants no activation authority. Prepared tokens bind a checked
//! candidate and machine-state snapshot so a later apply must revalidate both.

use super::*;
use crate::{
    model::{GuestTransport, MachineBinding, StoreFile, StorePath, TransferredMachineAdmission},
    state,
};
use airlock_nix_core::{
    admission::{TransferCounts, TransferTimings},
    identity::{BaselineFingerprint, GitRevision, LockHash, PreparedPlanId},
    runtime::protocol::{
        FirewallSettingsUpdate,
        deployment::{
            BuildSeconds, MachineDeploymentRequest as Header, MachineDeploymentSchema, PlanReport,
            PlanningTimings, ReleaseProfile,
        },
    },
};
use serde::{Deserialize, Serialize};
use std::time::Instant;

pub(super) const SCHEMA: &str = MachineDeploymentSchema::V2.as_str();

/// Report a local planning route with no store transfer.
fn local_report(release: &ReleasePath) -> PlanReport {
    PlanReport {
        schema: Some(MachineDeploymentSchema::V2),
        release: Some(release.as_path().to_owned()),
        counts: Some(TransferCounts {
            paths_transferred: 0,
            nar_bytes: 0,
            compressed_bytes: 0,
        }),
        ..PlanReport::default()
    }
}

#[derive(Deserialize)]
#[serde(untagged)]
enum Request {
    Release(
        // The normal release header and optional artifact transfer coordinates.
        Header,
    ),
    FirewallSettings(
        // A reviewed configuration change that reuses selected artifacts.
        FirewallSettingsUpdate,
    ),
}

#[derive(Deserialize)]
struct Manifest {
    // The transport must be a supported machine release, not arbitrary Nix data.
    schema: String,
    // Source commit bound to the release imported through Nix.
    revision: GitRevision,
    // Dependency-lock digest bound to that same immutable release.
    #[serde(rename = "lockHash")]
    lock_hash: LockHash,
    // Only explicitly supported machine releases are accepted by these qrexec endpoints.
    #[serde(rename = "profile")]
    profile: ReleaseProfile,
    // Guest bytes belong to admitted pool generations, outside this Nix stream.
    #[serde(rename = "guestTransport")]
    _transport: GuestTransport,
    // Release-matched coordinator used when protected review is disabled.
    coordinator: StoreFile,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Prepared {
    // Release family bound to this prepared plan.
    profile: ReleaseProfile,
    // Local candidate assembled from exact admitted artifacts and receipts.
    candidate: ReleasePath,
    // Locally selected executable which validated the saved candidate.
    coordinator: PathBuf,
    // Immutable transport object whose provenance must match a later apply.
    release: StorePath,
    // Source commit of this exact prepared plan.
    revision: GitRevision,
    // Dependency-lock digest of this exact prepared plan.
    lock_hash: LockHash,
    // Effects shown during planning and rechecked before detached activation.
    plan: crate::model::Plan,
    // Runtime fingerprint required by the detached apply command.
    state: BaselineFingerprint,
}

impl Receiver {
    fn check_review(&self, header: &Header) -> Result<()> {
        if let Some(result) = self.approval(
            header.review_authorization.as_ref(),
            &header.revision,
            &header.lock_hash,
        )? {
            ensure!(
                matches!(result.binding.target, ReviewTarget::Machine { .. }),
                "whole-machine operation requires whole-machine approval"
            );
        }
        Ok(())
    }

    fn checked(
        &self,
        engine: &Path,
        candidate: &ReleasePath,
    ) -> Result<crate::coordinator::PreparedCheck> {
        self.candidate_path(candidate)?;
        self.engine_json(engine, &["prepared-check", candidate.as_str()], None::<&()>)
    }

    fn save_prepared(
        &self,
        header: &Header,
        candidate: ReleasePath,
        engine: &Path,
    ) -> Result<(PreparedPlanId, crate::coordinator::PreparedCheck)> {
        let checked = self.checked(engine, &candidate)?;
        let saved = Prepared {
            profile: header.profile,
            candidate,
            coordinator: engine.to_owned(),
            release: header.release.clone(),
            revision: header.revision.clone(),
            lock_hash: header.lock_hash.clone(),
            plan: checked.plan.clone(),
            state: checked.state.clone(),
        };
        let value = serde_json::to_value(saved)?;
        let token: PreparedPlanId = state::digest(&value)?.parse()?;
        state::save(
            &self.state.join("prepared").join(format!("{token}.json")),
            &value,
        )?;
        Ok((token, checked))
    }

    fn apply_prepared(&self, header: &Header, token: &PreparedPlanId) -> Result<DeploymentReply> {
        let path = self.state.join("prepared").join(format!("{token}.json"));
        state::trusted(&path)?;
        let raw: Value = state::read(&path)?;
        ensure!(
            state::digest(&raw)? == token.as_str(),
            "prepared candidate record checksum mismatch"
        );
        let saved: Prepared = serde_json::from_value(raw)?;
        ensure!(
            saved.release == header.release
                && saved.profile == header.profile
                && saved.revision == header.revision
                && saved.lock_hash == header.lock_hash,
            "prepared candidate identity mismatch"
        );
        ensure!(
            saved.coordinator.is_absolute(),
            "invalid prepared coordinator"
        );
        let engine = if self.review_required {
            &self.engine
        } else {
            &saved.coordinator
        };

        let started = Instant::now();
        let checked = self.checked(engine, &saved.candidate)?;
        ensure!(
            checked.plan == saved.plan && checked.state == saved.state,
            "prepared candidate is stale; run machine-plan again"
        );
        self.bind(header.review_authorization.as_ref(), &saved.candidate)?;
        let planned = PlannedDeployment::new(
            saved.plan,
            PlanReport {
                prepared_reused: Some(true),
                timings: Some(PlanningTimings {
                    prepared_check_seconds: Some(started.elapsed().as_secs_f64()),
                    ..PlanningTimings::default()
                }),
                ..local_report(&saved.candidate)
            },
        )
        .for_release(saved.release, Some(token.clone()));
        let unit = self.detach(
            engine,
            &[
                "apply",
                saved.candidate.as_str(),
                "--expected-state",
                saved.state.as_str(),
            ],
        )?;
        Ok(DeploymentReply::Started(Box::new(StartedDeployment {
            planned,
            unit,
        })))
    }

    pub(super) fn machine(
        &self,
        action: MachineAction,
        input: &mut transfer::Input,
    ) -> Result<DeploymentReply> {
        let header = match message(input, state::LIMIT)? {
            Request::Release(header) => header,
            Request::FirewallSettings(settings) => return self.firewall_settings(action, settings),
        };
        if header.prepared.is_some() {
            ensure!(
                action == MachineAction::Apply,
                "prepared tokens are only accepted for apply"
            );
            ensure!(
                header.paths.is_none() && header.receipts.is_none(),
                "prepared apply cannot include another transfer"
            );
        } else {
            let paths = header.paths.as_ref().context("missing release inventory")?;
            ensure!(
                paths.contains_key(&header.release) && paths.len() <= 100000,
                "invalid release inventory"
            );
        }
        if header.prepared.is_none() && action != MachineAction::Prepare {
            ensure!(
                header.receipts.is_some(),
                "missing guest admission receipts"
            );
        }
        let mut transfer_lock = if header.prepared.is_none() {
            Some(self.transfer_lock(header.review_authorization.as_ref())?)
        } else {
            None
        };
        self.check_review(&header)?;
        if let Some(token) = &header.prepared {
            return self.apply_prepared(&header, token);
        }

        let ImportedPaths {
            missing,
            imported,
            inventory_seconds,
            import_seconds,
        } = self.import_paths(
            header.paths.as_ref().context("missing release inventory")?,
            SCHEMA,
            input,
            transfer_lock.as_mut(),
            u64::MAX,
        )?;
        let manifest: Manifest =
            state::read(&Path::new(header.release.as_str()).join("release.json"))?;
        ensure!(
            manifest.schema == "airlock.machine-release.v1"
                && manifest.profile == header.profile
                && manifest.revision == header.revision
                && manifest.lock_hash == header.lock_hash,
            "imported release provenance differs from request"
        );
        ensure!(
            manifest
                .coordinator
                .as_str()
                .ends_with("/bin/airlock-dom0-service"),
            "invalid release coordinator"
        );

        self.check_review(&header)?;
        if let Some(lock) = &mut transfer_lock {
            lock.update_phase("Preparing machine candidate".into())?;
        }
        if action == MachineAction::Prepare {
            let admission = self.engine_json(
                &self.engine,
                &[
                    "admission-prepare",
                    header.release.as_str(),
                    "--caller",
                    "sys-ctrl",
                ],
                None::<&()>,
            )?;
            return Ok(DeploymentReply::Prepared(Box::new(
                TransferredMachineAdmission {
                    admission,
                    counts: TransferCounts {
                        paths_transferred: missing.len(),
                        nar_bytes: imported.nar_bytes,
                        compressed_bytes: imported.compressed_bytes,
                    },
                    timings: TransferTimings {
                        inventory_validation_seconds: inventory_seconds,
                        transfer_decompress_import_seconds: import_seconds,
                    },
                },
            )));
        }
        let engine = if self.review_required {
            self.engine.clone()
        } else {
            PathBuf::from(manifest.coordinator.as_str())
        };
        let receipts = header
            .receipts
            .as_ref()
            .context("missing guest admission receipts")?;
        let binding: MachineBinding = self.engine_json(
            &engine,
            &["machine-bind", header.release.as_str(), "-"],
            Some(receipts),
        )?;
        let candidate = binding.candidate;
        self.candidate_path(&candidate)?;
        let plan = self.engine_json(&engine, &["plan", candidate.as_str()], None::<&()>)?;
        self.bind(header.review_authorization.as_ref(), &candidate)?;

        state::directory(&self.state.join("roots"))?;
        let root = self.state.join("roots").join(format!(
            "pending-{}",
            candidate
                .as_path()
                .file_name()
                .context("candidate has no name")?
                .to_str()
                .context("non-UTF-8 candidate")?
        ));
        process::run(
            Command::new("nix-store")
                .arg("--add-root")
                .arg(&root)
                .args(["--realise", header.release.as_str()]),
            None,
            Some(Duration::from_secs(120)),
        )?
        .checked("pin transport release")?;
        fs::File::open(self.state.join("roots"))?.sync_all()?;
        let mut timings = binding.timings;
        timings
            .inventory_validation_seconds
            .get_or_insert(inventory_seconds);
        timings
            .transfer_decompress_import_seconds
            .get_or_insert(import_seconds);
        let report = PlanReport {
            schema: Some(MachineDeploymentSchema::V2),
            release: Some(candidate.as_path().to_owned()),
            counts: Some(TransferCounts {
                paths_transferred: missing.len(),
                nar_bytes: imported.nar_bytes,
                compressed_bytes: imported.compressed_bytes,
            }),
            timings: Some(timings),
            ..PlanReport::default()
        };
        if action == MachineAction::Plan {
            let (token, checked) = self.save_prepared(&header, candidate.clone(), &engine)?;
            let planned = PlannedDeployment::new(checked.plan, report)
                .for_release(header.release, Some(token));
            return Ok(DeploymentReply::Planned(Box::new(planned)));
        }
        let planned = PlannedDeployment::new(plan, report).for_release(header.release, None);
        let unit = self.detach(&engine, &["apply", candidate.as_str()])?;
        Ok(DeploymentReply::Started(Box::new(StartedDeployment {
            planned,
            unit,
        })))
    }

    /// Run the same bind and detached apply checks against a candidate that reuses the baseline.
    fn firewall_settings(
        &self,
        action: MachineAction,
        settings: FirewallSettingsUpdate,
    ) -> Result<DeploymentReply> {
        ensure!(
            self.review_required && action != MachineAction::Prepare,
            "firewall settings require reviewed machine plan or apply"
        );
        let coordinator = crate::coordinator::Coordinator::new(self.state.clone());
        let candidate = coordinator.firewall_settings_candidate(&settings)?;
        self.bind(Some(&settings.review_authorization), &candidate)?;
        let checked = self.checked(&self.engine, &candidate)?;
        let planned = PlannedDeployment::new(
            checked.plan,
            PlanReport {
                build_seconds: Some(BuildSeconds::Whole(0)),
                settings_only: Some(true),
                ..local_report(&candidate)
            },
        );
        if action == MachineAction::Apply {
            let unit = self.detach(
                &self.engine,
                &[
                    "apply",
                    candidate.as_str(),
                    "--expected-state",
                    checked.state.as_str(),
                ],
            )?;
            return Ok(DeploymentReply::Started(Box::new(StartedDeployment {
                planned,
                unit,
            })));
        }
        Ok(DeploymentReply::Planned(Box::new(planned)))
    }
}
