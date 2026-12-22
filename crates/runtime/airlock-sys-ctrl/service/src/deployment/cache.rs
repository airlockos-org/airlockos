//! Publish only after the original checked build completes. Store identities come from
//! Nix, and dom0 reauthenticates source approval before admitting and publishing them.

use crate::{
    Error, Result,
    records::{self, name},
    require,
    review::Grant,
};
use airlock_machine_core::controller_job::{
    CompletedLocalBuild, IncompletePublication, PreparedAdmission, PublicationDetails,
    PublicationProgress, PublicationRecord, PublicationReport, UncertainAdmission,
};
use airlock_nix_core::build_cache::{
    BuildPreparation, BuildPublicationReceipt, PublicationSchema, Request, SCHEMA, Tools,
    TransferredBuildPreparation,
};
use airlock_nix_core::{
    identity::LockHash,
    runtime::progress,
    state::{OperationLock, StateStore},
    store_path::StorePath,
};
use std::time::Instant;

/// Send reusable inputs of this actual result; failure preserves the completed build for retry.
pub(super) fn publish(
    store: &StateStore,
    grant: &Grant,
    lock: &OperationLock,
    result: &StorePath,
) -> Result<PublicationRecord> {
    grant.check(lock)?;
    let start = Instant::now();
    let (request, registration) = publication_request(store, grant, result)?;
    let saved_name = name(grant, "build-publication");
    let fingerprint = request
        .fingerprint()
        .map_err(|error| Error::Message(format!("build publication identity: {error:#}")))?;
    grant.check(lock)?;
    let TransferredBuildPreparation {
        counts,
        timings,
        preparation,
    } = progress::phase("preparing_build_publication", || {
        super::transport::send_objects(
            "airlock.Ctrl.BuildPrepare",
            &request,
            SCHEMA,
            &request.metadata,
        )
    })?;

    let report = match preparation {
        BuildPreparation::Published(published) => {
            require(
                published.matches(&fingerprint, result),
                "build completed; invalid build publication receipt",
            )?;

            PublicationReport {
                details: PublicationDetails::Reused(TransferredBuildPreparation {
                    counts,
                    timings,
                    preparation: *published,
                }),
                objects_total: Some(request.paths.len()),
                objects_transferred: Some(0),
                payload_bytes_transferred: Some(0),
                elapsed_seconds: start.elapsed().as_secs_f64(),
            }
        }
        BuildPreparation::Pending(admission) => {
            require(
                admission.matches(&fingerprint, result),
                "build completed; invalid protected build preparation",
            )?;
            grant.check(lock)?;
            let completed = transfer(store, &saved_name, &request, &fingerprint, registration)?;
            let traffic = completed.admission.traffic;
            PublicationReport {
                details: PublicationDetails::Published {
                    published: completed.build_publication,
                    metadata_transfer: TransferredBuildPreparation {
                        counts,
                        timings,
                        preparation: admission,
                    },
                },
                objects_total: traffic.objects_total,
                objects_transferred: traffic.objects_transferred,
                payload_bytes_transferred: traffic.payload_bytes_transferred,
                elapsed_seconds: start.elapsed().as_secs_f64(),
            }
        }
    };
    grant.check(lock)?;
    let receipt = PublicationRecord::Completed(Box::new(report));
    records::save(store, &saved_name, &receipt)?;
    Ok(receipt)
}

/// Bind any reused inventory to the current approval before fingerprinting it.
fn publication_request(
    store: &StateStore,
    grant: &Grant,
    result: &StorePath,
) -> Result<(Request, Option<String>)> {
    let request_name = name(grant, "build-publication-request");
    let path = records::record_path(&request_name)?;
    let cached: Option<Request> = if path.try_exists()? {
        Some(records::read_owned::<Request>(&request_name)?)
    } else {
        None
    };
    let (request, registration) = match cached.filter(|request| {
        request.revision == grant.header().revision
            && request.lock_hash == grant.header().lock_hash
            && request.target == grant.header().target
            && request.result == *result
    }) {
        Some(mut request) => {
            request.review_authorization = grant.id().clone();
            (request, None)
        }
        None => {
            let (request, registration) = inventory(grant, result)?;
            (request, Some(registration))
        }
    };
    request.validate().map_err(|error| {
        Error::Message(format!("build completed; publication refused: {error:#}"))
    })?;
    records::save(store, &request_name, &request)?;
    Ok((request, registration))
}

const TOOLS: Tools<'static> = Tools {
    nix: "airlock-config-nix",
    nix_store: "airlock-config-nix-store",
};

fn transfer(
    store: &StateStore,
    saved_name: &str,
    request: &Request,
    fingerprint: &LockHash,
    registration: Option<String>,
) -> Result<BuildPublicationReceipt> {
    let registration = match registration {
        Some(registration) => registration,
        None => TOOLS
            .registration(&request.paths)
            .map_err(|error| Error::Message(format!("build registration: {error:#}")))?,
    };
    request
        .check_registration(&registration)
        .map_err(|error| Error::Message(format!("build registration: {error:#}")))?;
    let source = airlock_nix_core::artifact::Source {
        domain: airlock_nix_core::build_cache::DOMAIN.into(),
        system: request.derivation.to_string(),
        closure_source: request.derivation.to_string(),
        root_source: String::new(),
        kernel_name: String::new(),
        source_revision: request.revision.to_string(),
        lock_hash: request.lock_hash.to_string(),
        physical_store_root: crate::build::physical("/nix/store"),
        nix: "airlock-config-nix".into(),
        nix_store: None,
        path_info: None,
    };

    record_transfer(store, saved_name, fingerprint, || {
        progress::phase("publishing_build_inputs", || {
            let completed = source
                .send_build("qrexec-client-vm", request, &registration)
                .map_err(|error| {
                    Error::Message(format!(
                        "build completed; pool publication may be partial: {error:#}"
                    ))
                })?;
            require(
                completed
                    .build_publication
                    .matches(fingerprint, &request.result),
                "build completed; invalid build publication receipt",
            )?;
            Ok(completed)
        })
    })
}

/// The transfer may have completed even if the response was lost or invalid.
fn record_transfer<T>(
    store: &StateStore,
    saved_name: &str,
    fingerprint: &LockHash,
    send: impl FnOnce() -> Result<T>,
) -> Result<T> {
    let attempt = |progress| {
        PublicationRecord::Incomplete(IncompletePublication {
            schema: PublicationSchema::V1,
            request_hash: fingerprint.clone(),
            build: CompletedLocalBuild::Complete,
            progress,
        })
    };
    records::save(
        store,
        saved_name,
        &attempt(PublicationProgress::Pending {
            admission: PreparedAdmission::Prepared,
        }),
    )?;

    match send() {
        Ok(receipt) => Ok(receipt),
        Err(error) => {
            records::save(
                store,
                saved_name,
                &attempt(PublicationProgress::Uncertain {
                    admission: UncertainAdmission::Uncertain,
                    error: error.to_string(),
                }),
            )?;

            Err(error)
        }
    }
}

/// Freeze the actual Nix result's reusable inputs once, after source approval.
fn inventory(grant: &Grant, result: &StorePath) -> Result<(Request, String)> {
    let derivation = TOOLS.deriver(result).map_err(|error| {
        Error::Message(format!(
            "build completed; publication inventory failed: {error:#}"
        ))
    })?;
    let inventory = TOOLS.inventory(&derivation, result).map_err(|error| {
        Error::Message(format!(
            "build completed; publication inventory failed: {error:#}"
        ))
    })?;
    let registration = TOOLS.registration(&inventory.paths).map_err(|error| {
        Error::Message(format!(
            "build completed; Nix registration failed: {error:#}"
        ))
    })?;
    let registration_sha256 = airlock_nix_core::build_cache::registration_hash(&registration)
        .map_err(|error| Error::Message(format!("build registration identity: {error:#}")))?;
    let request = Request {
        schema: SCHEMA.into(),
        review_authorization: grant.id().clone(),
        revision: grant.header().revision.clone(),
        lock_hash: grant.header().lock_hash.clone(),
        target: grant.header().target.clone(),
        result: result.clone(),
        derivation,
        paths: inventory.paths,
        metadata: inventory.metadata,
        registration_sha256,
    };
    Ok((request, registration))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn lost_publication_reply_preserves_build_and_records_uncertainty() -> Result<()> {
        let root = tempfile::tempdir()?;
        let store = StateStore::initialize(root.path())?;
        let key = "publication";
        let record = store.record::<PublicationRecord>(records::key(key)?, records::LIMIT)?;
        let fingerprint = "f".repeat(64).parse()?;
        let result: Result<()> = record_transfer(&store, key, &fingerprint, || {
            assert!(matches!(
                record.read()?.value(),
                Some(PublicationRecord::Incomplete(IncompletePublication {
                    progress: PublicationProgress::Pending { .. },
                    ..
                }))
            ));
            Err(Error::Message("lost reply".into()))
        });
        assert!(result.is_err());
        let saved = record.read()?;
        let Some(PublicationRecord::Incomplete(attempt)) = saved.value() else {
            panic!("missing publication attempt")
        };
        assert_eq!(attempt.request_hash, fingerprint);
        assert!(matches!(attempt.build, CompletedLocalBuild::Complete));
        assert!(matches!(
            attempt.progress,
            PublicationProgress::Uncertain { .. }
        ));
        Ok(())
    }
}
