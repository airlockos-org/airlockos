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
    BuildPreparation, PublicationSchema, Request, SCHEMA, Tools, TransferredBuildPreparation,
};
use airlock_nix_core::{
    runtime::progress,
    state::{OperationLock, StateStore},
    store_path::StorePath,
};
use std::{path::PathBuf, time::Instant};

/// Send reusable inputs of this actual result; failure preserves the completed build for retry.
pub(super) fn publish(
    store: &StateStore,
    grant: &Grant,
    lock: &OperationLock,
    result: &StorePath,
) -> Result<PublicationRecord> {
    grant.check(lock)?;
    let start = Instant::now();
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
    let metadata_transfer = match preparation {
        BuildPreparation::Published(published) => {
            require(
                published.matches(&fingerprint, result),
                "build completed; invalid build publication receipt",
            )?;
            let receipt = PublicationRecord::Completed(Box::new(PublicationReport {
                details: PublicationDetails::Reused(TransferredBuildPreparation {
                    counts,
                    timings,
                    preparation: *published,
                }),
                objects_total: Some(request.paths.len()),
                objects_transferred: Some(0),
                payload_bytes_transferred: Some(0),
                elapsed_seconds: start.elapsed().as_secs_f64(),
            }));
            grant.check(lock)?;
            records::save(store, &name(grant, "build-publication"), &receipt)?;
            return Ok(receipt);
        }
        BuildPreparation::Pending(admission) => {
            require(
                admission.matches(&fingerprint, result),
                "build completed; invalid protected build preparation",
            )?;
            TransferredBuildPreparation {
                counts,
                timings,
                preparation: admission,
            }
        }
    };

    grant.check(lock)?;
    let registration = match registration {
        Some(registration) => registration,
        None => Tools {
            nix: "airlock-config-nix",
            nix_store: "airlock-config-nix-store",
        }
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
        physical_store_root: PathBuf::from("/rw/airlock-builder/merged/nix/store"),
        nix: "airlock-config-nix".into(),
        nix_store: None,
        path_info: None,
    };
    let saved_name = name(grant, "build-publication");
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
        &saved_name,
        &attempt(PublicationProgress::Pending {
            admission: PreparedAdmission::Prepared,
        }),
    )?;
    let transferred = progress::phase("publishing_build_inputs", || {
        source
            .send_build("qrexec-client-vm", &request, &registration)
            .map_err(|error| {
                Error::Message(format!(
                    "build completed; pool publication may be partial: {error:#}"
                ))
            })
    });
    let completed = match transferred {
        Ok(receipt) => receipt,
        Err(error) => {
            records::save(
                store,
                &saved_name,
                &attempt(PublicationProgress::Uncertain {
                    admission: UncertainAdmission::Uncertain,
                    error: error.to_string(),
                }),
            )?;
            return Err(error);
        }
    };
    require(
        completed.build_publication.matches(&fingerprint, result),
        "build completed; invalid build publication receipt",
    )?;
    let traffic = completed.admission.traffic;
    grant.check(lock)?;
    let receipt = PublicationRecord::Completed(Box::new(PublicationReport {
        details: PublicationDetails::Published {
            published: completed.build_publication,
            metadata_transfer,
        },
        objects_total: traffic.objects_total,
        objects_transferred: traffic.objects_transferred,
        payload_bytes_transferred: traffic.payload_bytes_transferred,
        elapsed_seconds: start.elapsed().as_secs_f64(),
    }));
    records::save(store, &name(grant, "build-publication"), &receipt)?;
    Ok(receipt)
}

/// Freeze the actual Nix result's reusable inputs once, after source approval.
fn inventory(grant: &Grant, result: &StorePath) -> Result<(Request, String)> {
    let tools = Tools {
        nix: "airlock-config-nix",
        nix_store: "airlock-config-nix-store",
    };
    let derivation = tools.deriver(result).map_err(|error| {
        Error::Message(format!(
            "build completed; publication inventory failed: {error:#}"
        ))
    })?;
    let inventory = tools.inventory(&derivation, result).map_err(|error| {
        Error::Message(format!(
            "build completed; publication inventory failed: {error:#}"
        ))
    })?;
    let registration = tools.registration(&inventory.paths).map_err(|error| {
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
