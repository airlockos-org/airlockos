//! Publish only after the original checked build completes. Store identities come from
//! Nix, and dom0 reauthenticates source approval before admitting and publishing them.

use super::*;
use airlock_nix_core::build_cache::{
    BuildPreparation, PreparedBuild, PublicationSchema, PublishedBuild, Request, SCHEMA, Tools,
    TransferredBuildPreparation,
};

/// Controller record written before transfer, after an uncertain reply, and on completion.
#[derive(Deserialize, Serialize)]
#[serde(untagged)]
pub(super) enum PublicationRecord {
    /// Both builder views were published and checked for this build.
    Completed(Box<PublicationReport>),
    /// A transfer is pending or its final outcome is uncertain.
    Incomplete(IncompletePublication),
}

#[derive(Deserialize, Serialize)]
pub(super) struct IncompletePublication {
    // Wire version of the protected publication.
    schema: PublicationSchema,
    // Fingerprint of the build input request submitted to dom0.
    request_hash: LockHash,
    // The local compilation finished before publication started.
    build: CompletedLocalBuild,
    // Diagnostic stages observed by the controller.
    #[serde(flatten)]
    progress: PublicationProgress,
}

#[derive(Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
enum CompletedLocalBuild {
    Complete,
}

#[derive(Deserialize, Serialize)]
#[serde(tag = "publication", rename_all = "snake_case")]
enum PublicationProgress {
    Pending {
        // Dom0 accepted the request for admission.
        admission: PreparedAdmission,
    },
    Uncertain {
        // The transfer error does not establish the admission outcome.
        admission: UncertainAdmission,
        // Transport error for diagnostics and operator follow-up.
        error: String,
    },
}

#[derive(Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
enum PreparedAdmission {
    Prepared,
}

#[derive(Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
enum UncertainAdmission {
    Uncertain,
}

/// Completed publication with the transfer measurements reported to the caller.
#[derive(Deserialize, Serialize)]
pub(super) struct PublicationReport {
    // Checked publication and the metadata traffic associated with it.
    #[serde(flatten)]
    details: PublicationDetails,
    // Total object count, when reported by the admitting dom0 version.
    objects_total: Option<usize>,
    // Number of build input fragments sent, excluding metadata.
    objects_transferred: Option<usize>,
    // Bytes of build input fragments sent, excluding metadata.
    payload_bytes_transferred: Option<u64>,
    // Controller time spent checking or publishing the build inputs.
    elapsed_seconds: f64,
}

#[derive(Deserialize, Serialize)]
#[serde(untagged)]
enum PublicationDetails {
    /// An existing publication was checked during metadata transfer.
    Reused(TransferredBuildPreparation<PublishedBuild>),
    /// Inputs were transferred following preparation of a new publication.
    Published {
        // Evidence that the prepared publication completed.
        #[serde(flatten)]
        published: PublishedBuild,
        // Earlier metadata transfer and the corresponding prepared admission.
        metadata_transfer: TransferredBuildPreparation<PreparedBuild>,
    },
}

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
        request.revision == grant.header.revision
            && request.lock_hash == grant.header.lock_hash
            && request.target == grant.header.target
            && request.result == *result
    }) {
        Some(mut request) => {
            request.review_authorization = grant.id.clone();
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
        super::send_objects(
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
        review_authorization: grant.id.clone(),
        revision: grant.header.revision.clone(),
        lock_hash: grant.header.lock_hash.clone(),
        target: grant.header.target.clone(),
        result: result.clone(),
        derivation,
        paths: inventory.paths,
        metadata: inventory.metadata,
        registration_sha256,
    };
    Ok((request, registration))
}
