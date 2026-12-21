//! Publish boot metadata only after root and store reconciliation permit the same identity.

use super::{
    NativeConfig, Requests, Session, configuration::KernelPrefs, feature, power, root, store,
};
use airlock_deployment_core::{
    boot::BootField as SelectedField,
    storage::{self as verified, BootField, ReceiptField},
};
use airlock_machine_core::model::guest_store_layout;
use anyhow::{Context, Result, ensure};

enum Field {
    Boot(BootField),
    RootArtifact,
    Receipt(ReceiptField),
}

/// Preserve deferred boot identities and derive every deployment setting from its checked request.
pub(super) fn publish(
    session: &mut Session,
    config: &NativeConfig<'_>,
    prefs: Option<&KernelPrefs>,
    exists: bool,
    root_state: &root::RootState,
    store_state: &store::StoreState,
    requests: &Requests<'_>,
) -> Result<()> {
    let NativeConfig {
        domain,
        system,
        root,
        store,
        kernel: kernel_name,
        mode,
        view,
        mount,
        device,
        blob_device,
        ..
    } = *config;
    let mode = mode.as_str();
    let authority = requests.deployment.as_ref().map(|(backend, _)| *backend);
    let setup = requests.boot.as_ref().map(|(_, request)| request);

    let accepted = match (&requests.deployment, store_state.evidence.as_ref()) {
        (Some((_, request)), Some(evidence)) => Some(
            request
                .outcome(evidence)
                .context("storage outcome changed")?,
        ),
        _ => None,
    };
    let root_evidence = verified::RootArtifact {
        name: domain.into(),
        source: root.into(),
        image: root_state.image.to_str().context("root image path")?.into(),
        hash: root_state.hash.clone(),
    };

    let publish = |session: &mut Session, field, program: &str, key: &str, value: &str| {
        setting(
            session,
            authority,
            accepted.as_ref(),
            &root_evidence,
            setup,
            (field, program, domain, key, value),
        )
    };
    if session.apply || exists {
        let deferred = root_state.deferred || store_state.deferred;
        if deferred {
            if feature(session, domain, "airlock-system-source").as_deref() != Some(system) {
                session.defer(domain, "domain-system", "source", system)?;
            }
        } else {
            publish(
                session,
                Field::Boot(BootField::Kernel),
                "qvm-prefs",
                "kernel",
                kernel_name,
            )?;
            let options = config.kernel_options(prefs)?;
            publish(
                session,
                Field::Boot(BootField::Kernelopts),
                "qvm-prefs",
                "kernelopts",
                &options,
            )?;
        }
        publish(
            session,
            Field::Boot(BootField::Backend),
            "qvm-features",
            "airlock-backend",
            "nix-closure",
        )?;
        if !deferred {
            for (field, key, value) in [
                (
                    Field::Boot(BootField::System),
                    "airlock-system-source",
                    system,
                ),
                (Field::Boot(BootField::Root), "airlock-root-source", root),
                (
                    Field::RootArtifact,
                    "airlock-root-artifact",
                    root_state.hash.as_str(),
                ),
                (
                    Field::Boot(BootField::Source),
                    "airlock-store-source",
                    store,
                ),
                (Field::Boot(BootField::Mode), "airlock-store-mode", mode),
                (
                    Field::Boot(BootField::ViewBackend),
                    "airlock-store-view-backend",
                    view,
                ),
                (
                    Field::Boot(BootField::Filesystem),
                    "airlock-store-filesystem",
                    guest_store_layout::FILESYSTEM,
                ),
                (
                    Field::Boot(BootField::Mountpoint),
                    "airlock-store-mountpoint",
                    mount,
                ),
                (
                    Field::Boot(BootField::Device),
                    "airlock-store-device",
                    device,
                ),
                (
                    Field::Boot(BootField::BlobDevice),
                    "airlock-store-blob-device",
                    blob_device,
                ),
                (
                    Field::Boot(BootField::ReadOnly),
                    "airlock-store-read-only",
                    "True",
                ),
            ] {
                publish(session, field, "qvm-features", key, value)?;
            }
            if let Some(result) = &store_state.receipt {
                for (field, key, value) in [
                    (
                        ReceiptField::Generation,
                        "airlock-store-generation",
                        Some(result.identity.generation.to_string()),
                    ),
                    (
                        ReceiptField::ClosureHash,
                        "airlock-store-closure-hash",
                        result.closure_hash.clone(),
                    ),
                    (
                        ReceiptField::ViewImage,
                        "airlock-store-view-image",
                        result.view_image.clone().or_else(|| result.image.clone()),
                    ),
                    (
                        ReceiptField::BlobMap,
                        "airlock-store-blob-map",
                        result.blob_map.clone(),
                    ),
                    (
                        ReceiptField::BlobVolume,
                        "airlock-store-blob-volume",
                        result.blob_volume.clone(),
                    ),
                ] {
                    if let Some(value) = value.filter(|value| !value.is_empty()) {
                        publish(session, Field::Receipt(field), "qvm-features", key, &value)?;
                    }
                }
            }
        }
    }
    Ok(())
}

/// Select derived settings by typed fields; unknown keys cannot fall back to a raw mutation.
fn setting(
    session: &mut Session,
    authority: Option<&verified::Backend<'_>>,
    outcome: Option<&verified::StoreOutcome<'_>>,
    root: &verified::RootArtifact,
    selected: Option<&airlock_deployment_core::boot::SetupRequest<'_>>,
    proposed: (Field, &str, &str, &str, &str),
) -> Result<()> {
    let (field, program, domain, key, value) = proposed;
    if let Some(selected) = selected {
        let identity = match field {
            Field::Boot(BootField::Kernel) => Some(SelectedField::Kernel),
            Field::Boot(BootField::System) => Some(SelectedField::System),
            Field::Boot(BootField::Root) => Some(SelectedField::Root),
            Field::Boot(BootField::Source) => Some(SelectedField::Store),
            _ => None,
        };
        if let Some(identity) = identity {
            let args = selected.setting_arguments(identity);
            ensure!(
                selected.setting_program(identity) == program && args == [domain, key, value],
                "boot setting differs from checked selection"
            );
            return session.setting(program, &args[0], &args[1], &args[2]);
        }
    }
    let Some(authority) = authority else {
        return session.setting(program, domain, key, value);
    };
    if session
        .command(program, &[domain, key])
        .is_ok_and(|current| {
            airlock_deployment_core::configuration::value_matches(value, Some(&current))
        })
    {
        return Ok(());
    }
    let observed = power(session, domain)?;
    let request = match field {
        Field::RootArtifact => authority.root_setting(root, &observed),
        Field::Receipt(field) => outcome
            .context("missing accepted generation receipt")?
            .setting(field, &observed),
        Field::Boot(field) => authority.setting(field, &observed),
    }
    .context("boot setting requires original identity and named halted state")?;
    let args = request.arguments();
    ensure!(
        request.program() == program && args == [domain, key, value],
        "derived boot setting differs from checked backend"
    );
    apply_setting(session, request)
}

/// Consume a checked setting without separate VM, feature or value parameters.
fn apply_setting(session: &mut Session, request: verified::BootRequest<'_>) -> Result<()> {
    let args = request.arguments();
    session.setting(request.program(), &args[0], &args[1], &args[2])
}
