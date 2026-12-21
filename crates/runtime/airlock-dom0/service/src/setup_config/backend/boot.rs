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

#[derive(Clone, Copy)]
enum Field {
    Boot(BootField),
    RootArtifact,
    Receipt(ReceiptField),
}

/// These Qubes features move with the root and store. Backend markers and kernel
/// preferences have separate publication rules.
const IDENTITY: &[(Field, &str)] = &[
    (Field::Boot(BootField::System), "airlock-system-source"),
    (Field::Boot(BootField::Root), "airlock-root-source"),
    (Field::RootArtifact, "airlock-root-artifact"),
    (Field::Boot(BootField::Source), "airlock-store-source"),
    (Field::Boot(BootField::Mode), "airlock-store-mode"),
    (
        Field::Boot(BootField::ViewBackend),
        "airlock-store-view-backend",
    ),
    (
        Field::Boot(BootField::Filesystem),
        "airlock-store-filesystem",
    ),
    (
        Field::Boot(BootField::Mountpoint),
        "airlock-store-mountpoint",
    ),
    (Field::Boot(BootField::Device), "airlock-store-device"),
    (
        Field::Boot(BootField::BlobDevice),
        "airlock-store-blob-device",
    ),
    (Field::Boot(BootField::ReadOnly), "airlock-store-read-only"),
    (
        Field::Receipt(ReceiptField::Generation),
        "airlock-store-generation",
    ),
    (
        Field::Receipt(ReceiptField::ClosureHash),
        "airlock-store-closure-hash",
    ),
    (
        Field::Receipt(ReceiptField::ViewImage),
        "airlock-store-view-image",
    ),
    (
        Field::Receipt(ReceiptField::BlobMap),
        "airlock-store-blob-map",
    ),
    (
        Field::Receipt(ReceiptField::BlobVolume),
        "airlock-store-blob-volume",
    ),
];

pub(in crate::setup_config) fn deferred_feature(name: &str) -> bool {
    IDENTITY.iter().any(|(_, key)| *key == name)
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
            if feature(session, domain, "airlock-system-source")?.as_deref() != Some(system) {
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
            for &(field, key) in IDENTITY {
                let generation;
                let value = match field {
                    Field::Boot(BootField::System) => system,
                    Field::Boot(BootField::Root) => root,
                    Field::RootArtifact => root_state.hash.as_str(),
                    Field::Boot(BootField::Source) => store,
                    Field::Boot(BootField::Mode) => mode,
                    Field::Boot(BootField::ViewBackend) => view,
                    Field::Boot(BootField::Filesystem) => guest_store_layout::FILESYSTEM,
                    Field::Boot(BootField::Mountpoint) => mount,
                    Field::Boot(BootField::Device) => device,
                    Field::Boot(BootField::BlobDevice) => blob_device,
                    Field::Boot(BootField::ReadOnly) => "True",
                    Field::Boot(BootField::Kernel | BootField::Kernelopts | BootField::Backend) => {
                        anyhow::bail!("non-identity field in deferred feature group")
                    }
                    Field::Receipt(receipt) => {
                        let Some(result) = &store_state.receipt else {
                            continue;
                        };
                        let value = match receipt {
                            ReceiptField::Generation => {
                                generation = result.identity.generation.to_string();
                                Some(generation.as_str())
                            }
                            ReceiptField::ClosureHash => result.closure_hash.as_deref(),
                            ReceiptField::ViewImage => {
                                result.view_image.as_deref().or(result.image.as_deref())
                            }
                            ReceiptField::BlobMap => result.blob_map.as_deref(),
                            ReceiptField::BlobVolume => result.blob_volume.as_deref(),
                        };
                        let Some(value) = value.filter(|value| !value.is_empty()) else {
                            continue;
                        };
                        value
                    }
                };
                publish(session, field, "qvm-features", key, value)?;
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
        }
    }
    if session
        .read_setting(program, &[domain, key])?
        .is_some_and(|current| {
            airlock_deployment_core::configuration::value_matches(value, Some(&current))
        })
    {
        return Ok(());
    }
    let Some(authority) = authority else {
        return session.write_setting(program, domain, key, value);
    };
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
    session.backend(super::Effect::new(
        request.program(),
        &[&args[0], &args[1], &args[2]],
    ))?;
    session.setting_evidence(request.program(), &args[0], &args[1], &args[2])
}
