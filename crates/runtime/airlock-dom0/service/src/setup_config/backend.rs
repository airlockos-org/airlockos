//! Native closure boot metadata and private/root/store volume reconciliation through existing adapters.

mod boot;

mod configuration;

mod kernel;

mod root;

mod store;

use super::runtime::{Session, path};
use super::wire::{BackendMarker, BackendTag, TopologyDomains};
use airlock_deployment_core::storage as verified;
use airlock_nix_core::identity::GuestName;
use anyhow::{Context, Result, ensure};
use configuration::{BackendDomain, NativeConfig, NativeDeclaration};
use serde::Deserialize;

use std::path::{Path, PathBuf};

pub(super) use kernel::install as kernel;

/// Borrowed opaque requests keep deployment and selected-boot dispatch tied to their original gates.
/// Configuration and observations alone cannot construct any of these requests.
struct Requests<'a> {
    /// Durable deployment authority, absent for boot and manual reconciliation.
    backend: Option<&'a verified::Backend<'a>>,
    /// Topology-bound selected generation, also retained during native deployment.
    setup: Option<&'a airlock_deployment_core::boot::SetupRequest<'a>>,
    /// Exact staged store request, required for deployment materialization and receipt acceptance.
    store: Option<&'a verified::StoreRequest<'a>>,
    /// Authenticated generation used to recheck the returned installation identity.
    selected: Option<&'a airlock_deployment_core::boot::SelectedGeneration>,
}

/// Translate logical store paths only for the explicitly selected private Nix root.
fn physical(source: &str) -> PathBuf {
    let root = std::env::var_os("AIRLOCK_NIX_ROOT").map(PathBuf::from);
    if std::env::var("AIRLOCK_USE_HOST_NIX_STORE").as_deref() != Ok("1")
        && source.starts_with("/nix/store/")
        && let Some(root) = root
        && root != Path::new("/")
        && !root.as_os_str().is_empty()
    {
        return root.join(source.trim_start_matches('/'));
    }
    source.into()
}

/// Read one observed feature only in apply mode, keeping plan mode independent of mutable metadata.
fn feature(session: &mut Session, domain: &str, key: &str) -> Option<String> {
    if session.apply {
        session.command("qvm-features", &[domain, key]).ok()
    } else {
        None
    }
}

/// Reconcile the native backend without changing a running VM's recorded boot identity prematurely.
pub(super) fn reconcile(session: &mut Session, domain: &str) -> Result<()> {
    reconcile_with(session, domain, None, None)
}

/// Execute a selected backend after rechecking its topology, including explicit backend-only invocations.
pub(super) fn reconcile_selected(
    session: &mut Session,
    domain: &str,
    selected: &airlock_deployment_core::boot::SelectedGeneration,
) -> Result<()> {
    reconcile_with(session, domain, None, Some(selected))
}

/// Share reconciliation observations while deployment mutation consumes opaque requests.
fn reconcile_with(
    session: &mut Session,
    domain: &str,
    staged_authority: Option<&verified::staging::StagedBackend<'_>>,
    selected: Option<&airlock_deployment_core::boot::SelectedGeneration>,
) -> Result<()> {
    let authority = staged_authority.map(|staged| staged.backend());
    let name: GuestName = domain.parse()?;
    let mut topology = TopologyDomains::<BackendDomain>::deserialize(&session.topology)?;
    let definition = topology
        .domains
        .remove(&name)
        .with_context(|| format!("requested VM is not declared: {domain}"))?;
    let Some(backend) = definition.backend else {
        ensure!(selected.is_none(), "selected boot backend is missing");
        return Ok(());
    };
    if !matches!(
        BackendMarker::deserialize(&backend)?.kind,
        Some(BackendTag::Nix)
    ) {
        ensure!(selected.is_none(), "unsupported selected boot backend");
        return Ok(());
    }
    ensure!(
        definition.class_name.as_deref().unwrap_or("StandaloneVM") == "StandaloneVM",
        "nix-closure backend requires StandaloneVM class for {domain}"
    );
    let declared: NativeDeclaration = serde_json::from_value(backend)?;
    let default_kernel = format!("airlock-{domain}");
    let config = NativeConfig::decode(domain, &declared, &default_kernel)?;
    let checked = selected
        .map(|selected| {
            selected
                .setup(&config.selection(selected.selection().generation))
                .context("backend differs from checked boot selection")
        })
        .transpose()?;
    let generation = configuration::generation(session, &name, staged_authority, selected)?;

    if !config.kernel_source.is_empty() {
        if let Some(authority) = authority {
            let request = authority
                .kernel()
                .context("kernel absent from checked backend")?;
            install_kernel(session, request)?;
        } else {
            kernel(session, domain, config.kernel, config.kernel_source)?;
        }
    }

    if let Some(authority) = authority {
        let native = authority
            .definition()
            .native
            .as_ref()
            .context("missing native backend")?;
        if let Some(expected) = native.generation {
            ensure!(
                generation.is_some_and(|generation| generation.get() == expected),
                "staged generation differs from original release"
            );
        }
    }
    let store_request = staged_authority
        .map(|a| {
            a.store()
                .context("store selection differs from checked staging")
        })
        .transpose()?;
    let artifact = if generation.is_some() {
        PathBuf::from(config.store)
    } else {
        let artifact = physical(config.store);
        ensure!(
            artifact.is_dir()
                && artifact.join("store-paths").is_file()
                && artifact.join("manifest.json").is_file(),
            "Nix-native shared closure source is missing store-paths or manifest.json: {store}",
            store = config.store
        );
        artifact
    };
    let names = session.command(
        "qvm-ls",
        &["--raw-data", "--fields", "NAME", "--no-spinner"],
    )?;
    let exists = names.lines().any(|name| name == domain);
    if session.apply || exists {
        ensure!(exists, "Rust configuration has not created {domain}");
        let classes = session.command(
            "qvm-ls",
            &["--raw-data", "--fields", "NAME,CLASS", "--no-spinner"],
        )?;
        ensure!(
            classes
                .lines()
                .any(|line| line == format!("{domain}|StandaloneVM")),
            "nix-closure domain class is not StandaloneVM: {domain}"
        );
    }

    let requests = Requests {
        backend: authority,
        setup: checked.as_ref(),
        store: store_request.as_ref(),
        selected,
    };
    let generation_text = generation.map(|generation| generation.to_string());
    let root_state = root::reconcile(session, &config, generation_text.as_deref(), &requests)?;
    root::private(session, domain, config.private_size, authority)?;
    let store_state = store::reconcile(session, &config, &artifact, &requests)?;

    boot::publish(
        session,
        &config,
        definition.prefs.as_ref(),
        exists,
        &root_state,
        &store_state,
        &requests,
    )
}

/// Decode every native backend from the admitted topology before authority publication.
pub(crate) fn definitions<'de>(
    topology: impl serde::Deserializer<'de, Error = serde_json::Error>,
    service: &str,
    generations: &std::collections::BTreeMap<
        airlock_nix_core::identity::GuestName,
        crate::model::GenerationId,
    >,
) -> Result<Vec<verified::Definition>> {
    TopologyDomains::<BackendDomain>::deserialize(topology)?
        .domains
        .into_iter()
        .map(|(name, definition)| {
            let domain = name.to_string();
            let mut native = None;
            let mut executable = None;
            if let Some(backend) = definition.backend {
                match BackendMarker::deserialize(&backend)?.kind {
                    Some(BackendTag::Nix) => {
                        ensure!(
                            definition.class_name.as_deref().unwrap_or("StandaloneVM")
                                == "StandaloneVM",
                            "native backend requires StandaloneVM"
                        );
                        let declaration: NativeDeclaration = serde_json::from_value(backend)?;
                        let default_kernel = format!("airlock-{name}");
                        let config = NativeConfig::decode(&domain, &declaration, &default_kernel)?;
                        native = Some(verified::Native {
                            system: config.system.into(),
                            root: config.root.into(),
                            source: config.store.into(),
                            artifact: physical(config.store)
                                .to_str()
                                .context("invalid artifact path")?
                                .into(),
                            kernel: config.kernel.into(),
                            kernel_source: config.kernel_source.into(),
                            kernelopts: config.kernel_options(definition.prefs.as_ref())?,
                            private_size: config.private_size,
                            generation: generations.get(&name).map(|generation| generation.get()),
                        });
                    }
                    Some(BackendTag::Hermit) => {
                        let backend: crate::model::Backend = serde_json::from_value(backend)?;
                        executable = Some(verified::Executable {
                            system: backend.system.source.to_string(),
                            descriptor: serde_json::to_string(
                                backend.hermit().context("missing Hermit descriptor")?,
                            )?,
                        });
                    }
                    _ => (),
                }
            }
            Ok(verified::Definition {
                executable,
                name: domain,
                native,
                service: service.into(),
            })
        })
        .collect()
}

/// Restore only qubesd when a validated storage outcome requires it.
fn restart_daemon(session: &mut Session, request: verified::RestartRequest<'_>) -> Result<()> {
    let args = request.arguments();
    session.change(
        "systemctl",
        &args.iter().map(String::as_str).collect::<Vec<_>>(),
    )
}

/// Query the exact named state again immediately before a destructive volume request.
fn power(session: &mut Session, name: &str) -> Result<verified::Power> {
    Ok(verified::Power {
        name: name.into(),
        state: airlock_deployment_core::inventory::PowerState::classify(&session.state(name)?),
    })
}

/// Consume the checked kernel identity at the filesystem installation boundary.
fn install_kernel(session: &mut Session, request: verified::KernelRequest<'_>) -> Result<()> {
    let (domain, name, source) = request.parameters();
    kernel(session, domain, name, source)
}

/// Forward only the verified root-volume target and admitted image.
fn import_root(session: &mut Session, request: verified::RootRequest<'_>) -> Result<()> {
    let args = request.arguments();
    session.change(
        "qvm-volume",
        &args.iter().map(String::as_str).collect::<Vec<_>>(),
    )
}

/// Consume the checked root request without accepting an independent VM or image path.
fn import_selected_root(
    session: &mut Session,
    request: airlock_deployment_core::boot::RootRequest<'_>,
) -> Result<()> {
    let args = request.arguments();
    session.change(
        "qvm-volume",
        &args.iter().map(String::as_str).collect::<Vec<_>>(),
    )
}

/// Decimal rendering cannot substitute a different capacity or volume selector.
fn resize(session: &mut Session, request: verified::ResizeRequest<'_>) -> Result<()> {
    session.change(
        "qvm-volume",
        &["resize", &request.volume(), &request.size().to_string()],
    )
}

/// The storage service retains admission, locking and offline-attachment safeguards.
fn install_store(session: &mut Session, request: &verified::StoreRequest<'_>) -> Result<String> {
    let args = super::selection::arguments(request.dispatch_arguments());
    session.command(
        request.program(),
        &args.iter().map(String::as_str).collect::<Vec<_>>(),
    )
}

/// Reconcile a selected boot generation in-process and retain a run-specific helper receipt.
pub(crate) fn apply_boot(
    selected: &airlock_deployment_core::boot::SelectedGeneration,
    definition: &airlock_deployment_core::configuration::Definition,
    log: &Path,
    apply: bool,
) -> Result<Option<super::report::SetupReport>> {
    let helper = definition
        .helper
        .as_ref()
        .context("missing setup topology")?;
    let directory = super::report::helper_directory(log, &definition.name, "--backend-only")?;
    let mut session = Session::at(
        Path::new(&helper.topology),
        apply,
        super::report::Scope::Single,
        super::report::Phase::BackendOnly,
        directory,
    )?;
    session.result.task = Some(super::report::tasks::Task::Vm {
        domain: definition.name.parse()?,
        kind: super::report::tasks::Kind::Backend,
    });
    let result = reconcile_with(&mut session, &definition.name, None, Some(selected));
    session.finish(&result)?;
    result?;
    Ok(Some(session.result))
}

/// Run native deployment backend reconciliation inside the coordinator, with typed effect gates.
pub(crate) fn apply_deployment(
    authority: &crate::coordinator::approval::DurableAuthorization,
    record: &crate::model::Record,
    staged: &verified::staging::StagedGenerations,
    index: usize,
    definition: &airlock_deployment_core::configuration::Definition,
    log: &Path,
) -> Result<Option<super::report::SetupReport>> {
    let Some(staged_backend) = authority.staged_storage(record, index, staged)? else {
        return Ok(None);
    };
    let backend = staged_backend.backend();
    ensure!(
        backend.definition().name == definition.name,
        "backend/configuration index differs"
    );
    let helper = definition
        .helper
        .as_ref()
        .context("missing admitted topology")?;
    let directory =
        super::report::helper_directory_for(log, &definition.name, "--backend-only", &record.id)?;
    let mut session = Session::at(
        Path::new(&helper.topology),
        true,
        super::report::Scope::Single,
        super::report::Phase::BackendOnly,
        directory,
    )?;
    // Native deployment carries its checked selection in memory, without ambient staging input.
    session.staged = None;
    session.result.run_id = record.id.clone();
    session.result.task = Some(super::report::tasks::Task::Vm {
        domain: definition.name.parse()?,
        kind: super::report::tasks::Kind::Backend,
    });
    let result = reconcile_with(
        &mut session,
        &definition.name,
        Some(&staged_backend),
        staged_backend.selected(),
    );
    session.finish(&result)?;
    result?;
    Ok(Some(session.result))
}
