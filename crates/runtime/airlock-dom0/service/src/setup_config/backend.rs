//! Native closure boot metadata and private/root/store volume reconciliation through existing adapters.

mod boot;

pub(super) use boot::deferred_feature;

mod configuration;

mod kernel;

mod root;

mod store;

use super::runtime::{Session, path};
use super::wire::{SetupBackend, TopologyDomains};
use airlock_deployment_core::storage as verified;
use airlock_nix_core::identity::GuestName;
use anyhow::{Context, Result, ensure};
use configuration::{BackendDomain, NativeConfig};

pub(super) use configuration::BackendDomain as SetupBackendDomain;
use serde::Deserialize;

use std::path::{Path, PathBuf};

pub(super) use kernel::{check_selection, install as kernel};

/// Only this adapter and its children can seal a native backend command.
pub(super) struct Effect<'a> {
    // Fixed Qubes program or the service from the verified request.
    program: &'a str,
    // Exact arguments from the checked effect or named observation.
    args: &'a [&'a str],
}

impl<'a> Effect<'a> {
    fn new(program: &'a str, args: &'a [&'a str]) -> Self {
        Self { program, args }
    }

    pub(super) fn parts(&self) -> (&str, &[&str]) {
        (self.program, self.args)
    }
}

/// Borrowed opaque requests keep deployment and selected-boot dispatch tied to their original gates.
/// Configuration and observations alone cannot construct any of these requests.
struct Requests<'a> {
    // The staged backend and its exact materialization request.
    deployment: Option<(&'a verified::Backend<'a>, verified::StoreRequest<'a>)>,
    // Selected boot identity and the setup request it authorized, also used during deployment.
    boot: Option<(
        &'a airlock_deployment_core::boot::SelectedGeneration,
        airlock_deployment_core::boot::SetupRequest<'a>,
    )>,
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
fn feature(session: &mut Session, domain: &str, key: &str) -> Result<Option<String>> {
    session.read_setting("qvm-features", &[domain, key])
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
    let mut topology = session.topology.backends()?;
    let definition = topology
        .domains
        .remove(&name)
        .with_context(|| format!("requested VM is not declared: {domain}"))?;
    let Some(backend) = definition.backend else {
        ensure!(selected.is_none(), "selected boot backend is missing");
        return Ok(());
    };
    let SetupBackend::Native(declared) = backend else {
        ensure!(selected.is_none(), "unsupported selected boot backend");
        return Ok(());
    };
    ensure!(
        definition.class_name.as_deref().unwrap_or("StandaloneVM") == "StandaloneVM",
        "nix-closure backend requires StandaloneVM class for {domain}"
    );
    let default_kernel = format!("airlock-{domain}");
    let config = NativeConfig::decode(domain, &declared, &default_kernel)?;
    let boot = selected
        .map(|selected| {
            let identity = config.identity(selected.selection().generation.try_into()?);
            selected
                .setup(&identity.into_selection(&name))
                .map(|request| (selected, request))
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
    } else if session.apply {
        check_selection(config.kernel)?;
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
    let deployment = staged_authority
        .map(|a| {
            a.store()
                .map(|request| (a.backend(), request))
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
    let names = session.backend(Effect::new(
        "qvm-ls",
        &["--raw-data", "--fields", "NAME", "--no-spinner"],
    ))?;
    let exists = names.lines().any(|name| name == domain);
    if session.apply || exists {
        ensure!(exists, "Rust configuration has not created {domain}");
        let classes = session.backend(Effect::new(
            "qvm-ls",
            &["--raw-data", "--fields", "NAME,CLASS", "--no-spinner"],
        ))?;
        ensure!(
            classes
                .lines()
                .any(|line| line == format!("{domain}|StandaloneVM")),
            "nix-closure domain class is not StandaloneVM: {domain}"
        );
    }

    let requests = Requests { deployment, boot };
    let generation_text = generation.map(|generation| generation.to_string());
    if session.apply {
        session.runner.hold_writer(root::writer(&name)?)?;
    }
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
    )?;
    if session.apply
        && let Some(installed) = root_state.installed
    {
        let reason = session.start_prohibition(installed.domain())?;
        let (domain, attempt) = installed
            .release(!store_state.deferred, &reason)
            .context("root import needs its own start prohibition and published boot settings")?;
        session.backend(Effect::new(
            "qvm-features",
            &[&domain, verified::root_import::FINISH, &attempt],
        ))?;
        ensure!(
            session.start_prohibition(&domain)? != verified::root_import::PENDING,
            "Qubes did not release the root import prohibition for {domain}"
        );
    }
    Ok(())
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
                match backend {
                    SetupBackend::Native(declaration) => {
                        ensure!(
                            definition.class_name.as_deref().unwrap_or("StandaloneVM")
                                == "StandaloneVM",
                            "native backend requires StandaloneVM"
                        );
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
                    SetupBackend::Hermit(backend) => {
                        executable = Some(verified::Executable {
                            system: backend.system.source.to_string(),
                            descriptor: serde_json::to_string(&backend.guest.artifact)?,
                        });
                    }
                    SetupBackend::External { .. } => (),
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
    session
        .backend(Effect::new(
            "systemctl",
            &args.iter().map(String::as_str).collect::<Vec<_>>(),
        ))
        .map(drop)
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

/// Decimal rendering cannot substitute a different capacity or volume selector.
fn resize(session: &mut Session, request: verified::ResizeRequest<'_>) -> Result<()> {
    session
        .backend(Effect::new(
            "qvm-volume",
            &["resize", &request.volume(), &request.size().to_string()],
        ))
        .map(drop)
}

/// The storage service retains admission, locking and offline-attachment safeguards.
fn install_store(session: &mut Session, request: &verified::StoreRequest<'_>) -> Result<String> {
    let args = super::selection::arguments(request.dispatch_arguments());
    session.backend(Effect::new(
        request.program(),
        &args.iter().map(String::as_str).collect::<Vec<_>>(),
    ))
}

/// The checked backend owns the only generation that may be used by this task.
enum CheckedBackend<'a> {
    /// A boot selection bound to the effective setup topology.
    Boot(&'a airlock_deployment_core::boot::SelectedGeneration),
    /// A storage request from this quiescent deployment.
    Deployment(
        &'a crate::process::Runner,
        verified::staging::StagedBackend<'a>,
    ),
}

/// Reconcile a selected boot generation without passing it through an environment variable.
pub(super) fn apply_boot(
    selected: &airlock_deployment_core::boot::SelectedGeneration,
    definition: &airlock_deployment_core::configuration::Definition,
    run: super::report::tasks::Run<'_>,
) -> Result<super::report::SetupReport> {
    ensure!(
        selected.selection().domain == definition.name,
        "checked setup names another VM"
    );
    checked_task(CheckedBackend::Boot(selected), definition, run)
}

/// Run native deployment backend reconciliation inside the coordinator, with typed effect gates.
pub(super) fn apply_deployment(
    runner: &crate::process::Runner,
    authority: &crate::coordinator::approval::Configuring<'_>,
    staged: &verified::staging::StagedGenerations,
    index: usize,
    definition: &airlock_deployment_core::configuration::Definition,
    run: super::report::tasks::Run<'_>,
) -> Result<Option<super::report::SetupReport>> {
    let Some(staged_backend) = authority.staged_storage(index, staged)? else {
        return Ok(None);
    };
    let backend = staged_backend.backend();
    ensure!(
        backend.definition().name == definition.name,
        "backend/configuration index differs"
    );
    checked_task(
        CheckedBackend::Deployment(runner, staged_backend),
        definition,
        run,
    )
    .map(Some)
}

fn checked_task(
    source: CheckedBackend<'_>,
    definition: &airlock_deployment_core::configuration::Definition,
    run: super::report::tasks::Run<'_>,
) -> Result<super::report::SetupReport> {
    let helper = definition
        .helper
        .as_ref()
        .context("missing admitted topology")?;
    let directory = super::report::helper_directory_for(
        run.directory,
        &definition.name,
        super::report::Adapter::Backend,
        run.id,
    )?;
    let mut session = Session::at(
        Path::new(&helper.topology),
        run.apply,
        super::report::Scope::Single,
        super::report::Phase::BackendOnly,
        directory,
        run.id.clone(),
    )?;
    ensure!(
        &session.result.topology_hash == run.hash,
        "backend topology changed before reconciliation"
    );
    session.result.task = Some(super::report::tasks::Task::Vm {
        domain: definition.name.parse()?,
        kind: super::report::tasks::Kind::Backend,
    });
    let result = match source {
        CheckedBackend::Boot(selected) => {
            reconcile_selected(&mut session, &definition.name, selected)
        }
        CheckedBackend::Deployment(runner, staged) => {
            session.runner = runner.backend_runner()?;
            session.staged = None;
            reconcile_with(
                &mut session,
                &definition.name,
                Some(&staged),
                staged.selected(),
            )
        }
    };
    session.finish(&result)?;
    result?;
    Ok(session.result)
}
