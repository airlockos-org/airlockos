//! Native closure boot metadata and private/root/store volume reconciliation through existing adapters.

mod boot;

pub(super) use boot::deferred_feature;

mod commands;

pub(super) use commands::Effect;

mod configuration;

mod kernel;

mod root;

mod store;

pub(crate) use store::evidence;

use super::runtime::{Session, path};
use super::wire::{SetupBackend, TopologyDomains};
use crate::model::GenerationId;
use airlock_deployment_core::storage as verified;
use airlock_machine_core::boot::PreparedIdentity;
use airlock_nix_core::identity::GuestName;
use anyhow::{Context, Result, ensure};
use configuration::{BackendDomain, NativeConfig};

pub(super) use configuration::BackendDomain as SetupBackendDomain;
use serde::Deserialize;

use std::path::{Path, PathBuf};

pub(super) use kernel::{check_selection, install as kernel};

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

/// Unchanged image guests need their prepared root even when the original Nix file
/// is still visible. The descriptor only identifies which committed generation to
/// inspect. A staged selection always takes precedence.
pub(crate) fn root_generation(
    name: &GuestName,
    artifact: &Path,
    staged: Option<GenerationId>,
) -> Result<Option<GenerationId>> {
    let prepared = artifact.join("prepared.json");
    if staged.is_some() {
        return Ok(staged);
    }
    if let Err(error) = prepared.symlink_metadata() {
        if error.kind() == std::io::ErrorKind::NotFound {
            return Ok(None);
        }
        return Err(error.into());
    }
    let hint: PreparedIdentity = crate::state::configuration(&prepared)?;
    ensure!(
        hint.domain == crate::store::runtime_namespace(name.as_str()),
        "prepared staging namespace differs"
    );
    Ok(Some(hint.generation))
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
    let names = commands::names(session)?;
    let exists = names.lines().any(|name| name == domain);
    if session.apply || exists {
        ensure!(exists, "Rust configuration has not created {domain}");
        let classes = commands::classes(session)?;
        ensure!(
            classes
                .lines()
                .any(|line| line == format!("{domain}|StandaloneVM")),
            "nix-closure domain class is not StandaloneVM: {domain}"
        );
    }

    let requests = Requests { deployment, boot };
    let root_generation = root_generation(&name, &artifact, generation)?;
    let generation_text = root_generation.map(|generation| generation.to_string());
    if session.apply {
        session.runner.hold_writer(root::writer(&name)?)?;
    }
    let root_state = root::reconcile(session, &config, generation_text.as_deref(), &requests)?;
    root::private(session, domain, config.private_size, authority)?;
    let store_state = store::reconcile(session, &config, &artifact, &requests)?;
    if let (Some(expected), Some(receipt)) = (root_generation, &store_state.receipt) {
        ensure!(
            receipt.identity.generation == expected,
            "installed store differs from resolved root generation for {domain}"
        );
    }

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
        commands::finish_import(session, installed, !store_state.deferred)?;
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

#[cfg(test)]
mod tests {
    use super::*;

    /// An unchanged image guest in a partial deployment still has a prepared root.
    #[test]
    fn prepared_root_is_bound_to_its_guest_unless_explicitly_staged() -> Result<()> {
        let artifact = tempfile::tempdir()?;
        let name = "sys-net".parse()?;
        let other = "usr-home".parse()?;
        let initial = "1".parse()?;
        let staged = "2".parse()?;
        let descriptor = artifact.path().join("prepared.json");
        assert_eq!(root_generation(&name, artifact.path(), None)?, None);
        std::fs::write(
            &descriptor,
            serde_json::to_vec(&PreparedIdentity::new(
                "sys-net-runtime-store".into(),
                initial,
            ))?,
        )?;
        assert_eq!(
            root_generation(&name, artifact.path(), None)?,
            Some(initial)
        );
        assert!(root_generation(&other, artifact.path(), None).is_err());
        std::fs::write(&descriptor, b"{}")?;
        assert!(root_generation(&name, artifact.path(), None).is_err());
        assert_eq!(
            root_generation(&name, artifact.path(), Some(staged))?,
            Some(staged)
        );
        Ok(())
    }
}
