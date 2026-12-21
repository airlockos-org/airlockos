//! One VM reconciliation sequence for deployment, boot and administration.
//! A deployment creates the complete namespace before resolving relationships.
//! Local setup takes the provider-first order selected by the setup scope.

mod local;
mod settings;

use super::{
    backend, devices,
    report::{self, Action, ActionKind, VmAction, tasks},
    runtime,
};
use crate::{coordinator::approval::Configuring, model::TransactionId, process::Runner};
use airlock_deployment_core::{
    configuration::{self, Definition, Kind, Setting},
    storage::staging::StagedGenerations,
};
use anyhow::{Context, Result, ensure};
use local::{Local, Source};
use std::path::Path;

/// The local command interface is unavailable to reviewed deployments.
enum Policy<'a> {
    Deployment {
        // Quiescent entry bound to the approved operation and definitions.
        authority: &'a Configuring<'a>,
        // Complete generation selections acknowledged by staging.
        staged: &'a StagedGenerations,
    },
    /// Only this adapter can run the operator's helper or simulate a change.
    Local(Local<'a>),
}

struct Reconciler<'a> {
    // Read-only probes and typed deployment effects for this invocation.
    runner: &'a Runner,
    // Complete namespace, including providers outside a partial setup scope.
    definitions: &'a [Definition],
    // One source of permissions for the entire invocation.
    policy: Policy<'a>,
    // Fixed identity shared by all task receipts.
    run: &'a TransactionId,
    // Directory owning this invocation's task and action logs.
    log: &'a Path,
}

/// Only an authorized configuration entry supplies deployment definitions.
pub(crate) fn apply_deployment(
    runner: &Runner,
    authority: &Configuring<'_>,
    staged: &StagedGenerations,
) -> Result<()> {
    let log = runner.configuration_log_directory()?;
    let engine = Reconciler {
        runner,
        definitions: authority.definitions(),
        policy: Policy::Deployment { authority, staged },
        run: authority.attempt(),
        log: &log,
    };
    for definition in engine.definitions {
        tasks::clear(engine.log, &definition.name)?;
    }
    for index in 0..engine.definitions.len() {
        engine.create(index)?;
    }
    for index in 0..engine.definitions.len() {
        engine.configure(index)?;
    }
    Ok(())
}

/// Resolve the entire requested scope before creating the first VM.
pub(super) fn apply_local(
    session: &runtime::Session,
    definitions: &[Definition],
    domains: &[String],
    boot: Option<&super::selection::BootSetup>,
    mut progress: impl FnMut(usize, &str),
) -> Result<()> {
    let source = boot.map_or(Source::Administrative, Source::Boot);
    let engine = Reconciler::local(
        &session.runner,
        definitions,
        source,
        session.apply,
        &session.result.run_id,
        &session.directory,
    )?;
    let ordered = domains
        .iter()
        .map(|name| engine.index(name))
        .collect::<Result<Vec<_>>>()?;
    for (position, index) in ordered.into_iter().enumerate() {
        progress(position, &definitions[index].name);
        engine.one(index)?;
    }
    Ok(())
}

/// A split setup invokes the same sequence for a single explicitly named guest.
pub(super) fn apply_domain(
    runner: &Runner,
    definitions: &[Definition],
    apply: bool,
    domain: &str,
) -> Result<()> {
    let log = runtime::path("AIRLOCK_LOG_DIR", "/var/log/airlock");
    let run = report::invocation_id()?;
    let engine = Reconciler::local(
        runner,
        definitions,
        Source::Administrative,
        apply,
        &run,
        &log,
    )?;
    engine.one(engine.index(domain)?)
}

impl<'a> Reconciler<'a> {
    fn local(
        runner: &'a Runner,
        definitions: &'a [Definition],
        source: Source<'a>,
        apply: bool,
        run: &'a TransactionId,
        log: &'a Path,
    ) -> Result<Self> {
        let policy = Policy::Local(Local::new(runner, source, apply, run, log)?);
        Ok(Self {
            runner,
            definitions,
            policy,
            run,
            log,
        })
    }

    fn applying(&self) -> bool {
        match &self.policy {
            Policy::Deployment { .. } => true,
            Policy::Local(local) => local.applying(),
        }
    }

    // Definitions come from the canonical ordered domain map.
    fn index(&self, name: &str) -> Result<usize> {
        self.definitions
            .binary_search_by(|d| d.name.as_str().cmp(name))
            .map_err(|_| anyhow::anyhow!("VM {name} is not declared by the topology"))
    }

    fn one(&self, index: usize) -> Result<()> {
        tasks::clear(self.log, &self.definitions[index].name)?;
        self.create(index)?;
        self.configure(index)
    }

    fn create(&self, index: usize) -> Result<()> {
        let definition = &self.definitions[index];
        let registered = self.runner.text(
            "qvm-ls",
            &["--raw-data", "--fields", "NAME", "--no-spinner"],
        )?;
        let exists = registered.lines().any(|name| name == definition.name);
        match &self.policy {
            Policy::Deployment { authority, .. } => {
                let Some(request) = authority.create(index, exists)? else {
                    return Ok(());
                };
                self.runner.create_deployment(request)?;
            }
            Policy::Local(_) if exists => return Ok(()),
            Policy::Local(local) => local.create(definition)?,
        }
        event(
            self.log,
            ActionKind::Domain,
            Action::Create,
            definition,
            "class",
            &definition.class,
            false,
        )
    }

    fn configure(&self, index: usize) -> Result<()> {
        let definition = &self.definitions[index];
        let backend = match &self.policy {
            Policy::Deployment { authority, staged } => {
                backend::apply_deployment(authority, staged, index, definition, self.log)?
            }
            Policy::Local(local) => Some(local.backend(definition)?),
        };
        if backend.is_none() {
            self.completed(definition, tasks::Kind::Backend)?;
        }
        let deferred = backend.as_ref().is_some_and(|report| {
            report.restart_actions.iter().any(|action| {
                matches!(
                    action.kind.as_deref(),
                    Some("domain-root" | "domain-store" | "domain-system")
                )
            })
        });
        ensure!(
            matches!(self.policy, Policy::Local(_)) || !deferred,
            "deployment backend update requires a stopped VM"
        );
        for step in settings::steps(definition, deferred) {
            match step {
                settings::Step::Setting(kind, setting) => {
                    self.setting(configuration::Selection {
                        domain: index,
                        kind,
                        setting,
                    })?
                }
                settings::Step::Devices => self.devices(index)?,
            }
        }
        self.completed(definition, tasks::Kind::Configuration)
    }

    fn devices(&self, index: usize) -> Result<()> {
        let definition = &self.definitions[index];
        match &self.policy {
            Policy::Local(local) => local.devices(definition),
            Policy::Deployment { authority, .. } => {
                ensure!(
                    authority
                        .device_definitions()
                        .get(index)
                        .is_some_and(|d| d.name == definition.name),
                    "device/configuration index identity differs"
                );
                devices::apply_deployment(self.runner, authority, index, self.log)?;
                self.completed(definition, tasks::Kind::Devices)
            }
        }
    }

    fn completed(&self, definition: &Definition, kind: tasks::Kind) -> Result<()> {
        let helper = definition
            .helper
            .as_ref()
            .context("missing task topology")?;
        tasks::completed(
            self.log,
            Path::new(&helper.topology),
            self.run,
            self.applying(),
            tasks::Task::Vm {
                domain: definition.name.parse()?,
                kind,
            },
        )
    }
}

/// Record observed/predicted configuration changes separately from durable authority.
fn event(
    directory: &Path,
    kind: ActionKind,
    action: Action,
    definition: &Definition,
    field: &str,
    value: &str,
    restart: bool,
) -> Result<()> {
    let event = VmAction {
        kind,
        action,
        domain: Some(definition.name.parse()?),
        restart: Some(restart),
        field: Some(field.into()),
        reason: restart.then(|| {
            "domain is running; restart required for this change to fully take effect".into()
        }),
        value: Some(value.into()),
        state: restart.then(|| "Running".into()),
    };
    report::append(directory, "rust-vm-actions.jsonl", &event)
}
