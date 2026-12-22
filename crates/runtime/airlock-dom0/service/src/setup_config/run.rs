//! Coordinate explicit setup phases while Qubes and the existing storage service retain control.

use super::{
    backend, devices,
    partition::selected,
    preparation,
    report::{
        Phase, Scope,
        tasks::{self, Kind, Task},
    },
    runtime::{Session, Tool, path},
    selection::BootSetup,
    status::Display,
};
use crate::model::TOPOLOGY_SCHEMA;
use airlock_nix_core::identity::GuestName;
use anyhow::{Context, Result, ensure};
use clap::Parser;
use std::{
    fs,
    path::{Path, PathBuf},
};

/// Compatibility command line used by installed setup units and durable deployment helpers.
#[derive(Parser)]
pub(crate) struct Request {
    /// Installed launcher retained as the child-helper identity in common VM reconciliation.
    #[arg(long)]
    script: PathBuf,
    /// Read-only capability negotiation, before initializing logs or state.
    #[arg(long)]
    protocol: bool,
    /// Execute the declared changes through existing adapters.
    #[arg(long, conflicts_with = "plan")]
    apply: bool,
    /// Describe changes without executing mutating adapters.
    #[arg(long)]
    plan: bool,
    /// Decoded topology belonging to the selected machine generation.
    #[arg(long, default_value = "/etc/airlock/qubes-topology.json")]
    topology: PathBuf,
    /// Checked retained-generation selections for this exact topology; no environment fallback.
    #[arg(long, requires = "boot_selection_hash")]
    boot_selection: Option<PathBuf>,
    /// Digest from the invoking coordinator; modified records cannot downgrade to manual admission.
    #[arg(long, requires = "boot_selection")]
    boot_selection_hash: Option<airlock_nix_core::identity::LockHash>,
    /// Configure autostart VMs and their local NetVM dependencies.
    #[arg(long, conflicts_with = "deferred")]
    boot_critical: bool,
    /// Configure the remaining declared VMs after critical boot setup.
    #[arg(long)]
    deferred: bool,
    /// Prepare global policy, kernels, templates and labels only.
    #[arg(long, conflicts_with_all = ["finish_only", "backend_only", "devices_only"])]
    prepare_only: bool,
    /// Finish global connections and persist the combined receipts.
    #[arg(long, conflicts_with_all = ["backend_only", "devices_only"])]
    finish_only: bool,
    /// Reconcile only this VM's native backend under its caller's selected phase.
    #[arg(long, conflicts_with = "devices_only")]
    backend_only: Option<airlock_nix_core::identity::GuestName>,
    /// Reconcile only this VM's declared or automatic device assignments.
    #[arg(long)]
    devices_only: Option<airlock_nix_core::identity::GuestName>,
}

#[derive(Clone, Copy)]
enum Operation<'a> {
    All,
    Prepare,
    Finish,
    Backend(&'a GuestName),
    Devices(&'a GuestName),
}

impl Operation<'_> {
    fn completes(self, apply: bool) -> bool {
        apply && matches!(self, Self::All | Self::Finish)
    }

    /// The launcher selects a boot partition, but a child only certifies its own VM.
    fn receipt_scope(self, partition: Scope) -> Scope {
        match self {
            Self::Backend(_) | Self::Devices(_) => Scope::Single,
            Self::All | Self::Prepare | Self::Finish => partition,
        }
    }

    fn task(self) -> Option<Task> {
        let (domain, kind) = match self {
            Self::Backend(name) => (name, Kind::Backend),
            Self::Devices(name) => (name, Kind::Devices),
            Self::All | Self::Finish | Self::Prepare => return None,
        };
        Some(Task::Vm {
            domain: domain.clone(),
            kind,
        })
    }

    fn phase(self) -> Phase {
        match self {
            Self::All => Phase::All,
            Self::Prepare => Phase::PrepareOnly,
            Self::Finish => Phase::FinishOnly,
            Self::Backend(_) => Phase::BackendOnly,
            Self::Devices(_) => Phase::DevicesOnly,
        }
    }
}

impl Request {
    fn selection(&self) -> Result<(Scope, Operation<'_>)> {
        ensure!(self.apply || self.plan, "setup requires --apply or --plan");
        let scope = if self.boot_critical {
            Scope::BootCritical
        } else if self.deferred {
            Scope::Deferred
        } else {
            Scope::All
        };
        let operation = if self.prepare_only {
            Operation::Prepare
        } else if self.finish_only {
            Operation::Finish
        } else if let Some(domain) = &self.backend_only {
            Operation::Backend(domain)
        } else if let Some(domain) = &self.devices_only {
            Operation::Devices(domain)
        } else {
            Operation::All
        };
        Ok((scope, operation))
    }
}

/// Expected evidence for a v4 setup invocation, using the same parser as the installed launcher.
pub(crate) struct BootInvocation {
    /// Guests covered by this request.
    pub(crate) scope: Scope,
    /// A successful invocation must supply verified completion evidence.
    pub(crate) completes: bool,
}

impl BootInvocation {
    pub(crate) fn parse(script: &str, args: &[std::ffi::OsString]) -> Result<Self> {
        use std::ffi::OsStr;
        let launcher = [
            OsStr::new(script),
            OsStr::new("--script"),
            OsStr::new(script),
        ];
        let request = Request::try_parse_from(
            launcher
                .into_iter()
                .chain(args.iter().map(|arg| arg.as_os_str())),
        )?;
        ensure!(!request.protocol, "protocol query cannot execute setup");
        let (scope, operation) = request.selection()?;
        Ok(Self {
            scope,
            completes: operation.completes(request.apply),
        })
    }
}

/// A standalone apply holds the writer across setup, finalization and publication.
struct Writer {
    // Guard ownership ends only after publication or failure.
    _guard: fs::File,
    // Shared generation directory selected with the lock.
    state: PathBuf,
}

impl Writer {
    fn acquire(completes: bool) -> Result<Option<Self>> {
        let persist = match std::env::var("AIRLOCK_SETUP_CONFIG_PERSIST_STATE").as_deref() {
            Ok("1" | "true" | "yes") | Err(std::env::VarError::NotPresent) => true,
            Ok("0" | "false" | "no") => false,
            _ => anyhow::bail!("unsupported AIRLOCK_SETUP_CONFIG_PERSIST_STATE value"),
        };
        if !persist || !completes {
            return Ok(None);
        }
        let state = path("AIRLOCK_SYSTEM_STATE_DIR", "/var/lib/airlock/system");
        let guard = crate::config::writer(&state)?;
        crate::config::Generation::Setup.advance(&state)?;
        Ok(Some(Self {
            _guard: guard,
            state,
        }))
    }

    fn publish(self, topology: &Path, session: &Session, scope: Scope) -> Result<()> {
        if scope != Scope::BootCritical {
            crate::config::current::Setup::Standalone {
                topology,
                report: &session.result,
                scope,
            }
            .publish(&self.state)?;
        }
        Ok(())
    }
}

fn preflight(session: &mut Session, status: &mut Display, topology: &Path) -> Result<()> {
    status.show(
        1,
        "Checking the system",
        "Checking Xen, Qubes services, and the declared VMs.",
    );
    let capabilities =
        fs::read_to_string(path("AIRLOCK_XEN_CAPABILITIES", "/proc/xen/capabilities"))
            .context("cannot read Xen capabilities")?;
    ensure!(
        capabilities
            .split_whitespace()
            .any(|value| value == "control_d"),
        "host is not a Xen control domain"
    );
    for service in [
        "qubes-db-dom0.service",
        "qubesd.service",
        "qubes-qrexec-policy-daemon.service",
    ] {
        session.command(Tool::Systemd, &["is-active", "--quiet", service])?;
    }
    ensure!(
        session.topology.schema()? == TOPOLOGY_SCHEMA,
        "unsupported topology schema"
    );
    if Path::new("/etc/airlock/gui-gpu.json").try_exists()? {
        let topology = path(
            "AIRLOCK_GUI_GPU_CHECK_TOPOLOGY",
            topology.to_str().context("topology path")?,
        );
        let output = session.service(&[
            "gpu",
            "check",
            "--topology",
            topology.to_str().context("GPU topology path")?,
            "--phase",
            "bootstrap",
        ])?;
        fs::write(session.directory.join("gui-gpu-check.json"), output)?;
    }
    Ok(())
}

fn prepare(session: &mut Session, status: &mut Display, domains: &[String]) -> Result<()> {
    status.show(
        2,
        "Preparing system images",
        "Checking reusable boot files and VM templates.",
    );
    preparation::prepare(session, domains)?;
    tasks::prepared(&session.directory, &session.result)
}

fn reconcile(
    definitions: &[airlock_deployment_core::configuration::Definition],
    session: &mut Session,
    status: &mut Display,
    domains: &[String],
    boot: Option<&BootSetup>,
) -> Result<()> {
    super::reconcile::apply_local(session, definitions, domains, boot, |index, domain| {
        status.show(
            3,
            &format!(
                "VM {index} of {total}: {domain}",
                index = index + 1,
                total = domains.len()
            ),
            "Checking the VM and applying its configuration.",
        );
    })?;
    Ok(())
}

fn finish(session: &mut Session, status: &mut Display) -> Result<()> {
    status.show(
        4,
        "Saving settings",
        "Applying default VM connections and saving setup state.",
    );
    preparation::finish(session)
}

impl Operation<'_> {
    /// Only the full operation can reach all three stages. Helpers never run global setup.
    fn dispatch(
        self,
        request: &Request,
        scope: Scope,
        session: &mut Session,
        status: &mut Display,
    ) -> Result<()> {
        let boot = request
            .boot_selection
            .as_ref()
            .map(|path| {
                session.topology.checked_boot(
                    path,
                    request
                        .boot_selection_hash
                        .as_ref()
                        .context("checked selection digest is missing")?,
                )
            })
            .transpose()?;
        preflight(session, status, &request.topology)?;
        match self {
            Self::Backend(domain) => {
                ensure!(
                    session.topology.contains_domain(domain)?,
                    "requested VM is not declared: {domain}"
                );
                match boot
                    .as_ref()
                    .map(|b| b.get(domain.as_str()))
                    .transpose()?
                    .flatten()
                {
                    Some(selected) => {
                        backend::reconcile_selected(session, domain.as_str(), selected)
                    }
                    None => backend::reconcile(session, domain.as_str()),
                }
            }
            Self::Devices(domain) => devices::reconcile(session, domain.as_str()),
            Self::Finish => {
                // Refuse an invalid dependency graph before writing domain-backed defaults.
                selected(session.topology.boot_domains()?, scope)?;
                finish(session, status)
            }
            Self::Prepare | Self::All => {
                let domains = selected(session.topology.boot_domains()?, scope)?;
                // Check every VM against the same snapshot before changing global policy.
                let definitions = session.topology.definitions(
                    request.script.to_str().context("setup script path")?,
                    &request.topology,
                )?;
                session.topology.global_preferences()?;
                prepare(session, status, &domains)?;
                if matches!(self, Self::Prepare) {
                    return Ok(());
                }
                reconcile(&definitions, session, status, &domains, boot.as_ref())?;
                finish(session, status)
            }
        }
    }
}

/// Use the same failure and finalization path for every operation, including rejected handoffs.
pub(super) fn execute(request: Request) -> Result<()> {
    if request.protocol {
        ensure!(
            !request.apply
                && !request.plan
                && !request.prepare_only
                && !request.finish_only
                && request.backend_only.is_none()
                && request.devices_only.is_none(),
            "protocol query cannot execute setup"
        );
        println!("airlock.setup.v4");
        return Ok(());
    }
    let (scope, operation) = request.selection()?;
    let writer = Writer::acquire(operation.completes(request.apply))?;
    let mut session = Session::new(
        &request.topology,
        request.apply,
        operation.receipt_scope(scope),
        operation.phase(),
    )?;
    session.result.task = operation.task();
    let mut status = Display::new(scope, session.directory.join("setup-config.commands.log"));
    let outcome = operation.dispatch(&request, scope, &mut session, &mut status);
    let result = session.finish(&outcome).and(outcome).and_then(|()| {
        if let Some(writer) = writer {
            writer.publish(&request.topology, &session, scope)?;
        }
        Ok(())
    });
    if let Err(error) = &result {
        status.failed(&format!("{error:#}"));
    }
    result?;
    status.complete();
    println!("{result}", result = serde_json::to_value(&session.result)?);
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn boot_evidence_follows_the_parsed_request() -> Result<()> {
        let parse = |args: &[&str]| {
            BootInvocation::parse("/setup", &args.iter().map(Into::into).collect::<Vec<_>>())
        };
        assert!(parse(&["--apply", "--finish-only"])?.completes);
        let partial = parse(&["--apply", "--backend-only=app", "--deferred"])?;
        assert!(!partial.completes && partial.scope == Scope::Deferred);
        let guest = "app".parse()?;
        for child in [Operation::Backend(&guest), Operation::Devices(&guest)] {
            assert_eq!(child.receipt_scope(partial.scope), Scope::Single);
        }
        assert_eq!(
            Operation::Finish.receipt_scope(partial.scope),
            Scope::Deferred
        );
        assert!(!parse(&["--plan", "--boot-critical"])?.completes);
        assert!(parse(&["--apply", "--deferred", "--boot-critical"]).is_err());
        Ok(())
    }
}
