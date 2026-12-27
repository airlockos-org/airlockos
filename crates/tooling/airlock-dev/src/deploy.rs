//! Workstation submission and explicitly selected development repair transport.

mod release;
mod transfer;
use release::{BuiltRelease, build, repair};

mod smoke;

use crate::{
    repository, source,
    support::{self, git, quote},
    transport::{self, Session},
};
use airlock_machine_core::development::ReleaseLaunch;
use airlock_machine_core::model::PlannedDeployment;
use airlock_nix_core::identity::GuestName;
use anyhow::{Context, Result, ensure};
use clap::{Args as ClapArgs, ValueEnum};
use serde::Serialize;
use std::{
    fs,
    io::{self, Write},
    path::Path,
    process::Command,
    time::Duration,
};

#[derive(Clone, Copy, PartialEq, ValueEnum)]
pub(crate) enum Operation {
    Build,
    Prepare,
    Apply,
    Status,
    Verify,
    Resume,
    Rollback,
    GuestPrepare,
    GuestApply,
}

impl Operation {
    fn name(self) -> &'static str {
        match self {
            Self::Build => "build",
            Self::Prepare => "prepare",
            Self::Apply => "apply",
            Self::Status => "status",
            Self::Verify => "verify",
            Self::Resume => "resume",
            Self::Rollback => "rollback",
            Self::GuestPrepare => "guest-prepare",
            Self::GuestApply => "guest-apply",
        }
    }

    fn guest(self) -> bool {
        matches!(self, Self::GuestPrepare | Self::GuestApply)
    }
}

#[derive(Clone, Copy, PartialEq, ValueEnum)]
pub(crate) enum Profile {
    UsbLab,
    UsbGuiLab,
    /// Interactive Airlock development machine inside QEMU.
    #[value(name = "qemu-lab")]
    Qemu,
}

impl Profile {
    fn name(self) -> &'static str {
        match self {
            Self::UsbLab => "usb-lab",
            Self::UsbGuiLab => "usb-gui-lab",
            Self::Qemu => "qemu-lab",
        }
    }
}

#[derive(ClapArgs)]
pub(crate) struct Args {
    // Requested build, observation, submission or explicit repair operation.
    #[arg(value_enum)]
    action: Operation,
    // SSH host for the installed usr-assistant VM; never a dom0 SSH server.
    #[arg(long)]
    target: Option<String>,
    // Existing Qubes VM carrying the separate binary artifact stream.
    #[arg(long, default_value = "usr-assistant")]
    bridge_vm: GuestName,
    // Whole-machine development profile selected for local builds.
    #[arg(long, value_enum, default_value = "usb-lab")]
    profile: Profile,
    // Inactive admission receipt inside usr-assistant for guest operations.
    #[arg(long)]
    receipt: Option<String>,
    // Explicitly build and transfer the current coordinator for recovery.
    #[arg(long)]
    update_coordinator: bool,
    // Explicit administrative development transport, outside normal review submission.
    #[arg(long)]
    development_shell: bool,
    // Keep deployed VM artifacts while repairing the matching development host.
    #[arg(long)]
    host_repair: bool,
}

#[derive(ClapArgs)]
pub(crate) struct Style {
    // Planning is local; apply uses the existing development PTY and Qubes RPC.
    #[arg(value_enum)]
    action: StyleAction,
    // SSH target needed only when applying a style.
    #[arg(long)]
    target: Option<String>,
}

#[derive(Clone, Copy, ValueEnum)]
enum StyleAction {
    Plan,
    Apply,
}

fn confirm(message: &str) -> Result<bool> {
    eprint!("{message} [y/N] ");
    io::stderr().flush()?;
    let mut answer = String::new();
    io::stdin().read_line(&mut answer)?;
    Ok(answer.trim().eq_ignore_ascii_case("y"))
}

fn engine(session: &mut Session) -> Result<String> {
    session.run("if [ -x /var/lib/airlock/machine/controller ]; then printf %s /var/lib/airlock/machine/controller; else printf %s /run/current-system/sw/bin/airlock-dom0-service; fi",Duration::from_secs(60))
}

/// Select the authority boundary before building, connecting or transferring anything.
#[derive(Debug, PartialEq, Eq)]
enum Route<'a> {
    Build,
    Reviewed(&'a str),
    Guest(&'a str, &'a str),
    Release(&'a str),
    Coordinator(&'a str),
}

fn route(args: &Args) -> Result<Route<'_>> {
    let action = args.action;
    ensure!(
        !args.host_repair
            || (args.development_shell
                && matches!(action, Operation::Prepare | Operation::Apply)
                && args.profile == Profile::UsbLab),
        "--host-repair requires development-shell prepare/apply for usb-lab"
    );
    ensure!(
        !action.guest() || args.receipt.is_some(),
        "--receipt is required for guest-prepare or guest-apply"
    );
    ensure!(
        !args.update_coordinator
            || action.guest()
            || (args.development_shell
                && matches!(action, Operation::Resume | Operation::Rollback)),
        "--update-coordinator requires guest-prepare, guest-apply or development-shell resume/rollback"
    );
    ensure!(
        args.profile != Profile::UsbGuiLab || action == Operation::Build || args.development_shell,
        "usb-gui-lab operations require --development-shell"
    );
    if let Some(path) = args.receipt.as_deref() {
        ensure!(
            action.guest(),
            "--receipt is only valid for guest-prepare or guest-apply"
        );
        transfer::validate_receipt_path(path)?;
    }
    if let Some(target) = &args.target {
        transport::target(target)?;
    }

    if action == Operation::Build {
        return Ok(Route::Build);
    }
    let target = args.target.as_deref().context("--target is required")?;
    Ok(match action {
        Operation::GuestPrepare | Operation::GuestApply => {
            Route::Guest(target, args.receipt.as_deref().context("missing receipt")?)
        }
        Operation::Verify | Operation::Resume | Operation::Rollback if !args.development_shell => {
            anyhow::bail!(
                "run sudo airlock-dom0-service {action} locally in dom0",
                action = action.name()
            )
        }
        _ if !args.development_shell => Route::Reviewed(target),
        Operation::Prepare | Operation::Apply => Route::Release(target),
        _ => Route::Coordinator(target),
    })
}

fn reviewed(root: &Path, target: &str, action: Operation) -> Result<u8> {
    let domain = match action {
        Operation::Prepare | Operation::Apply => {
            source::push(root, target, None, None)?;
            "deploy"
        }
        Operation::Status => "machine",
        _ => anyhow::bail!("unsupported guest CLI operation"),
    };
    let remote = std::env::var("AIRLOCK_DEPLOY_REMOTE_CLIENT").unwrap_or_else(|_| "airlock".into());
    let script = support::join(&[&remote, domain, action.name()]);
    let status = Command::new("ssh").args(["--", target, &script]).status()?;
    Ok(status
        .code()
        .and_then(|c| u8::try_from(c).ok())
        .unwrap_or(1))
}

fn update_engine(root: &Path, target: &str, args: &Args, session: &mut Session) -> Result<String> {
    let built = release::coordinator(root)?;
    let package = &built.release;
    transfer::send(
        root,
        target,
        args.bridge_vm.as_str(),
        package.as_str(),
        session,
    )?;
    Ok(format!("{package}/bin/airlock-dom0-service"))
}

fn guest_command(
    args: &Args,
    receipt: transfer::ReceiptDocument,
    session: &mut Session,
    updated: Option<String>,
) -> Result<Option<Vec<String>>> {
    let action = args.action;
    let engine = match updated {
        Some(path) => path,
        None => engine(session)?,
    };
    let path = transfer::install_receipt(session, &receipt)?;
    let preview = session.command(&[&engine, "guest-plan", &path])?;
    println!("{preview}");
    if action == Operation::GuestPrepare
        || !confirm("Activate this admitted VM generation (restarts affected VMs)?")?
    {
        return Ok(None);
    }
    let command = if args.development_shell {
        let plan: PlannedDeployment = airlock_nix_core::runtime::decode(preview.as_bytes())?;
        let candidate = plan.candidate().context("guest plan candidate")?;
        ensure!(
            candidate.parent() == Some(Path::new("/var/lib/airlock/machine/candidates"))
                && candidate.file_name().is_some(),
            "guest plan did not return a local machine candidate"
        );
        vec![
            engine,
            "apply".into(),
            candidate
                .to_str()
                .context("non-UTF-8 guest candidate")?
                .into(),
            "--administrative".into(),
        ]
    } else {
        vec![engine, "guest-apply".into(), path]
    };
    Ok(Some(command))
}

fn release_command(
    root: &Path,
    args: &Args,
    target: &str,
    session: &mut Session,
    build: BuiltRelease,
) -> Result<Option<Vec<String>>> {
    let action = args.action;
    let release = build.release.as_str();
    transfer::send(root, target, args.bridge_vm.as_str(), release, session)?;
    let raw = session.command(&["cat", "--", &format!("{release}/release.json")])?;
    let manifest: ReleaseLaunch = airlock_nix_core::runtime::decode(raw.as_bytes())?;
    build.verify(&manifest, args.profile)?;
    let engine = manifest.coordinator.as_str();
    println!("{}", session.command(&[engine, "plan", release])?);
    if action == Operation::Prepare
        || !confirm("Apply this whole-machine release (may disconnect desktop and SSH)?")?
    {
        return Ok(None);
    }
    let mut command = vec![engine.into(), "apply".into(), release.into()];
    if args.development_shell {
        command.push("--administrative".into());
    }
    Ok(Some(command))
}

fn dispatch(session: &mut Session, action: Operation, command: Vec<String>) -> Result<u8> {
    let refs: Vec<_> = command.iter().map(String::as_str).collect();
    if matches!(action, Operation::Status | Operation::Verify) {
        let script = if action == Operation::Status {
            format!(
                "if [ -e {0} ] || [ -L {0} ]; then {1}; else /run/current-system/sw/bin/airlock-dom0-service status; fi",
                quote(&command[0]),
                support::join(&refs)
            )
        } else {
            support::join(&refs)
        };
        println!("{}", session.run(&script, Duration::from_secs(900))?);
    } else {
        let unit = format!("airlock-machine-deploy-{}", &transport::nonce()?[..12]);
        let mut words = vec!["systemd-run", "--collect", "--property=Type=exec"];
        let flag = format!("--unit={unit}");
        words.push(&flag);
        words.extend(refs);
        println!("{}", session.command(&words)?);
        println!(
            "Started {unit} in dom0; it survives SSH loss. Reconnect with the status command."
        );
    }
    Ok(0)
}

pub(crate) fn execute(root: &Path, args: Args) -> Result<u8> {
    let (mut session, command) = match route(&args)? {
        Route::Build => {
            support::print(&build(root, args.profile)?)?;
            return Ok(0);
        }
        Route::Reviewed(target) => return reviewed(root, target, args.action),
        Route::Release(target) => {
            let (mut session, built) = if args.host_repair {
                let mut session = Session::connect(target)?;
                let built = repair(root, args.profile, &mut session)?;
                (session, built)
            } else {
                let built = build(root, args.profile)?;
                (Session::connect(target)?, built)
            };
            support::print(&built)?;
            let command = release_command(root, &args, target, &mut session, built)?;
            (session, command)
        }
        Route::Guest(target, path) => {
            let receipt = transfer::receipt(target, path)?;
            let mut session = Session::connect(target)?;
            let updated = args
                .update_coordinator
                .then(|| update_engine(root, target, &args, &mut session))
                .transpose()?;
            let command = guest_command(&args, receipt, &mut session, updated)?;
            (session, command)
        }
        Route::Coordinator(target) => {
            let mut session = Session::connect(target)?;
            let engine = if args.update_coordinator {
                update_engine(root, target, &args, &mut session)?
            } else {
                "/var/lib/airlock/machine/controller".into()
            };
            (session, Some(vec![engine, args.action.name().into()]))
        }
    };
    match command {
        Some(command) => dispatch(&mut session, args.action, command),
        None => Ok(0),
    }
}

/// Proposed effect of applying the reviewed desktop border style.
#[derive(Serialize)]
struct StylePlan {
    /// Exact style settings to send to sys-gui.
    #[serde(flatten)]
    style: airlock_nix_core::configuration::GuiStyleRequest,
    /// Existing operation name displayed by the CLI.
    action: &'static str,
    /// VMs that would need a restart for the change.
    vm_restarts: Vec<GuestName>,
    /// Whether the change would need a host reboot.
    host_reboot_required: bool,
    /// Installed capability required by the reload operation.
    requires: &'static str,
}

pub(crate) fn style(root: &Path, args: Style) -> Result<()> {
    let (machine, revision) = repository::local(root)?;
    let mut style: airlock_nix_core::configuration::GuiStyleRequest = serde_json::from_slice(
        &support::output(Command::new("git").arg("-C").arg(machine).args([
            "show",
            &format!("{revision}:assets/sys-gui/gnome/gui-style.json"),
        ]))?,
    )?;
    ensure!(
        style.revision.is_none() && style.is_supported(),
        "invalid committed GUI style"
    );
    style.revision = Some(revision.parse()?);
    match args.action {
        StyleAction::Plan => support::print(&serde_json::to_value(StylePlan {
            style,
            action: "reload-gui-style",
            vm_restarts: Vec::new(),
            host_reboot_required: false,
            requires: "installed GUI border reload support",
        })?),
        StyleAction::Apply => {
            let target = args.target.context("--target is required for apply")?;
            let mut session = Session::connect(&target)?;
            let request = serde_json::to_string(&style)?;
            println!(
                "{}",
                session.run(
                    &format!(
                        "printf '%s\\n' {} | qrexec-client -d sys-gui {}",
                        quote(&request),
                        quote("root:/run/current-system/sw/bin/airlock-sys-gui-service gui-style")
                    ),
                    Duration::from_secs(60)
                )?
            );
            Ok(())
        }
    }
}

pub(crate) fn pool_smoke(root: &Path) -> Result<()> {
    smoke::execute(root)
}
