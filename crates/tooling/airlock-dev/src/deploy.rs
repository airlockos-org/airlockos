//! Workstation submission and explicitly selected development repair transport.

mod transfer;

mod smoke;

use crate::{
    repository, source,
    support::{self, git, quote},
    transport::{self, Session},
};
use airlock_machine_core::development::{DevelopmentSnapshot, ReleaseLaunch, RepairSnapshot};
use airlock_machine_core::model::PlannedDeployment;
use airlock_nix_core::{
    identity::{GitRevision, GuestName},
    runtime::nix_single_build_output,
    store_path::StorePath,
};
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
    Plan,
    Apply,
    Status,
    Verify,
    Resume,
    Rollback,
    GuestPlan,
    GuestApply,
}

impl Operation {
    fn name(self) -> &'static str {
        match self {
            Self::Build => "build",
            Self::Plan => "plan",
            Self::Apply => "apply",
            Self::Status => "status",
            Self::Verify => "verify",
            Self::Resume => "resume",
            Self::Rollback => "rollback",
            Self::GuestPlan => "guest-plan",
            Self::GuestApply => "guest-apply",
        }
    }

    fn guest(self) -> bool {
        matches!(self, Self::GuestPlan | Self::GuestApply)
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

/// Exact clean source coordinates recorded before the build and checked after it.
#[derive(Serialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
struct CheckoutRevisions {
    /// Application repository revision.
    dev_revision: GitRevision,
    /// Machine configuration repository revision.
    os_revision: GitRevision,
}

/// Output identity used by both the workstation deploy command and its build report.
#[derive(Serialize)]
struct BuiltRelease {
    /// Immutable machine release tree.
    release: StorePath,
    /// Source revisions bound to this output.
    #[serde(flatten)]
    revisions: CheckoutRevisions,
}

#[derive(Serialize)]
struct ProfileBuild<'a> {
    /// Immutable output and its source provenance.
    #[serde(flatten)]
    build: &'a BuiltRelease,
    /// Machine profile used for the release build.
    profile: &'static str,
}

#[derive(Serialize)]
struct RepairBuild<'a> {
    /// Immutable output of the repair build.
    release: &'a StorePath,
    /// Previously observed host state and the pinned repair inputs.
    snapshot: &'a RepairSnapshot,
}

fn clean(root: &Path) -> Result<CheckoutRevisions> {
    ensure!(
        git(root, &["status", "--porcelain"])?.is_empty(),
        "commit repository changes before deployment (including new files)"
    );
    let (_, machine) = repository::local(root)?;
    Ok(CheckoutRevisions {
        dev_revision: git(root, &["rev-parse", "HEAD"])?.parse()?,
        os_revision: machine.parse()?,
    })
}

/// Build one installable using the selected workstation repository and return its default output.
fn nix_build(root: &Path, args: &[&str]) -> Result<StorePath> {
    Ok(nix_single_build_output(&nix_output(root, args)?)?)
}

fn nix_output(root: &Path, args: &[&str]) -> Result<Vec<u8>> {
    let (mut command, _source) = repository::command(root, args)?;
    command.current_dir(root);
    support::output(&mut command)
}

fn build(root: &Path, profile: Profile) -> Result<BuiltRelease> {
    let revisions = clean(root)?;
    let release = nix_build(
        root,
        &[
            "build",
            &format!(
                "{}/airlock-machine#airlock-machine-release-{}",
                root.display(),
                profile.name()
            ),
            "--json",
            "--no-link",
        ],
    )?;
    ensure!(
        clean(root)? == revisions,
        "repository changed during build; retry from a clean commit"
    );
    let logs = airlock_dev_paths::path("AIRLOCK_LOG_DIR", "logs")?
        .join("machine-deploy")
        .join(revisions.dev_revision.as_str());
    fs::create_dir_all(&logs)?;
    let (mut pin, _source) = repository::command(
        root,
        &[
            "build",
            release.as_str(),
            "--out-link",
            logs.join("release").to_str().context("release link")?,
        ],
    )?;
    support::output(&mut pin)?;
    airlock_fs::sync_published_parent(&logs.join("release"))?;
    let build = BuiltRelease { release, revisions };
    support::record(
        &logs.join("build.json"),
        &serde_json::to_value(ProfileBuild {
            build: &build,
            profile: profile.name(),
        })?,
    )?;
    Ok(build)
}

fn repair_snapshot(root: &Path, profile: Profile, session: &mut Session) -> Result<RepairSnapshot> {
    let snapshot: DevelopmentSnapshot = serde_json::from_str(&session.command(&[
        "/run/current-system/sw/bin/airlock-dom0-service",
        "development-snapshot",
    ])?)?;
    ensure!(
        snapshot.dev_mode && snapshot.profile.as_str() == profile.name(),
        "host repair requires the matching development boot profile"
    );
    snapshot.check_topology()?;
    let revision: GitRevision = if let Some(manifest) = &snapshot.manifest {
        ensure!(
            manifest.profile == snapshot.profile,
            "selected release differs from the boot profile"
        );
        manifest.revision.clone()
    } else {
        repository::pinned(root, snapshot.boot.revision.as_str())?.parse()?
    };
    let lock = support::output(
        Command::new("git")
            .arg("-C")
            .arg(root.join("airlock-machine"))
            .args(["show", &format!("{revision}:flake.lock")]),
    )?;
    let hash = support::digest(&lock).parse()?;
    ensure!(
        snapshot
            .manifest
            .as_ref()
            .is_none_or(|manifest| manifest.lock_hash == hash),
        "selected machine lock differs from its committed source"
    );
    let baseline_flake = format!(
        "git+{}?rev={revision}",
        repository::file_uri(&root.join("airlock-machine"))?
    );
    Ok(RepairSnapshot {
        host: snapshot.host,
        profile: snapshot.profile,
        boot: snapshot.boot,
        topology: snapshot.topology,
        topology_hash: snapshot.topology_hash,
        revision,
        lock_hash: hash,
        baseline_flake,
        repair_revision: git(&root.join("airlock-machine"), &["rev-parse", "HEAD"])?.parse()?,
    })
}

fn repair(root: &Path, profile: Profile, session: &mut Session) -> Result<BuiltRelease> {
    let starting = clean(root)?;
    let snapshot = repair_snapshot(root, profile, session)?;
    let logs = airlock_dev_paths::path("AIRLOCK_LOG_DIR", "logs")?
        .join("machine-host-repair")
        .join(starting.dev_revision.as_str());
    fs::create_dir_all(&logs)?;
    let path = logs.join("snapshot.json");
    support::record(&path, &snapshot)?;
    let (mut command, _source) = repository::command(
        root,
        &[
            "build",
            "--impure",
            &format!("{}#airlock-machine-host-repair", root.display()),
            "--json",
            "--out-link",
            logs.join("release").to_str().context("repair link")?,
        ],
    )?;
    command
        .current_dir(root)
        .env("AIRLOCK_HOST_REPAIR_SNAPSHOT", &path);
    let output = support::output(&mut command)?;
    airlock_fs::sync_published_parent(&logs.join("release"))?;
    ensure!(
        clean(root)? == starting,
        "repository changed during the host repair build"
    );
    let release = nix_single_build_output(&output)?;
    support::record(
        &logs.join("build.json"),
        &serde_json::to_value(RepairBuild {
            release: &release,
            snapshot: &snapshot,
        })?,
    )?;
    Ok(BuiltRelease {
        release,
        revisions: CheckoutRevisions {
            dev_revision: starting.dev_revision,
            os_revision: snapshot.revision,
        },
    })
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
    Guest(&'a str),
    Release(&'a str),
    Coordinator(&'a str),
}

fn route(args: &Args) -> Result<Route<'_>> {
    let action = args.action;
    ensure!(
        !args.host_repair
            || (args.development_shell
                && matches!(action, Operation::Plan | Operation::Apply)
                && args.profile == Profile::UsbLab),
        "--host-repair requires development-shell plan/apply for usb-lab"
    );
    ensure!(
        !action.guest() || args.receipt.is_some(),
        "--receipt is required for guest activation"
    );
    ensure!(
        !args.update_coordinator
            || action.guest()
            || (args.development_shell
                && matches!(action, Operation::Resume | Operation::Rollback)),
        "--update-coordinator requires guest activation or development-shell resume/rollback"
    );
    ensure!(
        args.profile != Profile::UsbGuiLab || action == Operation::Build || args.development_shell,
        "usb-gui-lab operations require --development-shell"
    );
    if let Some(target) = &args.target {
        transport::target(target)?;
    }

    if action == Operation::Build {
        return Ok(Route::Build);
    }
    let target = args.target.as_deref().context("--target is required")?;
    Ok(match action {
        Operation::GuestPlan | Operation::GuestApply => Route::Guest(target),
        _ if !args.development_shell => Route::Reviewed(target),
        Operation::Plan | Operation::Apply => Route::Release(target),
        _ => Route::Coordinator(target),
    })
}

fn reviewed(root: &Path, target: &str, action: Operation) -> Result<u8> {
    if matches!(action, Operation::Plan | Operation::Apply) {
        source::push(root, target, None, None)?;
    }
    let remote = std::env::var("AIRLOCK_DEPLOY_REMOTE_CLIENT").unwrap_or_else(|_| "airlock".into());
    let script = support::join(&[&remote, "machine", action.name()]);
    let status = Command::new("ssh").args(["--", target, &script]).status()?;
    Ok(status
        .code()
        .and_then(|c| u8::try_from(c).ok())
        .unwrap_or(1))
}

fn update_engine(root: &Path, target: &str, args: &Args, session: &mut Session) -> Result<String> {
    let starting = clean(root)?;
    let logs = airlock_dev_paths::path("AIRLOCK_LOG_DIR", "logs")?;
    fs::create_dir_all(&logs)?;
    let package = nix_build(
        root,
        &[
            "build",
            &format!("{}/airlock-machine#airlock-dom0-service", root.display()),
            "--json",
            "--out-link",
            logs.join("machine-coordinator")
                .to_str()
                .context("coordinator link")?,
        ],
    )?;
    airlock_fs::sync_published_parent(&logs.join("machine-coordinator"))?;
    ensure!(
        clean(root)? == starting,
        "repository changed during coordinator build"
    );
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
    target: &str,
    session: &mut Session,
    updated: Option<String>,
) -> Result<Option<Vec<String>>> {
    let action = args.action;
    let engine = match updated {
        Some(path) => path,
        None => engine(session)?,
    };
    let receipt = transfer::receipt(target, args.receipt.as_deref().context("missing receipt")?)?;
    let path = transfer::install_receipt(session, &receipt)?;
    let preview = session.command(&[&engine, "guest-plan", &path])?;
    println!("{preview}");
    if action == Operation::GuestPlan
        || !confirm("Activate this admitted VM generation (restarts affected VMs)?")?
    {
        return Ok(None);
    }
    let command = if args.development_shell {
        let plan: PlannedDeployment = serde_json::from_str(&preview)?;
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
    let manifest: ReleaseLaunch = serde_json::from_str(&session.command(&[
        "cat",
        "--",
        &format!("{release}/release.json"),
    ])?)?;
    ensure!(
        manifest.revision == build.revisions.os_revision
            && manifest.profile.as_str() == args.profile.name(),
        "built release provenance does not match the requested commit/profile"
    );
    let engine = manifest.coordinator.as_str();
    println!("{}", session.command(&[engine, "plan", release])?);
    if action == Operation::Plan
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
            support::print(&serde_json::to_value(build(root, args.profile)?)?)?;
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
            support::print(&serde_json::to_value(&built)?)?;
            let command = release_command(root, &args, target, &mut session, built)?;
            (session, command)
        }
        selected @ (Route::Guest(target) | Route::Coordinator(target)) => {
            let mut session = Session::connect(target)?;
            let updated = args
                .update_coordinator
                .then(|| update_engine(root, target, &args, &mut session))
                .transpose()?;
            let command = if matches!(selected, Route::Guest(_)) {
                guest_command(&args, target, &mut session, updated)?
            } else {
                Some(vec![
                    updated.unwrap_or_else(|| "/var/lib/airlock/machine/controller".into()),
                    args.action.name().into(),
                ])
            };
            (session, command)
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
    let mut style: airlock_nix_core::configuration::GuiStyleRequest =
        serde_json::from_slice(&support::output(
            Command::new("git")
                .arg("-C")
                .arg(machine)
                .args(["show", "HEAD:assets/sys-gui/gnome/gui-style.json"]),
        )?)?;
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
