//! Retry session readiness within one deadline, then submit an application request once.

use crate::{qubes, workspace};
use airlock_nix_core::identity::GuestName;
use airlock_vm_service::{
    session::failed_readiness_check,
    support::{self, Input, Output},
};
use anyhow::Result;
use clap::Args;
use gio::glib::variant::ToVariant;
use std::{
    os::unix::process::ExitStatusExt,
    process::Command,
    thread,
    time::{Duration, Instant},
};

/// Explicit user launch, also used without a service to start a VM for menu synchronization.
#[derive(Args)]
pub(crate) struct Request {
    /// Human-readable application name for progress and failure notifications.
    pub(super) label: String,
    /// VM selected by the installed launcher or the user's explicit menu refresh.
    pub(super) target: GuestName,
    /// Qubes RPC submitted once after readiness; omission only waits for the session.
    pub(super) service: Option<String>,
    /// Reserve a GNOME workspace immediately before submitting the application.
    #[arg(long)]
    pub(super) workspace: bool,
    /// Total readiness budget, including feature discovery, qrexec, and retry delays.
    #[arg(long, default_value_t = 90, value_parser = clap::value_parser!(u64).range(1..=90))]
    pub(super) readiness_timeout: u64,
}

/// One launcher process owns one session-bus sender for the lifetime of its request.
/// Only desktop applications have window semantics. Never forward URL or RPC arguments.
struct Activity<'a> {
    /// Keep the same unique sender through readiness, placement and submission.
    bus: gio::DBusConnection,
    /// Validated desktop identifier without the service prefix.
    id: &'a str,
    /// Source of the VM name and localized display label.
    request: &'a Request,
}

/// A successful StartApp return does not establish that a window became visible.
enum Stage<'a> {
    /// Waiting for the guest's graphical session.
    Readiness,
    /// The session is ready and GNOME is selecting a workspace.
    Workspace,
    /// The reservation binds the expected application class to its VM UUID.
    Window(&'a workspace::Reservation),
    /// Terminal exit code from readiness, placement or submission.
    Failed(u8),
}

impl<'a> Activity<'a> {
    fn start(request: &'a Request) -> Option<Self> {
        if !request.workspace {
            return None;
        }
        let id = request
            .service
            .as_deref()?
            .strip_prefix("qubes.StartApp+")?;
        if !airlock_vm_service::appmenus::valid_id(id) {
            return None;
        }
        let bus = gio::bus_get_sync(gio::BusType::Session, gio::Cancellable::NONE).ok()?;
        bus.set_exit_on_close(false);
        let activity = Self { bus, id, request };
        activity.send(Stage::Readiness);
        Some(activity)
    }

    /// Direct progress only to Shell. A missing panel must never veto or repeat a launch.
    fn send(&self, stage: Stage<'_>) {
        let target = self.request.target.as_str();
        let label = self
            .request
            .label
            .strip_prefix(&format!("{target}: "))
            .unwrap_or(&self.request.label);
        let label: String = label.chars().take(80).collect();
        let mut vm = String::new();
        let mut class = String::new();
        let (phase, exit) = match stage {
            Stage::Readiness => ("readiness", 0),
            Stage::Workspace => ("workspace", 0),
            Stage::Window(reservation) => {
                vm = reservation.vm.to_string();
                let desktop = crate::menus::desktop_id(reservation.vm, self.id);
                class = gio::DesktopAppInfo::new(&desktop)
                    .and_then(|app| app.startup_wm_class())
                    .map(String::from)
                    .unwrap_or_else(|| format!("{target}:{id}", id = self.id));
                ("window", 0)
            }
            Stage::Failed(code) => ("failed", u32::from(code)),
        };
        let event = (target, self.id, label, phase, vm, class, exit).to_variant();
        let _ = self
            .bus
            .emit_signal(
                Some("org.gnome.Shell"),
                "/org/airlock/Activity",
                "org.airlock.Activity",
                "Launch",
                Some(&event),
            )
            .and_then(|()| self.bus.flush_sync(gio::Cancellable::NONE));
    }
}

/// Retain bounded failure evidence even if repeated readiness helpers are noisy.
fn append(log: &mut Vec<u8>, bytes: &[u8]) {
    const LIMIT: usize = 1024 * 1024;

    log.extend_from_slice(&bytes[..bytes.len().min(LIMIT.saturating_sub(log.len()))]);
}

/// Capture both helper streams without interpreting them as executable or notification text.
fn record(log: &mut Vec<u8>, output: &Output) {
    append(log, &output.stdout);
    append(log, &output.stderr);
}

/// Preserve ordinary helper exit codes and conventional signal-derived statuses.
fn status(output: &Output) -> u8 {
    output
        .status
        .code()
        .unwrap_or_else(|| 128 + output.status.signal().unwrap_or(1)) as u8
}

/// Submit local journal evidence without changing the launch's original outcome.
fn journal(identifier: &str, message: Vec<u8>) {
    let _ = support::run(
        Command::new(support::tool("AIRLOCK_SYSTEMD_CAT", "systemd-cat")).args(["-t", identifier]),
        Some(Input::bytes(message)),
        Duration::from_secs(5),
    );
}

/// Publish bounded launch outcomes for collection without including helper output.
pub(super) fn journal_status(target: &GuestName, stage: &str, detail: &str) {
    journal(
        "airlock-app-launch-status",
        format!("AIRLOCK_APP_LAUNCH target={target} stage={stage} {detail}\n").into_bytes(),
    );
}

/// Best-effort reporting must not replace the launch's original failure status.
fn report(request: &Request, log: Vec<u8>, detail: &str) {
    journal("airlock-app-launch", log);
    // %c supplies the localized desktop name, which already has a trusted VM prefix.
    let prefix = format!("{target}: ", target = request.target);
    let label = request
        .label
        .strip_prefix(&prefix)
        .unwrap_or(&request.label);
    let _ = support::run(
        crate::notifications::command().args([
            "--",
            &format!(
                "Launch not confirmed: {label} in {target}",
                target = request.target
            ),
            detail,
        ]),
        None,
        Duration::from_secs(5),
    );
}

/// Readiness alone is retried. Each probe and retry delay shares the original deadline.
fn ready(request: &Request, log: &mut Vec<u8>) -> Result<(), String> {
    let deadline = Instant::now() + Duration::from_secs(request.readiness_timeout);
    let remaining = || deadline.saturating_duration_since(Instant::now());
    let mut failure = "check=deadline".to_owned();
    let mut guest_check = None;
    let mut retry = false;
    loop {
        if retry {
            append(
                log,
                b"Session readiness interrupted; retrying within the launch deadline.\n",
            );
            thread::sleep(remaining().min(Duration::from_secs(2)));
        }
        retry = true;
        let budget = remaining();
        if budget.is_zero() {
            return Err(failure);
        }
        let service = match qubes::readiness(&request.target, budget.min(Duration::from_secs(15))) {
            Ok(true) => "airlock.AppSessionReady",
            Ok(false) => "qubes.WaitForSession",
            Err(error) => {
                let check = guest_check.unwrap_or("service-discovery");
                failure = format!("check={check} discovery=error");
                append(log, format!("{error:#}\n").as_bytes());
                continue;
            }
        };

        let budget = remaining();
        if budget.is_zero() {
            return Err(failure);
        }
        match support::run(
            Command::new(support::tool("AIRLOCK_QVM_RUN", "qvm-run")).args([
                "--auto",
                "--gui",
                "--pass-io",
                "--service",
                request.target.as_str(),
                service,
            ]),
            None,
            budget,
        ) {
            Ok(output) => {
                record(log, &output);
                if output.status.success() {
                    return Ok(());
                }
                guest_check = failed_readiness_check(&output.stderr).or(guest_check);
                let check = guest_check.unwrap_or("guest-rpc");
                failure = format!(
                    "check={check} service={service} exit={code}",
                    code = status(&output)
                );
            }
            Err(error) => {
                let check = guest_check.unwrap_or("qvm-run");
                failure = format!("check={check} service={service} rpc=error");
                append(log, format!("{error:#}\n").as_bytes());
            }
        }
    }
}

/// Own the upstream application-lifetime channel until it exits, without imposing a startup deadline.
/// Qubes' StartApp intentionally remains connected while the application runs; readiness is bounded separately.
fn application(request: &Request, service: &str) -> Result<Output> {
    let output = airlock_nix_core::runtime::process::run(
        Command::new(support::tool("AIRLOCK_QVM_RUN", "qvm-run")).args([
            "--no-autostart",
            "--gui",
            "--service",
            request.target.as_str(),
            service,
        ]),
        None,
        None,
    )?;
    Ok(Output {
        status: output.status,
        stdout: output.stdout,
        stderr: output.stderr,
    })
}

/// Readiness and application lifetime are independent. A submission can never be retried.
fn submit(request: &Request, service: &str, log: &mut Vec<u8>) -> Result<(), (u8, String)> {
    // Submission is deliberately outside the readiness retry loop. Even a timeout
    // can mean the remote application started, so never resubmit an ambiguous result.
    match application(request, service) {
        Ok(output) => {
            record(log, &output);
            let code = status(&output);
            if code == 0 {
                return Ok(());
            }
            let detail: String = String::from_utf8_lossy(&output.stderr)
                .chars()
                .filter(|character| !character.is_control())
                .take(512)
                .collect();
            let detail = if detail.is_empty() {
                format!("The application request ended with exit status {code}.")
            } else {
                detail
            };
            Err((code, detail))
        }
        Err(error) => {
            append(log, format!("{error:#}\n").as_bytes());
            let detail = format!(
                "The launch could not be confirmed: {error:#}. The application may already be open."
            );
            Err((1, detail))
        }
    }
}

/// Keep progress optional while preserving one sender for the entire request.
struct Launch<'a> {
    // The user's original target, service and workspace preference.
    request: &'a Request,
    // Present only when this application can publish trusted desktop progress.
    activity: Option<Activity<'a>>,
    // Bounded evidence for the stage that failed.
    log: Vec<u8>,
    // On failure this launch alone owns cancellation of the reservation.
    reservation: Option<workspace::Reservation>,
}

impl Launch<'_> {
    fn progress(&self, stage: Stage<'_>) {
        if let Some(activity) = &self.activity {
            activity.send(stage);
        }
    }

    fn reserve(&mut self) -> Result<()> {
        if !self.request.workspace {
            return Ok(());
        }
        self.progress(Stage::Workspace);
        let reservation = workspace::prepare(&self.request.target)?;
        self.progress(Stage::Window(&reservation));
        self.reservation = Some(reservation);
        Ok(())
    }

    fn failed(mut self, code: u8, stage: &str, check: &str, detail: &str) -> u8 {
        self.progress(Stage::Failed(code));
        journal_status(&self.request.target, stage, check);
        if let Some(reservation) = self.reservation
            && let Err(error) = workspace::cancel(reservation.token)
        {
            append(&mut self.log, format!("{error:#}\n").as_bytes());
        }
        report(self.request, self.log, detail);
        code
    }
}

/// Return the original status and give up a workspace only on failed submission.
pub(crate) fn execute(request: Request) -> u8 {
    let mut launch = Launch {
        request: &request,
        activity: Activity::start(&request),
        log: Vec::new(),
        reservation: None,
    };
    let target = &request.target;
    if let Err(failure) = ready(&request, &mut launch.log) {
        let detail = format!(
            "{target} did not become ready within {seconds} seconds.",
            seconds = request.readiness_timeout
        );
        return launch.failed(124, "readiness", &failure, &detail);
    }

    let Some(service) = request
        .service
        .as_deref()
        .filter(|service| !service.is_empty())
    else {
        return 0;
    };
    launch.log.clear();
    if let Err(error) = launch.reserve() {
        append(&mut launch.log, format!("{error:#}\n").as_bytes());
        let detail = format!("{target} could not prepare its workspace.");
        return launch.failed(1, "workspace", "check=reservation", &detail);
    }

    match submit(&request, service, &mut launch.log) {
        Ok(()) => 0,
        Err((code, detail)) => launch.failed(code, "application", &format!("exit={code}"), &detail),
    }
}

/// Start through normal readiness, then run menu synchronization with a bounded local identity.
pub(crate) fn sync_menus(target: airlock_nix_core::identity::GuestName) -> Result<u8> {
    let request = Request {
        label: "Applications".into(),
        target: target.clone(),
        service: None,
        workspace: false,
        readiness_timeout: 90,
    };
    let code = execute(request);
    if code != 0 {
        return Ok(code);
    }
    let output = support::run(
        Command::new(std::env::current_exe()?)
            .args(["menus", "sync", target.as_str(), "--force"])
            .env_remove("QREXEC_REMOTE_DOMAIN"),
        None,
        Duration::from_secs(90),
    )?;
    use std::io::Write;
    std::io::stdout().write_all(&output.stdout)?;
    std::io::stderr().write_all(&output.stderr)?;
    Ok(status(&output))
}
