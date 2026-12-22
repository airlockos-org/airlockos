//! Native session and development-terminal adapters around upstream graphical and Qubes tools.
//! Caller checks remain at the RPC boundary, and administrative sessions retain normal sudo.

mod session;
mod terminal;

use anyhow::{Context, Result, ensure};
use clap::{Args, Subcommand};
use std::{
    env,
    ffi::OsString,
    io::{self, Write},
    os::unix::process::{CommandExt, ExitStatusExt},
    path::PathBuf,
    process::Command,
    sync::{Arc, atomic::AtomicBool},
    time::Duration,
};

#[derive(Args)]
pub(crate) struct Request {
    /// Fixed session operation selected by an installed launcher.
    #[command(subcommand)]
    action: Action,
}

#[derive(Subcommand)]
enum Action {
    /// Run the fixed local enrollment helper and keep its output visible until Enter or terminal closure.
    TailscaleEnrollment {
        /// Installed argument-free helper admitted by the assistant's existing sudo rule.
        #[arg(long)]
        enrollment: PathBuf,
        /// Existing sudo wrapper; the terminal adapter itself remains unprivileged.
        #[arg(long, default_value = "/run/wrappers/bin/sudo")]
        sudo: PathBuf,
    },
    /// Own the GUI login lock until display-manager termination or relay disconnect.
    GuiSession(session::GuiSession),
    /// Wait for the physical X display and replace this process with the nested X server.
    LoginXserver(session::LoginXserver),
    /// Forward the local terminal to the existing development RPC and restore its attributes.
    TerminalClient(terminal::Client),
    /// Admit the development RPC under the existing unprivileged dom0 account.
    TerminalHandler(terminal::Handler),
    /// Configure the existing terminal environment and execute the login shell.
    TerminalShell(terminal::Shell),
    /// Recheck the receiving session before replacing this process with upstream StartApp.
    StartApp {
        /// Interpreter and script are fixed by the installed RPC, never by its caller.
        #[arg(long)]
        python: PathBuf,
        /// Upstream Qubes StartApp handler.
        #[arg(long)]
        handler: PathBuf,
        /// Preserve the upstream service argument as literal data.
        #[arg(last = true)]
        args: Vec<OsString>,
    },
    /// Open an HTTP or HTTPS URL admitted through the sys-gui RPC.
    OpenUrl {
        /// Upstream desktop opener.
        #[arg(long)]
        gio: PathBuf,
        /// Upstream shell used only to import the installed profile environment.
        #[arg(long)]
        shell: PathBuf,
    },
    /// Pass one literal URL through the existing application-launch command.
    UrlLauncher {
        /// Installed launcher retaining readiness and workspace policy.
        #[arg(long)]
        launcher: PathBuf,
        /// Configured application VM.
        #[arg(long)]
        target: String,
        /// Exactly one literal URL received from the desktop handler.
        #[arg(last = true)]
        args: Vec<OsString>,
    },
    /// Dispatch halt through the existing dom0 RPC; other actions remain upstream logout.
    #[command(name = "power-action")]
    Power {
        /// Upstream Qubes application client.
        #[arg(long)]
        qvm_run: PathBuf,
        /// Existing desktop logout executable.
        #[arg(long)]
        logout: PathBuf,
        /// Original desktop action arguments.
        #[arg(last = true)]
        args: Vec<OsString>,
    },
    /// Clear stale readiness before upstream imports the graphical environment.
    AppSession(session::AppSession),
}

/// Register cleanup signals without altering process authority or interpreting input streams.
fn stopping() -> Result<Arc<AtomicBool>> {
    let stop = Arc::new(AtomicBool::new(false));
    for signal in [
        signal_hook::consts::SIGHUP,
        signal_hook::consts::SIGINT,
        signal_hook::consts::SIGTERM,
    ] {
        signal_hook::flag::register(signal, stop.clone())?;
    }
    Ok(stop)
}

/// Preserve a helper's status through the service's existing error reporting boundary.
fn finish(status: std::process::ExitStatus) -> Result<()> {
    let code = status
        .code()
        .unwrap_or_else(|| 128 + status.signal().unwrap_or(1));
    if code == 0 {
        Ok(())
    } else {
        Err(crate::HelperExit { code: code as u8 }.into())
    }
}

/// Replace this process with an upstream executable, retaining signal and stream semantics.
fn exec(command: &mut Command) -> Result<()> {
    Err(command.exec().into())
}

/// GUI readiness may predate a restart or workspace selection. Probe again in
/// the receiving VM and pass the observed display to the upstream application.
fn launch(command: &mut Command) -> Result<()> {
    let address = env::var("DBUS_SESSION_BUS_ADDRESS").ok();
    let current =
        airlock_vm_service::session::environment(Duration::from_secs(3), address.as_deref())?;
    exec(command.env_remove("XAUTHORITY").envs(current))
}

pub(crate) fn execute(request: Request) -> Result<()> {
    match request.action {
        Action::TailscaleEnrollment { enrollment, sudo } => {
            // Inherit the PTY so browser-login URLs and failures appear as they
            // happen. The existing helper retains all privilege and time limits.
            let outcome = Command::new(sudo)
                .arg("-n")
                .arg(enrollment)
                .status()
                .context("could not start the installed Tailscale enrollment helper");
            match &outcome {
                Ok(status) if !status.success() => {
                    eprintln!("Tailscale connection exited with {status}.")
                }
                Err(error) => eprintln!("{error:#}"),
                _ => {}
            }

            print!("\nPress Enter to close this window.");
            io::stdout().flush()?;
            io::stdin().read_line(&mut String::new())?;
            finish(outcome?)
        }
        Action::GuiSession(request) => request.run(),
        Action::LoginXserver(request) => request.run(),
        Action::TerminalClient(request) => request.run(),
        Action::TerminalHandler(request) => request.run(),
        Action::TerminalShell(request) => request.run(),
        Action::StartApp {
            python,
            handler,
            args,
        } => launch(Command::new(python).arg(handler).args(args)),
        Action::OpenUrl { gio, shell } => {
            ensure!(
                env::var("QREXEC_REMOTE_DOMAIN").as_deref() == Ok("sys-gui"),
                "URL opening is restricted to sys-gui"
            );
            let url = env::var("QREXEC_SERVICE_ARGUMENT").context("URL is missing")?;
            ensure!(
                url.starts_with("http://") || url.starts_with("https://"),
                "airlock.OpenUrl accepts only http and https URLs"
            );
            // The profile is an upstream shell interface. Only its environment import remains shell.
            launch(
                Command::new(shell)
                    .args([
                        "-c",
                        "if [ -r /etc/profile ]; then . /etc/profile; fi; exec \"$@\"",
                        "airlock-open-url",
                    ])
                    .arg(gio)
                    .arg("open")
                    .arg(url),
            )
        }
        Action::UrlLauncher {
            launcher,
            target,
            args,
        } => {
            ensure!(args.len() == 1, "URL launcher requires one URL");
            let url = args[0].to_str().context("URL is not UTF-8")?;
            exec(
                Command::new(launcher)
                    .arg("Web link")
                    .arg(target)
                    .arg(format!("airlock.OpenUrl+{url}")),
            )
        }
        Action::Power {
            qvm_run,
            logout,
            args,
        } => {
            if args.first().is_some_and(|argument| argument == "--halt") {
                exec(Command::new(qvm_run).args([
                    "--pass-io",
                    "--no-gui",
                    "--service",
                    "dom0",
                    "airlock.Dom0Poweroff",
                ]))
            } else {
                exec(Command::new(logout).args(args))
            }
        }
        Action::AppSession(request) => request.run(),
    }
}
