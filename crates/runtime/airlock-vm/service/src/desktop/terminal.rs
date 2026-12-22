//! Development PTY lifecycle and admission of the dom0 shell RPC.

use super::{exec, finish, stopping};
use anyhow::{Context, Result, ensure};
use clap::Args;
use std::{
    env, ffi::OsString, io, path::PathBuf, process::Command, sync::atomic::Ordering, thread,
    time::Duration,
};

/// Keep terminal restoration attached to all ordinary returns and error paths.
struct Terminal {
    /// Attributes captured before switching the caller's terminal to raw mode.
    saved: rustix::termios::Termios,
}

impl Drop for Terminal {
    fn drop(&mut self) {
        let _ = rustix::termios::tcsetattr(
            io::stdin(),
            rustix::termios::OptionalActions::Now,
            &self.saved,
        );
    }
}

#[derive(Args)]
pub(super) struct Client {
    /// Upstream Qubes client installed in the calling VM.
    #[arg(long)]
    qrexec: PathBuf,
}

impl Client {
    pub(super) fn run(self) -> Result<()> {
        let Self { qrexec } = self;
        let stop = stopping()?;
        let terminal = Terminal {
            saved: rustix::termios::tcgetattr(io::stdin())?,
        };
        println!("Connecting to dom0 through Qubes...");
        let mut raw = terminal.saved.clone();
        raw.make_raw();
        rustix::termios::tcsetattr(io::stdin(), rustix::termios::OptionalActions::Now, &raw)?;
        let mut child = Command::new(qrexec)
            .args([
                "--no-filter-escape-chars-stdout",
                "--no-filter-escape-chars-stderr",
                "dom0",
                "airlock.DevDom0Shell",
            ])
            .spawn()?;
        let status = loop {
            if let Some(status) = child.try_wait()? {
                break status;
            }
            if stop.load(Ordering::Relaxed) {
                let _ = child.kill();
                let _ = child.wait();
                return Err(crate::HelperExit { code: 1 }.into());
            }
            thread::sleep(Duration::from_millis(50));
        };
        drop(terminal);
        println!(
            "\nDom0 connection ended (exit code {code}).",
            code = status.code().unwrap_or(1)
        );
        if !status.success() {
            println!(
                "Please report the messages above. If no handler message appeared, inspect dom0 qrexec logs."
            );
        }
        println!("You can close this window.");
        finish(status)
    }
}

#[derive(Args)]
pub(super) struct Handler {
    /// Space-separated names from the development caller option.
    #[arg(long)]
    callers: String,
    /// Required dom0 account, checked against the actual execution identity.
    #[arg(long)]
    user: String,
    /// Upstream PTY program retaining PAM and normal sudo behavior.
    #[arg(long)]
    script: PathBuf,
    /// System logger for stage messages only, never terminal contents.
    #[arg(long)]
    logger: PathBuf,
    /// Trusted identity query executable.
    #[arg(long)]
    id: PathBuf,
    /// Fixed, store-owned login setup executable.
    #[arg(long)]
    shell: PathBuf,
    /// RPC-supplied arguments, required to be absent or one empty argument.
    #[arg(last = true)]
    args: Vec<OsString>,
}

impl Handler {
    pub(super) fn run(self) -> Result<()> {
        let Self {
            callers,
            user,
            script,
            logger,
            id,
            shell,
            args,
        } = self;
        rustix::stdio::dup2_stderr(io::stdout())?;
        let stage = |message: &str| {
            println!("dom0-terminal: {message}");
            let _ = Command::new(&logger)
                .args(["-t", "airlock-dev-dom0-terminal", "--", message])
                .status();
        };
        stage("handler reached");
        let remote = env::var("QREXEC_REMOTE_DOMAIN").unwrap_or_default();
        ensure!(
            !remote.is_empty() && callers.split_whitespace().any(|name| name == remote),
            "caller is not an enabled development domain"
        );
        ensure!(
            env::var_os("QREXEC_SERVICE_ARGUMENT").is_none_or(|value| value.is_empty())
                && (args.is_empty() || (args.len() == 1 && args[0].is_empty())),
            "this service accepts no arguments"
        );
        let identity = airlock_vm_service::support::run(
            Command::new(id).arg("-un"),
            None,
            Duration::from_secs(30),
        )?;
        ensure!(
            identity.status.success() && String::from_utf8(identity.stdout)?.trim() == user,
            "unexpected dom0 execution user"
        );
        stage("starting the dom0 user PTY session");
        // util-linux script interprets its command through a shell; quote the fixed store path.
        let shell = shell.to_str().context("non-UTF-8 login executable")?;
        let shell = format!("'{path}'", path = shell.replace('\'', "'\\''"));
        exec(Command::new(script).args([
            "--quiet",
            "--return",
            "--flush",
            "--command",
            &shell,
            "/dev/null",
        ]))
    }
}

#[derive(Args)]
pub(super) struct Shell {
    /// Interactive shell selected by the image.
    #[arg(long)]
    shell: PathBuf,
    /// Upstream terminal sizing command.
    #[arg(long)]
    stty: PathBuf,
    /// Store-owned terminal capability database.
    #[arg(long)]
    terminfo: PathBuf,
}

impl Shell {
    pub(super) fn run(self) -> Result<()> {
        let Self {
            shell,
            stty,
            terminfo,
        } = self;
        let home = env::var_os("HOME").context("HOME is not set")?;
        env::set_current_dir(home)?;
        finish(
            Command::new(stty)
                .args(["rows", "30", "cols", "100"])
                .status()?,
        )?;
        println!("DEVELOPMENT: dom0 shell. Use sudo for administration; exit to disconnect.");
        exec(
            Command::new(shell)
                .arg("-l")
                .env("TERM", "xterm-256color")
                .env("TERMINFO_DIRS", terminfo),
        )
    }
}
