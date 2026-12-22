//! Own display-manager lifetime, Xephyr startup and guest session readiness.

use super::{exec, finish, stopping};
use anyhow::{Context, Result, bail, ensure};
use clap::Args;
use std::{
    env,
    ffi::OsString,
    fs::{self, OpenOptions},
    io,
    path::{Path, PathBuf},
    process::{Command, Stdio},
    sync::atomic::Ordering,
    thread,
    time::{Duration, Instant},
};

/// Machine authoring installs this binding only when its XSettings agent is enabled.
/// Existing session wrappers can therefore discover ownership without changing their arguments.
fn managed_preferences() -> bool {
    #[cfg(feature = "desktop-preferences")]
    {
        std::path::Path::new(airlock_vm_service::preferences::CONFIG).is_file()
    }
    #[cfg(not(feature = "desktop-preferences"))]
    {
        false
    }
}

/// Request display-manager shutdown on disconnect, including errors during startup.
struct DisplayManager {
    /// Fixed system controller inherited from the package contract.
    systemctl: PathBuf,
}

impl Drop for DisplayManager {
    fn drop(&mut self) {
        let _ = Command::new(&self.systemctl)
            .args(["stop", "--no-block", "display-manager.service"])
            .status();
    }
}

#[derive(Args)]
pub(super) struct GuiSession {
    /// Installed systemd controller used for session lifetime operations.
    #[arg(long)]
    systemctl: PathBuf,
    /// Installed journal reader used on unexpected session failure.
    #[arg(long)]
    journalctl: PathBuf,
}

impl GuiSession {
    pub(super) fn run(self) -> Result<()> {
        let Self {
            systemctl,
            journalctl,
        } = self;
        ensure!(
            env::var("QREXEC_REMOTE_DOMAIN").as_deref() == Ok("dom0"),
            "GUI login may only be started by dom0"
        );
        let lock = OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(false)
            .open("/run/airlock-gui-login.lock")?;
        rustix::fs::flock(&lock, rustix::fs::FlockOperation::NonBlockingLockExclusive)?;
        let stop = stopping()?;
        let _manager = DisplayManager {
            systemctl: systemctl.clone(),
        };
        finish(
            Command::new(&systemctl)
                .args(["start", "display-manager.service"])
                .status()?,
        )?;
        loop {
            if stop.load(Ordering::Relaxed) {
                return Ok(());
            }
            if !Command::new(&systemctl)
                .args(["is-active", "--quiet", "display-manager.service"])
                .status()?
                .success()
            {
                break;
            }
            for _ in 0..20 {
                if stop.load(Ordering::Relaxed) {
                    return Ok(());
                }
                thread::sleep(Duration::from_millis(100));
            }
        }
        let _ = Command::new(journalctl)
            .args(["-u", "display-manager.service", "-n", "30", "--no-pager"])
            .stdout(Stdio::from(io::stderr()))
            .status();
        bail!("GUI display manager stopped unexpectedly")
    }
}

#[derive(Args)]
pub(super) struct LoginXserver {
    /// Display availability probe supplied by the package.
    #[arg(long)]
    probe: PathBuf,
    /// Existing upstream Xephyr executable.
    #[arg(long)]
    server: PathBuf,
    /// Qubes shared-memory preload library.
    #[arg(long)]
    preload: PathBuf,
    /// LightDM's original argument vector.
    #[arg(last = true)]
    args: Vec<OsString>,
}

impl LoginXserver {
    pub(super) fn run(self) -> Result<()> {
        let Self {
            probe,
            server,
            preload,
            args,
        } = self;
        let deadline = Instant::now() + Duration::from_secs(60);
        loop {
            let budget = deadline.saturating_duration_since(Instant::now());
            if budget.is_zero() {
                return Err(crate::HelperExit { code: 124 }.into());
            }
            if airlock_vm_service::support::run(
                Command::new(&probe)
                    .args(["-display", ":1"])
                    .env("DISPLAY", ":1")
                    .env_remove("XAUTHORITY"),
                None,
                budget.min(Duration::from_secs(2)),
            )
            .is_ok_and(|output| output.status.success())
            {
                break;
            }
            thread::sleep(budget.min(Duration::from_secs(1)));
        }
        let kept = xephyr_args(args)?;
        exec(
            Command::new(server)
                .args(["-sw-cursor", "-no-host-grab", "-output", "DUMMY0"])
                .args(kept)
                .env("DISPLAY", ":1")
                .env_remove("XAUTHORITY")
                .env("LD_PRELOAD", preload),
        )
    }
}

#[derive(Args)]
pub(super) struct AppSession {
    /// Patched upstream Qubes session executable.
    #[arg(long)]
    session: PathBuf,
    /// XKB installer from the same generation as the graphical session.
    #[arg(long)]
    setxkbmap: PathBuf,
    /// Machine layout after this VM's override has been applied.
    #[arg(long)]
    layout: String,
    /// Integer scale exported before session startup.
    #[arg(long)]
    scale: String,
    /// Let the configured preferences agent own GTK window scale and font DPI.
    #[arg(long, default_value_t = managed_preferences(), action = clap::ArgAction::Set)]
    preferences_enabled: bool,
    /// Cursor size derived from the same scale.
    #[arg(long)]
    cursor_size: String,
}

impl AppSession {
    pub(super) fn run(self) -> Result<()> {
        let Self {
            session,
            setxkbmap,
            layout,
            scale,
            preferences_enabled,
            cursor_size,
        } = self;
        let runtime = env::var_os("XDG_RUNTIME_DIR")
            .filter(|value| !value.is_empty())
            .map(PathBuf::from)
            .unwrap_or_else(|| {
                PathBuf::from(format!(
                    "/run/user/{uid}",
                    uid = rustix::process::getuid().as_raw()
                ))
            });
        clear_readiness(&runtime)?;
        // Xinit has connected the user's X server. Apply the keymap before
        // publishing DISPLAY or allowing applications to consume input.
        airlock_vm_service::support::run(
            Command::new(setxkbmap).args(["-option", "", "-layout", &layout, "-variant", ""]),
            None,
            Duration::from_secs(10),
        )?
        .checked()
        .with_context(|| format!("could not apply XKB keyboard layout {layout}"))?;

        let mut command = Command::new(session);
        if preferences_enabled {
            // Forced GDK_SCALE makes GTK ignore Gdk/UnscaledDPI and apply the
            // scaled Xft/DPI to fonts a second time. XSettings supplies both
            // the window scale and text DPI, including degraded startup defaults.
            command.env_remove("GDK_SCALE").env_remove("GDK_DPI_SCALE");
        } else {
            command.env("GDK_SCALE", scale).env("GDK_DPI_SCALE", "1");
        }

        exec(command.env("XCURSOR_SIZE", cursor_size))
    }
}

/// Strip LightDM options owned by the physical display, keeping other arguments byte-for-byte.
fn xephyr_args(args: Vec<OsString>) -> Result<Vec<OsString>> {
    let mut kept = Vec::new();
    let mut args = args.into_iter();
    while let Some(argument) = args.next() {
        let text = argument.to_string_lossy();
        if text == "-logfile" || text == "-seat" {
            args.next().context("missing LightDM option value")?;
        } else if text == "-novtswitch"
            || text
                .strip_prefix("vt")
                .is_some_and(|suffix| suffix.starts_with(|c: char| c.is_ascii_digit()))
        {
        } else {
            kept.push(argument);
        }
    }

    Ok(kept)
}

/// Both observations belong to the previous session, even when it exited uncleanly.
fn clear_readiness(runtime: &Path) -> Result<()> {
    for receipt in [
        "airlock-app-session-ready",
        "airlock-desktop-preferences/status.json",
    ] {
        match fs::remove_file(runtime.join(receipt)) {
            Ok(()) => {}
            Err(error) if error.kind() == io::ErrorKind::NotFound => {}
            Err(error) => return Err(error.into()),
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::ffi::OsStringExt;

    #[test]
    fn display_options_consume_only_their_own_values() -> Result<()> {
        let opaque = OsString::from_vec(vec![0xff]);
        let mut args = vec![opaque.clone()];
        args.extend(
            [
                "-logfile",
                "log",
                "-novtswitch",
                "vt7",
                "-seat",
                "seat0",
                "-auth",
                "file name",
            ]
            .map(Into::into),
        );
        assert_eq!(
            xephyr_args(args)?,
            [opaque, "-auth".into(), "file name".into()]
        );
        assert!(xephyr_args(vec!["-seat".into()]).is_err());
        Ok(())
    }

    #[test]
    fn stale_preferences_are_cleared_even_without_a_ready_marker() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let status = dir.path().join("airlock-desktop-preferences/status.json");
        fs::create_dir(status.parent().unwrap())?;
        fs::write(&status, "stale")?;
        clear_readiness(dir.path())?;
        assert!(!status.try_exists()?);
        fs::create_dir(&status)?;
        assert!(clear_readiness(dir.path()).is_err());
        Ok(())
    }
}
