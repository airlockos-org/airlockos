//! Linux observations and the fixed Qubes commands selected by the initializer.
use super::{Backend, Device, Effect, Mount, mounts, paths};
use anyhow::{Context, Result, ensure};
use std::{
    fs::{self, File},
    os::unix::fs::{FileTypeExt, MetadataExt},
    path::Path,
    process::Command,
    time::Duration,
};

const DEVICE: &str = "/dev/xvdb";

/// Device descriptor retained throughout the operation, even when a path is replaced.
struct Observer {
    // Pins the original block device; path-using upstream helpers are separately rechecked.
    device: File,
}

impl Observer {
    /// Open only Qubes' installed private-device path and require a real block device.
    fn open() -> Result<Self> {
        let device = File::open(DEVICE).context("open private block device /dev/xvdb")?;
        ensure!(
            device.metadata()?.file_type().is_block_device(),
            "private device is not a block device"
        );
        Ok(Self { device })
    }

    /// Refuse a replaced path, then read the bounded mount table from the current namespace.
    fn sample(&self) -> Result<(Device, Vec<Mount>)> {
        let original = self.device.metadata()?;
        let current = fs::metadata(DEVICE)?;
        ensure!(
            current.file_type().is_block_device() && current.rdev() == original.rdev(),
            "private device path changed"
        );
        Ok((
            Device {
                major: rustix::fs::major(original.rdev()),
                minor: rustix::fs::minor(original.rdev()),
            },
            mounts::read()?,
        ))
    }
}

/// Installed package paths and user selection, independent of incoming RPC data.
struct Kernel<'a> {
    // Pinned original private device and live mount-table reader.
    observer: Observer,
    // Immutable upstream Qubes agent containing its own initialization routines.
    agent: &'a Path,
    // Explicit Bash executable, independent of the caller's PATH.
    bash: &'a Path,
    // Installed unprivileged home owner.
    user: &'a str,
}

/// Require a real directory on the private filesystem, with no symlink substitution.
pub(super) fn directory(path: &str, device: Device) -> Result<()> {
    let path = Path::new(path);
    ensure!(
        fs::canonicalize(path)? == path,
        "persistent directory is an alias: {path}",
        path = path.display()
    );
    let metadata = fs::metadata(path)?;
    ensure!(
        metadata.is_dir()
            && rustix::fs::major(metadata.dev()) == device.major
            && rustix::fs::minor(metadata.dev()) == device.minor,
        "directory is not on private storage: {path}",
        path = path.display()
    );
    Ok(())
}

// A dangling link is an occupied path and must never be passed to a creator.
pub(super) fn check_optional_directory(path: &str, device: Device) -> Result<()> {
    match fs::symlink_metadata(path) {
        Ok(_) => directory(path, device),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(error) => Err(error.into()),
    }
}

/// Propagate command failures, including cancellation, instead of accepting a later successful step.
pub(super) fn run(command: &mut Command) -> Result<()> {
    crate::support::run(command, None, Duration::from_secs(120))?.checked()?;
    Ok(())
}

/// Invoke Qubes' fixed initializer with literal arguments and its existing ifneeded policy.
pub(super) fn home_initializer(bash: &Path, functions: &Path, home: &Path) -> Result<Command> {
    ensure!(
        bash.is_absolute(),
        "private storage Bash path must be absolute"
    );
    let mut command = Command::new(bash);
    command
        .args([
            "-eu",
            "-c",
            r#". "$1"; initialize_home "$2" ifneeded"#,
            "airlock-upstream-home",
        ])
        .arg(functions)
        .arg(home);
    Ok(command)
}

impl Backend for Kernel<'_> {
    fn sample(&mut self) -> Result<(Device, Vec<Mount>)> {
        self.observer.sample()
    }

    fn apply(&mut self, device: Device, effect: Effect) -> Result<()> {
        if !matches!(effect, Effect::InitializeDevice | Effect::MountPrivate) {
            directory("/rw", device)?;
        }

        match effect {
            Effect::InitializeDevice => run(&mut Command::new(
                self.agent.join("lib/qubes/init/setup-rwdev.sh"),
            )),
            Effect::MountPrivate => run(Command::new("mount").args([
                "-t",
                "ext4",
                "-o",
                "defaults,discard,nosuid,nodev",
                DEVICE,
                "/rw",
            ])),
            Effect::SetupPrivate => {
                for path in ["/rw/config", "/rw/home", "/rw/usrlocal"] {
                    check_optional_directory(path, device)?;
                }
                run(&mut Command::new(
                    self.agent.join("lib/qubes/init/setup-rw.sh"),
                ))?;
                fs::create_dir_all("/rw/usrlocal")?;
                directory("/rw/usrlocal", device)
            }
            Effect::InitializeHome => {
                check_optional_directory("/rw/home", device)?;
                run(&mut home_initializer(
                    self.bash,
                    &self.agent.join("lib/qubes/init/functions"),
                    Path::new("/rw/home"),
                )?)?;
                directory("/rw/home", device)
            }
            Effect::Bind(location) => {
                let (source, target) = paths(location)?;
                directory(source, device)?;
                ensure!(
                    fs::canonicalize(target)? == Path::new(target),
                    "persistent bind destination is an alias"
                );
                run(Command::new("mount").args(["--bind", source, target]))
            }
            Effect::Restrict(location) => {
                let (_, target) = paths(location)?;
                directory(target, device)?;
                run(Command::new("mount").args(["-o", "remount,bind,nosuid,nodev", target]))
            }
            Effect::HomeOwner => {
                directory("/home", device)?;
                let home = format!("/home/{user}", user = self.user);
                check_optional_directory(&home, device)?;
                run(Command::new("install")
                    .args(["-d", "-m", "0700", "-o", self.user, "-g", "users", &home]))
            }
        }
    }
}

pub(super) fn initialize(agent: &Path, bash: &Path, user: &str) -> Result<super::ReadyStorage> {
    for directory in ["/rw", "/home", "/usr/local", "/var/lib/qubes"] {
        fs::create_dir_all(directory)?;
    }
    super::initialize_with(&mut Kernel {
        observer: Observer::open()?,
        agent,
        bash,
        user,
    })
}

pub(super) fn observe() -> Result<(Device, Vec<Mount>)> {
    let (device, mounts) = Observer::open()?.sample()?;
    for path in ["/rw", "/rw/home", "/home", "/rw/usrlocal", "/usr/local"] {
        directory(path, device)?;
    }
    Ok((device, mounts))
}
