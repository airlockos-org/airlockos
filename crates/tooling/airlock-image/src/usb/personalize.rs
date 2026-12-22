//! Personalization installs a committed source snapshot and local credentials offline.

use super::device;
use crate::support::{captured, output, read, reported, root_only, run};
use airlock_nix_core::identity::GitRevision;
use anyhow::{Context, Result, ensure};
use clap::Args;
use rustix::fs::{Gid, Uid, fchown};
use std::{
    fs::{self, File},
    io::Write,
    os::unix::fs::{DirBuilderExt, PermissionsExt},
    path::{Component, Path, PathBuf},
    process::Command,
};

#[derive(Args)]
pub(crate) struct Settings {
    /// Source repository: copy HEAD, ignoring staged, unstaged and untracked changes.
    #[arg(long)]
    repo: PathBuf,
    /// Optional SSH public key for remote access; private keys are rejected.
    #[arg(long)]
    public_key: Option<PathBuf>,
    // Optional machine-local AMD firmware table validated before copying.
    #[arg(long)]
    amd_vfct: Option<PathBuf>,
    // Explicit lab convenience; sets the literal password without a prompt.
    #[arg(long)]
    insecure_dev_password: bool,
}

pub(crate) struct Prepared {
    // Committed source captured before any destructive operation.
    source: CommittedSource,
    // Optional validated public key bytes; the input file is never reopened during install.
    key: Option<Vec<u8>>,
    // Optional validated firmware bytes, independent of their original filesystem.
    firmware: Option<Vec<u8>>,
    // Only the password hash is retained for installation.
    password_hash: Vec<u8>,
}

impl Prepared {
    /// Original source snapshot selected before waiting for an image build.
    pub(super) fn revision(&self) -> &GitRevision {
        &self.source.commit
    }
}

mod source;

use source::CommittedSource;

impl Settings {
    pub(crate) fn prepare(&self) -> Result<Prepared> {
        let firmware = self.amd_vfct.as_deref().map(vfct).transpose()?;
        let key = self.public_key.as_deref().map(public_key).transpose()?;

        let source = CommittedSource::capture(&self.repo, Path::new("/run"))?;
        println!(
            "Provisioning source commit: {commit} (staged, unstaged and untracked changes excluded).",
            commit = source.commit
        );

        let mut password = password(self.insecure_dev_password)?.into_bytes();
        ensure!(
            !password.contains(&b'\n') && !password.contains(&b'\r') && !password.contains(&0),
            "Password contains unsupported control characters"
        );
        password.push(b'\n');
        let hashed = captured(
            Command::new("openssl").args(["passwd", "-6", "-stdin"]),
            Some(password),
        )?;
        ensure!(hashed.status.success(), "Password hashing failed");
        let hash = String::from_utf8(hashed.stdout)?;
        let hash = hash.trim_end_matches('\n');
        ensure!(
            hash.starts_with("$6$")
                && hash.len() <= 256
                && hash
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b"$./".contains(&b)),
            "Invalid password hash output"
        );

        Ok(Prepared {
            source,
            key,
            firmware,
            password_hash: format!("{hash}\n").into_bytes(),
        })
    }
}

/// Validate an explicitly supplied public key before any credentials are collected or disk is changed.
fn public_key(path: &Path) -> Result<Vec<u8>> {
    let mut key = read(path, 64 * 1024)?;
    ensure!(
        !key.windows(b"PRIVATE KEY".len())
            .any(|w| w == b"PRIVATE KEY")
            && key
                .split(|b| *b == b'\n')
                .filter(|line| !line.is_empty())
                .count()
                == 1,
        "Supply exactly one SSH public key, never a private key."
    );

    if !key.ends_with(b"\n") {
        key.push(b'\n');
    }
    let validated = captured(
        Command::new("ssh-keygen").args(["-l", "-f", "/dev/stdin"]),
        Some(key.clone()),
    )?;
    ensure!(
        validated.status.success(),
        "Invalid SSH public key: {}",
        String::from_utf8_lossy(&validated.stderr)
    );

    Ok(key)
}

pub(crate) fn beneath(root: &Path, relative: &Path) -> Result<PathBuf> {
    let mut current = root.to_owned();
    for part in relative.components() {
        let Component::Normal(part) = part else {
            anyhow::bail!("Invalid personalization path");
        };
        current.push(part);
        match current.symlink_metadata() {
            Ok(metadata) => ensure!(
                !metadata.is_symlink(),
                "Unexpected symlink: {}",
                current.display()
            ),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => (),
            Err(error) => return Err(error.into()),
        }
    }

    Ok(current)
}

pub(crate) fn private_file(
    path: &Path,
    data: &[u8],
    uid: u32,
    gid: u32,
    firmware: bool,
) -> Result<()> {
    let parent = path
        .parent()
        .context("personalization target has no parent")?;
    let mut staged = tempfile::NamedTempFile::new_in(parent)?;
    staged.write_all(data)?;
    fchown(
        staged.as_file(),
        Some(Uid::from_raw(uid)),
        Some(Gid::from_raw(gid)),
    )?;
    let mode = if firmware { 0o444 } else { 0o600 };
    airlock_fs::publish_new(
        path,
        airlock_fs::ParentSymlinks::Reject,
        fs::Permissions::from_mode(mode),
        staged.into_temp_path(),
    )?;
    Ok(())
}

pub(crate) fn vfct(path: &Path) -> Result<Vec<u8>> {
    let data = read(path, 8 * 1024 * 1024)?;
    ensure!(data.len() >= 36, "AMD VFCT source is too short.");
    ensure!(
        &data[..4] == b"VFCT",
        "AMD VFCT source has the wrong ACPI signature."
    );
    ensure!(
        u32::from_le_bytes(data[4..8].try_into()?) as usize == data.len(),
        "AMD VFCT source length does not match its ACPI header."
    );
    ensure!(
        data.iter().fold(0u8, |sum, byte| sum.wrapping_add(*byte)) == 0,
        "AMD VFCT source has an invalid ACPI checksum."
    );
    Ok(data)
}

fn prompt(message: &str) -> Result<String> {
    // The upstream terminal helper restores echo on cancellation as well as
    // ordinary failures; the Airlock process never changes terminal settings.
    let result = Command::new("systemd-ask-password")
        .args(["--timeout=0", "--echo=no", "--emoji=no", message])
        .stdin(File::open("/dev/tty")?)
        .stderr(std::process::Stdio::inherit())
        .output()?;
    ensure!(result.status.success(), "Password entry was cancelled");
    let mut value = String::from_utf8(result.stdout)?;
    while value.ends_with(['\n', '\r']) {
        value.pop();
    }
    Ok(value)
}

pub(crate) fn password(insecure: bool) -> Result<String> {
    if insecure {
        println!("DEVELOPMENT MODE: using the literal password for dom0 and sys-gui.");
        return Ok("password".into());
    }

    File::open("/dev/tty").context(
        "Open a terminal for the password prompt, or explicitly use --insecure-dev-password",
    )?;
    let value = prompt("New local dom0 password (sys-gui uses password): ")?;
    ensure!(!value.is_empty(), "Password cannot be empty.");
    ensure!(value == prompt("Confirm password: ")?, "Passwords differ.");
    Ok(value)
}

fn chown_tree(root: &Path) -> Result<()> {
    rustix::fs::chownat(
        rustix::fs::CWD,
        root,
        Some(Uid::from_raw(1000)),
        Some(Gid::from_raw(100)),
        rustix::fs::AtFlags::SYMLINK_NOFOLLOW,
    )?;
    if fs::symlink_metadata(root)?.is_dir() {
        for entry in fs::read_dir(root)? {
            chown_tree(&entry?.path())?;
        }
    }
    Ok(())
}

impl Prepared {
    pub(crate) fn install(&self, root: &Path, selected: &device::Disk) -> Result<()> {
        root_only()?;
        let root = fs::canonicalize(root)?;
        ensure!(
            root != Path::new("/"),
            "Personalize offline, before the first USB boot."
        );
        device::check_mount(&root, Some(selected))?;
        let password_file = beneath(&root, Path::new("var/lib/airlock/usb/local-password.hash"))?;
        let repo_target = beneath(&root, Path::new("home/user/dev/airlock"))?;
        let key_target = beneath(&root, Path::new("home/user/.ssh/authorized_keys"))?;
        let vfct_target = beneath(&root, Path::new("var/lib/airlock/amd-lab/sys-gui.vfct"))?;
        for path in [&password_file, &repo_target, &key_target, &vfct_target] {
            ensure!(
                !path.try_exists()?,
                "Already personalized (or interrupted); refusing to overwrite data."
            );
        }

        fs::DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(password_file.parent().context("password parent")?)?;
        fs::create_dir_all(repo_target.parent().context("repo parent")?)?;
        if self.key.is_some() {
            fs::DirBuilder::new()
                .recursive(true)
                .mode(0o700)
                .create(key_target.parent().context("key parent")?)?;
        }

        self.source.checkout(&repo_target)?;

        if let Some(key) = &self.key {
            private_file(&key_target, key, 1000, 100, false)?;
        }
        private_file(&password_file, &self.password_hash, 0, 0, false)?;
        if let Some(data) = &self.firmware {
            fs::create_dir_all(vfct_target.parent().context("firmware parent")?)?;
            private_file(&vfct_target, data, 0, 0, true)?;
            println!(
                "Installed the machine-local AMD VFCT at /var/lib/airlock/amd-lab/sys-gui.vfct."
            );
        }

        chown_tree(&root.join("home/user"))?;
        if self.key.is_some() {
            fs::set_permissions(
                key_target.parent().context("key parent")?,
                fs::Permissions::from_mode(0o700),
            )?;
        }
        println!(
            "Personalized USB; writable repo at /home/user/dev/airlock ({commit}).",
            commit = self.source.commit
        );

        Ok(())
    }
}
