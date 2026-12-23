//! Bounded command capture and atomic local developer records.

use airlock_nix_core::runtime::process;
use anyhow::{Result, ensure};
use serde::Deserialize;
use sha2::{Digest, Sha256};
use std::{
    fs::{self, File, OpenOptions},
    io::{Read, Write},
    os::unix::fs::{OpenOptionsExt, PermissionsExt},
    path::Path,
    process::Command,
    time::Duration,
};

/// Fields from `qemu-img info --output=json` used to identify a disk and its backing file.
#[derive(Deserialize)]
pub(crate) struct QemuImageInfo {
    /// Filename reported for the layer being inspected.
    pub(crate) filename: String,
    /// Format of the layer, required before creating an overlay that refers to it.
    pub(crate) format: Option<String>,
    /// Resolved backing location when QEMU supplies one.
    #[serde(rename = "full-backing-filename")]
    pub(crate) full_backing: Option<String>,
    /// Header's backing location, which may be relative to the named layer.
    #[serde(rename = "backing-filename")]
    pub(crate) backing: Option<String>,
}

pub(crate) fn output(command: &mut Command) -> Result<Vec<u8>> {
    Ok(process::run(command, None, None)?.checked("development helper")?)
}

pub(crate) fn text(command: &mut Command) -> Result<String> {
    Ok(String::from_utf8(output(command)?)?.trim().to_owned())
}

pub(crate) fn input(command: &mut Command, bytes: Vec<u8>, timeout: Duration) -> Result<Vec<u8>> {
    Ok(process::run(command, Some(bytes), Some(timeout))?.checked("development helper")?)
}

pub(crate) fn git(root: &Path, arguments: &[&str]) -> Result<String> {
    text(Command::new("git").arg("-C").arg(root).args(arguments))
}

pub(crate) fn digest(data: &[u8]) -> String {
    format!("{:x}", Sha256::digest(data))
}

pub(crate) fn regular(path: &Path) -> Result<File> {
    let file = OpenOptions::new()
        .read(true)
        .custom_flags((rustix::fs::OFlags::NONBLOCK | rustix::fs::OFlags::NOFOLLOW).bits() as i32)
        .open(path)?;
    ensure!(
        file.metadata()?.is_file(),
        "expected a regular source artifact: {}",
        path.display()
    );
    Ok(file)
}

pub(crate) fn hash(path: &Path) -> Result<String> {
    let mut file = regular(path)?;
    let mut digest = Sha256::new();
    let mut bytes = [0; 65536];

    loop {
        let size = file.read(&mut bytes)?;
        if size == 0 {
            break;
        }
        digest.update(&bytes[..size]);
    }

    Ok(format!("{:x}", digest.finalize()))
}

pub(crate) fn json<T: serde::de::DeserializeOwned>(path: &Path) -> Result<T> {
    Ok(airlock_nix_core::state::read_json(path, 32 * 1024 * 1024)?)
}

/// Open a stable private coordination file. Callers choose the lock mode.
pub(crate) fn lock_file(path: &Path) -> Result<File> {
    use std::os::unix::fs::MetadataExt;
    let lock = OpenOptions::new()
        .create(true)
        .append(true)
        .read(true)
        .custom_flags((rustix::fs::OFlags::NOFOLLOW | rustix::fs::OFlags::NONBLOCK).bits() as i32)
        .mode(0o600)
        .open(path)?;
    let meta = lock.metadata()?;
    ensure!(
        meta.is_file() && meta.nlink() == 1 && meta.uid() == rustix::process::geteuid().as_raw(),
        "invalid lock at {}",
        path.display()
    );
    Ok(lock)
}

/// A previous attempt cannot supply evidence for a new run.
pub(crate) fn invalidate(path: &Path) -> Result<()> {
    match fs::remove_file(path) {
        Ok(()) => airlock_fs::sync_published_parent(path)?,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => (),
        Err(error) => return Err(error.into()),
    }
    Ok(())
}

pub(crate) fn atomic(path: &Path, bytes: &[u8]) -> Result<()> {
    atomic_with(path, |file| file.write_all(bytes))
}

/// Stream a private development artifact without buffering it in memory.
pub(crate) fn atomic_with(
    path: &Path,
    write: impl FnOnce(&mut File) -> std::io::Result<()>,
) -> Result<()> {
    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    fs::create_dir_all(parent)?;

    airlock_fs::replace(
        path,
        airlock_fs::ParentSymlinks::Follow,
        fs::Permissions::from_mode(0o600),
        write,
        || Ok(()),
    )?;
    Ok(())
}

pub(crate) fn record(path: &Path, value: &impl serde::Serialize) -> Result<()> {
    let mut bytes = serde_json::to_vec_pretty(value)?;
    bytes.push(b'\n');
    atomic(path, &bytes)
}

pub(crate) fn print(value: &impl serde::Serialize) -> Result<()> {
    serde_json::to_writer(std::io::stdout().lock(), value)?;
    println!();
    Ok(())
}

pub(crate) fn quote(text: &str) -> String {
    format!("'{}'", text.replace('\'', "'\\''"))
}

pub(crate) fn join(words: &[impl AsRef<str>]) -> String {
    words
        .iter()
        .map(|s| quote(s.as_ref()))
        .collect::<Vec<_>>()
        .join(" ")
}

#[test]
fn shell_arguments_preserve_empty_words_and_quotes() {
    let words = ["", "a b", "it's", "$HOME"];
    let expected = r"'' 'a b' 'it'\''s' '$HOME'";
    assert_eq!(join(&words), expected);
    assert_eq!(join(&words.map(String::from)), expected);
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::MetadataExt;

    /// A stream that stops halfway must leave the previous private record intact.
    #[test]
    fn interrupted_development_record_preserves_previous_bytes() -> Result<()> {
        let root = tempfile::tempdir()?;
        let path = root.path().join("launch.json");
        atomic(&path, b"old")?;
        let result = atomic_with(&path, |file| {
            file.write_all(b"partial")?;
            Err(std::io::Error::other("interrupted stream"))
        });
        assert!(result.is_err());
        assert_eq!(fs::read(&path)?, b"old");
        assert_eq!(fs::metadata(path)?.mode() & 0o777, 0o600);
        Ok(())
    }
}
