//! Builder VMs combine an immutable package base with a private writable layer.
//! A saved base identity prevents persistent build outputs from silently moving
//! to an unrelated base; approved additive successors preserve those outputs.

#![warn(missing_docs)]
#![forbid(unsafe_code)]

mod base;

mod mounts;

mod paths;

mod start;

use airlock_nix_core::state::{OperationKind, OperationOwner, StateStore, read_json};
use anyhow::{Context, Result, ensure};
use paths::directory;
use serde::{Serialize, de::DeserializeOwned};
use std::{
    fs, io::Write, os::unix::fs::PermissionsExt, path::Path, process::Command, time::Duration,
};

/// Worker whose immutable base and private output are being attached.
#[derive(Clone, Copy)]
pub enum Role {
    /// User development worker.
    UsrAssistant,
    /// Controller build worker.
    SysCtrl,
}

impl Role {
    fn name(self) -> &'static str {
        match self {
            Self::UsrAssistant => "usr-assistant",
            Self::SysCtrl => "sys-ctrl",
        }
    }
}

/// Only startup can select the worker account, devices and Nix importer.
pub enum Operation<'a> {
    /// Attach a pinned store, then publish readiness for the worker.
    Start {
        /// Unprivileged owner of build output.
        user: &'a str,
        /// Immutable EROFS metadata device.
        store_device: &'a str,
        /// External data device selected for the metadata view.
        blob_device: &'a str,
        /// Nix registration loader installed in the worker.
        nix_store: &'a str,
    },
    /// Revoke readiness and unwind the recorded mount prefix.
    Stop,
}

/// Persistent and volatile roots locked together for one worker operation.
pub struct Store<'a> {
    /// Private writable state and its durable base identity.
    pub state: &'a Path,
    /// Mounts, journal and readiness for this boot.
    pub runtime: &'a Path,
    /// Role required by the pinned metadata.
    pub role: Role,
}

impl Store<'_> {
    /// Serialize both roots, including when the persistent directory must be archived.
    pub fn execute(&self, operation: Operation<'_>) -> Result<()> {
        directory(self.state)?;
        directory(self.runtime)?;
        ensure!(
            self.state != self.runtime
                && !self.state.starts_with(self.runtime)
                && !self.runtime.starts_with(self.state),
            "builder state and runtime must be separate directories"
        );
        directory(&self.runtime.join("operations"))?;
        let store = StateStore::initialize(&self.runtime.join("operations"))?;
        let _lock = store.try_operation(
            &"mount".parse()?,
            OperationOwner::new(
                format!("{role} builder store", role = self.role.name()),
                match operation {
                    Operation::Start { .. } => "Mount the authenticated base and writable output",
                    Operation::Stop => "Unmount while preserving private build output",
                }
                .into(),
                OperationKind::Maintenance,
            )?,
        )?;

        // This sibling remains in place when a cloned builder's state is archived.
        // It also serializes callers that accidentally select different runtimes.
        let state_lock_root = self.state.with_file_name(format!(
            ".{name}-operations",
            name = self
                .state
                .file_name()
                .context("state has no name")?
                .to_str()
                .context("invalid state name")?
        ));
        directory(&state_lock_root)?;
        let state_store = StateStore::initialize(&state_lock_root)?;
        let _state_lock = state_store.try_operation(
            &"mount".parse()?,
            OperationOwner::new(
                format!("{role} builder state", role = self.role.name()),
                "Protect the persistent upper layer across mount lifecycles".into(),
                OperationKind::Maintenance,
            )?,
        )?;

        let layout = mounts::Layout::new(self);
        match operation {
            Operation::Start {
                user,
                store_device,
                blob_device,
                nix_store,
            } => start::start(
                &layout,
                self.role,
                user,
                store_device,
                blob_device,
                nix_store,
            ),
            Operation::Stop => layout.stop(),
        }
    }
}

fn atomic(path: &Path, value: &(impl Serialize + ?Sized)) -> Result<()> {
    let mut bytes = serde_json::to_vec(value)?;
    bytes.push(b'\n');
    airlock_fs::replace(
        path,
        airlock_fs::ParentSymlinks::Follow,
        fs::Permissions::from_mode(0o644),
        |file| file.write_all(&bytes),
        || Ok(()),
    )?;
    Ok(())
}

fn read<T: DeserializeOwned>(path: &Path) -> Result<T> {
    Ok(read_json(path, 1024 * 1024)?)
}

fn command(program: &str, args: &[&str], input: Option<Vec<u8>>) -> Result<String> {
    let output = airlock_nix_core::runtime::process::run(
        Command::new(program).args(args),
        input,
        Some(Duration::from_secs(90)),
    )?
    .checked(program)?;
    Ok(String::from_utf8(output)?)
}

fn text(path: &Path) -> Result<&str> {
    path.to_str().context("non-UTF-8 builder path")
}
