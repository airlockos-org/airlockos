//! Persist and load records owned by the controller worker.
use super::{Result, now};
use airlock_nix_core::{
    identity::JobId,
    job::JobSnapshot as Snapshot,
    state::{OperationKind, OperationOwner, RecordPermissions, ResourceKey, StateStore},
};
use serde::{Serialize, de::DeserializeOwned};
use std::{
    fs,
    os::unix::fs::DirBuilderExt,
    path::{Path, PathBuf},
};

pub(super) const LIMIT: u64 = 32 * 1024 * 1024;

pub(super) use super::home;

pub(super) fn root() -> Result<PathBuf> {
    Ok(home()?.join(".local/share/airlock/controller/rust-v1"))
}

pub(super) fn initialize() -> Result<StateStore> {
    let root = root()?;
    fs::DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(&root)?;
    Ok(StateStore::initialize(&root)?)
}

pub(super) fn owner(name: &str, reason: &str, kind: OperationKind) -> Result<OperationOwner> {
    Ok(OperationOwner::new(
        name.to_owned(),
        reason.to_owned(),
        kind,
    )?)
}

pub(super) fn key(name: &str) -> Result<ResourceKey> {
    Ok(name.parse()?)
}

pub(super) fn save<T: Serialize + DeserializeOwned>(
    store: &StateStore,
    name: &str,
    value: &T,
) -> Result<()> {
    let record = store.record::<T>(key(name)?, LIMIT)?;
    let mut writer = record.try_write(owner(
        "Controller worker",
        "Publish this worker's durable record",
        OperationKind::Review,
    )?)?;

    let before = writer.read()?;
    writer.commit(&before, value, RecordPermissions::Private)?;
    Ok(())
}

pub(super) fn read_owned<T: DeserializeOwned>(name: &str) -> Result<T> {
    Ok(airlock_nix_core::state::read_json(
        &root()?.join("records").join(format!("{name}.json")),
        LIMIT,
    )?)
}

pub(super) fn job_key(id: &JobId) -> String {
    format!("job-{id}")
}

/// Controller snapshot persisted by the job worker.
pub(super) type JobSnapshot = Snapshot<airlock_machine_core::controller_job::Outcome>;

pub(super) fn job(id: &JobId) -> Result<JobSnapshot> {
    let job: JobSnapshot = read_owned(&job_key(id))?;
    super::require(
        job.request_id() == id,
        "job record identity differs from requested ID",
    )?;
    Ok(job)
}

pub(super) fn save_job(store: &StateStore, job: &mut JobSnapshot) -> Result<()> {
    job.record_update(now())?;
    save(store, &job_key(job.request_id()), job)
}

pub(super) fn names(prefix: &str) -> Result<Vec<String>> {
    let mut names = Vec::new();
    for entry in fs::read_dir(root()?.join("records"))? {
        let entry = entry?;
        let name = entry.file_name();
        let name = name
            .to_str()
            .ok_or_else(|| super::Error::Message("invalid record filename".into()))?;
        if name.starts_with(prefix) && name.ends_with(".json") {
            names.push(name.trim_end_matches(".json").to_owned());
        }
    }

    names.sort();
    Ok(names)
}

pub(super) fn record_path(name: &str) -> Result<PathBuf> {
    let _ = key(name)?;
    Ok(root()?.join("records").join(format!("{name}.json")))
}

pub(super) fn read_file<T: DeserializeOwned>(path: &Path) -> Result<T> {
    Ok(airlock_nix_core::state::read_json(path, LIMIT)?)
}

pub(crate) fn operation_key() -> Result<ResourceKey> {
    key("controller")
}

pub(crate) fn name(grant: &crate::review::Grant, kind: &str) -> String {
    format!("{kind}-{}", grant.header().revision)
}
