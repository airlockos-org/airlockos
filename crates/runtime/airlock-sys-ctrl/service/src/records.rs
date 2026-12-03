//! The Rust worker owns a separate versioned namespace. Legacy records stay
//! intact and are checked for active work before admitting a new submission.
use super::{Result, now};
use airlock_nix_core::{
    identity::JobId,
    job::{JobSnapshot, JobStatus},
    state::{OperationKind, OperationOwner, RecordPermissions, ResourceKey, StateStore},
};
use serde::{Deserialize, Deserializer, Serialize, de::DeserializeOwned};
use serde_json::Value;
use std::{
    collections::BTreeMap,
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

#[derive(Deserialize, Serialize)]
struct LegacyJob {
    /// Phase reported by the old worker, checked before allowing new work.
    status: JobStatus,
    /// Older writers could omit this ID. A present ID must match the record's directory.
    #[serde(
        default,
        deserialize_with = "legacy_request_id",
        skip_serializing_if = "Option::is_none"
    )]
    request_id: Option<JobId>,
    /// Additional Python worker evidence retained for the status viewer.
    #[serde(flatten)]
    details: BTreeMap<String, Value>,
}

fn legacy_request_id<'de, D: Deserializer<'de>>(
    decoder: D,
) -> std::result::Result<Option<JobId>, D::Error> {
    JobId::deserialize(decoder).map(Some)
}

pub(super) fn legacy() -> Result<Vec<(JobId, JobStatus)>> {
    let path = home()?.join(".local/share/airlock/controller/jobs");
    let mut result = Vec::new();
    if !path.exists() {
        return Ok(result);
    }

    for entry in fs::read_dir(path)? {
        let entry = entry?;
        let id: JobId = entry.file_name().to_str().unwrap_or("").parse()?;
        let job = read_legacy(&id, &entry.path().join("status.json"))?;
        result.push((id, job.status));
    }

    Ok(result)
}

pub(super) fn legacy_job(id: &JobId) -> Result<Value> {
    let mut job = read_legacy(
        id,
        &home()?
            .join(".local/share/airlock/controller/jobs")
            .join(id.as_str())
            .join("status.json"),
    )?;
    job.details
        .insert("record_format".into(), "legacy-python".into());
    Ok(serde_json::to_value(job)?)
}

fn read_legacy(id: &JobId, path: &Path) -> Result<LegacyJob> {
    let job: LegacyJob = airlock_nix_core::state::read_json(path, LIMIT)?;
    super::require(
        job.request_id
            .as_ref()
            .is_none_or(|recorded| recorded == id),
        "legacy job identity differs from filename",
    )?;
    Ok(job)
}

pub(super) fn record_path(name: &str) -> Result<PathBuf> {
    let _ = key(name)?;
    Ok(root()?.join("records").join(format!("{name}.json")))
}

pub(super) fn read_file<T: DeserializeOwned>(path: &Path) -> Result<T> {
    Ok(airlock_nix_core::state::read_json(path, LIMIT)?)
}
