//! Explicit development observations and disposable nested-machine validation.

use crate::state;
use airlock_machine_core::{
    development::{DevelopmentSnapshot, PoolAdmissionSmoke},
    model::{MANIFEST_SCHEMA, Manifest, Record, Selection, Topology},
};
use airlock_nix_core::{
    admission::AdmissionReceipt,
    configuration::record_digest,
    identity::{GitRevision, GuestName, LockHash},
};
use anyhow::{Context, Result, ensure};
use serde::{Deserialize, Serialize, de::DeserializeOwned};
use serde_json::Value;
use std::{
    fs,
    path::{Path, PathBuf},
    time::{Duration, Instant},
};

pub(crate) fn snapshot() -> Result<DevelopmentSnapshot> {
    let selection = Path::new("/var/lib/airlock/machine/selection.json");
    let chosen: Option<Selection> = state::optional(selection)?;
    let manifest: Option<Manifest> = chosen
        .map(|selection| state::read(&selection.release.as_path().join("release.json")))
        .transpose()?;
    ensure!(
        manifest
            .as_ref()
            .is_none_or(|manifest| manifest.schema == MANIFEST_SCHEMA),
        "unsupported selected release schema"
    );
    let topology: Value = state::read(Path::new("/var/lib/airlock/system/current-topology.json"))?;
    let topology_hash = record_digest(&topology)?;
    Ok(DevelopmentSnapshot {
        host: state::host()?,
        profile: state::profile()?,
        dev_mode: Path::new("/etc/airlock/dev-mode").exists(),
        boot: state::configuration(Path::new("/etc/airlock/boot-source.json"))?,
        manifest,
        topology,
        topology_hash,
    })
}

/// Only the disposable profile check below can authorize nested VM execution.
pub(crate) struct Smoke(
    // Private proof of the root and disposable-profile checks.
    (),
);

fn final_json<T: DeserializeOwned>(text: &str) -> Result<T> {
    for (offset, _) in text.match_indices('{') {
        if let Ok(value) = serde_json::from_str(&text[offset..]) {
            return Ok(value);
        }
    }
    anyhow::bail!("command did not finish with a JSON object")
}

fn quote(value: &str) -> String {
    format!("'{escaped}'", escaped = value.replace('\'', "'\\''"))
}

pub(crate) fn pool_smoke() -> Result<PoolAdmissionSmoke> {
    ensure!(
        rustix::process::geteuid().is_root(),
        "nested admission smoke requires root"
    );
    ensure!(
        Path::new("/etc/airlock/dev-mode").is_file()
            && fs::read_to_string("/etc/airlock/machine-profile")?.trim()
                == "vm-pool-admission-test",
        "pool smoke is restricted to the disposable vm-pool-admission-test profile"
    );
    let smoke = Smoke(());
    smoke.start_assistant()?;
    let deadline = Instant::now() + Duration::from_secs(240);
    loop {
        if smoke.vm("printf ready", 30).is_ok_and(|s| s == "ready") {
            break;
        }
        ensure!(
            Instant::now() < deadline,
            "usr-assistant qrexec did not become ready"
        );
        std::thread::sleep(Duration::from_secs(3));
    }
    let topology: Value = state::read(Path::new("/var/lib/airlock/system/current-topology.json"))?;
    let configuration = Topology::deserialize(&topology)?;
    let assistant: GuestName = "usr-assistant".parse()?;
    let guest = configuration
        .domains
        .get(&assistant)
        .context("assistant missing from current topology")?;
    let backend = guest.backend.nixos()?;
    let system = &guest.backend.system.source;
    let closure = "/home/user/.local/share/airlock/pool-admission-smoke/closure";
    let sentinel = "airlock-pool-admission-private-data";
    let script = format!(
        r#"set -eu
mkdir -p {closure}
printf '%s\n' {sentinel} > /home/user/.airlock-pool-admission-sentinel
nix-store -qR {system} > {closure}/store-paths
airlock-internal artifact send --domain usr-assistant --system {system} --closure-source {closure} --root-source {root} --kernel-name {kernel} --source-revision {revision} --lock-hash {lock_hash} --physical-store-root /nix/store --nix /run/current-system/sw/bin/nix --nix-store /"#,
        system = quote(system.as_str()),
        root = quote(backend.root.source.as_str()),
        kernel = quote(&backend.kernel.name),
        revision = "1".repeat(40),
        lock_hash = "2".repeat(64),
    );
    let admission: AdmissionReceipt = final_json(&smoke.vm(&script, 3600)?)?;
    ensure!(
        admission.domain == assistant
            && admission.system == *system
            && !admission.activated
            && admission.retained,
        "unexpected admission result"
    );
    let work = Path::new("/var/lib/airlock/pool-admission-smoke/release");
    fs::create_dir_all(work)?;
    // Preserve the original topology and the disposable command's local path spelling.
    let mut updated = topology;
    updated["domains"]["usr-assistant"]["backend"]["store"]["source"] = Value::from(closure);
    state::save(&work.join("topology.json"), &updated)?;
    #[derive(Serialize)]
    #[serde(rename_all = "camelCase")]
    struct SmokeRelease {
        /// Machine release envelope expected by the administrative apply command.
        schema: &'static str,
        /// Development profile used only by the pool admission smoke operation.
        profile: &'static str,
        /// Running system retained as the host baseline.
        host: PathBuf,
        /// Setup program supplied by the running system.
        setup: PathBuf,
        /// Fixed revision used by the development-only transport.
        revision: GitRevision,
        /// Fixed dependency identity used by the development-only transport.
        lock_hash: LockHash,
    }

    state::save(
        &work.join("release.json"),
        &SmokeRelease {
            schema: MANIFEST_SCHEMA,
            profile: "vm-pool-admission-test",
            host: fs::canonicalize("/run/current-system")?,
            setup: fs::canonicalize("/run/current-system/sw/bin/airlock-setup-config")?,
            revision: "1".repeat(40).parse()?,
            lock_hash: "2".repeat(64).parse()?,
        },
    )?;
    let apply: Record = final_json(&smoke.apply(work)?)?;
    ensure!(
        smoke.vm("cat /home/user/.airlock-pool-admission-sentinel", 180)? == sentinel,
        "private sentinel did not survive coordinator apply"
    );
    let rollback: Record = final_json(&smoke.rollback()?)?;
    ensure!(
        smoke.vm("cat /home/user/.airlock-pool-admission-sentinel", 180)? == sentinel,
        "private sentinel did not survive coordinator rollback"
    );
    Ok(PoolAdmissionSmoke {
        schema: PoolAdmissionSmoke::SCHEMA.into(),
        status: "passed".into(),
        admission,
        apply_phase: apply.progress.phase,
        rollback_phase: rollback.progress.phase,
        sentinel_preserved: true,
    })
}
