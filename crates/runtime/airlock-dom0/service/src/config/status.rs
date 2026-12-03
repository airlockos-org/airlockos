//! Read-only compatibility status: intended configuration, persisted progress and runtime observations stay distinct.

use crate::{process::Runner, setup_config::report};
use airlock_nix_core::{
    Error,
    configuration::system::{ApplyReceipt, PlanAction, RebootEvidence, SwitchAction},
};
use anyhow::{Context, Result, ensure};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::{
    collections::BTreeSet,
    fs,
    path::{Path, PathBuf},
    time::Duration,
};

/// Select the existing nonempty environment override without evaluating its contents.
fn path(key: &str, fallback: impl AsRef<Path>) -> PathBuf {
    std::env::var_os(key)
        .filter(|value| !value.is_empty())
        .map(PathBuf::from)
        .unwrap_or_else(|| fallback.as_ref().into())
}

/// Missing or invalid informational records remain null, never reconstructed authority.
fn read(path: &Path) -> Value {
    airlock_nix_core::state::read_json(path, 32 * 1024 * 1024).unwrap_or(Value::Null)
}

/// Treat an absent host record as missing evidence and preserve errors from present records.
fn read_host(path: &Path) -> Result<Value> {
    match airlock_nix_core::state::read_json(path, 32 * 1024 * 1024) {
        Ok(value) => Ok(value),
        Err(Error::Io { source, .. }) if source.kind() == std::io::ErrorKind::NotFound => {
            Ok(Value::Null)
        }
        Err(error) => Err(error.into()),
    }
}

/// Literal and resolved filesystem identities of a host profile or running system.
#[derive(Serialize)]
struct LinkObservation {
    /// Configured link path.
    path: PathBuf,
    /// Literal link destination, or an empty path when unavailable.
    target: PathBuf,
    /// Canonical path of the observed destination, or an empty path when unavailable.
    resolved_target: PathBuf,
}

impl LinkObservation {
    /// Observe both link identities without substituting a target when inspection fails.
    fn observe(path: PathBuf) -> Self {
        Self {
            target: fs::read_link(&path).unwrap_or_default(),
            resolved_target: fs::canonicalize(&path).unwrap_or_default(),
            path,
        }
    }
}

/// Reboot requirements that were not cleared by the host currently running.
#[derive(Serialize)]
struct PendingReboot {
    /// Whether reboot work is still reported.
    required: bool,
    /// Outstanding planned operations.
    actions: Vec<PlanAction>,
    /// Explanations for the outstanding requirements.
    reasons: Vec<String>,
}

impl PendingReboot {
    /// Resolve partial legacy fields, preferring the current plan over the last activation.
    fn observe(current: &RebootEvidence, last: &RebootEvidence, active: bool) -> Self {
        let requested = current
            .reboot_actions
            .as_deref()
            .or(last.reboot_actions.as_deref())
            .unwrap_or(&[]);
        let actions: Vec<_> = requested
            .iter()
            .filter(|action| !(active && action.is_host_boot()))
            .cloned()
            .collect();
        let required_flag = current
            .reboot_required
            .or(last.reboot_required)
            .unwrap_or(false);
        let prior_reasons = current
            .reboot_reasons
            .as_deref()
            .or(last.reboot_reasons.as_deref())
            .unwrap_or(&[]);
        let reasons = if !actions.is_empty() {
            actions
                .iter()
                .filter_map(|action| action.reason.clone())
                .collect()
        } else if required_flag && requested.is_empty() {
            prior_reasons.to_vec()
        } else {
            Vec::new()
        };
        Self {
            required: !actions.is_empty()
                || (required_flag && requested.is_empty() && !prior_reasons.is_empty()),
            actions,
            reasons,
        }
    }
}

/// Observations shared with boot verification before formatting its diagnostic document.
pub(super) struct StatusSnapshot {
    /// Existing external configuration status presentation.
    pub(super) document: Value,
    /// Current selection of the host NixOS profile.
    host: LinkObservation,
    /// Actual running NixOS system.
    running: LinkObservation,
    /// Candidate source recorded by the most recent apply attempt.
    last_source: Option<PathBuf>,
    /// Reboot work reported by the observed plan and host state.
    pending_reboot: PendingReboot,
}

/// Restart evidence present in native and compatibility setup reports.
#[derive(Default, Deserialize)]
struct RestartObservation {
    /// Explicit pending-work flag, if the report included one.
    restart_required: Option<bool>,
    /// Deferred VM operations, independent of the reported flag.
    restart_actions: Option<Vec<report::SetupEvent>>,
}

/// Return stable unique nonempty reason or guest strings from restart observations.
fn unique<'a>(
    actions: &'a [report::SetupEvent],
    field: impl Fn(&'a report::SetupEvent) -> Option<&'a str>,
) -> Vec<String> {
    actions
        .iter()
        .filter_map(field)
        .filter(|value| !value.is_empty())
        .map(str::to_owned)
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect()
}

/// Produce the existing status schema without using observations to grant control authority.
pub(super) fn observe() -> Result<StatusSnapshot> {
    let logs = path("AIRLOCK_LOG_DIR", "/var/log/airlock");
    let state = path("AIRLOCK_SYSTEM_STATE_DIR", "/var/lib/airlock/system");
    let boot_path = path(
        "AIRLOCK_CONFIG_STATUS_BOOT_TOPOLOGY_JSON",
        "/etc/airlock/qubes-topology.json",
    );
    let current_path = path(
        "AIRLOCK_CONFIG_STATUS_CURRENT_TOPOLOGY_JSON",
        state.join("current-topology.json"),
    );
    let boot = crate::state::configuration(&boot_path).unwrap_or(Value::Null);
    let current = read(&current_path);
    let (topology_path, topology_source, topology) = if let Some(override_path) =
        std::env::var_os("AIRLOCK_CONFIG_STATUS_TOPOLOGY_JSON").filter(|value| !value.is_empty())
    {
        let path = PathBuf::from(override_path);
        let value = crate::state::configuration(&path).unwrap_or(Value::Null);
        (path, "override", value)
    } else if !current.is_null() {
        (current_path.clone(), "current", current.clone())
    } else {
        (boot_path.clone(), "boot", boot.clone())
    };
    let setup_path = path(
        "AIRLOCK_CONFIG_STATUS_SETUP_JSON",
        logs.join("setup-config.json"),
    );
    let current_setup_path = path(
        "AIRLOCK_CONFIG_STATUS_CURRENT_SETUP_JSON",
        state.join("current-setup.json"),
    );
    let setup_log = read(&setup_path);
    let current_setup = read(&current_setup_path);
    let (setup_source, setup) = if !setup_log.is_null() {
        ("log", &setup_log)
    } else {
        ("current", &current_setup)
    };
    let apply_path = path(
        "AIRLOCK_CONFIG_STATUS_APPLY_JSON",
        logs.join("config-apply.json"),
    );
    let apply = read(&apply_path);
    let plan = read_host(&state.join("current-plan.json"))?;
    let last = read_host(&state.join("last-apply.json"))?;
    let profile = LinkObservation::observe(path(
        "AIRLOCK_CONFIG_STATUS_SYSTEM_PROFILE",
        "/nix/var/nix/profiles/airlock-system",
    ));
    let host = LinkObservation::observe(path(
        "AIRLOCK_CONFIG_STATUS_HOST_SYSTEM_PROFILE",
        "/nix/var/nix/profiles/system",
    ));
    let running = LinkObservation::observe(path(
        "AIRLOCK_CONFIG_STATUS_RUN_CURRENT_SYSTEM",
        "/run/current-system",
    ));
    let active = !host.resolved_target.as_os_str().is_empty()
        && host.resolved_target == running.resolved_target;
    let current_reboot = Option::<RebootEvidence>::deserialize(&plan)
        .context("invalid current host plan")?
        .unwrap_or_default();
    let last_apply = Option::<ApplyReceipt>::deserialize(&last)
        .context("invalid last host activation receipt")?;
    let empty_reboot = RebootEvidence::default();
    let last_reboot = last_apply
        .as_ref()
        .map_or(&empty_reboot, |record| &record.reboot);
    let pending = PendingReboot::observe(&current_reboot, last_reboot, active);
    let restarts = RestartObservation::deserialize(setup).unwrap_or_default();
    let actions = restarts.restart_actions.unwrap_or_default();
    let pending_restarts = json!({
        "required":restarts.restart_required.unwrap_or(false) || !actions.is_empty(),
        "actions":actions,
        "domains":unique(&actions, |event| event.domain.as_deref()),
        "reasons":unique(&actions, |event| event.reason.as_deref()),
    });
    let last_source = last_apply
        .as_ref()
        .and_then(|record| record.activation.host_system_source.as_deref());
    let staged = if pending.required {
        last_source.unwrap_or(&host.resolved_target)
    } else {
        Path::new("")
    };
    let activation = last_apply.as_ref().map(|record| &record.activation);
    let generation = json!({
        "active":active,"current_source":running.resolved_target,"staged_source":staged,
        "profile":host,"running":running,"pending_reboot":pending,
        "last_apply":{
            "status":last_apply.as_ref().map(|record| record.status),
            "host_system_status":activation.and_then(|value| value.host_system_status),
            "source":last_source.unwrap_or(Path::new("")),
            "source_physical":activation.and_then(|value| value.host_system_source_physical.as_deref()).unwrap_or(Path::new("")),
            "switch_action":activation.and_then(|value| value.host_system_switch_action).map_or("", SwitchAction::as_str),
            "reboot_required":last_reboot.reboot_required.unwrap_or(false),
        },
    });
    let qvm = path("AIRLOCK_QVM_LS_BIN", "qvm-ls");
    let exists = if qvm.components().count() > 1 {
        qvm.is_file()
    } else {
        std::env::split_paths(&std::env::var_os("PATH").unwrap_or_default())
            .any(|directory| directory.join(&qvm).is_file())
    };
    let (qvm_status, domains) = if exists {
        match Runner::default().capture(
            &qvm,
            &[
                "--raw-data".into(),
                "--fields".into(),
                "NAME,CLASS,STATE,TEMPLATE,LABEL".into(),
                "--no-spinner".into(),
            ],
            Duration::from_secs(60),
            &[],
        ) {
            Ok(output) if output.status.success() && !output.limited => {
                let domains=String::from_utf8(output.stdout)?.lines().filter(|line|!line.is_empty()).map(|line|{let cols=line.split('|').collect::<Vec<_>>();json!({"name":cols[0],"class":cols.get(1).copied().unwrap_or(""),"state":cols.get(2).copied().unwrap_or(""),"template":cols.get(3).copied().unwrap_or(""),"label":cols.get(4).copied().unwrap_or("")})}).collect::<Vec<_>>();
                ("ok", domains)
            }
            _ => ("failed", Vec::new()),
        }
    } else {
        ("missing", Vec::new())
    };
    let managed = domains
        .iter()
        .filter(|domain| {
            domain["name"]
                .as_str()
                .is_some_and(|name| topology["domains"].get(name).is_some())
        })
        .cloned()
        .collect::<Vec<_>>();
    let keys = |key: &str| {
        topology[key]
            .as_object()
            .map(|values| values.keys().cloned().collect::<Vec<_>>())
            .unwrap_or_default()
    };
    let policy = path(
        "AIRLOCK_QUBES_POLICY_DIR",
        "/var/lib/airlock/qubes-policy.d",
    )
    .join(path(
        "AIRLOCK_QUBES_MANAGED_POLICY_FILE",
        "90-airlock.policy",
    ));
    let policy_text = fs::read_to_string(&policy).ok();
    let rule_count = policy_text
        .as_deref()
        .unwrap_or("")
        .lines()
        .filter(|line| {
            let line = line.trim();
            !line.is_empty() && !line.starts_with('#')
        })
        .count();
    let status = if apply["status"] == "passed" {
        "applied"
    } else if setup["status"] == "passed" {
        "setup"
    } else if !topology.is_null() {
        "declared"
    } else {
        "unknown"
    };
    let document = json!({
        "schema":"airlock.config-status.v1", "status":status, "host_generation":generation,
        "paths":{
            "topology":topology_path, "boot_topology":boot_path, "current_topology":current_path,
            "setup":setup_path, "current_setup":current_setup_path, "apply":apply_path,
            "system_state_dir":state, "qrexec_policy_file":policy,
        },
        "topology":{
            "source":topology_source, "present":!topology.is_null(), "boot_present":!boot.is_null(),
            "current_present":!current.is_null(), "domain_names":keys("domains"),
            "template_names":keys("templates"), "kernel_names":keys("kernels"),
            "qrexec_policy_rule_count":topology["qrexec_policy"]["rules"].as_array().map(Vec::len).unwrap_or(0),
        },
        "qvm":{"available":qvm_status=="ok", "status":qvm_status, "domains":domains, "managed_domains":managed},
        "qrexec_policy":{"file":policy, "exists":policy_text.is_some(), "rule_count":rule_count},
        "pending_reboot":pending, "pending_vm_restarts":pending_restarts,
        "deployment":{
            "current":read(&state.join("current-deployment.json")),
            "last_attempt":read(&state.join("last-deployment.json")),
            "current_apply":read(&state.join("current-config-apply.json")),
            "last_apply_result":read(&state.join("last-config-apply.json")),
        },
        "setup":setup, "setup_source":setup_source, "setup_log":setup_log, "current_setup":current_setup,
        "apply":apply,
        "system":{
            "state_dir":state, "current_system":read(&state.join("current-system.json")),
            "current_plan":plan, "pending_reboot":pending, "host_generation":generation, "last_apply":last,
            "profile":profile.path, "profile_target":profile.target, "profile_resolved_target":profile.resolved_target,
            "host_system_profile":host.path, "host_system_profile_target":host.target,
            "host_system_profile_resolved_target":host.resolved_target, "run_current_system":running.path,
            "run_current_system_target":running.target, "run_current_system_resolved_target":running.resolved_target,
        },
    });
    Ok(StatusSnapshot {
        document,
        host,
        running,
        last_source: last_source.map(Path::to_path_buf),
        pending_reboot: pending,
    })
}

/// Check selected, running and pending-reboot state without mutating the machine.
pub(super) fn boot_verify() -> Result<()> {
    let logs = path("AIRLOCK_LOG_DIR", "/var/log/airlock");
    fs::create_dir_all(&logs)?;
    let mut observation = None;
    let mut expected = path("AIRLOCK_EXPECTED_HOST_SYSTEM_SOURCE", "");
    let marker = fs::read_to_string("/etc/airlock/inside-config-applied-message").ok();
    if let Some(marker) = &marker {
        fs::write(logs.join("config-boot-verify-marker.log"), marker)?;
    }
    let result: Result<()> = (|| {
        let status = observation.insert(observe()?);
        report::save(
            &logs.join("config-boot-verify-status.json"),
            &status.document,
        )?;
        if expected.as_os_str().is_empty() {
            expected = status.last_source.clone().unwrap_or_default();
        }
        ensure!(
            !expected.as_os_str().is_empty(),
            "expected host system source is empty"
        );
        ensure!(
            status.host.resolved_target.as_os_str() == expected.as_os_str(),
            "host system profile does not point at expected generation"
        );
        ensure!(
            status.running.resolved_target.as_os_str() == expected.as_os_str(),
            "running system does not point at expected generation"
        );
        ensure!(
            !status.pending_reboot.required,
            "config status still reports a pending reboot"
        );
        let message = std::env::var("AIRLOCK_EXPECTED_APPLIED_MESSAGE").unwrap_or_default();
        ensure!(
            message.is_empty()
                || marker
                    .as_deref()
                    .is_some_and(|marker| marker.lines().any(|line| line == message)),
            "inside-config marker did not match expected message"
        );
        Ok(())
    })();
    let status = observation.as_ref();
    let record = json!({
        "schema":"airlock.config-boot-verify.v1", "status":if result.is_ok(){"passed"}else{"failed"},
        "reason":result.as_ref().map(|()|"running dom0 booted into the staged NixOS generation".to_owned()).unwrap_or_else(|error|format!("{error:#}")),
        "expected_host_system_source":expected,
        "last_apply_host_system_source":status.and_then(|status| status.last_source.as_deref()).unwrap_or(Path::new("")),
        "host_system_profile_resolved_target":status.map(|status| status.host.resolved_target.as_path()).unwrap_or(Path::new("")),
        "run_current_system_resolved_target":status.map(|status| status.running.resolved_target.as_path()).unwrap_or(Path::new("")),
        "pending_reboot":status.map(|status| &status.pending_reboot),
        "status_json":status.map(|status| &status.document), "marker":marker,
    });
    report::save(&logs.join("config-boot-verify.json"), &record)?;
    println!("{record}");
    result
}
