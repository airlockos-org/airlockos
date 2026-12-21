//! Gather status inputs under the configuration reader lock and record unavailable diagnostics.

use super::*;

use crate::config::{Generation, current};

/// Treat an absent host record as missing evidence and preserve errors from present records.
pub(super) fn record<T: DeserializeOwned>(path: &Path) -> Result<Option<T>> {
    match airlock_nix_core::state::read_json(path, 32 * 1024 * 1024) {
        Ok(value) => Ok(Some(value)),
        Err(Error::Io { source, .. }) if source.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(error) => Err(error.into()),
    }
}

/// Optional diagnostics may be absent. A present but unreadable source
/// remains visible even when an alternate observation is available.
#[derive(Default)]
pub(super) struct Issues(
    // Paths that could not supply their advertised evidence.
    Vec<PathBuf>,
);

impl Issues {
    fn optional<T>(&mut self, path: &Path, result: Result<Option<T>>) -> Option<T> {
        match result {
            Ok(value) => value,
            Err(_) => {
                self.0.push(path.to_owned());
                None
            }
        }
    }

    pub(super) fn read<T: DeserializeOwned>(&mut self, path: &Path) -> Option<T> {
        self.optional(path, record(path))
    }

    fn topology(&mut self, path: &Path) -> Option<TopologyObservation> {
        self.optional(path, crate::state::optional_configuration(path))
    }

    fn policy(&mut self, path: &Path) -> Option<String> {
        match fs::read_to_string(path) {
            Ok(text) => Some(text),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => None,
            Err(_) => {
                self.0.push(path.to_owned());
                None
            }
        }
    }
}

fn domains() -> Result<Inventory> {
    Ok(match Runner::config_domains() {
        Some(result) => match result {
            Ok(output) if output.status.success() && !output.limited => {
                let domains = String::from_utf8(output.stdout)?
                    .lines()
                    .filter(|line| !line.is_empty())
                    .map(QvmDomain::from_row)
                    .collect::<Vec<_>>();
                Inventory::Observed(domains)
            }
            _ => Inventory::Failed,
        },
        None => Inventory::Missing,
    })
}

fn deployment(state: &Path) -> Result<DeploymentEvidence> {
    Ok(DeploymentEvidence {
        current: record(&state.join("current-deployment.json"))?,
        last_attempt: record(&state.join("last-deployment.json"))?,
        current_apply: record(&state.join("current-config-apply.json"))?,
        last_apply_result: record(&state.join("last-config-apply.json"))?,
    })
}

pub(super) fn collect() -> Result<Snapshot> {
    let mut issues = Issues::default();
    let logs = path("AIRLOCK_LOG_DIR", "/var/log/airlock");
    let state = path("AIRLOCK_SYSTEM_STATE_DIR", "/var/lib/airlock/system");
    let guard = if state.try_exists()? {
        let guard = fs::File::open(&state)?;
        guard
            .try_lock_shared()
            .context("configuration update in progress")?;
        for group in [current::GROUP, "current", "last"] {
            ensure!(
                !state.join(format!("{group}.pending")).try_exists()?,
                "incomplete {group} publication"
            );
        }
        Some(guard)
    } else {
        None
    };
    let boot_path = path(
        "AIRLOCK_CONFIG_STATUS_BOOT_TOPOLOGY_JSON",
        "/etc/airlock/qubes-topology.json",
    );
    let current_path = path(
        "AIRLOCK_CONFIG_STATUS_CURRENT_TOPOLOGY_JSON",
        state.join(current::TOPOLOGY),
    );

    let boot = issues.topology(&boot_path);
    let current = issues.read(&current_path);
    let requested = std::env::var_os("AIRLOCK_CONFIG_STATUS_TOPOLOGY_JSON")
        .filter(|value| !value.is_empty())
        .map(|path| {
            let path = PathBuf::from(path);
            let value = issues.topology(&path);
            Source { path, value }
        });
    let setup_path = path(
        "AIRLOCK_CONFIG_STATUS_SETUP_JSON",
        logs.join(Generation::Setup.receipt()),
    );
    let current_setup_path = path(
        "AIRLOCK_CONFIG_STATUS_CURRENT_SETUP_JSON",
        state.join(current::REPORT),
    );
    let apply_path = path(
        "AIRLOCK_CONFIG_STATUS_APPLY_JSON",
        logs.join("config-apply.json"),
    );

    let setup_log = issues.read(&setup_path);
    let current_setup = issues.read(&current_setup_path);
    let setup_generation = Generation::Setup.exists(&state)?;
    let apply = issues.read(&apply_path);
    let host = HostObservation::collect(&state, &mut issues)?;
    let inventory = domains()?;
    let policy = crate::config::managed_policy()?;
    let policy_text = issues.policy(&policy);
    let deployment = deployment(&state)?;
    ensure!(
        guard.is_some() || !state.try_exists()?,
        "configuration state appeared during observation"
    );

    Ok(Snapshot {
        boot: Source {
            path: boot_path,
            value: boot,
        },
        current: Source {
            path: current_path,
            value: current,
        },
        requested,
        setup_log: Source {
            path: setup_path,
            value: setup_log,
        },
        current_setup: Source {
            path: current_setup_path,
            value: current_setup,
        },
        setup_generation,
        apply: Source {
            path: apply_path,
            value: apply,
        },
        host,
        inventory,
        policy: Source {
            path: policy,
            value: policy_text,
        },
        deployment,
        state,
        invalid_sources: issues.0,
    })
}
