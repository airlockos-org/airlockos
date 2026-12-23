//! Query the pinned target systemd offline. The first query plans a single start
//! transaction. The second reads systemd's resolved unit records for exactly its jobs.

use airlock_machine_planning::network_routes::{SERVICE_MARKERS, forwarding_marker};
use anyhow::{Context, Result, bail, ensure};
use std::{
    collections::{BTreeMap, BTreeSet},
    path::Path,
    process::{Command, Output},
};

#[derive(Default)]
pub(super) struct Unit {
    // All alternative names systemd attached to this job.
    pub aliases: Vec<String>,
    // Ordering after both explicit and implicit prerequisites, including inverse Before edges.
    pub after: Vec<String>,
    // Pull-in dependencies that propagate startup failure when paired with After.
    pub hard: Vec<String>,
    // Start these jobs without propagating their intentional shutdown.
    pub wants: Vec<String>,
    // Effective ConditionPathExists arguments, including systemd's trigger and negation prefixes.
    path_conditions: Vec<String>,
    // A trigger of another condition type can satisfy a unit's shared OR group.
    other_trigger: bool,
    // Effective mount source and options reported by the target systemd.
    mount_source: Option<String>,
    // Bind and read-only options distinguish independent recovery from a writable pool.
    mount_options: Option<String>,
    // Refuse missing, masked, erroneous or undecoded units.
    loaded: bool,
}

impl Unit {
    /// Recovery must bind its independent store read-only inside the future root.
    pub(super) fn check_recovery_store(&self) -> Result<()> {
        let options = self.mount_options.as_deref().unwrap_or("").split(',');
        ensure!(
            self.mount_source.as_deref() == Some("/sysroot/var/lib/airlock/recovery-store")
                && options.clone().any(|v| v == "bind")
                && options.clone().any(|v| v == "ro")
                && !options.clone().any(|v| v == "rw"),
            "expected the independent read-only recovery store"
        );
        Ok(())
    }

    /// Dom0's positive marker must be required even after systemd merges all guest drop-ins.
    pub(super) fn check_forwarding_marker(&self) -> Result<()> {
        let marker = forwarding_marker();
        let mut required = false;
        let mut marker_trigger = false;
        let mut other_trigger = self.other_trigger;
        for condition in &self.path_conditions {
            let trigger = condition.starts_with('|');
            let argument = condition.strip_prefix('|').unwrap_or(condition);
            if argument == marker {
                required |= !trigger;
                marker_trigger |= trigger;
            } else {
                let path = argument.strip_prefix('!').unwrap_or(argument);
                ensure!(
                    !Path::new(path).starts_with(SERVICE_MARKERS),
                    "expected ConditionPathExists={marker}, found {condition}"
                );
                other_trigger |= trigger;
            }
        }
        ensure!(
            required || (marker_trigger && !other_trigger),
            "expected ConditionPathExists={marker} to be required, found {:?}",
            self.path_conditions
        );
        Ok(())
    }
}

fn query<'a>(
    analyzer: &Path,
    units: &Path,
    names: impl IntoIterator<Item = &'a str>,
) -> Result<Output> {
    Command::new(analyzer)
        .env("SYSTEMD_UNIT_PATH", units)
        .env("SYSTEMD_LOG_LEVEL", "debug")
        .env("SYSTEMD_LOG_TARGET", "console")
        .env("SYSTEMD_COLORS", "0")
        .env("LC_ALL", "C")
        .args(["--man=no", "--generators=no", "verify", "--"])
        .args(names)
        .output()
        .context("query systemd startup transaction")
}

fn records(dump: &[u8]) -> Result<BTreeMap<String, Unit>> {
    let mut units = BTreeMap::new();
    let mut current = None;
    for line in std::str::from_utf8(dump)?.lines() {
        if let Some(name) = line
            .strip_prefix("\t-> Unit ")
            .or_else(|| line.strip_prefix("\t→ Unit "))
            .and_then(|s| s.strip_suffix(':'))
        {
            ensure!(!units.contains_key(name), "duplicate systemd record {name}");
            current = Some(units.entry(name.to_owned()).or_insert_with(Unit::default));
        } else if let Some(unit) = current.as_deref_mut()
            && let Some((field, value)) = line.strip_prefix("\t\t").and_then(|s| s.split_once(": "))
        {
            match field {
                "What" => unit.mount_source = Some(value.to_owned()),
                "Options" => unit.mount_options = Some(value.to_owned()),
                "Unit Load State" => unit.loaded = value == "loaded",
                "Alias" => unit.aliases.push(value.to_owned()),
                "ConditionPathExists" => {
                    // The target systemd appends the evaluation result to the resolved argument.
                    let (argument, _) = value
                        .rsplit_once(' ')
                        .context("invalid systemd path condition")?;
                    unit.path_conditions.push(argument.to_owned());
                }
                field if field.starts_with("Condition") && value.starts_with('|') => {
                    unit.other_trigger = true;
                }
                "After" | "Wants" | "Requires" | "BindsTo" => {
                    let name = value
                        .split_ascii_whitespace()
                        .next()
                        .context("empty systemd dependency")?;
                    if field == "After" {
                        unit.after.push(name.to_owned());
                    } else if field == "Wants" {
                        unit.wants.push(name.to_owned());
                    } else {
                        unit.hard.push(name.to_owned());
                    }
                }
                _ => {}
            }
        }
    }
    Ok(units)
}

pub(super) fn transaction(
    analyzer: &Path,
    units: &Path,
    root: &str,
) -> Result<BTreeMap<String, Unit>> {
    let initial = query(analyzer, units, [root])?;
    let log = std::str::from_utf8(&initial.stderr)?;
    // systemd can repair a cycle by dropping a wanted job. Reject the original cycle.
    if let Some(line) = log.lines().find(|line| line.contains("ordering cycle")) {
        bail!("systemd found a cycle starting {root}: {line}");
    }
    ensure!(initial.status.success(), "could not plan {root}: {log}");
    let roots = records(&initial.stdout)?;
    let (canonical, record) = roots
        .first_key_value()
        .context("missing systemd boot target")?;
    ensure!(
        roots.len() == 1
            && record.loaded
            && (canonical == root || record.aliases.iter().any(|a| a == root)),
        "systemd did not load {root}"
    );

    let mut jobs = BTreeSet::new();
    for message in log
        .lines()
        .filter_map(|s| s.split_once(": Installed new job ").map(|(_, m)| m))
    {
        let (job, _) = message
            .rsplit_once(" as ")
            .context("invalid systemd job record")?;
        if let Some(name) = job.strip_suffix("/start") {
            jobs.insert(name);
        }
    }
    ensure!(
        jobs.contains(canonical.as_str()),
        "systemd did not schedule {root}"
    );

    let output = query(analyzer, units, jobs.iter().copied())?;
    // Asking verify to dump individual records also checks their Exec paths against the
    // build sandbox. /etc and /run/current-system belong to the future boot. Use the
    // load state and exact job coverage here. The original target transaction above must pass.
    ensure!(
        output.status.code().is_some(),
        "systemd terminated while reading jobs for {root}"
    );
    let result = records(&output.stdout)?;
    ensure!(
        result.len() == jobs.len(),
        "incomplete systemd records for {root}"
    );
    for name in jobs {
        ensure!(
            result.get(name).is_some_and(|u| u.loaded),
            "missing or unloaded systemd job {name} for {root}"
        );
    }
    Ok(result)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::boot::units::{Policy, validate};

    #[test]
    fn setup_survives_qubesd_storage_maintenance() -> Result<()> {
        let required = Policy::Host {
            supervised: false,
            setup: true,
            deployment: false,
            desktop: false,
            input: false,
            network: false,
            deferred: false,
        }
        .startup();
        let dump = "\t-> Unit airlock-qubes-store-init.service:
\t-> Unit qubes-qrexec-policy-daemon.service:
\t-> Unit qubesd.service:
\t\tAfter: airlock-qubes-store-init.service
\t\tRequires: airlock-qubes-store-init.service
\t-> Unit airlock-setup-config.service:
\t\tWants: qubesd.service
\t\tAfter: qubesd.service";
        validate(&records(dump.as_bytes())?, &required)?;
        for field in ["Wants", "After"] {
            let broken = dump.replace(&format!("{field}: qubesd.service"), "");
            assert!(validate(&records(broken.as_bytes())?, &required).is_err());
        }
        for field in ["Requires", "BindsTo"] {
            let broken = format!("{dump}\n\t\t{field}: qubesd.service");
            assert!(validate(&records(broken.as_bytes())?, &required).is_err());
        }
        Ok(())
    }

    /// A scheduled mount must still point at the independent store and preserve read-only access.
    #[test]
    fn recovery_mount_uses_the_independent_store() -> Result<()> {
        let dump = "\t-> Unit sysroot-nix-store.mount:\n\t\tWhat: /sysroot/var/lib/airlock/recovery-store\n\t\tOptions: x-initrd.mount,bind,ro";
        let check = |dump: &str| {
            records(dump.as_bytes())?["sysroot-nix-store.mount"].check_recovery_store()
        };
        check(dump)?;
        for broken in [
            dump.replace("recovery-store", "pool"),
            dump.replace(",bind", ""),
            dump.replace(",ro", ",rw"),
            dump.replace(",ro", ",ro,rw"),
        ] {
            assert!(check(&broken).is_err());
        }
        Ok(())
    }

    /// A provider needs both edges at each step even if all three services have start jobs.
    #[test]
    fn provider_waits_for_both_firewall_services() -> Result<()> {
        let required = Policy::Guest {
            worker: None,
            provider: true,
            desktop: false,
            input: false,
        }
        .startup();
        let dump = "\t-> Unit qubes-qrexec-agent.service:
\t-> Unit qubes-firewall.service:
\t-> Unit qubes-antispoof.service:
\t-> Unit qubes-iptables.service:
\t\tAfter: qubes-antispoof.service
\t\tRequires: qubes-antispoof.service
\t-> Unit qubes-network.service:
\t\tAfter: qubes-iptables.service
\t\tRequires: qubes-iptables.service
";
        validate(&records(dump.as_bytes())?, &required)?;
        for (consumer, prerequisite) in [
            ("qubes-iptables.service", "qubes-antispoof.service"),
            ("qubes-network.service", "qubes-iptables.service"),
        ] {
            for field in ["Requires", "After"] {
                let missing = dump.replace(&format!("{field}: {prerequisite}"), "");
                let error = validate(&records(missing.as_bytes())?, &required).unwrap_err();
                assert_eq!(
                    error.to_string(),
                    format!("{consumer} must require and start after {prerequisite}")
                );
            }
        }
        Ok(())
    }

    /// A worker must schedule its own store and wait for all three storage prerequisites.
    #[test]
    fn worker_requires_its_store_and_storage() -> Result<()> {
        use airlock_machine_planning::boot_units::policy::WorkerRole;

        for (role, store) in [
            (
                WorkerRole::Controller,
                "airlock-sys-ctrl-build-store.service",
            ),
            (
                WorkerRole::Development,
                "airlock-usr-assistant-build-store.service",
            ),
        ] {
            let required = Policy::Guest {
                worker: Some(role),
                provider: false,
                desktop: false,
                input: false,
            }
            .startup();
            let dump = format!(
                "\t-> Unit qubes-qrexec-agent.service:
\t-> Unit airlock-qubes-rw-init.service:
\t-> Unit dev-xvdg.device:
\t-> Unit dev-xvdh.device:
\t-> Unit {store}:
\t\tRequires: airlock-qubes-rw-init.service
\t\tAfter: airlock-qubes-rw-init.service
\t\tRequires: dev-xvdg.device
\t\tAfter: dev-xvdg.device
\t\tBindsTo: dev-xvdh.device
\t\tAfter: dev-xvdh.device
"
            );
            let mut jobs = records(dump.as_bytes())?;
            validate(&jobs, &required)?;
            jobs.remove(store);
            assert_eq!(
                validate(&jobs, &required).unwrap_err().to_string(),
                format!("missing boot job {store}")
            );
            for (dependency, hard) in [
                ("airlock-qubes-rw-init.service", "Requires"),
                ("dev-xvdg.device", "Requires"),
                ("dev-xvdh.device", "BindsTo"),
            ] {
                for field in [hard, "After"] {
                    let missing = dump.replace(&format!("{field}: {dependency}"), "");
                    let err = validate(&records(missing.as_bytes())?, &required).unwrap_err();
                    assert_eq!(
                        err.to_string(),
                        format!("{store} must require and start after {dependency}")
                    );
                }
            }
        }
        Ok(())
    }

    /// Exercise systemd's resolved condition records, including its shared trigger group.
    #[test]
    fn forwarding_requires_dom0_marker() -> Result<()> {
        let marker = "/run/qubes-service/qubes-network";
        let check = |conditions: &[(&str, &str)]| -> Result<()> {
            let mut dump = String::from("\t-> Unit qubes-network.service:\n");
            for (field, argument) in conditions {
                use std::fmt::Write;
                writeln!(dump, "\t\t{field}: {argument} untested")?;
            }
            records(dump.as_bytes())?["qubes-network.service"].check_forwarding_marker()
        };
        let path = "ConditionPathExists";
        check(&[(path, marker), (path, "/etc/local configuration")])?;
        let trigger = format!("|{marker}");
        check(&[(path, &trigger)])?;
        for conditions in [
            vec![],
            vec![(path, "/run/other-marker")],
            vec![(path, "/run/qubes-service/other")],
            vec![(path, "!/run/qubes-service/qubes-network")],
            vec![(path, marker), (path, "/run/qubes-service/other")],
            vec![(path, &trigger), ("ConditionKernelCommandLine", "|forward")],
            vec![(path, &trigger), (path, "|/etc/alternative")],
        ] {
            assert!(check(&conditions).is_err(), "accepted {conditions:?}");
        }
        Ok(())
    }

    /// Verify the two independent systemd edges, resolving a provider through its installed alias.
    #[test]
    fn login_requires_and_waits_for_input() -> Result<()> {
        let records_text = "\t-> Unit gdm.service:
\t\tAlias: display-manager.service
\t\tUnit Load State: loaded
\t\tAfter: airlock-input-startup.service (origin-file)
\t\tRequires: airlock-input-startup.service (origin-file)
\t-> Unit airlock-input-startup.service:
\t\tUnit Load State: loaded
\t-> Unit graphical.target:
\t\tUnit Load State: loaded
";
        let required = Policy::Guest {
            worker: None,
            provider: false,
            desktop: true,
            input: true,
        }
        .login_handoff()
        .unwrap();
        validate(&records(records_text.as_bytes())?, &required)?;
        for (field, replacement) in [("Requires:", "Wants:"), ("After:", "Before:")] {
            let jobs = records(records_text.replace(field, replacement).as_bytes())?;
            assert!(validate(&jobs, &required).is_err());
        }
        let mut jobs = records(records_text.as_bytes())?;
        jobs.get_mut("airlock-input-startup.service")
            .unwrap()
            .after
            .push("gdm.service".into());
        assert!(validate(&jobs, &required).is_err());
        jobs.remove("airlock-input-startup.service");
        assert!(validate(&jobs, &required).is_err());
        Ok(())
    }
}
