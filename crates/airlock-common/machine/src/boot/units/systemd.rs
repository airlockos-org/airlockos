//! Query the pinned target systemd offline. The first query plans a single start
//! transaction. The second reads systemd's resolved unit records for exactly its jobs.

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
    // Refuse missing, masked, erroneous or undecoded units.
    loaded: bool,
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
                "Unit Load State" => unit.loaded = value == "loaded",
                "Alias" => unit.aliases.push(value.to_owned()),
                "After" | "Requires" | "BindsTo" => {
                    let name = value
                        .split_ascii_whitespace()
                        .next()
                        .context("empty systemd dependency")?;
                    if field == "After" {
                        unit.after.push(name.to_owned());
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

    /// A provider needs both edges at each step even if all three services have start jobs.
    #[test]
    fn provider_waits_for_both_firewall_services() -> Result<()> {
        let required = Policy::Guest {
            provider: true,
            desktop: false,
            input: false,
        }
        .startup();
        let dump = "\t-> Unit qubes-qrexec-agent.service:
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
