//! Boot-time VM readiness and declared network-provider startup through existing Qubes tools.
//! These local boot commands retain their own policy, separate from reviewed deployment execution.

pub(crate) mod poll;

use crate::{
    boot::{self, GuestState},
    process::{Captured, Runner},
    setup_config::{BackendTag, BootDomain},
};
use airlock_machine_core::boot::{GUEST_READY_SECONDS, GUEST_START_SECONDS};
use airlock_machine_core::model::GuestFeatures;
use airlock_nix_core::identity::GuestName;
use anyhow::{Context, Result, ensure};
use clap::Args;
use poll::Deadline;
use serde::{Deserialize, Serialize};
use serde_json::Value;
#[cfg(test)]
use serde_json::json;
use std::{
    collections::{BTreeMap, BTreeSet},
    ffi::OsString,
    fs::{self, File, OpenOptions},
    io::Write,
    num::NonZeroU32,
    path::PathBuf,
    task::Poll,
    time::{Duration, Instant},
};

/// Observations from starting all declared network providers.
#[derive(Serialize)]
struct NetworkProviderReport<'a> {
    // Provider startup report wire version.
    schema: &'static str,
    // Whether every attempted provider became ready.
    status: crate::model::CheckStatus,
    // Topology supplying the declared providers.
    topology: PathBuf,
    // Diagnostic transcript of startup commands.
    command_log: PathBuf,
    // Providers in dependency order.
    providers: &'a [GuestName],
    // Providers whose readiness checks passed.
    started_or_running: Vec<&'a GuestName>,
    // Providers whose readiness checks failed.
    failed: Vec<&'a GuestName>,
}

/// Start one declared VM and wait for its exact generation and provider services.
#[derive(Args)]
pub(crate) struct Ready {
    /// Exact declared guest identity; also used as one log filename component.
    domain: GuestName,
    /// Desired topology; the environment override applies when omitted.
    topology: Option<PathBuf>,
}

#[derive(Deserialize)]
struct ReadinessTopology {
    /// Declared guests whose expected runtime identity may be checked.
    domains: BTreeMap<GuestName, ReadyDomain>,
}

#[derive(Deserialize)]
struct ReadyDomain {
    /// Boot preferences shared with the setup scope and provider ordering.
    #[serde(flatten)]
    boot: BootDomain,
    /// Minimal backend declaration accepted by the compatibility readiness command.
    backend: Option<ReadyBackend>,
    /// Guest features used to select built-in readiness operations.
    features: Option<GuestFeatures>,
}

#[derive(Deserialize)]
struct ReadyBackend {
    /// Hermit requires the complete checked boot declaration before inspection.
    #[serde(rename = "type")]
    kind: Option<BackendTag>,
    /// Expected deployed generation, present for both Linux and Hermit guests.
    system: Option<ReadySystem>,
}

#[derive(Deserialize)]
struct ReadySystem {
    /// Generation path the running guest must report.
    source: Option<String>,
}

/// Observe a graphical login on the declared GUI generation before publishing desktop readiness.
#[derive(Args)]
pub(crate) struct Desktop {
    /// Full selected topology published by setup before GPU handoff.
    #[arg(long, default_value = "/run/airlock/startup/topology.json")]
    topology: PathBuf,
    /// Complete polling budget; shorter values support bounded local diagnostics.
    #[arg(long, default_value_t = 180, value_parser = clap::value_parser!(u64).range(1..=180))]
    timeout: u64,
}

/// Qrexec resolves DEFAULT to the account configured for this VM when its daemon starts.
pub(crate) const LINUX_GENERATION: &str = "DEFAULT:readlink -f /run/current-system";

/// Build-store health command for a worker identity admitted by the typed readiness requirement.
pub(crate) fn worker_command(domain: &str) -> String {
    format!(
        "root:/run/current-system/sw/bin/airlock-vm-service boot-health build-store --domain {domain}"
    )
}

/// Guest startup and deployment both require every declared Linux worker and network capability.
/// Desktop and input have separate handoff points during boot.
pub(crate) fn guest_health(
    domain: &GuestName,
    expected: &str,
    role: Option<&str>,
    provider: bool,
) -> Result<Vec<String>> {
    let required = airlock_deployment_core::boot::acceptance::Requirement::new(
        domain.to_string(),
        expected.to_owned(),
        false,
        None,
        role,
        provider,
    )
    .context("invalid guest readiness requirement or worker role differs from guest identity")?;
    let mut commands = Vec::new();
    if required.worker {
        commands.push(worker_command(domain.as_str()));
    }
    if required.network {
        commands.push(PROVIDER_HEALTH.to_owned());
    }
    Ok(commands)
}

/// Require a running GUI, its exact generation and a local graphical login on the same Xen instance.
pub(crate) fn desktop(request: Desktop) -> Result<()> {
    let raw = crate::state::configuration(&request.topology)?;
    let inputs = airlock_machine_core::boot::BootInputs::new(raw)?;
    let gui = inputs
        .topology()
        .domains
        .get(&"sys-gui".parse()?)
        .context("desktop topology has no sys-gui")?;
    let expected = gui.backend.system.source.as_str();
    let runner = Runner::default();
    let mut error = "graphical login is not ready".to_owned();
    let mut instance = None;
    poll::wait(Duration::from_secs(request.timeout), |deadline| {
        let result = (|| -> Result<()> {
            let run = |program: &str, args: &[&str]| {
                runner.run(
                    program,
                    &args.iter().map(OsString::from).collect::<Vec<_>>(),
                    deadline.command_timeout(Duration::from_secs(15))?,
                    &[],
                )
            };
            run("qvm-check", &["--running", "sys-gui"])?;
            let before = run("qvm-ls", &["--raw-data", "--fields", "XID", "sys-gui"])?;
            ensure!(
                !before.is_empty()
                    && before.bytes().all(|byte| byte.is_ascii_digit())
                    && before.parse::<u32>().is_ok_and(|xid| xid > 0),
                "invalid GUI Xen identity"
            );
            let initial = instance.get_or_insert_with(|| before.clone());
            ensure!(*initial == before, "GUI restarted during desktop readiness");
            ensure!(
                run("qrexec-client", &["-d", "sys-gui", LINUX_GENERATION])? == expected,
                "GUI running generation differs from topology"
            );
            run(
                "qrexec-client",
                &[
                    "-d",
                    "sys-gui",
                    "root:/run/current-system/sw/bin/airlock-vm-service boot-health desktop",
                ],
            )?;
            ensure!(
                run("qvm-ls", &["--raw-data", "--fields", "XID", "sys-gui"])? == before,
                "GUI restarted during graphical readiness"
            );
            run("qvm-check", &["--running", "sys-gui"])?;
            Ok(())
        })();
        match result {
            Ok(()) => Ok(Poll::Ready(())),
            Err(failure) => {
                error = failure.to_string();
                Ok(Poll::Pending)
            }
        }
    })?
    .with_context(|| format!("desktop did not become ready: {error}"))
}

/// Read a path override without requiring its bytes to be UTF-8.
fn path(key: &str, default: &str) -> PathBuf {
    std::env::var_os(key).map_or_else(|| default.into(), PathBuf::from)
}

/// Read a finite whole-second command deadline, including zero for immediate expiry.
fn seconds(key: &str, default: u64) -> Result<Duration> {
    let seconds = match std::env::var(key) {
        Ok(value) => value.parse().with_context(|| format!("invalid {key}"))?,
        Err(std::env::VarError::NotPresent) => default,
        Err(error) => return Err(error.into()),
    };
    // Refuse unrepresentable Instant deadlines before requesting external effects.
    let duration = Duration::from_secs(seconds);
    ensure!(
        Instant::now().checked_add(duration).is_some(),
        "{key} is too large"
    );
    Ok(duration)
}

/// Run a bounded peer and retain both successful output and failed diagnostics.
fn capture(
    log: &mut File,
    key: &str,
    default: &str,
    args: &[&str],
    timeout: Duration,
) -> Result<Captured> {
    let program = path(key, default);
    writeln!(log, "+ {program} {args:?}", program = program.display())?;
    let output = Runner::default().capture(
        program.as_os_str(),
        &args.iter().map(OsString::from).collect::<Vec<_>>(),
        timeout,
        &[],
    )?;
    log.write_all(&output.stdout)?;
    log.write_all(&output.stderr)?;
    Ok(output)
}

/// Publish progress locally; fixture overrides retain the existing transport seam.
fn supervise(phase: GuestState, domain: &GuestName, detail: &str) -> Result<()> {
    if let Some(program) = std::env::var_os("AIRLOCK_BOOT_SERVICE") {
        Runner::default().run(
            program,
            &[
                "boot-supervisor".into(),
                "guest".into(),
                domain.as_str().into(),
                phase.as_str().into(),
                detail.into(),
            ],
            Duration::from_secs(60),
            &[],
        )?;
        return Ok(());
    }

    boot::guest_checkpoint(domain, phase, detail)
}

/// Match the existing guest probe; each forwarding unit must independently be active.
pub(crate) const PROVIDER_HEALTH: &str = r#"root:for unit in qubes-antispoof qubes-iptables qubes-firewall qubes-network; do systemctl is-active --quiet "$unit.service" || { echo "Network provider unhealthy: $unit.service" >&2; exit 1; }; done; if test -e /run/qubes-service/network-manager; then systemctl is-active --quiet NetworkManager.service; fi"#;

/// Decode one qvm-ls NAME,STATE,XID row for the requested running guest.
pub(crate) fn running_xid(domain: &str, row: &str) -> Option<NonZeroU32> {
    let row = row.strip_suffix('\n').unwrap_or(row);
    let (name, state) = row.split_once('|')?;
    let xid = state.strip_prefix("Running|")?;
    if name != domain || !xid.bytes().all(|byte| byte.is_ascii_digit()) {
        return None;
    }
    xid.parse().ok()
}

/// An unsuccessful query or an invalid row supplies no running instance.
fn observe_xid(log: &mut File, domain: &str, deadline: &Deadline) -> Result<Option<NonZeroU32>> {
    let output = capture(
        log,
        "AIRLOCK_QVM_LS",
        "qvm-ls",
        &["--raw-data", "--fields", "NAME,STATE,XID", domain],
        deadline.command_timeout(Duration::from_secs(15))?,
    )?;
    if output.limited || !output.status.success() {
        return Ok(None);
    }
    Ok(std::str::from_utf8(&output.stdout)
        .ok()
        .and_then(|row| running_xid(domain, row)))
}

/// Discard generation and service replies together if the observed Linux guest restarted.
fn linux_ready(
    log: &mut File,
    domain: &str,
    before: NonZeroU32,
    expected: &str,
    health: &[String],
    deadline: &Deadline,
) -> Result<bool> {
    let output = capture(
        log,
        "AIRLOCK_QREXEC_CLIENT",
        "qrexec-client",
        &["-d", domain, LINUX_GENERATION],
        deadline.command_timeout(Duration::from_secs(15))?,
    )?;
    if output.limited || !output.status.success() {
        return Ok(false);
    }
    let actual = std::str::from_utf8(&output.stdout)?.trim_end_matches('\n');
    if actual == expected {
        for command in health {
            let result = capture(
                log,
                "AIRLOCK_QREXEC_CLIENT",
                "qrexec-client",
                &["-d", domain, command],
                deadline.command_timeout(Duration::from_secs(15))?,
            )?;
            if result.limited || !result.status.success() {
                writeln!(log, "Guest network or build-store services are not ready.")?;
                return Ok(false);
            }
        }
    }
    if observe_xid(log, domain, deadline)? != Some(before) {
        writeln!(
            log,
            "{domain}: could not confirm Xen instance {before} after readiness checks"
        )?;
        return Ok(false);
    }
    ensure!(
        actual == expected,
        "{domain} reported {actual}; expected {expected}"
    );
    Ok(true)
}

/// Start and poll after the supervisor has recorded the expected generation.
fn wait(
    log: &mut File,
    domain: &str,
    expected: &str,
    health: &[String],
    artifact: Option<&airlock_nix_core::hermit_artifact::Descriptor>,
    start: Duration,
    ready: Duration,
) -> Result<()> {
    let output = capture(
        log,
        "AIRLOCK_QVM_START",
        "qvm-start",
        &["--skip-if-running", "--", domain],
        start,
    )?;
    ensure!(
        !output.limited && output.status.success(),
        "{domain} startup failed or timed out"
    );

    let mut attempt = 0;
    let detail = poll::wait(ready, |deadline| {
        attempt += 1;
        writeln!(log, "readiness attempt={attempt}")?;
        let before = observe_xid(log, domain, deadline)?;
        if let Some(artifact) = artifact {
            let _ = capture(
                log,
                "AIRLOCK_QVM_CHECK",
                "qvm-check",
                &["--running", domain],
                deadline.command_timeout(Duration::from_secs(15))?,
            )?;
            let observation = (|| -> Result<()> {
                let output = capture(
                    log,
                    "AIRLOCK_QVM_LS",
                    "qvm-ls",
                    &["--raw-data", "--fields", "XID", domain],
                    deadline.command_timeout(Duration::from_secs(10))?,
                )?;
                ensure!(
                    !output.limited && output.status.success(),
                    "Hermit Xen identity unavailable"
                );
                let xid: u32 = std::str::from_utf8(&output.stdout)?.trim().parse()?;
                crate::hermit::ready(domain, artifact, xid)?;
                let after = capture(
                    log,
                    "AIRLOCK_QVM_LS",
                    "qvm-ls",
                    &["--raw-data", "--fields", "XID", domain],
                    deadline.command_timeout(Duration::from_secs(10))?,
                )?;
                ensure!(
                    !after.limited && after.status.success() && output.stdout == after.stdout,
                    "Hermit restarted during readiness"
                );
                Ok(())
            })();
            return match observation {
                Ok(()) => Ok(Poll::Ready(format!(
                    "{domain} executes {expected}; application {application:?}, authority {authority:?}",
                    application = artifact.application,
                    authority = artifact.authority
                ))),
                Err(error) => {
                    writeln!(log, "Hermit execution pending: {error}")?;
                    Ok(Poll::Pending)
                }
            };
        }
        if let Some(xid) = before
            && linux_ready(log, domain, xid, expected, health, deadline)?
        {
            return Ok(Poll::Ready(format!(
                "{domain} is qrexec-ready on {expected} (Xen instance {xid})"
            )));
        }
        Ok(Poll::Pending)
    })?.with_context(|| format!(
        "{domain} did not report its expected application readiness within {seconds}s",
        seconds = ready.as_secs()
    ))?;
    supervise(GuestState::Ready, &domain.parse()?, &detail)
}

/// Preserve per-VM boot evidence and report failures through the existing supervisor.
pub(crate) fn start(request: Ready) -> Result<()> {
    let topology = request.topology.unwrap_or_else(|| {
        path(
            "AIRLOCK_QUBES_TOPOLOGY",
            "/var/lib/airlock/system/current-topology.json",
        )
    });
    let raw: Value = crate::state::configuration(&topology)?;
    let domain = request.domain.as_str();
    let topology = ReadinessTopology::deserialize(&raw)?;
    for (guest, declaration) in &topology.domains {
        if let Some(features) = &declaration.features {
            features
                .check_role(true)
                .with_context(|| format!("{guest}: readiness features"))?;
        }
    }
    let definition = topology
        .domains
        .get(&request.domain)
        .context("VM is not declared by topology")?;
    let backend = definition
        .backend
        .as_ref()
        .context("missing expected system generation")?;
    let hermit = if matches!(backend.kind, Some(BackendTag::Hermit)) {
        let inputs = airlock_machine_core::boot::BootInputs::new(raw)?;
        inputs.topology().domains[&request.domain]
            .backend
            .hermit()
            .cloned()
    } else {
        None
    };
    let expected = backend
        .system
        .as_ref()
        .and_then(|system| system.source.as_deref())
        .filter(|source| !source.is_empty())
        .context("missing expected system generation")?;
    let role = definition.features.as_ref().and_then(GuestFeatures::role);
    let health = guest_health(
        &request.domain,
        expected,
        role,
        definition.boot.provides_network(),
    )?;
    let start = seconds("AIRLOCK_QUBE_START_TIMEOUT", GUEST_START_SECONDS)?;
    let ready = seconds("AIRLOCK_QUBE_READY_TIMEOUT", GUEST_READY_SECONDS)?;
    let boot_id = fs::read_to_string(path(
        "AIRLOCK_BOOT_ID_FILE",
        "/proc/sys/kernel/random/boot_id",
    ))?;
    let default = format!(
        "/var/log/airlock/boot-attempts/{boot_id}",
        boot_id = boot_id.trim()
    );
    let directory = path("AIRLOCK_BOOT_ATTEMPT_LOG_DIR", &default);
    fs::create_dir_all(&directory)?;
    let mut log = OpenOptions::new()
        .create(true)
        .append(true)
        .open(directory.join(format!("start-{domain}.log")))?;
    let result = (|| {
        supervise(
            GuestState::Starting,
            &request.domain,
            &format!("starting {domain}; expecting {expected}"),
        )?;
        writeln!(
            log,
            "domain={domain} expected={expected} start_timeout={start:?} ready_timeout={ready:?}"
        )?;
        wait(
            &mut log,
            domain,
            expected,
            &health,
            hermit.as_ref(),
            start,
            ready,
        )
    })();
    if let Err(error) = &result {
        writeln!(log, "{error:#}")?;
        let _ = supervise(GuestState::Failed, &request.domain, &format!("{error:#}"));
    }
    result
}

#[derive(Deserialize)]
struct ProviderTopology {
    /// Boot declarations used to select and order providers. Missing means no providers.
    #[serde(default)]
    domains: BTreeMap<GuestName, BootDomain>,
}

/// Select only autostart providers and order explicit local NetVM dependencies among them.
fn providers(topology: &ProviderTopology) -> Result<Vec<GuestName>> {
    let domains = &topology.domains;
    let mut pending = domains
        .iter()
        .filter(|(_, vm)| vm.provides_network() && vm.autostart())
        .map(|(name, _)| name.clone())
        .collect::<Vec<_>>();
    let selected: BTreeSet<_> = pending.iter().cloned().collect();
    let mut ordered = Vec::new();
    while !pending.is_empty() {
        let before = pending.len();
        let mut next = Vec::new();
        for name in pending {
            let dependency = domains[&name]
                .provider()
                .filter(|target| selected.contains(target));
            if dependency
                .as_ref()
                .is_none_or(|target| ordered.contains(target))
            {
                ordered.push(name);
            } else {
                next.push(name);
            }
        }
        ensure!(
            next.len() < before,
            "declared autostart network-provider NetVM dependency cycle: {next:?}"
        );
        pending = next;
    }
    Ok(ordered)
}

/// Start every selected provider, collecting failures without skipping independent providers.
pub(crate) fn start_providers() -> Result<()> {
    let topology = path("AIRLOCK_QUBES_TOPOLOGY", "/etc/airlock/qubes-topology.json");
    let directory = path("AIRLOCK_LOG_DIR", "/var/log/airlock");
    fs::create_dir_all(&directory)?;
    let command_log = directory.join("start-network-providers.commands.log");
    let mut log = File::create(&command_log)?;
    let declared: ProviderTopology = crate::state::configuration(&topology)?;
    let providers = providers(&declared)?;
    let mut started = Vec::new();
    let mut failed = Vec::new();
    for name in &providers {
        if let Some(parent) = declared.domains[name].provider()
            && providers.contains(&parent)
            && !started.contains(&&parent)
        {
            writeln!(log, "{name} blocked by unavailable NetVM {parent}")?;
            failed.push(name);
            continue;
        }
        let output = capture(
            &mut log,
            "AIRLOCK_START_QUBE_READY",
            "airlock-start-qube-ready",
            &[
                name.as_str(),
                topology.to_str().context("non-UTF-8 topology path")?,
            ],
            seconds("AIRLOCK_QUBE_START_TIMEOUT", GUEST_START_SECONDS)?
                + seconds("AIRLOCK_QUBE_READY_TIMEOUT", GUEST_READY_SECONDS)?
                + Duration::from_secs(240),
        );
        match output {
            Ok(output) if !output.limited && output.status.success() => started.push(name),
            Ok(_) => failed.push(name),
            Err(error) => {
                writeln!(log, "{name}: {error:#}")?;
                failed.push(name);
            }
        }
    }
    let result = NetworkProviderReport {
        schema: "airlock.start-network-providers.v1",
        status: if failed.is_empty() {
            crate::model::CheckStatus::Passed
        } else {
            crate::model::CheckStatus::Failed
        },
        topology,
        command_log,
        providers: &providers,
        started_or_running: started,
        failed,
    };
    crate::setup_config::report::save(&directory.join("start-network-providers.json"), &result)?;
    println!("{}", serde_json::to_string(&result)?);
    ensure!(
        result.failed.is_empty(),
        "one or more network providers failed to start"
    );
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Only one running row for this guest can supply a positive Xen instance ID.
    #[test]
    fn running_instance_requires_one_matching_row() {
        assert_eq!(running_xid("vm", "vm|Running|42\n"), NonZeroU32::new(42));
        for row in [
            "",
            "other|Running|42",
            "vm|Halted|42",
            "vm|Running|0",
            "vm|Running|-",
            "vm|Running|42\nvm|Running|43",
            "vm|Running|4294967296",
        ] {
            assert_eq!(running_xid("vm", row), None);
        }
    }

    /// Only selected providers participate in ordering; external and disabled peers stay excluded.
    #[test]
    fn provider_order_keeps_the_selected_subgraph() -> Result<()> {
        let topology = json!({"domains":{
            "a-child":{"prefs":{"autostart":true,"provides_network":true},"netvm":"z-parent"},
            "b-external":{"prefs":{"autostart":true,"provides_network":true},"netvm":"outside"},
            "disabled":{"prefs":{"autostart":false,"provides_network":true}},
            "z-parent":{"prefs":{"autostart":true,"provides_network":true},"netvm":"disabled"}
        }});
        let declared = ProviderTopology::deserialize(&topology)?;
        let ordered = providers(&declared)?;
        let names = ordered.iter().map(GuestName::as_str).collect::<Vec<_>>();
        assert_eq!(names, ["b-external", "z-parent", "a-child"]);
        Ok(())
    }

    /// A cycle among selected providers must fail before any startup is attempted.
    #[test]
    fn provider_cycles_are_rejected() -> Result<()> {
        let topology = json!({"domains":{
            "a":{"prefs":{"autostart":true,"provides_network":true},"netvm":"b"},
            "b":{"prefs":{"autostart":true,"provides_network":true},"netvm":"a"}
        }});
        let declared = ProviderTopology::deserialize(&topology)?;
        assert!(providers(&declared).is_err());
        Ok(())
    }
}
