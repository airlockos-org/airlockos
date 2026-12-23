//! Nested live smoke orchestration with Rust-owned deadlines, result checks and cleanup.

mod assets;
mod diagnostics;
mod scenario;
mod session;

use super::evidence;
use scenario::{forwarded, scenario};

use super::*;
use airlock_nix_core::configuration::AttemptStatus;
use std::{collections::BTreeMap, os::unix::process::CommandExt, thread};

#[derive(serde::Serialize)]
struct SkippedObservation<'a> {
    /// Version of the report normally produced by this step.
    schema: &'a str,
    /// Outcome of skipping the optional step.
    status: AttemptStatus,
    /// Configuration that disabled the step.
    reason: &'a str,
}

impl<'a> SkippedObservation<'a> {
    fn new(schema: &'a str, reason: &'a str) -> Self {
        Self {
            schema,
            status: AttemptStatus::Skipped,
            reason,
        }
    }
}

/// Refuse to apply while a boot setup job is still mutating the machine.
fn boot_setup(context: &Context, warm: bool) -> Result<()> {
    if !warm
        && context
            .remote(&["systemctl", "cat", "airlock-setup-config.service"])
            .is_ok()
    {
        let deadline = Instant::now()
            + Duration::from_secs(number("AIRLOCK_SETUP_CONFIG_BOOT_WAIT_SECONDS", 900)?);
        loop {
            let state = context.remote(&[
                "systemctl",
                "show",
                "-p",
                "ActiveState",
                "--value",
                "airlock-setup-config.service",
            ])?;
            if state != "activating" {
                ensure!(state != "failed", "boot setup-config failed");
                break;
            }
            ensure!(Instant::now() < deadline, "boot setup-config timed out");
            thread::sleep(Duration::from_secs(2));
        }
    }
    context.collect(
        "/var/log/airlock/setup-config.json",
        "vm-gui-setup-config-boot.json",
    );
    context.collect(
        "/var/log/airlock/setup-config.commands.log",
        "vm-gui-setup-config-boot.commands.log",
    );
    if warm {
        let _ = context.remote(&[
            "sudo",
            "-n",
            "systemctl",
            "reset-failed",
            "airlock-setup-config.service",
        ]);
        context.save(
            "vm-gui-setup-config-boot.json",
            &SkippedObservation::new(
                "airlock.setup-config.v1",
                "warm tool sync uses explicit setup-config",
            ),
        )?;
    }
    Ok(())
}

fn observed_power(reply: &str, domain: &str) -> Result<Option<String>> {
    let mut found = None;
    for line in reply.lines() {
        let (name, state) = line.split_once('|').context("invalid qvm-ls reply")?;
        ensure!(
            !name.is_empty() && !state.is_empty() && !state.contains('|'),
            "invalid qvm-ls columns"
        );
        if name == domain {
            ensure!(found.is_none(), "ambiguous power state for {domain}");
            found = Some(state.to_owned());
        }
    }
    Ok(found)
}

/// Shut down explicit warm targets, waiting for observed Halted before storage reconfiguration.
fn stop_warm(context: &Context) -> Result<()> {
    if !toggle("AIRLOCK_NESTED_WARM_STOP_NIX_DOMAINS", false)? {
        return Ok(());
    }
    for guest in super::warm::domains()? {
        let domain = guest.as_str();
        let state = || -> Result<Option<String>> {
            let reply = context.remote(&[
                "sudo",
                "-n",
                "qvm-ls",
                "--raw-data",
                "--fields",
                "NAME,STATE",
                "--no-spinner",
            ])?;
            observed_power(&reply, domain)
        };
        match state()?.as_deref() {
            None | Some("Halted") => continue,
            Some("Running") => {
                if context
                    .remote(&[
                        "sudo",
                        "-n",
                        "qvm-shutdown",
                        "--wait",
                        "--timeout",
                        "120",
                        domain,
                    ])
                    .is_err()
                {
                    context.remote(&["sudo", "-n", "qvm-kill", domain])?;
                }
            }
            Some("Paused" | "Suspended" | "Transient" | "Halting" | "Dying") => {
                context.remote(&["sudo", "-n", "qvm-kill", domain])?;
            }
            _ => anyhow::bail!("unrecognized power state for {domain}"),
        }
        let deadline = Instant::now() + Duration::from_secs(30);
        while state()?.as_deref() != Some("Halted") {
            ensure!(
                Instant::now() < deadline,
                "warm target {domain} did not halt"
            );
            thread::sleep(Duration::from_secs(1));
        }
    }
    Ok(())
}

fn prepare(context: &Context, warm: bool) -> Result<BTreeMap<String, String>> {
    boot_setup(context, warm)?;
    let mut overrides = BTreeMap::new();
    if warm {
        super::warm::execute(context)?;
        let bin = setting("AIRLOCK_NESTED_WARM_BIN_DIR", "/run/airlock-warm/bin");
        overrides.insert(
            "AIRLOCK_SETUP_CONFIG_COMMAND".into(),
            format!("{bin}/airlock-setup-config"),
        );
        overrides.insert(
            "AIRLOCK_DOM0_SERVICE".into(),
            format!("{bin}/airlock-dom0-service"),
        );
        overrides.insert(
            "AIRLOCK_CONFIG_INPUTS_SOURCE".into(),
            setting(
                "AIRLOCK_CONFIG_INPUTS_SOURCE",
                &setting(
                    "AIRLOCK_NESTED_WARM_CONFIG_INPUTS_PATH",
                    "/run/airlock-warm/config-inputs",
                ),
            ),
        );
    } else {
        context.save(
            "vm-gui-sync-dom0-tools.json",
            &SkippedObservation::new(
                "airlock.nested-dom0-tool-sync.v1",
                "AIRLOCK_SYNC_DOM0_TOOLS=0",
            ),
        )?;
    }
    Ok(overrides)
}

fn bootstrap(context: &Context, overrides: &BTreeMap<String, String>) -> Result<()> {
    let bootstrap = assets::prepare(
        context,
        overrides.get("AIRLOCK_DOM0_SERVICE").map(String::as_str),
    )?;
    if toggle("AIRLOCK_BOOTSTRAP_QUBES", true)? {
        scenario(
            context,
            (
                "vm-gui-bootstrap",
                "airlock.qubes-bootstrap.v1",
                "/var/log/airlock/qubes-bootstrap.json",
            ),
            "airlock-qube-bootstrap",
            &[],
            &forwarded(super::evidence::BOOTSTRAP, &bootstrap),
        )?;
    } else {
        context.save(
            "vm-gui-bootstrap.json",
            &SkippedObservation::new("airlock.qubes-bootstrap.v1", "AIRLOCK_BOOTSTRAP_QUBES=0"),
        )?;
    }

    Ok(())
}

fn configure(context: &Context, warm: bool, overrides: &BTreeMap<String, String>) -> Result<()> {
    let setup_program = overrides
        .get("AIRLOCK_SETUP_CONFIG_COMMAND")
        .cloned()
        .unwrap_or_else(|| setting("AIRLOCK_SETUP_CONFIG_COMMAND", "airlock-setup-config"));
    if toggle("AIRLOCK_RUN_SETUP_CONFIG", false)? {
        stop_warm(context)?;
        let topology = if warm {
            setting(
                "AIRLOCK_NESTED_WARM_TOPOLOGY_PATH",
                "/run/airlock-warm/current-qubes-topology.json",
            )
        } else {
            setting("AIRLOCK_SETUP_CONFIG_TOPOLOGY", "")
        };
        let args = if topology.is_empty() {
            vec!["--apply"]
        } else {
            vec!["--apply", "--topology", topology.as_str()]
        };
        scenario(
            context,
            (
                "vm-gui-setup-config",
                "airlock.setup-config.v1",
                "/var/log/airlock/setup-config.json",
            ),
            &setup_program,
            &args,
            &BTreeMap::new(),
        )?;
    } else if let Ok(record) = support::json::<Box<serde_json::value::RawValue>>(
        &context.logs.join("vm-gui-setup-config-boot.json"),
    ) {
        context.save("vm-gui-setup-config.json", &record)?;
    } else {
        context.save(
            "vm-gui-setup-config.json",
            &SkippedObservation::new("airlock.setup-config.v1", "AIRLOCK_RUN_SETUP_CONFIG=0"),
        )?;
    }
    Ok(())
}

/// Launch or reuse a disposable VM, run the selected scenarios, and retain failed evidence.
pub(super) fn execute(context: &Context) -> Result<()> {
    let keep = toggle("AIRLOCK_KEEP_VM", false)?;
    let warm = toggle("AIRLOCK_SYNC_DOM0_TOOLS", false)?;
    let mut session = session::Session::new(keep)?;
    let _owner = scenario::begin(context)?;
    let result: Result<()> = (|| {
        session.start(context)?;
        let overrides = prepare(context, warm)?;
        bootstrap(context, &overrides)?;
        configure(context, warm, &overrides)?;
        scenario::checks(context, warm, &overrides)?;
        session.shutdown(context)
    })();
    diagnostics::collect(context);
    session.release();
    if !keep
        && toggle("AIRLOCK_AUTO_GC_AFTER_RUN", false)?
        && let Err(error) = crate::gc::execute(&context.root, crate::gc::Mode::Auto)
    {
        eprintln!("automatic Airlock GC: {error:#}");
    }
    result?;
    println!(
        "nested GUI smoke completed; evidence: {directory}",
        directory = context.logs.display()
    );
    Ok(())
}

#[test]
fn ambiguous_warm_power_state_is_not_a_shutdown_target() -> Result<()> {
    assert_eq!(
        observed_power("x|Halted\ny|Running", "x")?.as_deref(),
        Some("Halted")
    );
    for text in ["x|Halted\nx|Running", "broken", "x|Running|Halted", "x|"] {
        assert!(observed_power(text, "x").is_err());
    }
    Ok(())
}
