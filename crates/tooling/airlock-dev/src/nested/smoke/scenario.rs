//! Smoke scenarios own their result names and the evidence that can establish success.

use super::*;

const EXTRA: &[&str] = &[
    "observe",
    "bootstrap",
    "setup-config-boot",
    "setup-config",
    "sync-dom0-tools",
];

fn prefixes() -> impl Iterator<Item = &'static str> {
    EXTRA
        .iter()
        .copied()
        .chain(SCENARIOS.iter().map(|s| s.prefix))
}

const SUFFIXES: &[&str] = &["json", "stdout.log", "stderr.log", "remote.json"];

pub(super) fn owns(name: &str) -> bool {
    prefixes().any(|prefix| {
        SUFFIXES
            .iter()
            .any(|suffix| name == format!("vm-gui-{prefix}.{suffix}"))
    })
}

/// Hold the evidence directory across removal, execution and diagnostics.
pub(super) fn begin(context: &Context) -> Result<File> {
    let owner = context.lock_logs()?;
    let logs = &context.logs;
    for prefix in prefixes() {
        for suffix in SUFFIXES {
            super::super::invalidate(&logs.join(format!("vm-gui-{prefix}.{suffix}")))?;
        }
    }
    Ok(owner)
}

/// Execute one remote scenario and extract its schema-bound report, preserving both streams on failure.
pub(super) fn scenario(
    context: &Context,
    spec: (&str, &str, &str),
    program: &str,
    args: &[&str],
    environment: &BTreeMap<String, String>,
) -> Result<()> {
    let (prefix, schema, remote_report) = spec;
    let mut words = vec![
        "sudo".to_owned(),
        "-n".into(),
        "env".into(),
        "AIRLOCK_LOG_DIR=/var/log/airlock".into(),
    ];
    words.extend(
        environment
            .iter()
            .map(|(key, value)| format!("{key}={value}")),
    );
    words.push(program.into());
    words.extend(args.iter().map(|arg| (*arg).into()));
    let mut command = context.connection(false)?;
    command.arg(support::join(&words));
    let captured = process::run(
        &mut command,
        None,
        Some(Duration::from_secs(number(
            "AIRLOCK_VM_RUN_TIMEOUT",
            14400,
        )?)),
    )?;
    let stdout = context.logs.join(format!("{prefix}.stdout.log"));
    support::atomic(&stdout, &captured.stdout)?;
    support::atomic(
        &context.logs.join(format!("{prefix}.stderr.log")),
        &captured.stderr,
    )?;
    let output = context.logs.join(format!("{prefix}.json"));
    // Only this command may authorize a pass. A reused guest may still have
    // the last run's receipt, which is useful solely for diagnostics.
    let result = (|| {
        ensure!(
            captured.status.success(),
            "{prefix} failed; see retained stdout/stderr"
        );
        let report = extract(&stdout, &captured.stdout, schema)
            .with_context(|| format!("{prefix} did not emit a fresh {schema} report"))?;
        publish(&report, &output, schema)
    })();
    if result.is_err() {
        context.collect(remote_report, &format!("{prefix}.remote.json"));
    }
    result
}

/// Stock guest helpers print their final receipt as one JSON line. A custom
/// extractor can normalize other stream formats in a private directory.
fn extract(log: &Path, bytes: &[u8], schema: &str) -> Result<Vec<u8>> {
    if let Some(reporter) = std::env::var_os("AIRLOCK_TEST_REPORT_BIN").filter(|v| !v.is_empty()) {
        let dir = tempfile::tempdir()?;
        let report = dir.path().join("report.json");
        support::output(
            Command::new(reporter)
                .arg("extract")
                .arg(schema)
                .arg(log)
                .arg(&report),
        )?;
        let raw: Box<serde_json::value::RawValue> = support::json(&report)?;
        return Ok(raw.get().as_bytes().to_vec());
    }
    let line = bytes
        .trim_ascii()
        .rsplit(|&b| b == b'\n')
        .next()
        .context("missing smoke report")?;
    Ok(line.to_owned())
}

fn publish(report: &[u8], output: &Path, schema: &str) -> Result<()> {
    #[derive(serde::Deserialize)]
    struct ScenarioOutcome {
        // Expected format selected by the caller for this smoke scenario.
        schema: String,
        // Recorded completion state emitted by the scenario.
        status: AttemptStatus,
    }

    let record: ScenarioOutcome = airlock_nix_core::state::parse_json(report, output)?;
    ensure!(
        record.schema == schema && record.status == AttemptStatus::Passed,
        "expected a passing {schema} result"
    );
    support::atomic(output, report)
}

/// Forward only the explicitly enumerated knobs of each remote command.
pub(super) fn forwarded(
    keys: &[&str],
    overrides: &BTreeMap<String, String>,
) -> BTreeMap<String, String> {
    keys.iter()
        .filter_map(|key| {
            overrides
                .get(*key)
                .cloned()
                .or_else(|| std::env::var(key).ok())
                .map(|value| ((*key).into(), value))
        })
        .collect()
}

struct Scenario {
    /// Environment switch controlling this check.
    flag: &'static str,
    /// Whether to run without an explicit selection.
    default: bool,
    /// Local evidence file prefix.
    prefix: &'static str,
    /// Required result schema.
    schema: &'static str,
    /// Installed guest entry point.
    command: &'static str,
    /// Alternate command setting for tools eligible for warm replacement.
    variable: Option<&'static str>,
    /// Remote evidence filename.
    remote: &'static str,
    /// Allowed environment overrides.
    keys: &'static [&'static str],
}

const SCENARIOS: [Scenario; 6] = [
    Scenario {
        flag: "AIRLOCK_RUN_CONFIG_INPUTS_IMPORT",
        default: false,
        prefix: "config-inputs-import",
        schema: "airlock.config-inputs-import.v1",
        command: "airlock-config-inputs-import",
        variable: Some("AIRLOCK_CONFIG_INPUTS_IMPORT_COMMAND"),
        remote: "config-inputs-import.json",
        keys: evidence::INPUTS,
    },
    Scenario {
        flag: "AIRLOCK_RUN_CONFIG_VMS_SMOKE",
        default: false,
        prefix: "config-vms-smoke",
        schema: "airlock.config-vms-smoke.v1",
        command: "airlock-config-vms-smoke",
        variable: Some("AIRLOCK_CONFIG_VMS_SMOKE_COMMAND"),
        remote: "config-vms-smoke.json",
        keys: evidence::CONFIG,
    },
    Scenario {
        flag: "AIRLOCK_RUN_CONFIG_BOOT_VERIFY",
        default: false,
        prefix: "config-boot-verify",
        schema: "airlock.config-boot-verify.v1",
        command: "airlock-config-boot-verify",
        variable: None,
        remote: "config-boot-verify.json",
        keys: evidence::BOOT,
    },
    Scenario {
        flag: "AIRLOCK_RUN_NIX_CLOSURE_SMOKE",
        default: false,
        prefix: "nix-closure-domain-smoke",
        schema: "airlock.nix-closure-domain-smoke.v1",
        command: "airlock-nix-closure-domain-smoke",
        variable: Some("AIRLOCK_NIX_CLOSURE_DOMAIN_SMOKE_COMMAND"),
        remote: "nix-closure-domain-smoke.json",
        keys: evidence::CLOSURE,
    },
    Scenario {
        flag: "AIRLOCK_RUN_QUBES_SMOKE",
        default: true,
        prefix: "qrexec-smoke",
        schema: "airlock.qubes-smoke.v1",
        command: "airlock-qubes-smoke",
        variable: None,
        remote: "qubes-smoke.json",
        keys: &[],
    },
    Scenario {
        flag: "AIRLOCK_RUN_GUI_SMOKE",
        default: true,
        prefix: "window-smoke",
        schema: "airlock.qubes-gui-smoke.v1",
        command: "airlock-qube-gui-smoke",
        variable: None,
        remote: "qube-gui-smoke.json",
        keys: &[],
    },
];

pub(super) fn checks(
    context: &Context,
    warm: bool,
    overrides: &BTreeMap<String, String>,
) -> Result<()> {
    for Scenario {
        flag,
        default,
        prefix,
        schema,
        command,
        variable,
        remote,
        keys,
    } in SCENARIOS
    {
        let prefix = format!("vm-gui-{prefix}");
        if toggle(flag, default)? {
            let mut env = forwarded(keys, overrides);
            if flag == "AIRLOCK_RUN_QUBES_SMOKE" {
                env.extend([
                    (
                        "AIRLOCK_TEST_TEMPLATE".into(),
                        setting("AIRLOCK_QUBES_TEMPLATE", "fedora-43-xfce"),
                    ),
                    (
                        "AIRLOCK_TEST_QUBE".into(),
                        setting("AIRLOCK_TEST_QUBE", "test-airlock-smoke"),
                    ),
                    ("AIRLOCK_TEST_CLEANUP".into(), "0".into()),
                ]);
            }
            if flag == "AIRLOCK_RUN_GUI_SMOKE" {
                env.extend([
                    (
                        "AIRLOCK_TEST_QUBE".into(),
                        setting("AIRLOCK_TEST_QUBE", "test-airlock-smoke"),
                    ),
                    ("AIRLOCK_GUI_DISPLAY".into(), ":0".into()),
                ]);
            }
            let program = match variable {
                Some(_) if warm => format!(
                    "{bin}/{command}",
                    bin = setting("AIRLOCK_NESTED_WARM_BIN_DIR", "/run/airlock-warm/bin")
                ),
                Some(key) => setting(key, command),
                None => command.into(),
            };
            scenario(
                context,
                (&prefix, schema, &format!("/var/log/airlock/{remote}")),
                &program,
                &[],
                &env,
            )?;
        } else {
            context.save(
                &format!("{prefix}.json"),
                &SkippedObservation::new(schema, &format!("{flag}=0")),
            )?;
        }
    }
    Ok(())
}

#[test]
fn old_guest_success_cannot_fill_a_missing_attempt() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let logs = dir.path();
    let result = logs.join("vm-gui-config-boot-verify.json");
    let schema = "airlock.config-boot-verify.v1";
    let passed = serde_json::json!({"schema":schema,"status":"passed"});
    support::record(&result, &passed)?;
    let context = Context {
        root: logs.into(),
        logs: logs.into(),
    };
    let _owner = begin(&context)?;
    assert!(begin(&context).is_err());
    let remote = result.with_extension("remote.json");
    support::record(&remote, &passed)?;
    assert!(publish(b"", &result, schema).is_err());
    let skipped = serde_json::json!({"schema":schema,"status":"skipped"});
    assert!(publish(&serde_json::to_vec(&skipped)?, &result, schema).is_err());
    assert!(!result.exists());
    publish(&serde_json::to_vec(&passed)?, &result, schema)?;
    assert_eq!(support::json::<Value>(&result)?, passed);
    Ok(())
}
