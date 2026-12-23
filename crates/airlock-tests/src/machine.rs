//! Command routing and fault boundaries for machine transaction scenarios in a disposable namespace.

mod qubes;

mod review;

mod setup;

mod storage;

use anyhow::{Context, Result, bail, ensure};
use serde_json::{Value, json};
pub(crate) use setup::setup_report;
use std::{fs, os::unix::process::CommandExt, path::Path, process::Command};

fn target(arguments: &[String]) -> Result<&str> {
    arguments
        .last()
        .map(String::as_str)
        .context("command target")
}

/// A simulated lost reply still commits the operation that preceded it.
fn save(root: &Path, data: &Value) -> Result<()> {
    fs::write(root.join("data.json"), serde_json::to_vec(data)?)?;
    Ok(())
}

/// Read one named command argument without guessing a Qubes command's option order.
fn option<'a>(arguments: &'a [String], option: &str) -> Result<&'a str> {
    arguments
        .iter()
        .position(|value| value == option)
        .and_then(|index| arguments.get(index + 1))
        .map(String::as_str)
        .with_context(|| format!("missing argument {option}"))
}

/// Persist only fixture data and return supplied upstream replies; production code owns every decision.
pub fn execute(root: &Path, program: &str, original: &[String]) -> Result<()> {
    let path = root.join("data.json");
    let mut data: Value = serde_json::from_slice(&fs::read(&path)?)?;
    let mut program = program.to_owned();
    let mut arguments = original;
    if program == "airlock-dom0-service" {
        if arguments.first().map(String::as_str) != Some("storage") {
            return Err(Command::new(
                std::env::var_os("AIRLOCK_FIXTURE_DOM0_BINARY").context("native dom0 binary")?,
            )
            .args(arguments)
            .exec()
            .into());
        }
        program = format!(
            "storage-{action}",
            action = arguments.get(1).context("storage action")?
        );
        arguments = &arguments[2..];
    }
    let mut row = vec![json!(program)];
    row.extend(arguments.iter().map(|value| json!(value)));
    let call = Value::Array(row);
    airlock_tests::peers::record_call(root, &call)?;
    if program == "airlock-setup-config" && arguments == ["--protocol"] {
        println!("airlock.setup.v4");
        return Ok(());
    }

    // The contention driver must never write its old snapshot over its child's updates.
    if program == "machine-lock-race" {
        return review::contention(root, arguments);
    }
    ensure!(
        data["fail"] != program,
        "simulated helper failure for {program}"
    );
    dispatch(root, &mut data, &program, arguments)
        .with_context(|| format!("machine fixture command {program}"))?;
    save(root, &data)?;

    // A fixed command/target prefix still identifies the interruption boundary
    // when production carries additional checked identity arguments.
    let matches = |key: &str| {
        data[key] == program
            || data[key] == call
            || data[key]
                .as_array()
                .is_some_and(|prefix| row_prefix(&call, prefix))
    };
    if matches("crash_after") {
        // The inert peer runs only in the disposable namespace. Kill the actual coordinator,
        // after the external outcome was saved but before its phase can be acknowledged.
        let parent = rustix::process::getppid().context("fixture coordinator PID")?;
        rustix::process::kill_process(parent, rustix::process::Signal::KILL)?;
        std::process::exit(86);
    }
    ensure!(!matches("fail_after"), "simulated uncertain helper outcome");
    Ok(())
}

/// Match an explicit fault-injection command prefix, including the exact named target when supplied.
fn row_prefix(call: &Value, prefix: &[Value]) -> bool {
    !prefix.is_empty()
        && call
            .as_array()
            .is_some_and(|arguments| arguments.starts_with(prefix))
}

fn dispatch(root: &Path, data: &mut Value, program: &str, arguments: &[String]) -> Result<()> {
    match program {
        "storage-domain" => storage::domain(root, data, arguments),
        "storage-host" => {
            review::host_check(root)?;
            storage::host(root, data, arguments)
        }
        "storage-pool" => storage::pool(data, arguments),
        "storage-artifact" => storage::artifact(data),
        "nix-store" => storage::nix_store(data, arguments),
        "nix-env" => Ok(()),
        "airlock-setup-config" => setup::configure(root, data, arguments),
        "airlock-start-qube-ready" => setup::boot(data, arguments),
        "systemctl" => setup::systemctl(data, arguments),
        name if name == "qrexec-client" || name.starts_with("qvm-") => {
            qubes::execute(root, data, name, arguments)
        }
        _ => bail!("unexpected machine peer {program}"),
    }
}
