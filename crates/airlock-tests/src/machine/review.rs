//! Hold the actual coordinator inside its host check while issuing independent review requests.

use airlock_tests::{process::wait_for, system::Job};
use airlock_vm_service::support;
use anyhow::{Context, Result, ensure};
use serde_json::{Value, json};
use std::{fs, path::Path, process::Command, time::Duration};

/// Only the contention scenario creates this barrier, in its private machine directory.
pub(super) fn host_check(root: &Path) -> Result<()> {
    if root.join("pause-validation").try_exists()? {
        fs::write(root.join("validating"), "")?;
        wait_for(Duration::from_secs(15), "review probes to complete", || {
            Ok(root.join("resume-validation").try_exists()?)
        })?;
    }
    Ok(())
}

pub(super) fn contention(root: &Path, arguments: &[String]) -> Result<()> {
    let [candidate, identity] = arguments else {
        anyhow::bail!("expected candidate and review identity");
    };
    let binary = std::env::var_os("AIRLOCK_FIXTURE_DOM0_BINARY").context("native dom0 binary")?;
    let logs = root.join("validation-logs");
    fs::write(root.join("pause-validation"), "")?;
    let mut worker = Job::spawn(
        Command::new(&binary).args(["prepared-check", candidate]),
        &logs,
    )?;
    wait_for(
        Duration::from_secs(8),
        "candidate validation to reach host check",
        || {
            ensure!(
                worker.running()?,
                "validation exited early: {stderr}",
                stderr = fs::read_to_string(logs.join("stderr.log"))?
            );
            Ok(root.join("validating").try_exists()?)
        },
    )?;
    let mut replies = Vec::new();
    for operation in ["status", "check"] {
        let mut request = json!({"op": operation, "request_id": identity});
        if operation == "check" {
            request["revision"] = json!("e".repeat(40));
            request["lock_hash"] = json!("b".repeat(64));
        }
        let mut frame = serde_json::to_vec(&request)?;
        frame.push(b'\n');
        let output = support::run(
            Command::new(&binary).arg("review-control"),
            Some(support::Input::bytes(frame)),
            Duration::from_secs(5),
        )?;
        replies.push(serde_json::from_slice::<Value>(&output.stdout)?);
    }

    fs::write(root.join("resume-validation"), "")?;
    ensure!(
        worker.wait(Duration::from_secs(10))?.success(),
        "prepared validation failed: {stderr}",
        stderr = fs::read_to_string(logs.join("stderr.log"))?
    );
    println!("{}", Value::Array(replies));
    Ok(())
}
