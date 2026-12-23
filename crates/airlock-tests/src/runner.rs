//! Run explicitly prepared Cargo tests without invoking Cargo or provisioning tools.

use anyhow::{Context, Result, ensure};
use serde_json::Value;
use std::{collections::BTreeMap, fs, path::Path, process::Command};

/// Select one Cargo target or all prepared test executables, forwarding only libtest arguments to children.
fn main() -> Result<()> {
    let mut arguments: Vec<_> = std::env::args_os().skip(1).collect();
    ensure!(
        !arguments.is_empty(),
        "usage: airlock-test-runner CARGO-RECEIPT [--all | --target NAME] [LIBTEST-ARG ...]"
    );
    let receipt = arguments.remove(0);
    let all = arguments
        .first()
        .is_some_and(|argument| argument == "--all");
    let target = if all {
        arguments.remove(0);
        None
    } else if arguments
        .first()
        .is_some_and(|argument| argument == "--target")
    {
        ensure!(arguments.len() > 1, "--target requires a Cargo target name");
        arguments.remove(0);
        Some(
            arguments
                .remove(0)
                .into_string()
                .map_err(|_| anyhow::anyhow!("non-UTF-8 Cargo target"))?,
        )
    } else {
        Some("integration".to_owned())
    };
    let path = Path::new(&receipt);
    let text = fs::read_to_string(path).with_context(|| {
        format!("read {path:?} (prepare Cargo tests with make native-integration-build)")
    })?;
    let executables =
        prepared(&text, target.as_deref()).with_context(|| format!("test receipt {path:?}"))?;
    let mut failed = Vec::new();
    for (executable, name) in executables {
        eprintln!("Running {name} ({executable})");
        let status = Command::new(&executable)
            .args(&arguments)
            .status()
            .with_context(|| format!("start test target {name} at {executable}"))?;
        if !status.success() {
            failed.push(format!("{name} ({status})"));
        }
    }
    ensure!(
        failed.is_empty(),
        "Cargo test targets failed: {targets}",
        targets = failed.join(", ")
    );
    Ok(())
}

/// Admit one complete Cargo invocation before running any selected executable.
fn prepared(text: &str, target: Option<&str>) -> Result<BTreeMap<String, String>> {
    let mut executables = BTreeMap::new();
    let mut finished = false;
    for (index, line) in text.lines().enumerate() {
        let number = index + 1;
        ensure!(
            !finished,
            "unexpected output after Cargo completion at line {number}"
        );
        let value: Value = serde_json::from_str(line)
            .with_context(|| format!("invalid Cargo message at line {number}"))?;
        if value["reason"] == "build-finished" {
            ensure!(value["success"] == true, "Cargo preparation failed");
            finished = true;
        }
        if value["reason"] == "compiler-artifact"
            && value["profile"]["test"] == true
            && let Some(executable) = value["executable"].as_str()
        {
            let name = value["target"]["name"]
                .as_str()
                .context("Cargo test target name")?;
            if target.is_none_or(|target| name == target)
                && let Some(previous) = executables.insert(executable.to_owned(), name.to_owned())
            {
                ensure!(
                    previous == name,
                    "conflicting Cargo targets {previous} and {name} for {executable}"
                );
            }
        }
    }
    ensure!(finished, "Cargo preparation did not finish");
    ensure!(
        !executables.is_empty(),
        "no prepared tests for {selection}",
        selection = target.unwrap_or("workspace")
    );
    for (executable, name) in &executables {
        ensure!(
            Path::new(executable).is_file(),
            "missing prepared test executable for {name}: {executable}"
        );
    }
    Ok(executables)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn only_a_complete_matching_build_can_select_tests() -> Result<()> {
        let executable = std::env::current_exe()?;
        let artifact = json!({
            "reason":"compiler-artifact", "executable":executable,
            "target":{"name":"integration"},"profile":{"test":true}
        });
        let done = json!({"reason":"build-finished","success":true});
        let receipt = format!("{artifact}\n{done}\n");
        assert_eq!(prepared(&receipt, Some("integration"))?.len(), 1);
        assert!(prepared(&receipt, Some("unknown")).is_err());
        assert!(prepared(&artifact.to_string(), None).is_err());
        assert!(prepared(&format!("{receipt}{artifact}"), None).is_err());
        let failure = json!({"reason":"build-finished","success":false});
        assert!(prepared(&format!("{artifact}\n{failure}"), None).is_err());
        Ok(())
    }
}
