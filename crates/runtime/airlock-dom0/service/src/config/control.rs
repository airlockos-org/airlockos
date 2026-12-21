//! Fixed qrexec configuration operations; incoming source archives are inert data.

use super::io::{self, Operation};
use crate::process::Files;
use airlock_nix_core::admission::CheckStatus;
use anyhow::{Context, Result, ensure};
use clap::ValueEnum;
use serde::Serialize;
use std::{
    fs::{self, File},
    io::{Read, Write},
    os::unix::{fs::PermissionsExt, process::CommandExt},
    path::{Path, PathBuf},
    process::Command,
};

/// Administrative operations already admitted by the existing per-service Qubes policy.
#[derive(Clone, Copy, ValueEnum)]
pub(crate) enum Action {
    /// Read configuration status without accepting input or mutating configuration.
    Status,
    /// Validate the submitted source in the existing offline validator.
    Check,
    /// Apply a submitted candidate through the fixed configuration helper.
    Apply,
    /// Restore the previous host generation using existing profile semantics.
    Rollback,
}

/// Commit the profile selection before running the selected system's activation command.
pub(super) fn link(target: &Path, path: &Path) -> Result<()> {
    fs::create_dir_all(path.parent().context("profile directory")?)?;
    airlock_fs::replace_symlink(path, target, airlock_fs::ParentSymlinks::Follow)?;
    Ok(())
}

/// Create a persistent operation directory; evidence must outlive the process and temporary input.
fn directory(action: &str) -> Result<PathBuf> {
    let base = io::path(
        "AIRLOCK_CONFIG_CONTROL_LOG_DIR",
        io::path("AIRLOCK_LOG_DIR", "/var/log/airlock").join("config-control"),
    );
    fs::create_dir_all(&base)?;
    Ok(tempfile::Builder::new()
        .prefix(&format!("{action}-"))
        .tempdir_in(base)?
        .keep())
}

/// Spool bounded request bytes without executing or extracting submitted content.
fn input(target: &Path) -> Result<()> {
    let mut source = std::io::stdin().lock();
    let mut destination = File::create(target)?;
    let copied = std::io::copy(
        &mut source.by_ref().take(8 * 1024 * 1024 * 1024 + 1),
        &mut destination,
    )?;
    ensure!(
        copied <= 8 * 1024 * 1024 * 1024,
        "candidate input exceeds its size limit"
    );
    Ok(())
}

/// Control failure reported when a delegated operation has no receipt of its own.
#[derive(Serialize)]
struct ControlFailure<'a> {
    /// Version of the fallback control reply.
    schema: &'static str,
    /// Requested candidate operation.
    operation: &'a str,
    /// Failure status of the operation.
    status: CheckStatus,
    /// Failure diagnosed by the control service.
    reason: &'a str,
}

fn print_failure(operation: &str, reason: &str) -> Result<()> {
    let receipt = serde_json::to_value(ControlFailure {
        schema: "airlock.config-control.v1",
        operation,
        status: CheckStatus::Failed,
        reason,
    })?;
    println!("{receipt}");
    Ok(())
}

struct Submission {
    // Log directory and failure response label.
    operation: &'static str,
    // Fixed executable for this action.
    program: &'static str,
    // Mode accepted by that executable.
    flag: &'static str,
    // Expected evidence in the operation directory.
    receipt: &'static str,
}

/// Run only the fixed validator/apply helper; return its persisted receipt even when it fails.
fn submit(submission: &Submission, replied: &mut bool) -> Result<()> {
    let Submission {
        operation,
        program,
        flag,
        receipt,
    } = *submission;
    let temporary = tempfile::tempdir()?;
    let candidate = temporary.path().join("candidate.tar");
    input(&candidate)?;
    let inspection = tempfile::tempdir()?;
    io::unpack(
        &candidate,
        inspection.path(),
        &["config.bundle", "manifest.json"],
        &[],
    )?;
    let directory = directory(operation)?;
    let mut args = vec![
        "--candidate-tar".into(),
        candidate.into_os_string(),
        flag.into(),
    ];
    for (key, default, flag) in [
        (
            "AIRLOCK_CONFIG_STAGING_VM",
            "sys-config-staging",
            "--staging",
        ),
        (
            "AIRLOCK_CONFIG_VALIDATOR_VM",
            "sys-config-validator",
            "--validator",
        ),
        ("AIRLOCK_CONFIG_VAULT_VM", "sys-config-vault", "--vault"),
    ] {
        args.extend([flag.into(), io::setting(key, default).into()]);
    }
    let mut log = Operation::new("config-control")?;
    let result = log.transfer(
        program,
        &args,
        Files {
            input: None,
            output: &directory.join("stdout.log"),
            errors: &directory.join("stderr.log"),
            limit: 16 * 1024 * 1024,
        },
        &[("AIRLOCK_LOG_DIR".into(), directory.as_os_str().to_owned())],
    );
    let receipt = directory.join(receipt);
    *replied = true;
    if receipt.is_file() {
        std::io::stdout().write_all(&fs::read(receipt)?)?;
    } else {
        print_failure(operation, "candidate operation did not produce result JSON")?;
    }
    result
}

/// Result of restoring the previous host system.
#[derive(Serialize)]
struct RollbackReceipt {
    /// Version of the host rollback reply.
    schema: &'static str,
    /// Whether the host profile and running system were restored.
    status: CheckStatus,
    /// Outcome of the rollback.
    reason: String,
    /// Source of the previous generation selection.
    method: &'static str,
    /// Host system selected before rollback.
    previous_current_system: PathBuf,
    /// Generation chosen for rollback, empty if none was found.
    target_system: PathBuf,
    /// Activation log kept in the rollback operation directory.
    switch_log: PathBuf,
}

/// Restore the selected previous host generation, retaining failures instead of reporting false success.
fn rollback() -> Result<()> {
    let directory = directory("rollback")?;
    let state = io::path("AIRLOCK_SYSTEM_STATE_DIR", "/var/lib/airlock/system");
    let profile = io::path(
        "AIRLOCK_HOST_SYSTEM_PROFILE",
        "/nix/var/nix/profiles/system",
    );
    let current_link = io::path("AIRLOCK_HOST_CURRENT_SYSTEM_LINK", "/run/current-system");
    fs::create_dir_all(&state)?;
    let lock = File::open(&state)?;
    lock.try_lock().context("host activation already running")?;
    super::advance(&state, "config-system-apply.json")?;
    let current = fs::canonicalize(&profile).context("observe host profile before rollback")?;
    let mut target = PathBuf::new();
    let mut method = "state";
    let mut log = Operation::new("config-control")?;
    let result = (|| {
        match fs::read_to_string(state.join("previous-host-system")) {
            Ok(previous) => {
                target = previous
                    .lines()
                    .next()
                    .context("empty previous host system")?
                    .into();
                ensure!(
                    target != Path::new("rollback-pending"),
                    "previous relative rollback remains uncertain, reconcile the host profile before retrying"
                );
                ensure!(
                    target.is_absolute(),
                    "previous host system must be absolute"
                );
                // An interruption after rename can leave the profile pointing to
                // the rollback target while a different generation is still running.
                // Republish and sync the link before retrying activation in that case.
                ensure!(
                    target != current
                        || fs::canonicalize(&current_link).is_ok_and(|running| running != current),
                    "no previous host system generation is available"
                );
                link(&target, &profile)?;
            }
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                method = "nix-profile";
                // A relative rollback cannot safely be repeated after losing its result.
                // Fence it first, then replace the fence with the selected absolute target.
                let record = state.join("previous-host-system");
                crate::store::replace_record(&record, b"rollback-pending\n", 0o600)?;
                log.transfer(
                    "nix-env",
                    &[
                        "-p".into(),
                        profile.as_os_str().to_owned(),
                        "--rollback".into(),
                    ],
                    Files {
                        input: None,
                        output: &directory.join("profile-rollback.log"),
                        errors: &directory.join("profile-rollback.stderr.log"),
                        limit: 16 * 1024 * 1024,
                    },
                    &[],
                )?;
                target = fs::canonicalize(&profile)?;
                ensure!(
                    target != current,
                    "no previous host system generation is available"
                );
                crate::store::replace_record(
                    &record,
                    format!("{path}\n", path = target.display()).as_bytes(),
                    0o600,
                )?;
            }
            Err(error) => return Err(error.into()),
        }
        let switch = target.join("bin/switch-to-configuration");
        ensure!(
            switch.is_file() && switch.metadata()?.permissions().mode() & 0o111 != 0,
            "previous host system has no switch-to-configuration"
        );
        log.transfer(
            switch.to_str().context("previous switch path")?,
            &["switch".into()],
            Files {
                input: None,
                output: &directory.join("switch-to-configuration.log"),
                errors: &directory.join("switch-to-configuration.stderr.log"),
                limit: 16 * 1024 * 1024,
            },
            &[
                (
                    "AIRLOCK_SYSTEM_STATE_DIR".into(),
                    state.as_os_str().to_owned(),
                ),
                (
                    "AIRLOCK_HOST_CURRENT_SYSTEM_LINK".into(),
                    current_link.into_os_string(),
                ),
            ],
        )?;
        for (name, value) in [
            ("current-host-system", target.as_os_str()),
            ("current-host-system-profile", profile.as_os_str()),
            (
                "current-host-system-switch-action",
                std::ffi::OsStr::new("switch"),
            ),
        ] {
            let mut file = File::create(state.join(name))?;
            writeln!(file, "{value}", value = value.to_string_lossy())?;
        }
        Ok(())
    })();
    let receipt = serde_json::to_value(RollbackReceipt {
        schema: "airlock.config-rollback.v1",
        status: if result.is_ok() {
            CheckStatus::Passed
        } else {
            CheckStatus::Failed
        },
        reason: match &result {
            Ok(()) => "rolled back host system profile to previous generation".into(),
            Err(error) => format!("{error:#}"),
        },
        method,
        previous_current_system: current,
        target_system: target,
        switch_log: directory.join("switch-to-configuration.log"),
    })?;
    io::save(&directory.join("config-rollback.json"), &receipt)?;
    println!("{receipt}");
    result
}

/// Keep the four existing entry points and report early input errors in the existing JSON protocol.
pub(super) fn execute(action: Action) -> Result<()> {
    let submission = match action {
        Action::Status => return Err(Command::new("airlock-config-status").exec().into()),
        Action::Rollback => return rollback(),
        Action::Check => Submission {
            operation: "check",
            program: "airlock-config-archive-candidate",
            flag: "--validate-only",
            receipt: "config-archive.json",
        },
        Action::Apply => Submission {
            operation: "apply",
            program: "airlock-config-apply",
            flag: "--apply",
            receipt: "config-apply.json",
        },
    };
    let mut replied = false;
    let result = submit(&submission, &mut replied);
    if let Err(error) = &result {
        if !replied {
            print_failure(submission.operation, &format!("{error:#}"))?;
        }
        eprintln!("airlock config control failed: {error:#}");
    }
    result
}
