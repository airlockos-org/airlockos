//! Pass evaluated machine snapshots to the existing dom0 service's offline planner.
//! The caller supplies running VM names and the baseline host; no live state is queried.

use airlock_machine_core::inspection::{EvaluatedMachine, Inspection};
use serde_json::{Value, value::RawValue};
use std::path::{Path, PathBuf};
use std::process::Command;

/// Writes evaluated manifest and topology data in the planner's snapshot layout.
/// Returns the recorded host path for explicit baseline comparison; malformed input
/// or filesystem failures are errors. Writing a snapshot does not build or admit a release.
fn snapshot(input: &Path, directory: &Path) -> Result<String, Box<dyn std::error::Error>> {
    #[derive(serde::Deserialize)]
    struct Snapshot<'a> {
        // Original manifest retained for exact release identity.
        #[serde(borrow)]
        manifest: &'a RawValue,
        // Original topology retained for exact release identity.
        #[serde(borrow)]
        topology: &'a RawValue,
    }

    let bytes = std::fs::read(input)?;
    let evaluated: EvaluatedMachine = serde_json::from_slice(&bytes)?;
    let Snapshot { manifest, topology } = serde_json::from_slice(&bytes)?;
    let host = evaluated.manifest.host;

    std::fs::create_dir_all(directory)?;
    std::fs::write(directory.join("release.json"), manifest.get())?;
    std::fs::write(directory.join("topology.json"), topology.get())?;

    Ok(host.to_string())
}

/// Runs the existing service's offline planner against two evaluated snapshots.
/// Uses only the supplied baseline, host path and running-VM list; records the
/// command and both output streams below `output`. A previous plan is removed
/// before inspection, and a new one is saved only for a successful response with
/// `local-inspection-only` authority. Planner rejection is returned as an error.
pub fn plan(
    planner: &Path,
    before: &Path,
    after: &Path,
    output: &Path,
    running: &[String],
) -> Result<Inspection, Box<dyn std::error::Error>> {
    let planner = planner.canonicalize()?;
    std::fs::create_dir_all(output)?;
    let output = output.canonicalize()?;
    // Keep the snapshots, command, output streams and plan in one invocation.
    let guard = std::fs::File::open(&output)?;
    guard.try_lock()?;

    // A failed repeat inspection must not leave a previous successful plan visible.
    match std::fs::remove_file(output.join("plan.json")) {
        Ok(()) => {}
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
        Err(error) => return Err(error.into()),
    }

    let expected = inspect_files(before, after, running)?;
    let baseline = output.join("baseline");
    let candidate = output.join("candidate");
    let host = snapshot(before, &baseline)?;
    snapshot(after, &candidate)?;

    // --baseline selects the existing local-inspection branch. --host avoids
    // even reading /run/current-system. Coordinator construction creates no state.
    let mut arguments = vec![
        PathBuf::from("--state"),
        output.join("unused-state"),
        PathBuf::from("plan"),
        candidate,
        PathBuf::from("--baseline"),
        baseline,
        PathBuf::from("--host"),
        PathBuf::from(host),
    ];
    for name in running {
        arguments.extend([PathBuf::from("--running"), PathBuf::from(name)]);
    }

    #[derive(serde::Serialize)]
    struct PlannerCommand<'a> {
        /// Service executable invoked to compare the snapshots.
        program: &'a Path,
        /// Exact arguments used for the offline plan.
        arguments: &'a [PathBuf],
    }

    std::fs::write(
        output.join("command.json"),
        serde_json::to_vec_pretty(&PlannerCommand {
            program: &planner,
            arguments: &arguments,
        })?,
    )?;

    let result = Command::new(planner).args(arguments).output()?;
    std::fs::write(output.join("planner.stderr"), &result.stderr)?;
    std::fs::write(output.join("planner.stdout"), &result.stdout)?;
    if !result.status.success() {
        // The service emits protocol errors as JSON on stdout; CLI/loader errors
        // can instead arrive on stderr. Keep both original streams on disk.
        #[derive(serde::Deserialize)]
        struct PlannerError {
            /// Human-readable explanation emitted by the service.
            error: String,
        }

        let message = serde_json::from_slice::<PlannerError>(&result.stdout)
            .ok()
            .map(|failure| failure.error)
            .unwrap_or_else(|| String::from_utf8_lossy(&result.stderr).into_owned());
        return Err(format!(
            "existing Airlock planner rejected inspection ({status}): {message}",
            status = result.status,
        )
        .into());
    }

    let value: Value = serde_json::from_slice(&result.stdout)?;
    let observed: Inspection = serde::Deserialize::deserialize(&value)?;
    // Keep the full-document parity check so added or normalized fields cannot disappear.
    if observed != expected || value != serde_json::to_value(&observed)? {
        return Err("service inspection differs from the shared planning library".into());
    }

    std::fs::write(output.join("plan.json"), serde_json::to_vec_pretty(&value)?)?;

    Ok(observed)
}

/// Decode and validate evaluated configuration before passing it to the common planner.
fn evaluated(path: &Path) -> Result<EvaluatedMachine, Box<dyn std::error::Error>> {
    let machine: EvaluatedMachine = serde_json::from_slice(&std::fs::read(path)?)?;
    machine.view().validate()?;

    Ok(machine)
}

/// Inspect evaluated releases directly through the library also used by dom0.
/// Running VM names and the baseline host are explicit inputs; no live state is read.
pub fn inspect_files(
    before: &Path,
    after: &Path,
    running: &[String],
) -> Result<Inspection, Box<dyn std::error::Error>> {
    let before = evaluated(before)?;
    let after = evaluated(after)?;
    let running = running
        .iter()
        .map(|name| name.parse())
        .collect::<Result<_, _>>()?;

    Ok(airlock_machine_core::inspection::inspect(
        before.view(),
        after.view(),
        &running,
        &before.manifest.host,
    )?)
}

#[test]
fn concurrent_inspection_preserves_active_plan() -> Result<(), Box<dyn std::error::Error>> {
    let output = tempfile::tempdir()?;
    let active = output.path().join("plan.json");
    std::fs::write(&active, "active")?;
    let guard = std::fs::File::open(output.path())?;
    guard.try_lock()?;
    let missing = output.path().join("missing");
    assert!(
        plan(
            &std::env::current_exe()?,
            &missing,
            &missing,
            output.path(),
            &[]
        )
        .is_err()
    );
    assert_eq!(std::fs::read_to_string(active)?, "active");
    Ok(())
}
