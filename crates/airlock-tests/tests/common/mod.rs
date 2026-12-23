//! Shared inert process boundaries; test execution never builds or provisions prerequisites.

pub mod server;

pub mod store;

pub mod peers;

pub mod desktop;

pub use airlock_tests::process::{binary, json, run};
use airlock_vm_service::support::Output;
use anyhow::{Context, Result};
use std::{
    fs,
    path::{Path, PathBuf},
    process::Command,
    time::Duration,
};

/// Locate the checked-out sources independently of the invocation directory.
pub fn root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .unwrap()
        .parent()
        .unwrap()
        .to_owned()
}

/// Resolve an explicitly installed host tool without invoking a shell or provisioning it.
pub fn tool(name: &str) -> Result<PathBuf> {
    std::env::split_paths(&std::env::var_os("PATH").context("PATH is unset")?)
        .map(|directory| directory.join(name))
        .find(|path| path.is_file())
        .with_context(|| format!("explicitly prepare {name}"))
}

/// Run a privileged command in a disposable user namespace with only its Airlock state writable.
pub fn namespace(command: &Command, fixture: &Path) -> Result<Command> {
    namespace_tmpfs(command, fixture, &[])
}

/// Add explicitly requested scratch filesystems before running a command in the private namespace.
pub fn namespace_tmpfs(command: &Command, fixture: &Path, mounts: &[&str]) -> Result<Command> {
    let source = fixture
        .to_str()
        .context("non-UTF-8 namespace fixture")?
        .trim_end_matches('/');
    let translate = |text: &std::ffi::OsStr| -> Result<String> {
        Ok(text
            .to_str()
            .context("non-UTF-8 namespace argument")?
            .replace(source, "/var/lib/airlock"))
    };
    let mut isolated = Command::new(tool("bwrap")?);
    isolated
        .args([
            "--die-with-parent",
            "--unshare-user",
            "--uid",
            "0",
            "--gid",
            "0",
            "--ro-bind",
            "/",
            "/",
            "--tmpfs",
            "/tmp",
            "--tmpfs",
            "/var",
            "--dir",
            "/var/lib",
            "--bind",
        ])
        .arg(fixture)
        .args([
            "/var/lib/airlock",
            "--proc",
            "/proc",
            "--dev",
            "/dev",
            "--setenv",
            "TMPDIR",
            "/tmp",
        ]);
    for (key, value) in command.get_envs() {
        match value {
            Some(value) => {
                isolated.env(key, translate(value)?);
            }
            None => {
                isolated.env_remove(key);
            }
        }
    }
    for mount in mounts {
        isolated.args(["--tmpfs", mount]);
    }
    isolated.arg("--").arg(translate(command.get_program())?);
    for argument in command.get_args() {
        isolated.arg(translate(argument)?);
    }
    if let Some(directory) = command.get_current_dir() {
        isolated.current_dir(directory);
    }
    Ok(isolated)
}

/// Isolated /run and /tmp mounts may hide Cargo outputs. Restore just the
/// executable needed by the fixture, keeping the surrounding mount private.
pub fn bind_executable(command: &mut Command, executable: &Path) {
    command.arg("--ro-bind").arg(executable).arg(executable);
}

/// The test-only peer is built by Cargo as part of this package's integration targets.
pub fn peer() -> &'static Path {
    Path::new(env!("CARGO_BIN_EXE_airlock-test-peer"))
}

/// Give a peer the command name expected by the implementation under test.
pub fn peer_link(directory: &Path, name: &str) -> Result<PathBuf> {
    let path = directory.join(name);
    std::os::unix::fs::symlink(peer(), &path)?;
    Ok(path)
}

/// Supply a complete archive as a regular file so an early rejection can retain its real exit status and diagnostics.
pub fn run_file(command: &mut Command, bytes: &[u8]) -> Result<Output> {
    use std::io::{Seek, Write};

    let temporary = tempfile::tempdir()?;
    let mut input = tempfile::tempfile()?;
    input.write_all(bytes)?;
    input.rewind()?;
    let job = airlock_tests::system::Job::spawn_input(command, temporary.path(), input.into())?;
    let status = job.wait(Duration::from_secs(30))?;
    Ok(Output {
        status,
        stdout: fs::read(temporary.path().join("stdout.log"))?,
        stderr: fs::read(temporary.path().join("stderr.log"))?,
    })
}

/// Poll observable state, with a bounded deadline instead of a fixed scheduling assumption.
#[track_caller]
pub fn until(ready: impl FnMut() -> Result<bool>) -> Result<()> {
    let caller = std::panic::Location::caller();
    airlock_tests::process::wait_for(
        Duration::from_secs(3),
        &format!("fixture state at {caller}"),
        ready,
    )
}

/// Install a copied launcher and a fixture-owned contract without invoking package builders.
pub fn launcher(directory: &Path, contract: &serde_json::Value) -> Result<Command> {
    let executable = directory.join("fixed-command");
    if !executable.exists() {
        fs::copy(binary("AIRLOCK_EXEC_BIN", "airlock-exec"), &executable)?;
    }
    fs::write(
        directory.join("fixed-command.json"),
        serde_json::to_vec(contract)?,
    )?;
    Ok(Command::new(executable))
}

/// Replace one fixed option's value with an inert executable or fixture identity.
pub fn contract_argument(contract: &mut serde_json::Value, name: &str, value: &str) -> Result<()> {
    let arguments = contract["args"]
        .as_array_mut()
        .context("native command arguments")?;
    let index = arguments
        .iter()
        .position(|argument| argument.as_str() == Some(name))
        .with_context(|| format!("native option {name}"))?;
    *arguments
        .get_mut(index + 1)
        .context("native option value")? = value.into();
    Ok(())
}

/// Decode a completed artifact without depending on the producing service's private types.
pub fn read_json(path: impl AsRef<Path>) -> Result<serde_json::Value> {
    let path = path.as_ref();
    let bytes = fs::read(path).with_context(|| format!("read fixture JSON {path:?}"))?;
    serde_json::from_slice(&bytes).with_context(|| format!("decode fixture JSON {path:?}"))
}
