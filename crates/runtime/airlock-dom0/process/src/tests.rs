//! Supervision owns the process child tree, so run the lifecycle scenarios sequentially.

use super::*;
use std::{fs, io::Write, path::Path};

/// A clean exit cannot authorize partial output. Only a normal failure may
/// carry an application-specific diagnostic instead of the helper's stderr.
#[test]
fn checked_text_requires_complete_success() -> Result<()> {
    use std::{ffi::OsStr, os::unix::process::ExitStatusExt};

    let program = OsStr::new("helper");
    let outcome = |code, limited| Captured {
        stdout: b"result\n".to_vec(),
        stderr: b"failure\n".to_vec(),
        status: ExitStatus::from_raw(code << 8),
        limited,
    };
    assert_eq!(
        outcome(0, false).checked_text(program, |_| unreachable!())?,
        "result"
    );
    assert!(
        outcome(0, true)
            .checked_text(program, |_| unreachable!())
            .is_err()
    );
    let generic = outcome(1, false)
        .checked_text(program, |_| None)
        .unwrap_err();
    assert!(generic.to_string().ends_with("failure"));
    let protocol = outcome(1, false)
        .checked_text(program, |s| Some(format!("protocol {s}")))
        .unwrap_err();
    assert!(protocol.to_string().ends_with("protocol result\n"));
    Ok(())
}

/// The subprocess test binary supplies controlled output and process lifetimes.
fn fixture(action: &str, root: &Path) -> Result<Command> {
    let mut command = Command::new(std::env::current_exe()?);
    command
        .args(["--exact", "--ignored", "--nocapture", "tests::helper"])
        .env("AIRLOCK_PROCESS_ACTION", action)
        .env("AIRLOCK_PROCESS_ROOT", root)
        .stdin(Stdio::null());
    Ok(command)
}

/// A detached writer must be gone before a successful return. A timed-out or
/// oversized command must retain bounded diagnostics without claiming success.
#[test]
fn helper_lifetimes_and_limits() -> Result<()> {
    let root = tempfile::tempdir()?;
    let root = root.path();
    let timeout = Duration::from_secs(5);
    let output = capture(fixture("parent", root)?, timeout)?;
    assert!(
        output.status.success() && !output.limited,
        "{stderr}",
        stderr = String::from_utf8_lossy(&output.stderr)
    );
    let pid = fs::read_to_string(root.join("detached"))?;
    assert!(!Path::new(&format!("/proc/{pid}")).exists());

    let output = capture(fixture("stall", root)?, Duration::from_millis(100))?;
    assert!(output.limited);
    let output = capture(fixture("flood", root)?, timeout)?;
    assert!(output.limited);
    assert_eq!(output.stdout.len() as u64, OUTPUT_LIMIT);

    let payload = root.join("payload");
    let errors = root.join("diagnostics");
    let files = Files {
        input: None,
        output: &payload,
        errors: &errors,
        limit: 16,
    };
    let error = super::files(fixture("transfer", root)?, timeout, files).unwrap_err();
    assert!(error.to_string().contains("transfer output limit exceeded"));
    assert!(payload.metadata()?.len() > 16);

    // Nested owners must fail before another group can be launched or cleaned up.
    supervise(|| {
        let command = fixture("transfer", root)?;
        assert!(capture(command, timeout).is_err());
        Ok(())
    })
}

/// Fixture for the ownership test. The grandchild leaves its parent's group
/// before signalling readiness, so only subreaper cleanup can stop it.
#[test]
#[ignore = "subprocess fixture for helper_lifetimes_and_limits"]
fn helper() -> Result<()> {
    let root =
        std::path::PathBuf::from(std::env::var_os("AIRLOCK_PROCESS_ROOT").context("fixture path")?);
    match std::env::var("AIRLOCK_PROCESS_ACTION")?.as_str() {
        "parent" => {
            let mut child = fixture("detached", &root)?.spawn()?;
            while !root.join("detached").exists() {
                ensure!(child.try_wait()?.is_none(), "detached helper failed");
                thread::sleep(Duration::from_millis(5));
            }
        }
        "detached" => {
            rustix::process::setsid()?;
            fs::write(root.join("detached"), std::process::id().to_string())?;
            thread::sleep(Duration::from_secs(10));
        }
        "stall" => thread::sleep(Duration::from_secs(10)),
        "flood" => std::io::stdout().write_all(&vec![0; OUTPUT_LIMIT as usize + 1])?,
        "transfer" => std::io::stdout().write_all(&[1; 64])?,
        _ => anyhow::bail!("unknown process fixture"),
    }
    Ok(())
}
