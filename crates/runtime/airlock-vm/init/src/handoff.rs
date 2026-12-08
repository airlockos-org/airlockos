//! Run both startup programs from the selected system after the kernel mount check succeeds.

use crate::mounts::VerifiedBootStore;
use std::{io, os::unix::process::CommandExt, path::Path, process::Command};

/// Run activation to completion; failed or signalled activation must never reach the system init.
fn activate(system: &Path) -> io::Result<()> {
    let program = system.join("activate");
    let status = Command::new(&program).status().map_err(|error| {
        io::Error::new(
            error.kind(),
            format!("cannot run {program}: {error}", program = program.display()),
        )
    })?;
    if !status.success() {
        return Err(io::Error::other(format!("activation failed with {status}")));
    }
    Ok(())
}

/// Activation and exec take their system path exclusively from the live verified mount.
pub(super) fn run(store: VerifiedBootStore<'_>) -> io::Result<()> {
    let system = store.system();
    activate(system)?;

    let init = system.join("init");
    let error = Command::new(&init).args(std::env::args_os().skip(1)).exec();
    Err(io::Error::new(
        error.kind(),
        format!("cannot exec {init}: {error}", init = init.display()),
    ))
}

#[cfg(test)]
mod tests {
    use super::activate;
    use std::{fs, os::unix::fs::PermissionsExt};

    /// Actual child exit status gates handoff, including a missing activation executable.
    #[test]
    fn activation_requires_success() {
        let temporary = tempfile::tempdir().unwrap();
        let program = temporary.path().join("activate");
        assert!(activate(temporary.path()).is_err());

        for status in [0, 7] {
            fs::write(
                &program,
                format!(
                    r#"#!/bin/sh
exit {status}
"#
                ),
            )
            .unwrap();
            fs::set_permissions(&program, fs::Permissions::from_mode(0o755)).unwrap();
            assert_eq!(activate(temporary.path()).is_ok(), status == 0);
        }
    }
}
