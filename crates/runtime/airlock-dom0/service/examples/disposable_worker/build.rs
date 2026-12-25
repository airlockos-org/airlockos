//! Exercise source import and offline evaluation in the disposable. No archive
//! extraction in dom0 and no publication, admission or activation command.

use super::{run, text};
use airlock_nix_core::{
    identity::{BootId, GitRevision, GuestName, LockHash, SourceIdentity},
    store_path::StorePath,
};
use anyhow::{Result, ensure};
use clap::Parser;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::{
    fs::File,
    io::Read,
    path::{Path, PathBuf},
};

/// Inputs for a single offline deployment build in the nested lab.
#[derive(Parser)]
pub(super) struct Job {
    /// Trusted test build of airlock-vm-service, copied only to the disposable.
    #[arg(long)]
    service: PathBuf,
    /// Committed checkout packaged with airlock-dev source create.
    #[arg(long)]
    bundle: PathBuf,
    /// Expected Git identity supplied separately from the archive.
    #[arg(long)]
    revision: GitRevision,
    /// Dependency lock digest supplied separately from the archive.
    #[arg(long)]
    lock_hash: LockHash,
    /// Personal guest selected within the lab machine.
    #[arg(long, default_value="usr-home", value_parser=["usr-home","usr-work"])]
    target: String,
}

/// Observed candidate identity. No store bytes survive the job in this trial.
#[derive(Serialize)]
pub(super) struct Candidate {
    /// Kernel boot identity reported by the guest.
    pub(super) boot: BootId,
    /// Personal VM selected for this application change.
    target: GuestName,
    /// Immutable checkout identified before and after the build.
    source: SourceIdentity,
    /// Path reported by Nix, not proof of its contents.
    pub(super) applications: StorePath,
    /// Size of the returned profile alone, excluding its dependencies.
    nar_bytes: usize,
    /// Digest computed over the raw response in the lab harness.
    pub(super) nar_sha256: String,
}

/// Read only the status evidence used to compare the imported checkout.
#[derive(Deserialize)]
struct Checkout {
    /// Git commit at checkout HEAD.
    revision: GitRevision,
    /// Digest of the selected lock bytes.
    lock_hash: LockHash,
    /// Nonzero means the worker modified source during the build.
    dirty_paths: usize,
}

/// Reject oversized inputs before handing them to the bounded helper transport.
fn input(path: &Path) -> Result<Vec<u8>> {
    const LIMIT: u64 = 32 * 1024 * 1024;
    let mut bytes = Vec::new();
    File::open(path)?.take(LIMIT + 1).read_to_end(&mut bytes)?;
    ensure!(
        !bytes.is_empty() && bytes.len() as u64 <= LIMIT,
        "invalid trial input size"
    );
    Ok(bytes)
}

impl Job {
    /// Check both identities independently of anything the guest might echo.
    fn check(&self, status: &str) -> Result<()> {
        let observed: Checkout = airlock_nix_core::runtime::decode(status.as_bytes())?;
        ensure!(
            observed.revision == self.revision
                && observed.lock_hash == self.lock_hash
                && observed.dirty_paths == 0,
            "worker checkout mismatch"
        );
        Ok(())
    }

    /// Only typed names and hex identities enter these fixed lab commands.
    pub(super) fn build(&self, vm: &str) -> Result<Candidate> {
        let transfer = |operation: &str, bytes: Option<Vec<u8>>, seconds| {
            run(
                "qvm-run",
                &["--pass-io", "--no-gui", "--no-autostart", vm, operation],
                bytes,
                seconds,
            )
        };
        let guest = |operation: &str, bytes, seconds| text(transfer(operation, bytes, seconds)?);
        // qubes.VMShell consumes one command line. The remaining bytes are stdin.
        // A private marker on /rw (home) must not survive into a later job.
        let boot = guest(
            concat!(
                r#"test "$(ls /sys/class/net)" = lo && "#,
                r#"(qrexec-client-vm dom0 airlock.Ctrl.MachineControl+status </dev/null >/dev/null; test "$?" = 126) && "#,
                r#"mkdir "$HOME/.worker-trial" && "#,
                r#"cat > "$HOME/.worker-trial/service" && "#,
                r#"chmod 700 "$HOME/.worker-trial/service" && "#,
                "cat /proc/sys/kernel/random/boot_id",
            ),
            Some(input(&self.service)?),
            30,
        )?
        .parse()?;
        let revision = &self.revision;
        let lock_hash = &self.lock_hash;
        let import = format!(
            "airlock-usr-assistant-machine-source import --revision {revision} --lock-hash {lock_hash}"
        );
        self.check(&guest(&import, Some(input(&self.bundle)?), 60)?)?;

        let target: GuestName = self.target.parse()?;
        let build = format!(
            concat!(
                r#"exec "$HOME/.worker-trial/service" worker "#,
                r#"--repo "$HOME/dev/airlockos-machine" --state "$HOME/.worker-trial/state" "#,
                r#"--cache "$HOME/.worker-trial/cache" --store /rw/airlock-builder/merged "#,
                "build applications qemu-lab {target} {revision} {lock_hash}"
            ),
            target = target,
            revision = revision,
            lock_hash = lock_hash
        );
        let applications: StorePath = guest(&build, None, 300)?.parse()?;
        ensure!(
            applications.is_applications(),
            "expected application profile"
        );
        self.check(&guest(
            "airlock-usr-assistant-machine-source status",
            None,
            15,
        )?)?;
        // Keep the response opaque. Matching NAR bytes only measure repeatability.
        let dump = transfer(
            &format!("airlock-config-nix-store --dump '/rw/airlock-builder/merged{applications}'"),
            None,
            30,
        )?;
        ensure!(
            dump.starts_with(b"\x0d\0\0\0\0\0\0\0nix-archive-1"),
            "missing profile archive"
        );
        Ok(Candidate {
            nar_bytes: dump.len(),
            nar_sha256: format!("{digest:x}", digest = Sha256::digest(&dump)),
            boot,
            target,
            source: SourceIdentity {
                revision: revision.clone(),
                lock_hash: lock_hash.clone(),
            },
            applications,
        })
    }
}
