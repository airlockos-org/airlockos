//! Keep the same owner diagnostics for report, receipt, workspace and publication locks.
use super::*;

pub(super) struct Lock(
    // Retained file description shared only until forked children exec.
    File,
);

impl Drop for Lock {
    fn drop(&mut self) {
        // Release explicitly. A concurrent fork can briefly keep the same open
        // description alive after this process closes its last descriptor.
        if let Err(error) = self.0.unlock() {
            eprintln!("failed to release acceptance lock: {error}");
        }
    }
}

pub(super) fn lock(path: &Path, reason: &str) -> Result<Lock> {
    let mut file = OpenOptions::new()
        .create(true)
        .truncate(false)
        .read(true)
        .write(true)
        .mode(0o600)
        .custom_flags((rustix::fs::OFlags::NOFOLLOW | rustix::fs::OFlags::NONBLOCK).bits() as i32)
        .open(path)?;
    ensure!(
        file.metadata()?.is_file()
            && file.metadata()?.nlink() == 1
            && file.metadata()?.uid() == rustix::process::geteuid().as_raw(),
        "acceptance lock must be a single-link regular file owned by this user"
    );
    if let Err(error) =
        rustix::fs::flock(&file, rustix::fs::FlockOperation::NonBlockingLockExclusive)
    {
        if error != rustix::io::Errno::WOULDBLOCK {
            return Err(error.into());
        }
        let mut owner = String::new();
        file.seek(SeekFrom::Start(0))?;
        (&file).take(4096).read_to_string(&mut owner)?;
        eprintln!("Offline acceptance is locked: {owner}");
        anyhow::bail!(
            "another offline acceptance operation owns {}",
            path.display()
        );
    }

    #[derive(Serialize)]
    struct LockOwner<'a> {
        /// Process that acquired the offline acceptance lock.
        pid: u32,
        /// Tool that published the owner metadata.
        entity: &'static str,
        /// Operator-facing purpose of the acceptance run.
        reason: &'a str,
    }

    file.set_len(0)?;
    file.seek(SeekFrom::Start(0))?;
    serde_json::to_writer(
        &mut file,
        &LockOwner {
            pid: std::process::id(),
            entity: "airlock-image-check",
            reason,
        },
    )?;
    file.write_all(b"\n")?;
    file.sync_all()?;
    Ok(Lock(file))
}

#[test]
fn releasing_the_owner_does_not_wait_for_an_inherited_descriptor() -> Result<()> {
    let folder = tempfile::tempdir()?;
    let path = folder.path().join("test.lock");
    let owner = lock(&path, "first")?;
    let _inherited = owner.0.try_clone()?;
    assert!(lock(&path, "contender").is_err());
    drop(owner);
    let _next = lock(&path, "second")?;
    Ok(())
}
