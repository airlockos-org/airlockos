//! A process closes a package file before rollback and reopens it afterwards.
//! Only a kernel-held mount namespace protects the second open.

use super::disk;
use airlock_vm_init::live::objects::Detached;
use std::{
    fs,
    io::{self, BufRead, BufReader, Read, Write},
    os::unix::process::CommandExt,
    process::{Child, Command, Stdio},
    time::{Duration, Instant},
};

/// Make the snapshot before dropping privileges. Only the static test binary
/// can request this fixture inside a disposable initramfs.
pub(super) fn worker(mode: &str) -> io::Result<()> {
    if mode == "drop" {
        return Err(Command::new("/init")
            .arg("reader")
            .uid(1000)
            .gid(1000)
            .exec());
    }
    assert_eq!(mode, "reader");
    let path = fs::read_to_string("/app")?;
    let first = fs::read(&path)?;
    println!("ready");
    let mut byte = [0];
    io::stdin().read_exact(&mut byte)?;
    assert_eq!(fs::read(&path)?, first);
    let status = Command::new(&path)
        .arg("--version")
        .stdout(Stdio::null())
        .status()?;
    assert!(status.success());
    Ok(())
}

/// Wait until the child has closed its file. The child uses no open descriptor
/// for the package or its directory while the public mounts are removed.
pub(super) fn snapshot() -> io::Result<Child> {
    let mut child = Command::new("/bin/busybox")
        .args(["unshare", "-m", "--propagation", "private", "/init", "drop"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()?;
    let mut line = String::new();
    BufReader::new(child.stdout.take().unwrap()).read_line(&mut line)?;
    assert_eq!(line.trim(), "ready");
    Ok(child)
}

/// Require a late open and an actual exec after the old profile vanished.
pub(super) fn finish(mut child: Child, retired: Detached) -> io::Result<()> {
    assert_ne!(
        fs::read_link(format!("/proc/{}/ns/mnt", child.id()))?,
        fs::read_link("/proc/self/ns/mnt")?
    );
    let index = disk("delta-index")?;
    let data = disk("delta-data")?;
    let busy = Some(rustix::io::Errno::BUSY.raw_os_error());
    assert_eq!(
        retired.reclaim(&index, &data).unwrap_err().raw_os_error(),
        busy
    );
    child.stdin.take().unwrap().write_all(b"go")?;
    assert!(child.wait()?.success());
    println!("AIRLOCK_LIVE_LATE_OPEN");
    reclaim(retired, "delta")
}

/// Wait for kernel teardown only after the known private reader exits.
pub(super) fn reclaim(retired: Detached, label: &str) -> io::Result<()> {
    let index = disk(&format!("{label}-index"))?;
    let data = disk(&format!("{label}-data"))?;
    let busy = Some(rustix::io::Errno::BUSY.raw_os_error());
    let wait = Instant::now();
    loop {
        match retired.reclaim(&index, &data) {
            Err(error)
                if error.raw_os_error() == busy && wait.elapsed() < Duration::from_secs(5) =>
            {
                std::thread::sleep(Duration::from_millis(10))
            }
            result => return result,
        }
    }
}
