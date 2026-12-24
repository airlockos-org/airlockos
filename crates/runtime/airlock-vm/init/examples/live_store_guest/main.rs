//! PID 1 for the disposable live-store lab. No production command accepts these inputs.
//! The initramfs fixes the expected inventories and the VM has no network or writable disks.

#![forbid(unsafe_code)]

mod render;

use airlock_vm_init::StoreMount;
use airlock_vm_init::live::{self, Inventory, Prepared, STORE, Switch};
use rustix::{
    fs::CWD,
    mount::{MountFlags, MoveMountFlags, mount, move_mount},
};
use std::{
    fs::{self, File},
    io::{self, Write},
    path::Path,
    process::{Command, Stdio},
    time::{Duration, Instant},
};

/// Make block device identities and the guest console available before loading drivers.
fn setup() -> io::Result<()> {
    for (kind, target) in [("devtmpfs", "/dev"), ("proc", "/proc"), ("sysfs", "/sys")] {
        fs::create_dir_all(target)?;
        mount(kind, target, kind, MountFlags::NOSUID, None)?;
    }
    for module in fs::read_to_string("/modules")?.lines() {
        let status = Command::new("/bin/busybox")
            .args(["insmod", module])
            .status()?;
        if !status.success() {
            return Err(io::Error::other(format!("cannot load {module}")));
        }
    }
    Ok(())
}

/// Match QEMU serials rather than assuming a kernel enumeration order.
fn disk(serial: &str) -> io::Result<String> {
    let start = Instant::now();
    while start.elapsed() < Duration::from_secs(15) {
        for entry in fs::read_dir("/sys/block")? {
            let entry = entry?;
            if fs::read_to_string(entry.path().join("serial")).is_ok_and(|s| s.trim() == serial) {
                if fs::read_to_string(entry.path().join("ro"))?.trim() != "1" {
                    return Err(io::Error::other("writable backing disk"));
                }
                return Ok(format!(
                    "/dev/{name}",
                    name = entry.file_name().to_string_lossy()
                ));
            }
        }
        std::thread::sleep(Duration::from_millis(20));
    }
    Err(io::Error::other(format!("missing disk {serial}")))
}

/// Trust the fixed read-only QEMU wiring, just as boot relies on dom0 selecting its disks.
fn store(name: &str) -> io::Result<StoreMount> {
    StoreMount::open(
        &disk(&format!("{name}-index"))?,
        &disk(&format!("{name}-data"))?,
    )
}

/// Load the inventory prepared from the host's reference closure.
fn inventory(name: &str) -> io::Result<Inventory> {
    Ok(fs::read_to_string(name)?
        .lines()
        .map(String::from)
        .collect())
}

/// Observe raw disk exposure as well as visible store names. This lab has only virtio disks.
fn disk_count() -> io::Result<usize> {
    let mut count = 0;
    for entry in fs::read_dir("/sys/block")? {
        if entry?.file_name().as_encoded_bytes().starts_with(b"vd") {
            count += 1;
        }
    }
    Ok(count)
}

/// Launch the actual executable so absolute references must work across mounts.
fn probe(app: &str) -> io::Result<()> {
    let result = Command::new(app).arg("--version").output()?;
    if !result.status.success() || result.stdout.is_empty() {
        return Err(io::Error::other(format!(
            "package probe failed: {result:?}"
        )));
    }
    println!(
        "AIRLOCK_LIVE_VERSION {}",
        String::from_utf8_lossy(&result.stdout)
            .lines()
            .next()
            .unwrap_or_default()
    );

    Ok(())
}

/// Hold the new tree open through the host barrier and confirm a busy rollback
/// leaves it in place. Only the owner may release the final reference and retry.
fn rollback(switch: Switch, app: &str) -> io::Result<()> {
    let pin = File::open(app)?;
    assert_eq!(
        switch.rollback().unwrap_err().raw_os_error(),
        Some(rustix::io::Errno::BUSY.raw_os_error())
    );
    assert!(Path::new(app).try_exists()?);
    println!("AIRLOCK_LIVE_ACTIVE");
    let mut line = String::new();
    io::stdin().read_line(&mut line)?;
    assert_eq!(line.trim_end(), "rollback");
    drop(pin);
    switch.rollback()?;
    assert!(switch.rollback().is_err());
    Ok(())
}

/// Exercise publication, old process continuity, read-only enforcement and safe removal.
fn run() -> io::Result<()> {
    setup()?;
    let before = inventory("/before")?;
    let added = inventory("/added")?;
    let app = fs::read_to_string("/app")?;
    let private = fs::read_to_string("/private")?;
    let extra = inventory("/extra")?;
    let shell = fs::read_to_string("/shell")?;
    let base = store("base")?;
    move_mount(
        base.tree(),
        "",
        CWD,
        STORE,
        MoveMountFlags::MOVE_MOUNT_F_EMPTY_PATH,
    )?;
    let boot = live::current()?;
    assert!(!Path::new(&app).try_exists()?);
    assert_eq!(private.is_empty(), extra.is_empty());
    assert_eq!(disk_count()?, 2);
    let mut process = Command::new(&shell)
        .args(["-c", "read -r line && test -x \"$line\""])
        .stdin(Stdio::piped())
        .spawn()?;
    println!("AIRLOCK_LIVE_READY");
    let extension = store("delta")?;

    let mut wrong = added.clone();
    wrong.pop_first();
    assert!(Prepared::new(base.metadata(), &before, &[(&extension, &wrong)]).is_err());
    assert_eq!(live::current()?, boot);
    assert!(!Path::new(&app).try_exists()?);

    let private_mount = if extra.is_empty() {
        None
    } else {
        Some(store("extra")?)
    };
    let mut additions = vec![(&extension, &added)];
    if let Some(layer) = &private_mount {
        additions.push((layer, &extra));
    }
    assert_eq!(disk_count()?, 2 + 2 * additions.len());
    let staged = Prepared::new(base.metadata(), &before, &additions)?;
    let stale = Prepared::new(base.metadata(), &before, &additions)?;
    assert_eq!(live::current()?, boot);
    let switch = staged.publish()?;
    assert!(stale.publish().is_err());
    assert_ne!(live::current()?, boot);
    assert!(Prepared::new(base.metadata(), &before, &additions).is_err());
    let names = fs::read_dir(STORE)?
        .map(|e| Ok(e?.file_name().to_string_lossy().into_owned()))
        .collect::<io::Result<Inventory>>()?;
    assert_eq!(names, &(&before | &added) | &extra);
    assert_eq!(
        File::create("/nix/store/write-probe")
            .unwrap_err()
            .raw_os_error(),
        Some(rustix::io::Errno::ROFS.raw_os_error())
    );
    writeln!(process.stdin.take().unwrap(), "{app}")?;
    assert!(process.wait()?.success());
    probe(&app)?;
    if Path::new("/render").try_exists()? {
        render::firefox(&app)?;
    }
    if !extra.is_empty() {
        probe(&private)?;
    }

    rollback(switch, &app)?;
    assert!(!Path::new(&app).try_exists()?);
    if !private.is_empty() {
        assert!(!Path::new(&private).try_exists()?);
    }
    drop(private_mount);
    drop(extension);
    println!("AIRLOCK_LIVE_RESTORED");
    let start = Instant::now();
    while disk_count()? != 2 {
        if start.elapsed() > Duration::from_secs(15) {
            return Err(io::Error::other("store disks still attached"));
        }
        std::thread::sleep(Duration::from_millis(20));
    }
    assert!(Command::new(shell).args(["-c", "true"]).status()?.success());
    Ok(())
}

/// Never mount anything outside the lab. The host reaps QEMU after the terminal marker.
fn main() {
    assert!(std::process::id() == 1 && Path::new("/airlock-live-lab").exists());
    match run() {
        Ok(()) => println!("AIRLOCK_LIVE_PASS"),
        Err(error) => eprintln!("AIRLOCK_LIVE_ERROR {error:?}"),
    }
    loop {
        std::thread::park();
    }
}
