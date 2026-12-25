//! PID 1 for the disposable live-store lab. No production command accepts these inputs.
//! The initramfs fixes the expected inventories and the VM has no external network or writable disks.

#![forbid(unsafe_code)]

mod desktop;

mod pages;

mod reader;

mod recovery;

mod render;

mod upgrade;

use airlock_vm_init::StoreMount;
use airlock_vm_init::live::{self, Inventory, Prepared, STORE, objects::Store};
use rustix::{
    fs::CWD,
    mount::{MountFlags, MountPropagationFlags, MoveMountFlags, mount, mount_change, move_mount},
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
                let node = format!("/dev/{}", entry.file_name().to_string_lossy());
                // The serial can be published before the block driver accepts
                // opens. Probe the device itself within the same hotplug deadline.
                match File::open(&node) {
                    Ok(_) => return Ok(node),
                    Err(error)
                        if error.kind() == io::ErrorKind::NotFound
                            || error.raw_os_error()
                                == Some(rustix::io::Errno::NXIO.raw_os_error()) =>
                    {
                        continue;
                    }
                    Err(error) => return Err(error),
                }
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

/// Measure kernel-wide free memory in the disposable guest only.
fn available() -> io::Result<i64> {
    fs::read_to_string("/proc/meminfo")?
        .lines()
        .find_map(|line| {
            line.strip_prefix("MemAvailable:")?
                .split_whitespace()
                .next()?
                .parse()
                .ok()
        })
        .ok_or_else(|| io::Error::other("no memory reading"))
}

/// Keep coverage of the single-overlay path and its busy and stale mount checks.
fn check_overlay(
    base: u64,
    before: &Inventory,
    additions: &[(&StoreMount, &Inventory)],
    app: &str,
) -> io::Result<()> {
    let boot = live::current()?;
    let (extension, added) = additions[0];
    let mut wrong = added.clone();
    wrong.pop_first();
    assert!(Prepared::new(base, before, &[(extension, &wrong)]).is_err());
    assert_eq!(live::current()?, boot);
    assert!(!Path::new(app).try_exists()?);

    assert_eq!(disk_count()?, 2 + 2 * additions.len());
    let staged = Prepared::new(base, before, additions)?;
    let stale = Prepared::new(base, before, additions)?;
    assert_eq!(live::current()?, boot);
    let switch = staged.publish()?;
    assert!(stale.publish().is_err());
    assert_ne!(live::current()?, boot);
    assert!(Prepared::new(base, before, additions).is_err());
    let pin = File::open(app)?;
    assert_eq!(
        switch.rollback().unwrap_err().raw_os_error(),
        Some(rustix::io::Errno::BUSY.raw_os_error())
    );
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
    // The installed systemd guest makes the EROFS mount shared before
    // qrexec starts. Publishing the overlay must not cover its boot alias.
    mount_change(STORE, MountPropagationFlags::SHARED)?;
    assert!(!Path::new(&app).try_exists()?);
    assert_eq!(private.is_empty(), extra.is_empty());
    if Path::new("/old").try_exists()? {
        let previous = inventory("/previous")?;
        let restored = &before | &previous;
        upgrade::run(
            Store::install(base.metadata(), before)?,
            previous,
            added,
            &app,
        )?;
        return finish(restored, &["base", "previous"], &shell);
    }
    assert_eq!(disk_count()?, 2);
    let mut process = Command::new(&shell)
        .args(["-c", "read -r line && test -x \"$line\""])
        .stdin(Stdio::piped())
        .spawn()?;
    println!("AIRLOCK_LIVE_READY");
    let extension = store("delta")?;

    let private_mount = if extra.is_empty() {
        None
    } else {
        Some(store("extra")?)
    };
    let mut additions = vec![(&extension, &added)];
    if let Some(layer) = &private_mount {
        additions.push((layer, &extra));
    }
    check_overlay(base.metadata(), &before, &additions, &app)?;
    let initial = available()?;
    let session = Store::install(base.metadata(), before.clone())?;
    session.stage(extension, added.clone())?;
    let stale = recovery::exercise(&session)?;
    let start = Instant::now();
    let layer = session.stage(store("delta")?, added.clone())?;
    assert!(stale.publish().is_err());
    let other = private_mount
        .map(|mount| session.stage(mount, extra.clone()))
        .transpose()?;
    layer.publish()?;
    if let Some(other) = &other {
        other.publish()?;
    }
    println!(
        "AIRLOCK_LIVE_MOUNT count={} time={:?} available_delta_kib={}",
        added.len() + extra.len(),
        start.elapsed(),
        initial - available()?
    );
    let names = visible_names()?;
    assert_eq!(names, &(&before | &added) | &extra);
    // Production recovery replays every disk in its original slot. Earlier
    // inventories must still validate with later layers already published.
    let meta = disk("base-index")?;
    Store::verify_boot(&meta)?;
    let mut resumed = Store::open(base.metadata(), Store::boot_inventory(&meta)?)?;
    for (slot, expected) in [("delta", &added), ("extra", &extra)] {
        if !expected.is_empty() {
            let index = disk(&format!("{slot}-index"))?;
            let data = disk(&format!("{slot}-data"))?;
            assert!(
                resumed
                    .extend(&index, &data, |_| Err(io::Error::other("stale selection")))
                    .is_err()
            );
            resumed.extend(&index, &data, |observed| {
                assert_eq!(observed, expected);
                Ok(())
            })?;
        }
    }
    resumed.verify_union()?;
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

    let child = reader::snapshot()?;
    rollback()?;
    let start = Instant::now();
    let other = other.map(|l| l.detach()).transpose()?;
    if other.is_some() {
        assert!(!Path::new(&private).try_exists()?);
        assert!(Path::new(&app).try_exists()?);
    }
    let retired = layer.detach()?;
    println!("AIRLOCK_LIVE_WITHDRAW {:?}", start.elapsed());
    assert!(!Path::new(&app).try_exists()?);
    reader::finish(child, retired)?;
    if let Some(private) = other {
        private.reclaim(&disk("extra-index")?, &disk("extra-data")?)?;
    }
    finish(before, &["base"], &shell)
}

/// Keep both VMs active until the host has observed both upgrades.
fn rollback() -> io::Result<()> {
    println!("AIRLOCK_LIVE_ACTIVE");
    wait_rollback()
}

/// Accept only the single rollback command from the host console.
fn wait_rollback() -> io::Result<()> {
    let mut line = String::new();
    io::stdin().read_line(&mut line)?;
    assert_eq!(line.trim_end(), "rollback");
    Ok(())
}

/// Check the complete set of top-level paths independently of the selected launcher.
fn visible_names() -> io::Result<Inventory> {
    fs::read_dir(STORE)?
        .map(|e| Ok(e?.file_name().to_string_lossy().into_owned()))
        .collect()
}

/// Confirm both inventory restoration and actual removal of the increment disks.
fn finish(expected: Inventory, pairs: &[&str], shell: &str) -> io::Result<()> {
    assert_eq!(visible_names()?, expected);
    println!("AIRLOCK_LIVE_RESTORED");
    wait_disks(pairs)?;
    assert!(Command::new(shell).args(["-c", "true"]).status()?.success());
    Ok(())
}

/// Require observable removal before reusing any disk slots.
fn wait_disks(pairs: &[&str]) -> io::Result<()> {
    let start = Instant::now();
    while disk_count()? != 2 * pairs.len() {
        if start.elapsed() > Duration::from_secs(15) {
            return Err(io::Error::other("store disks still attached"));
        }
        std::thread::sleep(Duration::from_millis(20));
    }
    for pair in pairs {
        disk(&format!("{pair}-index"))?;
        disk(&format!("{pair}-data"))?;
    }
    Ok(())
}

/// Never mount anything outside the lab. The host reaps QEMU after the terminal marker.
fn main() {
    assert!(Path::new("/airlock-live-lab").exists());
    if let Some(mode) = std::env::args().nth(1) {
        match mode.as_str() {
            "browser" => upgrade::browser(),
            "publish" | "withdraw" => recovery::worker(&mode),
            _ => reader::worker(&mode),
        }
        .unwrap();
        return;
    }
    assert_eq!(std::process::id(), 1);
    match run() {
        Ok(()) => println!("AIRLOCK_LIVE_PASS"),
        Err(error) => eprintln!("AIRLOCK_LIVE_ERROR {error:?}"),
    }
    loop {
        std::thread::park();
    }
}
