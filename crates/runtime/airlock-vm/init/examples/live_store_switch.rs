//! Rehearse one reversible profile change as root in a disposable Xen guest.
//! Run from a private directory containing the four files from live_store_index.
//! The initial mode only asks NixOS for its activation plan. The explicit test
//! mode always attempts restoration, even if the first activation fails.

#![forbid(unsafe_code)]

use airlock_vm_init::{
    StoreMount,
    live::{Inventory, Prepared},
};
use rustix::{
    fs::CWD,
    mount::{MoveMountFlags, UnmountFlags, move_mount, unmount},
};
use std::{fs, io, os::unix::fs::MetadataExt, path::Path, process::Command, time::Instant};

/// Parse the fixture inventory without treating any name as a command.
fn inventory(name: &str) -> io::Result<Inventory> {
    Ok(fs::read_to_string(name)?
        .lines()
        .map(str::to_owned)
        .collect())
}

/// Match a system root to one object in the expected input before executing it.
fn system(name: &str, names: &Inventory) -> io::Result<String> {
    let value = fs::read_to_string(name)?;
    if !value
        .strip_prefix("/nix/store/")
        .is_some_and(|key| !key.contains('/') && names.contains(key))
    {
        return Err(io::Error::other("system outside expected inventory"));
    }
    Ok(value)
}

/// Verify the result independently of the process exit code.
fn selected(system: &str) -> io::Result<()> {
    if fs::read_link("/run/current-system")? != Path::new(system) {
        return Err(io::Error::other("unexpected running system"));
    }
    println!("running {system}");

    Ok(())
}

/// Exercise the system's own service and profile activation logic.
fn activate(system: &str, action: &str) -> io::Result<()> {
    let start = Instant::now();
    let result = Command::new(Path::new(system).join("bin/switch-to-configuration"))
        .arg(action)
        .status()?;
    println!("{action} {result} in {:?}", start.elapsed());
    if !result.success() {
        return Err(io::Error::other("activation failed"));
    }
    Ok(())
}

/// Observe the profile independently from the underlying union of store paths.
fn installed(binary: &str) -> io::Result<bool> {
    let present = Path::new("/run/current-system/sw/bin")
        .join(binary)
        .try_exists()?;
    println!("{binary} installed={present}");
    Ok(present)
}

/// Restore the previous system even after a partial activation. Failed
/// restoration must keep the mount and its external data available.
fn rehearse(boot: &str, target: &str, binary: &str) -> io::Result<()> {
    let initial = installed(binary)?;
    let attempt = activate(target, "test").and_then(|()| {
        selected(target)?;
        if installed(binary)? == initial {
            return Err(io::Error::other("package selection did not change"));
        }
        Ok(())
    });
    activate(boot, "test")?;
    selected(boot)?;
    if installed(binary)? != initial {
        return Err(io::Error::other("package selection not restored"));
    }
    attempt
}

/// Linux 6.12 can clone overlay lower layers only from its own namespace.
/// Stage under the root-only fixture directory, then release the staging
/// mount before publishing anything at /nix/store.
fn prepare(before: &Inventory, added: &Inventory) -> io::Result<Prepared> {
    let device = fs::metadata("/dev/xvde")?.rdev();
    let delta = StoreMount::open("/dev/xvdg", "/dev/xvdh")?;
    let stage = tempfile::tempdir_in(".")?;
    move_mount(
        delta.tree(),
        "",
        CWD,
        stage.path(),
        MoveMountFlags::MOVE_MOUNT_F_EMPTY_PATH,
    )?;
    let result = Prepared::new(device, before, &[(&delta, added)]);
    drop(delta);
    unmount(stage.path(), UnmountFlags::NOFOLLOW)?;
    result
}

/// Require the actual guest namespace and read-only Xen frontends.
fn main() -> io::Result<()> {
    let args = std::env::args().skip(1).collect::<Vec<_>>();
    let test = match args.as_slice() {
        [] => None,
        [arg, name] if arg == "--test" && Path::new(name).file_name() == Some(name.as_ref()) => {
            Some(name)
        }
        _ => return Err(io::Error::other("expected no arguments or --test BINARY")),
    };
    if fs::read_link("/proc/self/ns/mnt")? != fs::read_link("/proc/1/ns/mnt")? {
        return Err(io::Error::other("wrong mount namespace"));
    }
    for device in ["xvde", "xvdf", "xvdg", "xvdh"] {
        if fs::read_to_string(format!("/sys/class/block/{device}/ro"))?.trim() != "1" {
            return Err(io::Error::other("writable device"));
        }
    }
    let before = inventory("before")?;
    let added = inventory("added")?;
    let boot = system("boot", &before)?;
    let target = system("target", &added)?;
    selected(&boot)?;
    let start = Instant::now();
    let prepared = prepare(&before, &added)?;
    selected(&boot)?;
    let switch = prepared.publish()?;
    println!(
        "published {} new paths in {:?}",
        added.len(),
        start.elapsed()
    );
    if let Some(binary) = test {
        rehearse(&boot, &target, binary)?;
    } else {
        let result = activate(&target, "dry-activate");
        selected(&boot)?;
        switch.rollback()?;
        println!("restored boot mount");
        return result;
    }
    match switch.rollback() {
        Ok(()) => println!("restored boot mount"),
        Err(error) if error.raw_os_error() == Some(rustix::io::Errno::BUSY.raw_os_error()) => {
            println!("profile restored, store busy: retain both disks until guest shutdown");
        }
        Err(error) => return Err(error),
    }
    Ok(())
}
