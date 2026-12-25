//! Rehearse one reversible profile change as root in a disposable Xen guest.
//! Run from a private directory containing the four files from live_store_index.
//! The initial mode only asks NixOS for its activation plan. The explicit test
//! mode always attempts restoration, even if the first activation fails.

#![forbid(unsafe_code)]

use airlock_vm_init::{
    StoreMount,
    live::{
        Inventory,
        objects::{Recovery, Store},
    },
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

const INDEX: &str = "/dev/xvdg";
const DATA: &str = "/dev/xvdh";
const DRY_RUN: &str = "dry-run";

/// A second overlay must never share the upper and work directories of a
/// live /etc. The lab still permits a dry activation in this configuration.
fn require_safe_etc() -> io::Result<()> {
    for line in fs::read_to_string("/proc/self/mountinfo")?.lines() {
        if line.split_ascii_whitespace().nth(4) == Some("/etc")
            && (line.contains("upperdir=") || line.contains("workdir="))
        {
            return Err(io::Error::other(
                "writable /etc overlay requires guest restart",
            ));
        }
    }
    Ok(())
}

/// Require the actual guest namespace and read-only Xen frontends.
fn main() -> io::Result<()> {
    let args = std::env::args().skip(1).collect::<Vec<_>>();
    let test = match args.as_slice() {
        [] => None,
        [arg] if arg == "--recover" || arg == "--pause" => None,
        [arg, name] if arg == "--test" && Path::new(name).file_name() == Some(name.as_ref()) => {
            require_safe_etc()?;
            Some(name)
        }
        _ => {
            return Err(io::Error::other(
                "expected no arguments or --test BINARY, --pause, --recover",
            ));
        }
    };
    if fs::read_link("/proc/self/ns/mnt")? != fs::read_link("/proc/1/ns/mnt")? {
        return Err(io::Error::other("wrong mount namespace"));
    }
    for device in ["xvde", "xvdf", "xvdg", "xvdh"] {
        if fs::read_to_string(format!("/sys/class/block/{device}/ro"))?.trim() != "1" {
            return Err(io::Error::other("writable device"));
        }
    }
    let fixture = fs::File::open(".")?;
    fixture.try_lock()?;
    let before = inventory("before")?;
    let added = inventory("added")?;
    let boot = system("boot", &before)?;
    let target = system("target", &added)?;
    selected(&boot)?;
    let start = Instant::now();
    let device = fs::metadata("/dev/xvde")?.rdev();
    let store = Store::open(device, before)?;
    if args.first().is_some_and(|arg| arg == "--recover") {
        // Only the dry-run interruption is recoverable here. Never guess which
        // services are using a partially activated system.
        if fs::read_to_string(DRY_RUN)? != target {
            return Err(io::Error::other("no matching dry activation"));
        }
        let retired = match store.recover(INDEX, DATA, added)? {
            Recovery::Staged(layer) => layer.detach()?,
            Recovery::Withdrawn(retired) => retired,
        };
        retired.reclaim(INDEX, DATA)?;
        fs::remove_file(DRY_RUN)?;
        println!("recovered and reclaimed");
        return selected(&boot);
    }
    if Path::new(DRY_RUN).try_exists()? {
        return Err(io::Error::other("dry activation needs recovery"));
    }
    let count = added.len();
    let layer = store.stage(StoreMount::open(INDEX, DATA)?, added)?;
    if test.is_none() {
        fs::write(DRY_RUN, &target)?;
    }
    selected(&boot)?;
    layer.publish()?;
    println!("published {count} new paths in {:?}", start.elapsed());
    if let Some(binary) = test {
        rehearse(&boot, &target, binary)?;
        // Ordinary guest processes have no private snapshot. A restored
        // profile cannot rule out a future open by a surviving service.
        println!("profile restored, retain both disks until guest shutdown");
        return Ok(());
    }
    let result = activate(&target, "dry-activate");
    selected(&boot)?;
    if args.first().is_some_and(|arg| arg == "--pause") {
        result?;
        println!("waiting for interruption");
        loop {
            std::thread::park();
        }
    }
    layer.detach()?.reclaim(INDEX, DATA)?;
    fs::remove_file(DRY_RUN)?;
    println!("reclaimed added objects");
    result
}
