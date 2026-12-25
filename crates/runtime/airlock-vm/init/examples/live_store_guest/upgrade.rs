//! Compare an upgrade with the original Firefox session open against a clean
//! application restart on the same profile. The guest never switches NixOS.

use super::{
    desktop::{self, BUS, close},
    disk,
    pages::Pages,
    reader, render, store, wait_disks, wait_rollback,
};
use airlock_vm_init::live::{Inventory, objects::Store};
use std::{
    fs, io,
    os::unix::fs::MetadataExt,
    os::unix::{fs::symlink, process::CommandExt},
    path::{Path, PathBuf},
    process::{Child, Command, Stdio},
};

const LAUNCHER: &str = "/run/firefox";

/// Change the lab launcher atomically. Refuse to infer a running process
/// version from this independent check of the selected executable.
fn select(app: &str) -> io::Result<String> {
    symlink(app, "/run/next")?;
    fs::rename("/run/next", LAUNCHER)?;
    let output = render::user(LAUNCHER).arg("--version").output()?;
    let version = String::from_utf8_lossy(&output.stdout);
    let major = version
        .strip_prefix("Mozilla Firefox ")
        .and_then(|s| s.split_once('.'))
        .filter(|_| output.status.success())
        .ok_or_else(|| io::Error::other(format!("bad version {output:?}")))?;
    println!("AIRLOCK_LIVE_SELECTED {}", version.trim());
    Ok(major.0.to_owned())
}

/// Enter the browser as an ordinary user after the mount namespace was made private.
pub(super) fn browser() -> io::Result<()> {
    let mut app = render::user(LAUNCHER);
    app.env("FONTCONFIG_FILE", "/etc/fonts/fonts.conf")
        .env("DISPLAY", ":1")
        .env("MOZ_ENABLE_WAYLAND", "0")
        .env("DBUS_SESSION_BUS_ADDRESS", BUS)
        .args(std::env::args().skip(2));
    Err(app.exec())
}

/// Exercise the default single-instance launch unless an independent profile is requested.
fn launch(page: &str, isolated: bool) -> io::Result<Child> {
    let mut command = Command::new("/bin/busybox");
    command.args([
        "unshare",
        "-m",
        "--propagation",
        "private",
        "/init",
        "browser",
    ]);
    if isolated {
        command.args(["--no-remote", "--profile", "/home/user/isolated"]);
    }
    command
        .arg(format!("http://127.0.0.1:8181/{page}"))
        .stdin(Stdio::null())
        .spawn()
}

/// Require that the same browser is still executing after an observation.
fn active(process: &mut Child) -> io::Result<()> {
    assert!(process.try_wait()?.is_none());
    let pid = process.id();
    let exe = fs::read_link(format!("/proc/{pid}/exe"))?;
    assert_ne!(
        fs::read_link(format!("/proc/{pid}/ns/mnt"))?,
        fs::read_link("/proc/self/ns/mnt")?
    );
    // Look up a mapped dependency again through this process's root.
    // An already mapped page could remain readable even after losing its name.
    let maps = fs::read_to_string(format!("/proc/{pid}/maps"))?;
    let library = maps
        .lines()
        .filter_map(|line| line.split_ascii_whitespace().last())
        .find(|path| path.starts_with("/nix/store/") && path.ends_with("/libxul.so"))
        .ok_or_else(|| io::Error::other("missing Firefox engine mapping"))?;
    let _engine = fs::File::open(format!("/proc/{pid}/root{library}"))?;
    println!(
        "AIRLOCK_LIVE_BROWSER pid={pid} exe={} engine={library}",
        exe.display()
    );
    Ok(())
}

/// Verify the major version recorded by the holder of the profile write lock.
fn profile(owner: &Child, major: &str, isolated: bool) -> io::Result<PathBuf> {
    let mut dirs = Vec::new();
    if isolated {
        dirs.push(PathBuf::from("/home/user/isolated"));
    } else {
        for root in [
            "/home/user/.config/mozilla/firefox",
            "/home/user/.mozilla/firefox",
        ] {
            if Path::new(root).try_exists()? {
                for entry in fs::read_dir(root)? {
                    dirs.push(entry?.path());
                }
            }
        }
    }
    let locks = fs::read_to_string("/proc/locks")?;
    for dir in dirs {
        let file = dir.join("compatibility.ini");
        if !file.is_file() {
            continue;
        }
        let lock = fs::metadata(dir.join(".parentlock"))?;
        let pid = owner.id().to_string();
        let identity = format!(
            "{:02x}:{:02x}:{}",
            rustix::fs::major(lock.dev()),
            rustix::fs::minor(lock.dev()),
            lock.ino()
        );
        let held = locks.lines().any(|line| {
            let mut fields = line.split_ascii_whitespace();
            fields.nth(3) == Some("WRITE")
                && fields.next() == Some(pid.as_str())
                && fields.next() == Some(identity.as_str())
        });
        if !held {
            continue;
        }
        let metadata = fs::read_to_string(&file)?;
        let version = metadata
            .lines()
            .find_map(|line| line.strip_prefix("LastVersion="))
            .ok_or_else(|| io::Error::other("missing profile version"))?;
        assert!(version.starts_with(&format!("{major}.")));
        println!(
            "AIRLOCK_LIVE_PROFILE {} owner={pid} version={version}",
            dir.display()
        );
        return Ok(dir);
    }
    Err(io::Error::other(format!(
        "no profile lock held by {}: {locks}",
        owner.id()
    )))
}

/// An ordinary second invocation should hand its request to the existing profile owner.
fn forwarded(pages: &mut Pages, name: &str, expected: &str) -> io::Result<()> {
    let mut second = launch(name, false)?;
    assert_eq!(pages.observe(name, "original")?, expected);
    assert!(second.wait()?.success());
    println!("AIRLOCK_LIVE_ROUTED {name} Firefox/{expected}");
    Ok(())
}

/// Keep both applications running on home. On work exercise a single profile
/// with the application closed and relaunched at each generation boundary.
pub(super) fn run(
    session: Store,
    previous: Inventory,
    added: Inventory,
    app: &str,
) -> io::Result<()> {
    let old = fs::read_to_string("/old")?;
    let concurrent = match fs::read_to_string("/guest")?.as_str() {
        "home" => true,
        "work" => false,
        _ => return Err(io::Error::other("unknown upgrade scenario")),
    };
    let (_display, _bus) = desktop::start()?;
    let mut pages = Pages::new()?;
    let prior = session.stage(store("previous")?, previous.clone())?;
    prior.publish()?;
    let before = select(&old)?;
    let mut original = launch("old", false)?;
    assert_eq!(pages.observe("old", "original")?, before);
    active(&mut original)?;
    let initial = profile(&original, &before, false)?;
    println!("AIRLOCK_LIVE_READY");
    let layer = session.stage(store("delta")?, added)?;
    layer.publish()?;
    let after = select(app)?;
    assert_ne!(before, after);
    assert_eq!(pages.observe("old", "original")?, before);
    active(&mut original)?;
    let survivor = if concurrent {
        forwarded(&mut pages, "normal", &before)?;
        assert_eq!(profile(&original, &before, false)?, initial);
        Some(original)
    } else {
        close(original)?;
        reader::reclaim(prior.detach()?, "previous")?;
        assert!(!Path::new(&old).try_exists()?);
        None
    };

    let marker = if concurrent { "empty" } else { "original" };
    let mut upgraded = launch("new", concurrent)?;
    assert_eq!(pages.observe("new", marker)?, after);
    active(&mut upgraded)?;
    let new_profile = profile(&upgraded, &after, concurrent)?;
    assert_eq!(initial == new_profile, !concurrent);
    println!("AIRLOCK_LIVE_ACTIVE");
    if !concurrent {
        wait_disks(&["base", "delta"])?;
        assert_eq!(pages.observe("new", marker)?, after);
        active(&mut upgraded)?;
        println!("AIRLOCK_LIVE_PREVIOUS_GONE");
    }
    wait_rollback()?;
    if !concurrent {
        session.stage(store("previous")?, previous)?.publish()?;
    }
    assert_eq!(select(&old)?, before);
    let retired = layer.detach()?;
    assert!(!Path::new(app).try_exists()?);
    assert_eq!(pages.observe("new", marker)?, after);
    active(&mut upgraded)?;
    assert_eq!(
        retired
            .reclaim(&disk("delta-index")?, &disk("delta-data")?)
            .unwrap_err()
            .raw_os_error(),
        Some(rustix::io::Errno::BUSY.raw_os_error())
    );
    if !concurrent {
        forwarded(&mut pages, "reverse", &after)?;
        assert_eq!(profile(&upgraded, &after, false)?, initial);
    }
    close(upgraded)?;
    reader::reclaim(retired, "delta")?;
    println!("AIRLOCK_LIVE_UPGRADE_RECLAIMED");
    let mut restored = launch("rollback", false)?;
    assert_eq!(pages.observe("rollback", "original")?, before);
    if let Some(mut original) = survivor {
        assert!(restored.wait()?.success());
        active(&mut original)?;
        assert_eq!(profile(&original, &before, false)?, initial);
        assert_eq!(pages.observe("old", "original")?, before);
        close(original)?;
    } else {
        active(&mut restored)?;
        assert_eq!(profile(&restored, &before, false)?, initial);
        close(restored)?;
    }
    println!("AIRLOCK_LIVE_UPGRADE_COMPLETE");
    Ok(())
}
