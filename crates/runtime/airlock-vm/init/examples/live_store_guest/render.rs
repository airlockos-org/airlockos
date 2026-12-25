//! Exercise late library and resource loading under a disposable unprivileged account.

use std::{
    fs, io,
    os::unix::{
        fs::{PermissionsExt, chown},
        process::CommandExt,
    },
    process::Command,
};

/// Create a fresh unprivileged desktop account inside the disposable initramfs.
pub(super) fn account() -> io::Result<()> {
    fs::write("/etc/passwd", "user:x:1000:1000:Lab:/home/user:/bin/sh\n")?;
    fs::write("/etc/group", "users:x:1000:\n")?;
    for path in ["/dev/shm", "/tmp"] {
        fs::create_dir_all(path)?;
        fs::set_permissions(path, fs::Permissions::from_mode(0o1777))?;
    }
    for path in ["/home/user", "/run/user/1000"] {
        fs::create_dir_all(path)?;
        fs::set_permissions(path, fs::Permissions::from_mode(0o700))?;
        chown(path, Some(1000), Some(1000))?;
    }
    Ok(())
}

/// Give each desktop executable the same unprivileged account and runtime directory.
pub(super) fn user(app: &str) -> Command {
    let mut command = Command::new(app);
    command
        .uid(1000)
        .gid(1000)
        .env("HOME", "/home/user")
        .env("USER", "user")
        .env("XDG_RUNTIME_DIR", "/run/user/1000")
        .env("PATH", "/bin");
    command
}

/// Render a local page with no display, external network or pre-existing user profile.
pub(super) fn firefox(app: &str) -> io::Result<()> {
    account()?;
    fs::write(
        "/page.html",
        "<!doctype html><body style='background:teal'>Airlock</body>",
    )?;
    let status = user(app)
        .args([
            "--headless",
            "--no-remote",
            "--window-size=320,200",
            "--screenshot",
            "/home/user/page.png",
            "file:///page.html",
        ])
        .status()?;
    if !status.success() {
        return Err(io::Error::other(format!(
            "headless Firefox exited with {status}"
        )));
    }
    let png = fs::read("/home/user/page.png")?;
    assert!(png.starts_with(b"\x89PNG\r\n\x1a\n"));
    assert_eq!(png[16..20], 320u32.to_be_bytes());
    assert_eq!(png[20..24], 200u32.to_be_bytes());
    println!("AIRLOCK_LIVE_RENDER {} bytes", png.len());
    Ok(())
}
