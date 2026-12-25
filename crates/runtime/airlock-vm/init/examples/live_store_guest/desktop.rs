//! Own the disposable X display and session bus. Close browser windows via
//! the window manager protocol so the browser can save its own profile.

use super::render;
use std::{
    fs, io,
    path::Path,
    process::{Child, Command},
    time::{Duration, Instant},
};

/// Shared only by the desktop processes inside this VM.
pub(super) const BUS: &str = "unix:path=/run/user/1000/bus";

/// Start a private desktop and a real session bus shared by ordinary launches.
pub(super) fn start() -> io::Result<(Child, Child)> {
    render::account()?;
    fs::create_dir("/home/user/isolated")?;
    std::os::unix::fs::chown("/home/user/isolated", Some(1000), Some(1000))?;
    let mut fonts = String::from("<fontconfig>");
    for path in fs::read_dir("/nix/store")? {
        let dir = path?.path().join("share/fonts");
        if dir.is_dir() {
            fonts.push_str(&format!("<dir>{}</dir>", dir.display()));
        }
    }
    fonts.push_str("<cachedir>/home/user/.cache/fontconfig</cachedir></fontconfig>");
    fs::create_dir("/etc/fonts")?;
    fs::write("/etc/fonts/fonts.conf", fonts)?;
    fs::write("/etc/machine-id", "8529298257314992b4304f75d128685f\n")?;
    fs::write("/etc/hosts", "127.0.0.1 localhost\n")?;
    assert!(
        Command::new("/bin/busybox")
            .args(["ip", "link", "set", "lo", "up"])
            .status()?
            .success()
    );
    let mut display = render::user("/bin/Xvfb")
        .args([":1", "-screen", "0", "1024x768x24", "-nolisten", "tcp"])
        .spawn()?;
    let mut bus = render::user("/bin/dbus-daemon")
        .arg("--config-file")
        .arg("/etc/session.conf")
        .args(["--nofork", &format!("--address={BUS}")])
        .spawn()?;
    let start = Instant::now();
    while !Path::new("/tmp/.X11-unix/X1").try_exists()?
        || !Path::new("/run/user/1000/bus").try_exists()?
    {
        if display.try_wait()?.is_some()
            || bus.try_wait()?.is_some()
            || start.elapsed() > Duration::from_secs(5)
        {
            return Err(io::Error::other("desktop unavailable"));
        }
        std::thread::sleep(Duration::from_millis(25));
    }
    Ok((display, bus))
}

/// Ask the browser to close normally so that profile writes can finish.
/// Only windows owned by this child on the disposable display are eligible.
pub(super) fn close(process: Child) -> io::Result<()> {
    close_windows(process).map_err(io::Error::other)
}

/// Send the window manager close protocol on the guest X server and require a clean exit.
fn close_windows(mut process: Child) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    use x11rb::{
        connection::Connection,
        protocol::xproto::{AtomEnum, ClientMessageEvent, ConnectionExt, EventMask, MapState},
    };
    let (x, screen) = x11rb::connect(Some(":1"))?;
    let root = x.setup().roots[screen].root;
    let pid = x.intern_atom(false, b"_NET_WM_PID")?.reply()?.atom;
    let protocols = x.intern_atom(false, b"WM_PROTOCOLS")?.reply()?.atom;
    let delete = x.intern_atom(false, b"WM_DELETE_WINDOW")?.reply()?.atom;
    let mut sent = 0;
    for window in x.query_tree(root)?.reply()?.children {
        let owner = x
            .get_property(false, window, pid, AtomEnum::CARDINAL, 0, 1)?
            .reply()?;
        if owner.value32().and_then(|mut values| values.next()) != Some(process.id()) {
            continue;
        }
        if x.get_window_attributes(window)?.reply()?.map_state != MapState::VIEWABLE {
            continue;
        }
        let supported = x
            .get_property(false, window, protocols, AtomEnum::ATOM, 0, 64)?
            .reply()?;
        if !supported
            .value32()
            .is_some_and(|mut values| values.any(|atom| atom == delete))
        {
            continue;
        }
        let event = ClientMessageEvent::new(32, window, protocols, [delete, 0, 0, 0, 0]);
        x.send_event(false, window, EventMask::NO_EVENT, event)?
            .check()?;
        sent += 1;
    }
    x.flush()?;
    println!("AIRLOCK_LIVE_CLOSE pid={} windows={sent}", process.id());
    if sent == 0 {
        return Err("no matching window".into());
    }
    let start = Instant::now();
    while process.try_wait()?.is_none() {
        if start.elapsed() > Duration::from_secs(10) {
            return Err("browser did not exit".into());
        }
        std::thread::sleep(Duration::from_millis(50));
    }
    if !process.wait()?.success() {
        return Err("unclean browser exit".into());
    }
    Ok(())
}
