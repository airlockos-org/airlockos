//! Generate two-device EROFS views and a small initramfs outside the checkout.

use super::*;
use std::{io::Write, os::unix::fs::symlink, process::Stdio};

/// Distinct store roots make accidental exposure of the other guest's files observable.
pub(super) fn base(root: &Path, mkfs: &Path, name: &str, paths: &Paths) -> Result<Paths> {
    let marker = format!("00000000000000000000000000000000-private-{name}");
    fs::write(root.join(&marker), name)?;
    index(root, mkfs, name, paths, &Paths::from([marker.clone()]))?;
    let mut inventory = paths.clone();
    inventory.insert(marker);
    Ok(inventory)
}

/// Include regular files as well as directories in mount-count stress tests.
pub(super) fn padding(root: &Path, count: u16) -> Result<Paths> {
    let mut result = Paths::new();
    for i in 0..count {
        let name = format!("00000000000000000000000000000000-live-lab-{i}");
        if i % 2 == 0 {
            fs::create_dir(root.join(&name))?;
        } else {
            fs::write(root.join(&name), [])?;
        }
        result.insert(name);
    }
    Ok(result)
}

/// Keep the tar bytes as a separate read-only disk, like the pool's logical stream.
pub(super) fn index(
    root: &Path,
    mkfs: &Path,
    name: &str,
    paths: &Paths,
    markers: &Paths,
) -> Result<()> {
    let data = root.join(format!("{name}.tar"));
    let metadata = root.join(format!("{name}.erofs"));
    let mut tar = Command::new("tar");
    tar.arg("--hard-dereference")
        .arg("-cf")
        .arg(&data)
        .args(["-C", "/nix/store"])
        .args(paths);
    if !markers.is_empty() {
        tar.arg("-C").arg(root).args(markers);
    }
    query(&mut tar)?;
    query(
        Command::new(mkfs)
            .args(["--quiet", "--tar=i", "-T", "1"])
            .arg(&metadata)
            .arg(&data),
    )?;
    println!(
        "{name}: {count} package paths, {bytes} data bytes",
        count = paths.len() + markers.len(),
        bytes = fs::metadata(data)?.len()
    );
    Ok(())
}

/// Copy the running kernel's drivers in dependency order. Built-in drivers need no file.
fn drivers(dir: &Path) -> Result<()> {
    let mut seen = BTreeSet::new();
    let mut files = Vec::new();
    for driver in ["virtio_pci", "virtio_blk", "erofs", "overlay"] {
        let modules = query(Command::new("modprobe").args(["--show-depends", driver]))?;
        for line in modules.lines() {
            let Some(path) = line
                .strip_prefix("insmod ")
                .and_then(|s| s.split_whitespace().next())
            else {
                continue;
            };
            if !seen.insert(path.to_owned()) {
                continue;
            }
            let module = format!("driver-{num}.ko", num = files.len());
            let bytes = match Path::new(path).extension().and_then(|s| s.to_str()) {
                Some("ko") => fs::read(path)?,
                Some("xz") => decompress("xz", path)?,
                Some("zst") => decompress("zstd", path)?,
                _ => anyhow::bail!("unsupported module {path}"),
            };
            fs::write(dir.join(&module), bytes)?;
            files.push(format!("/{module}"));
        }
    }
    fs::write(dir.join("modules"), files.join("\n"))?;
    Ok(())
}

/// Keep compressed host modules out of the static loader.
fn decompress(tool: &str, path: &str) -> Result<Vec<u8>> {
    let out = Command::new(tool).args(["-dc", path]).output()?;
    ensure!(out.status.success(), "cannot decompress {path}");
    Ok(out.stdout)
}

/// Record expected names separately from the unmounted disks.
pub(super) fn inventory(dir: &Path, name: &str, paths: &Paths) -> Result<()> {
    let mut out = fs::File::create(dir.join(name))?;
    for path in paths {
        writeln!(out, "{path}")?;
    }
    Ok(())
}

/// PID 1, loader and predeclared probes are independent of the tested store.
pub(super) fn initramfs(root: &Path, options: &Options, shell: &Path) -> Result<PathBuf> {
    let dir = root.join("initrd");
    for path in ["dev", "bin", "nix/store", "tmp", "root", "etc", "run"] {
        fs::create_dir_all(dir.join(path))?;
    }
    fs::copy(&options.guest, dir.join("init"))?;
    fs::copy(&options.busybox, dir.join("bin/busybox"))?;
    symlink("busybox", dir.join("bin/sh"))?;
    fs::write(dir.join("airlock-live-lab"), "")?;
    if options.render {
        fs::write(dir.join("render"), "")?;
    }
    fs::write(
        dir.join("app"),
        options.package.as_os_str().as_encoded_bytes(),
    )?;
    fs::write(dir.join("shell"), shell.as_os_str().as_encoded_bytes())?;
    drivers(&dir)?;
    Ok(dir)
}

/// Keep display and session services independent of both Firefox generations.
pub(super) fn desktop(init: &Path, base: &mut Paths) -> Result<()> {
    let search = std::env::var_os("PATH").context("missing PATH")?;
    for name in ["Xvfb", "dbus-daemon"] {
        let tool = std::env::split_paths(&search)
            .map(|dir| dir.join(name))
            .find(|candidate| candidate.is_file())
            .with_context(|| format!("missing {name}"))?
            .canonicalize()?;
        let package = package_root(&tool)?;
        base.extend(closure(package)?);
        if name == "dbus-daemon" {
            let config = package.join("share/dbus-1/session.conf");
            ensure!(config.is_file(), "missing D-Bus session configuration");
            symlink(config, init.join("etc/session.conf"))?;
        }
        symlink(tool, init.join("bin").join(name))?;
    }
    Ok(())
}

/// Freeze the guest-specific inventory before starting each VM.
pub(super) fn archive(
    dir: &Path,
    root: &Path,
    name: &str,
    before: &Paths,
    extra: &Paths,
    probe: &Path,
) -> Result<()> {
    fs::write(dir.join("guest"), name)?;
    fs::write(dir.join("private"), probe.as_os_str().as_encoded_bytes())?;
    inventory(dir, "before", before)?;
    inventory(dir, "extra", extra)?;
    let files = query(Command::new("find").current_dir(dir).arg("."))?;
    let mut cpio = Command::new("cpio")
        .current_dir(dir)
        .args(["--quiet", "--create", "--format=newc", "--owner=0:0"])
        .stdin(Stdio::piped())
        .stdout(fs::File::create(root.join(format!("{name}.cpio")))?)
        .spawn()?;
    let written = cpio
        .stdin
        .take()
        .context("missing cpio pipe")?
        .write_all(files.as_bytes());
    let status = cpio.wait()?;
    written?;
    ensure!(status.success(), "initramfs creation failed");
    Ok(())
}
