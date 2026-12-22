//! Construct the fixed empty-store root before publishing its external store contract.

use super::*;

#[derive(clap::Args)]
pub(super) struct Request {
    /// New derivation output holding the filesystem and manifest.
    #[arg(long)]
    out: PathBuf,
    /// Separate metadata output consumed without copying the filesystem.
    #[arg(long)]
    metadata: PathBuf,
    /// Requested logical filesystem capacity in MiB.
    #[arg(long)]
    size_mib: u64,
    /// Statically linked upstream BusyBox.
    #[arg(long)]
    busybox: PathBuf,
    /// Native early boot initializer.
    #[arg(long)]
    init: PathBuf,
    /// Native storage descriptor writer supplied as a build dependency.
    #[arg(long)]
    dom0: PathBuf,
}

#[derive(Serialize)]
struct ClosureRootLayout {
    /// Format version of the reproducible root image manifest.
    schema: &'static str,
    /// Image filename relative to the output directory.
    image: &'static str,
    /// Whether the guest filesystem already contains a Nix store.
    contains_store: bool,
    /// Init entry point inside the guest filesystem.
    init: &'static str,
    /// Mountpoint for the externally supplied store.
    store_mountpoint: &'static str,
    /// Default guest device for the store metadata image.
    store_device_default: &'static str,
    /// Default guest device for the store's external file data.
    store_blob_device_default: &'static str,
    /// Filesystem formats accepted by this guest image.
    store_formats: [&'static str; 1],
}

/// Enumerate tree entries without following symlinks; return deterministic relative names.
fn inventory(root: &Path, directory: &Path, entries: &mut Vec<PathBuf>) -> Result<()> {
    for entry in fs::read_dir(directory)? {
        let entry = entry?;
        entries.push(entry.path().strip_prefix(root)?.to_owned());
        if entry.file_type()?.is_dir() {
            inventory(root, &entry.path(), entries)?;
        }
    }
    Ok(())
}

impl Request {
    pub(super) fn build(self) -> Result<()> {
        let Self {
            out,
            metadata,
            size_mib,
            busybox,
            init,
            dom0,
        } = self;
        ensure!(size_mib > 0, "root filesystem capacity must be positive");
        let size = size_mib
            .checked_mul(1024 * 1024)
            .context("root filesystem capacity overflow")?;

        let temporary = tempfile::tempdir_in(std::env::current_dir()?)?;
        let root = temporary.path().join("root");
        stage(&root, &busybox, &init)?;
        fs::create_dir_all(&out)?;
        let paths = prepare_inventory(&root, &out)?;
        let image = out.join("root.img");
        format_image(&root, &image, size, &paths, temporary.path())?;
        fs::create_dir_all(&metadata)?;
        run(Command::new(dom0)
            .args(["storage", "image", "root-descriptor"])
            .arg(image)
            .arg("--output")
            .arg(metadata.join("root.json")))?;
        publish_layout(&out)
    }
}

fn stage(root: &Path, busybox: &Path, init: &Path) -> Result<()> {
    for directory in [
        "bin",
        "dev",
        "etc",
        "home",
        "lib/modules",
        "nix/store",
        "nix/var/nix/profiles",
        "proc",
        "run/qubes",
        "rw",
        "sbin",
        "sys",
        "tmp",
        "usr/local",
        "var/log/qubes",
    ] {
        fs::create_dir_all(root.join(directory))?;
    }

    symlink("/run", root.join("var/run"))?;
    fs::copy(busybox, root.join("bin/busybox"))?;
    fs::set_permissions(root.join("bin/busybox"), Permissions::from_mode(0o555))?;
    symlink("/bin/busybox", root.join("sbin/modprobe"))?;
    fs::set_permissions(root.join("nix/store"), Permissions::from_mode(0o555))?;
    fs::copy(init, root.join("sbin/init"))?;
    fs::set_permissions(root.join("sbin/init"), Permissions::from_mode(0o555))?;
    Ok(())
}

fn prepare_inventory(root: &Path, out: &Path) -> Result<Vec<PathBuf>> {
    let mut paths = Vec::new();
    inventory(root, root, &mut paths)?;
    paths.sort();
    let mut listing = File::create(out.join("root-files.txt"))?;
    for path in &paths {
        writeln!(listing, "./{path}", path = path.display())?;
    }
    // touch -h retains symlink identity; fakeroot retains root ownership in mkfs -d.
    for path in std::iter::once(root.to_owned()).chain(paths.iter().map(|path| root.join(path))) {
        run(Command::new("touch")
            .args(["-h", "-d", "@1", "--"])
            .arg(path))?;
    }
    Ok(paths)
}

fn format_image(
    root: &Path,
    image: &Path,
    size: u64,
    paths: &[PathBuf],
    temporary: &Path,
) -> Result<()> {
    File::create(image)?.set_len(size)?;
    run(Command::new("fakeroot")
        .args([
            "mkfs.ext4",
            "-q",
            "-F",
            "-L",
            "nixroot",
            "-U",
            "00000000-0000-4000-8000-000000000001",
            "-O",
            "^has_journal",
            "-E",
            "hash_seed=00000000-0000-4000-8000-000000000001,lazy_itable_init=0",
            "-d",
        ])
        .arg(root)
        .arg(image)
        .env("E2FSPROGS_FAKE_TIME", "1")
        .env("SOURCE_DATE_EPOCH", "1"))?;
    let times = temporary.join("root-times.debugfs");
    let mut script = File::create(&times)?;
    for path in [PathBuf::from("/"), PathBuf::from("/lost+found")]
        .into_iter()
        .chain(paths.iter().map(|path| Path::new("/").join(path)))
    {
        for field in ["atime", "ctime", "mtime", "crtime"] {
            writeln!(
                script,
                "set_inode_field \"{path}\" {field} 1",
                path = path.display()
            )?;
        }
    }
    drop(script);
    run(Command::new("debugfs")
        .args(["-w", "-f"])
        .arg(times)
        .arg(image)
        .env("E2FSPROGS_FAKE_TIME", "1")
        .env("SOURCE_DATE_EPOCH", "1"))?;
    Ok(())
}

fn publish_layout(out: &Path) -> Result<()> {
    fs::write(
        out.join("MANAGED_BY_AIRLOCK"),
        format!(
            r#"schema=airlock.nix-closure-root.v1
contains_store=false
init=/sbin/init
store_mountpoint={mountpoint}
store_device_default={device}
store_blob_device_default={blob_device}
store_formats={filesystem}
"#,
            mountpoint = guest_store_layout::MOUNTPOINT,
            device = guest_store_layout::DEVICE,
            blob_device = guest_store_layout::BLOB_DEVICE,
            filesystem = guest_store_layout::FILESYSTEM,
        ),
    )?;
    write_json(
        &out.join("manifest.json"),
        &serde_json::to_value(ClosureRootLayout {
            schema: "airlock.nix-closure-root-image.v1",
            image: "root.img",
            contains_store: false,
            init: "/sbin/init",
            store_mountpoint: guest_store_layout::MOUNTPOINT,
            store_device_default: guest_store_layout::DEVICE,
            store_blob_device_default: guest_store_layout::BLOB_DEVICE,
            store_formats: [guest_store_layout::FILESYSTEM],
        })?,
    )
}

/// The staged tree contains only the guest entry points and an empty read-only store.
#[test]
fn root_skeleton_uses_guest_links_and_deterministic_inventory() -> Result<()> {
    let tmp = tempfile::tempdir()?;
    let root = tmp.path().join("root");
    let tool = tmp.path().join("fixture");
    fs::write(&tool, b"test")?;
    stage(&root, &tool, &tool)?;
    assert_eq!(fs::read_link(root.join("var/run"))?, Path::new("/run"));
    assert_eq!(
        fs::read_link(root.join("sbin/modprobe"))?,
        Path::new("/bin/busybox")
    );
    for path in ["bin/busybox", "sbin/init", "nix/store"] {
        assert_eq!(
            fs::metadata(root.join(path))?.permissions().mode() & 0o777,
            0o555
        );
    }
    assert!(fs::read_dir(root.join("nix/store"))?.next().is_none());
    Ok(())
}
