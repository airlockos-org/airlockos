//! Install one immutable Qubes Linux kernel selection on dom0 or in a fresh image.
//! The source is an immutable admitted store closure. The destination and its parent
//! are protected dom0 directories. Writers serialize on the base directory inode.
//! Linux atomic rename and directory/file fsync on the same filesystem are required.

use airlock_machine_planning::kernel_bundle::{Existing, Publication, plan};
use rustix::fs::{CWD, RenameFlags, renameat_with};
use std::{
    collections::BTreeMap,
    ffi::{OsStr, OsString},
    fs::{self, File, Permissions},
    io::{self, BufRead, BufReader, Write},
    os::unix::fs::{MetadataExt, PermissionsExt},
    path::{Path, PathBuf},
};

const REQUIRED: [&str; 3] = ["vmlinuz", "initramfs", "modules.img"];
const MARKER: &str = "MANAGED_BY_AIRLOCK";
const WORK: &str = ".airlock-kernel-staging";

/// Result for setup's plan/apply reporting.
#[derive(Debug, PartialEq, Eq)]
pub enum Change {
    /// Already installed and byte-equivalent.
    Current,
    /// New kernel selection.
    Install,
    /// Materialize a matching legacy installation without changing its contents.
    Adopt,
}

fn invalid(reason: &str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, reason)
}

/// Relocate logical absolute store links when dom0 reads a private Nix store.
fn relocate(path: &Path, store: &Path) -> PathBuf {
    match path.strip_prefix("/nix/store") {
        Ok(rest) => store.join(rest),
        Err(_) => path.to_owned(),
    }
}

/// Resolve file links (including the upstream modules image) at the source, never at staging.
fn source_file(mut path: PathBuf, store: &Path) -> io::Result<PathBuf> {
    for _ in 0..=40 {
        let meta = fs::symlink_metadata(&path)?;
        if meta.is_file() {
            return Ok(path);
        }
        if !meta.is_symlink() {
            return Err(invalid(
                "kernel bundle member must resolve to a regular file",
            ));
        }
        let link = fs::read_link(&path)?;
        path = if link.is_absolute() {
            relocate(&link, store)
        } else {
            path.with_file_name(link)
        };
    }
    Err(invalid("kernel bundle symlink chain exceeds 40 links"))
}

struct Bundle {
    /// All members of the trusted flat bundle with symlinks resolved.
    files: BTreeMap<OsString, PathBuf>,
    /// Identifies a fully materialized, self-contained installation.
    receipt: String,
}

impl Bundle {
    fn load(source: &Path, store: &Path) -> io::Result<Self> {
        let mut files = BTreeMap::new();
        for entry in fs::read_dir(relocate(source, store))? {
            let entry = entry?;
            if entry.file_name() == MARKER || files.len() == 128 {
                return Err(invalid(
                    "reserved member or too many files in kernel bundle",
                ));
            }
            files.insert(entry.file_name(), source_file(entry.path(), store)?);
        }
        for name in REQUIRED {
            let file = files
                .get(OsStr::new(name))
                .ok_or_else(|| invalid(&format!("missing required kernel bundle member {name}")))?;
            if fs::metadata(file)?.len() == 0 {
                return Err(invalid(&format!(
                    "empty required kernel bundle member {name}"
                )));
            }
        }
        Ok(Self {
            files,
            receipt: format!(
                "source={source}\nschema=airlock.qubes-kernel.v2\n",
                source = source.display()
            ),
        })
    }

    fn inspect(&self, target: &Path) -> io::Result<Existing> {
        match fs::symlink_metadata(target) {
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(Existing::Absent),
            Err(e) => return Err(e),
            Ok(meta) if !meta.is_dir() => return Ok(Existing::Conflict),
            _ => (),
        }
        let mut seen = 0;
        let mut current_receipt = false;
        let mut standalone = true;
        for entry in fs::read_dir(target)? {
            let entry = entry?;
            let name = entry.file_name();
            if name == MARKER {
                if !entry.file_type()?.is_file() {
                    return Ok(Existing::Conflict);
                }
                current_receipt = entry.metadata()?.len() == self.receipt.len() as u64
                    && fs::read(entry.path())? == self.receipt.as_bytes();
                continue;
            }
            let Some(source) = self.files.get(&name) else {
                return Ok(Existing::Conflict);
            };
            standalone &= entry.file_type()?.is_file();
            if !entry.path().is_file() || !equal_files(source, &entry.path())? {
                return Ok(Existing::Conflict);
            }
            seen += 1;
        }
        if seen != self.files.len() {
            Ok(Existing::Conflict)
        } else if standalone && current_receipt {
            Ok(Existing::Current)
        } else {
            Ok(Existing::EqualLegacy)
        }
    }

    fn stage<'a>(&self, pending: &'a Path, parent: &File) -> io::Result<Staged<'a>> {
        fs::create_dir(pending)?;
        fs::set_permissions(pending, Permissions::from_mode(0o755))?;
        for (name, source) in &self.files {
            let target = pending.join(name);
            fs::copy(source, &target)?;
            fs::set_permissions(&target, Permissions::from_mode(0o444))?;
            File::open(&target)?.sync_all()?;
        }
        let mut marker = File::create_new(pending.join(MARKER))?;
        marker.write_all(self.receipt.as_bytes())?;
        marker.sync_all()?;
        if self.inspect(pending)? != Existing::Current {
            return Err(invalid("staged kernel differs from the admitted bundle"));
        }
        File::open(pending)?.sync_all()?;
        parent.sync_all()?;
        Ok(Staged { path: pending })
    }
}

/// Only a complete, checked and synced directory can reach the rename operation.
struct Staged<'a> {
    /// Private staging entry held under the kernel pool's writer lock.
    path: &'a Path,
}

impl Staged<'_> {
    fn publish(
        self,
        action: Publication,
        target: &Path,
        base: &File,
        staging: &File,
    ) -> io::Result<()> {
        let flags = match action {
            Publication::Create => RenameFlags::NOREPLACE,
            Publication::Adopt => RenameFlags::EXCHANGE,
        };
        renameat_with(CWD, self.path, CWD, target, flags)?;
        // The directory exchange is visible even if either persistence barrier fails.
        base.sync_all()
            .and_then(|()| staging.sync_all())
            .map_err(|source| {
                io::Error::new(
                    source.kind(),
                    crate::Error::PublishedButNotDurable {
                        path: target.to_owned(),
                        source,
                    },
                )
            })?;
        if action == Publication::Adopt {
            fs::remove_dir_all(self.path)?;
        }
        Ok(())
    }
}

/// Compare bytes with bounded buffers, independent of read chunk boundaries.
fn equal_files(left: &Path, right: &Path) -> io::Result<bool> {
    let left = File::open(left)?;
    let right = File::open(right)?;
    let (a, b) = (left.metadata()?, right.metadata()?);
    if a.len() != b.len() {
        return Ok(false);
    }
    if a.dev() == b.dev() && a.ino() == b.ino() {
        return Ok(true);
    }
    let (mut left, mut right) = (
        BufReader::with_capacity(131072, left),
        BufReader::with_capacity(131072, right),
    );
    loop {
        let a = left.fill_buf()?;
        let b = right.fill_buf()?;
        let n = a.len().min(b.len());
        if n == 0 {
            return Ok(a.is_empty() && b.is_empty());
        }
        if a[..n] != b[..n] {
            return Ok(false);
        }
        left.consume(n);
        right.consume(n);
    }
}

fn directory(path: &Path) -> io::Result<File> {
    match fs::create_dir(path) {
        Ok(()) => (),
        Err(e) if e.kind() == io::ErrorKind::AlreadyExists => (),
        Err(e) => return Err(e),
    }
    if !fs::symlink_metadata(path)?.is_dir() {
        return Err(invalid("expected kernel directory"));
    }
    File::open(path)
}

/// Accept a single Qubes catalog name and reserve hidden names for staging.
pub fn valid_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 128
        && !name.starts_with('.')
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"._+-".contains(&b))
}

/// Check required boot artifacts at an existing Qubes selection, including legacy links.
pub fn check_required(directory: &Path) -> io::Result<()> {
    for name in REQUIRED {
        let path = directory.join(name);
        let metadata = fs::metadata(&path)?;
        if !metadata.is_file() || metadata.len() == 0 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("invalid kernel artifact {path}", path = path.display()),
            ));
        }
    }
    Ok(())
}

/// Apply or inspect an admitted bundle. Plan mode does not create files or directories.
/// Reusing a name for different contents is rejected, including for legacy version-only names.
/// Success after apply means that the selection is durable; old names are never removed.
pub fn install(
    base: &Path,
    name: &str,
    source: &Path,
    store: &Path,
    apply: bool,
) -> io::Result<Change> {
    if !valid_name(name) {
        return Err(invalid("invalid Qubes kernel name"));
    }
    let bundle = Bundle::load(source, store)?;
    let target = base.join(name);
    let guard = if apply {
        let guard = directory(base)?;
        guard.lock()?;
        File::open(
            base.parent()
                .ok_or_else(|| invalid("kernel base has no parent"))?,
        )?
        .sync_all()?;
        Some(guard)
    } else {
        None
    };
    let action = plan(&bundle.inspect(&target)?).map_err(|_| {
        io::Error::new(
            io::ErrorKind::AlreadyExists,
            format!("kernel {name} is incomplete or has different contents; use a new kernel name"),
        )
    })?;
    let change = match action {
        Some(Publication::Create) => Change::Install,
        Some(Publication::Adopt) => Change::Adopt,
        None => Change::Current,
    };
    let Some(guard) = guard else {
        return Ok(change);
    };
    let work = base.join(WORK);
    if action.is_none() && !work.try_exists()? {
        guard.sync_all()?;
        return Ok(change);
    }
    let staging = directory(&work)?;
    // Settle an interrupted rename before reclaiming either its old copy or its partial stage.
    guard.sync_all()?;
    staging.sync_all()?;
    let pending = work.join("pending");
    if pending.try_exists()? {
        fs::remove_dir_all(&pending)?;
    }
    if let Some(action) = action {
        bundle
            .stage(&pending, &staging)?
            .publish(action, &target, &guard, &staging)?;
    }
    fs::remove_dir(&work)?;
    guard.sync_all()?;
    Ok(change)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::symlink;

    /// Model the real bundle's absolute modules link in an isolated private Nix root.
    fn fixture(root: &Path) -> io::Result<PathBuf> {
        let source = root.join("source");
        fs::create_dir(&source)?;
        fs::write(source.join("vmlinuz"), b"kernel")?;
        fs::write(source.join("initramfs"), b"initrd")?;
        fs::write(root.join("module-image"), b"modules")?;
        symlink("/nix/store/module-image", source.join("modules.img"))?;
        Ok(source)
    }

    /// A complete self-contained generation is installed once; changed or broken inputs
    /// cannot displace it. Boot and rollback may still use the previous selection.
    #[test]
    fn publication_keeps_versions_and_validates_modules() -> io::Result<()> {
        let tmp = tempfile::tempdir()?;
        let source = fixture(tmp.path())?;
        let base = tmp.path().join("kernels");
        let publish = |name, apply| install(&base, name, &source, tmp.path(), apply);
        assert_eq!(publish("old", false)?, Change::Install);
        assert!(!base.exists());
        assert_eq!(publish("old", true)?, Change::Install);
        assert_eq!(publish("old", true)?, Change::Current);
        let old_modules = base.join("old/modules.img");
        assert!(!old_modules.is_symlink());
        fs::write(tmp.path().join("module-image"), b"changed")?;
        assert!(publish("old", true).is_err());
        assert_eq!(publish("new", true)?, Change::Install);
        assert_eq!(fs::read(&old_modules)?, b"modules");
        assert_eq!(fs::read(base.join("new/modules.img"))?, b"changed");
        fs::remove_file(tmp.path().join("module-image"))?;
        assert!(publish("broken", true).is_err());
        assert!(!base.join("broken").exists());
        Ok(())
    }

    /// A failed staging directory sync leaves a visible selection for retry.
    #[test]
    fn interrupted_install_reports_visible_bundle() -> io::Result<()> {
        let tmp = tempfile::tempdir()?;
        let source = fixture(tmp.path())?;
        let base = tmp.path().join("kernels");
        let guard = directory(&base)?;
        let staging = directory(&base.join(WORK))?;
        let pending = base.join(WORK).join("pending");
        let target = base.join("new");
        let bundle = Bundle::load(&source, tmp.path())?;
        let staged = bundle.stage(&pending, &staging)?;
        // Linux refuses fsync on this descriptor after the real rename.
        let error = staged
            .publish(
                Publication::Create,
                &target,
                &guard,
                &File::open("/dev/null")?,
            )
            .unwrap_err();
        assert!(matches!(
            error.get_ref().and_then(|source| source.downcast_ref::<crate::Error>()),
            Some(crate::Error::PublishedButNotDurable { path, .. }) if path == &target
        ));
        assert_eq!(fs::read(target.join("vmlinuz"))?, b"kernel");
        assert_eq!(
            install(&base, "new", &source, tmp.path(), true)?,
            Change::Current
        );
        assert!(!base.join(WORK).exists());
        Ok(())
    }

    /// Exercise retry before and after an exchange using the actual on-disk layouts.
    #[test]
    fn interrupted_adoption_preserves_the_selected_directory() -> io::Result<()> {
        let tmp = tempfile::tempdir()?;
        let source = fixture(tmp.path())?;
        let base = tmp.path().join("kernels");
        let target = base.join("legacy");
        fs::create_dir_all(&target)?;
        fs::copy(source.join("vmlinuz"), target.join("vmlinuz"))?;
        fs::copy(source.join("initramfs"), target.join("initramfs"))?;
        let apply = || install(&base, "legacy", &source, tmp.path(), true);
        assert!(apply().is_err());
        assert!(!target.join(MARKER).exists());
        symlink(tmp.path().join("module-image"), target.join("modules.img"))?;
        let pending = base.join(WORK).join("pending");
        fs::create_dir_all(&pending)?;
        fs::write(pending.join("vmlinuz"), b"interrupted stage")?;
        assert_eq!(apply()?, Change::Adopt);
        assert_eq!(fs::read(target.join("modules.img"))?, b"modules");
        assert!(!target.join("modules.img").is_symlink());
        fs::create_dir_all(&pending)?;
        fs::write(pending.join("vmlinuz"), b"old copy after exchange")?;
        assert_eq!(apply()?, Change::Current);
        assert!(!base.join(WORK).exists());
        assert_eq!(fs::read(target.join("vmlinuz"))?, b"kernel");
        Ok(())
    }
}
