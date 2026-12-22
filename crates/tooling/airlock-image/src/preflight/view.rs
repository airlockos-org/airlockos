//! Resolve only guest aliases and admitted store objects, independent of host links.
use super::*;

/// Logical store resolution never follows an absolute symlink into the workstation's store.
pub(super) struct View<'a> {
    // Root of the guest's selected logical system.
    pub(super) system: &'a Path,
    // Physical store directory supplied by the caller or image builder.
    pub(super) physical: &'a Path,
    // Entire object names admitted to this VM's view, excluding neighbouring VM objects.
    pub(super) objects: &'a BTreeSet<PathBuf>,
}

/// A runtime-created resource is reported separately from a missing immutable dependency.
#[derive(Debug)]
pub(super) struct RuntimePath {
    // Logical target which activation or the kernel supplies after boot.
    pub(super) path: PathBuf,
}

impl std::fmt::Display for RuntimePath {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "runtime path outside the immutable store: {}",
            self.path.display()
        )
    }
}

impl std::error::Error for RuntimePath {}

impl View<'_> {
    /// Interpret only aliases established by NixOS activation, never the workstation's aliases.
    fn alias(&self, path: &Path) -> PathBuf {
        if let Ok(relative) = path.strip_prefix("/run/current-system") {
            self.system.join(relative)
        } else if let Ok(relative) = path.strip_prefix("/etc") {
            self.system.join("etc").join(relative)
        } else if path == Path::new("/bin/sh") {
            self.system.join("sw/bin/sh")
        } else if path == Path::new("/usr/bin/env") {
            self.system.join("sw/bin/env")
        } else {
            path.to_owned()
        }
    }

    /// Absence is optional. A present redirect outside the guest view is an error.
    pub(super) fn optional(&self, path: &Path) -> Result<Option<(PathBuf, PathBuf)>> {
        match self.resolve(path) {
            Ok(found) => Ok(Some(found)),
            Err(error) if missing(&error) => Ok(None),
            Err(error) => Err(error),
        }
    }

    /// Ignore missing search candidates only. A malformed redirect cannot
    /// silently move selection to a later directory.
    pub(super) fn find(&self, search: &[PathBuf], name: &Path) -> Result<Option<PathBuf>> {
        for directory in search {
            // Search lists can contain unavailable build-time prefixes. Skip
            // them without probing the host. A redirect out of an admitted
            // object is still checked by the ordinary path walk.
            let logical = self.alias(directory);
            let Some(object) = logical
                .strip_prefix("/nix/store")
                .ok()
                .and_then(|path| path.components().next())
            else {
                continue;
            };
            if !self.objects.contains(&Path::new("/nix/store").join(object)) {
                continue;
            }
            let candidate = directory.join(name);
            if self.optional(&candidate)?.is_some() {
                return Ok(Some(candidate));
            }
        }
        Ok(None)
    }

    /// Walk in kernel order. In particular, resolve a symlink before interpreting
    /// a following parent component, and admit every new top-level store object.
    pub(super) fn resolve(&self, path: &Path) -> Result<(PathBuf, PathBuf)> {
        let store = Path::new("/nix/store");
        let mut pending = self.alias(path);
        'redirect: for _ in 0..64 {
            ensure!(pending.is_absolute(), "expected an absolute path");
            let relative = pending.strip_prefix(store).map_err(|_| RuntimePath {
                path: pending.clone(),
            })?;
            let mut logical = store.to_path_buf();
            let mut physical = self.physical.to_owned();
            let mut parts = relative.components();
            while let Some(part) = parts.next() {
                if part == Component::ParentDir {
                    ensure!(logical != store, "dependency escapes store");
                    logical.pop();
                    physical.pop();
                    continue;
                }
                if logical == store {
                    let object = store.join(part);
                    ensure!(
                        self.objects.contains(&object),
                        "dependency absent from this VM's store view: {}",
                        object.display()
                    );
                }
                physical.push(part);
                let metadata = physical.symlink_metadata().with_context(|| {
                    format!(
                        "missing installed dependency {path}",
                        path = pending.display()
                    )
                })?;
                if metadata.is_symlink() {
                    let mut target = logical.join(fs::read_link(&physical)?);
                    target.extend(parts);
                    pending = self.alias(&target);
                    continue 'redirect;
                }
                ensure!(
                    parts.as_path().as_os_str().is_empty() || metadata.is_dir(),
                    "non-directory in installed dependency {}",
                    pending.display()
                );
                logical.push(part);
            }
            ensure!(logical != store, "dependency names the store itself");
            return Ok((logical, physical));
        }
        bail!(
            "installed dependency contains a symlink loop: {}",
            path.display()
        )
    }
}

pub(super) fn missing(error: &anyhow::Error) -> bool {
    error
        .downcast_ref::<std::io::Error>()
        .is_some_and(|e| e.kind() == std::io::ErrorKind::NotFound)
}

#[test]
fn parent_steps_follow_the_redirected_directory_and_check_every_object() -> Result<()> {
    use std::os::unix::fs::symlink;
    let root = tempfile::tempdir()?;
    let store = root.path();
    fs::create_dir_all(store.join("system/bin"))?;
    fs::create_dir_all(store.join("tools/lib"))?;
    fs::write(store.join("tools/child"), "")?;
    symlink("/nix/store/tools/lib", store.join("system/bin/link"))?;
    let system = Path::new("/nix/store/system");
    let path = system.join("bin/link/../child");
    let mut objects = BTreeSet::from([system.to_owned()]);
    assert!(
        View {
            system,
            physical: store,
            objects: &objects
        }
        .optional(&path)
        .is_err()
    );
    objects.insert("/nix/store/tools".into());
    let view = View {
        system,
        physical: store,
        objects: &objects,
    };
    assert_eq!(view.resolve(&path)?.1, store.join("tools/child"));
    assert!(view.optional(&system.join("absent"))?.is_none());
    assert!(view.resolve(&system.join("../../outside")).is_err());
    let search = [
        "/nix/store/unavailable",
        "/nix/store/tools",
        "/nix/store/system",
    ]
    .map(PathBuf::from);
    fs::write(store.join("system/child"), "")?;
    assert_eq!(
        view.find(&search, Path::new("child"))?,
        Some("/nix/store/tools/child".into())
    );
    Ok(())
}
