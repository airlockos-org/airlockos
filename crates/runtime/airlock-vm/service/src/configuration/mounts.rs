//! Keep consumers out of a partially replaced input view. Boot repair and
//! live import use the same manifest, ordered mount plan and identity checks.
use super::io;
use airlock_nix_core::configuration::{ConfigurationInputs, INPUT_NAMES};
use anyhow::{Context, Result, ensure};
use rustix::{
    fs::{AtFlags, CWD, Mode, OFlags, ResolveFlags, StatxAttributes, StatxFlags, openat2, statx},
    mount::{UnmountFlags, mount_bind, unmount},
};
use std::{
    fs::{self, File},
    os::{fd::AsRawFd, unix::fs::MetadataExt},
    path::{Path, PathBuf},
};

fn present(path: &Path) -> Result<bool> {
    match path.symlink_metadata() {
        Ok(_) => Ok(true),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(false),
        Err(error) => Err(error.into()),
    }
}

pub(super) fn read_manifest(path: &Path) -> Result<ConfigurationInputs> {
    let manifest: ConfigurationInputs = io::read(path)?;
    ensure!(
        manifest.inputs.keys().map(String::as_str).eq(INPUT_NAMES),
        "config input manifest has unknown or missing names"
    );
    Ok(manifest)
}

struct Binding {
    // Pinned before changing any mount, even if the user-owned store changes later.
    source: File,
    // Fixed public name selected by the checked manifest.
    target: PathBuf,
}

impl Binding {
    fn plan(store: &Path, public: &Path, manifest: &ConfigurationInputs) -> Result<Vec<Self>> {
        let root = File::open(store)?;
        INPUT_NAMES
            .iter()
            .map(|name| {
                let object = manifest.inputs.get(*name).context("missing input root")?;
                let relative = Path::new(object.as_str()).strip_prefix("/")?;
                let source = openat2(
                    &root,
                    relative,
                    OFlags::PATH | OFlags::DIRECTORY | OFlags::CLOEXEC,
                    Mode::empty(),
                    ResolveFlags::BENEATH | ResolveFlags::NO_MAGICLINKS,
                )
                .with_context(|| format!("resolve imported input {name} in private store"))?;
                Ok(Self {
                    source: source.into(),
                    target: public.join(name),
                })
            })
            .collect()
    }

    fn mounted(&self) -> Result<bool> {
        let info = statx(
            CWD,
            &self.target,
            AtFlags::NO_AUTOMOUNT | AtFlags::SYMLINK_NOFOLLOW,
            StatxFlags::empty(),
        )?;
        ensure!(
            info.stx_attributes_mask
                .contains(StatxAttributes::MOUNT_ROOT),
            "mount root observation unavailable"
        );
        Ok(info.stx_attributes.contains(StatxAttributes::MOUNT_ROOT))
    }

    fn install(self) -> Result<()> {
        if present(&self.target)? && self.mounted()? {
            unmount(&self.target, UnmountFlags::NOFOLLOW)?;
            ensure!(!self.mounted()?, "stacked input mounts");
        }
        if present(&self.target)? && !self.target.symlink_metadata()?.is_dir() {
            fs::remove_file(&self.target)?;
        }
        fs::create_dir_all(&self.target)?;
        let pinned = format!("/proc/self/fd/{fd}", fd = self.source.as_raw_fd());
        mount_bind(pinned, &self.target)?;
        let expected = self.source.metadata()?;
        let actual = self.target.metadata()?;
        ensure!(
            self.mounted()? && (expected.dev(), expected.ino()) == (actual.dev(), actual.ino()),
            "input mount identity mismatch"
        );
        Ok(())
    }
}

const REFRESH: &str = ".airlock-input-refresh";

/// Pin one completed input view for the lifetime of a configuration consumer.
pub(super) fn input_view(public: &Path) -> Result<Option<fs::File>> {
    let directory = match fs::File::open(public) {
        Ok(file) => file,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(error.into()),
    };
    directory.lock_shared()?;
    ensure!(
        !present(&public.join(REFRESH))?,
        "configuration input refresh incomplete"
    );
    Ok(Some(directory))
}

/// Serialize boot repair and live replacement, leaving interrupted views fenced.
pub(crate) fn refresh(
    inputs: &Path,
    store: &Path,
    public: &Path,
    replacement: Option<&ConfigurationInputs>,
) -> Result<()> {
    ensure!(
        store.is_absolute() && store != Path::new("/"),
        "private input store must be an absolute non-root path"
    );
    fs::create_dir_all(inputs)?;
    fs::create_dir_all(public)?;
    let guard = fs::File::open(public)?;
    guard.lock()?;
    let path = inputs.join("manifest.json");
    let marker = public.join(REFRESH);
    let stored;
    let manifest = if let Some(value) = replacement {
        value
    } else if present(&path)? {
        stored = read_manifest(&path)?;
        &stored
    } else {
        ensure!(!present(&marker)?, "missing interrupted input manifest");
        return Ok(());
    };

    let bindings = Binding::plan(store, public, manifest)?;
    io::replace(&marker, b"", 0o600)?;
    if replacement.is_some() {
        io::save(&path, manifest)?;
    }
    for binding in bindings {
        binding.install()?;
    }
    fs::remove_file(marker)?;
    guard.sync_all()?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn incomplete_input_view_blocks_consumers() -> Result<()> {
        let root = tempfile::tempdir()?;
        fs::write(root.path().join(REFRESH), [])?;
        assert!(input_view(root.path()).is_err());
        fs::remove_file(root.path().join(REFRESH))?;
        std::os::unix::fs::symlink("absent", root.path().join(REFRESH))?;
        assert!(input_view(root.path()).is_err());
        fs::remove_file(root.path().join(REFRESH))?;
        let _reader = input_view(root.path())?;
        assert!(fs::File::open(root.path())?.try_lock().is_err());
        Ok(())
    }

    #[test]
    fn plan_pins_directories_and_rejects_a_store_escape() -> Result<()> {
        let root = tempfile::tempdir()?;
        let path = "/nix/store/00000000000000000000000000000000-source";
        let object = root.path().join(path.trim_start_matches('/'));
        fs::create_dir_all(&object)?;
        let manifest = ConfigurationInputs {
            schema: airlock_nix_core::configuration::ConfigurationInputsSchema::V1,
            inputs: INPUT_NAMES
                .iter()
                .map(|name| ((*name).to_owned(), path.parse().unwrap()))
                .collect(),
        };
        let plan = Binding::plan(root.path(), root.path(), &manifest)?;
        let pinned = object.metadata()?.ino();
        fs::rename(&object, root.path().join("old"))?;
        std::os::unix::fs::symlink("/", object)?;
        assert_eq!(plan[0].source.metadata()?.ino(), pinned);
        assert!(Binding::plan(root.path(), root.path(), &manifest).is_err());
        Ok(())
    }
}
