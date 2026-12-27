//! Assemble only the host generation named by the boot entry, before stage two starts.
//! Its writable upper and Nix metadata stay independent of every other retained generation.

use super::{database, fs::*, host, host_machine, records, segments};
use anyhow::{Context, Result, ensure};
use serde::Serialize;
use std::{
    collections::BTreeSet,
    ffi::CString,
    fs,
    os::unix::fs::MetadataExt,
    path::{Path, PathBuf},
};

fn overlay(target: &Path, options: &str, read_only: bool) -> Result<()> {
    let flags = if read_only {
        rustix::mount::MountFlags::RDONLY
    } else {
        rustix::mount::MountFlags::empty()
    };
    let options = CString::new(options)?;
    rustix::mount::mount("overlay", target, "overlay", flags, options.as_c_str())
        .with_context(|| format!("mount overlay at {}", target.display()))?;
    Ok(())
}

pub(super) fn mount_overlay(sysroot: &Path) -> Result<()> {
    let options = format!(
        "index=off,metacopy=off,redirect_dir=nofollow,lowerdir={}/lower/nix/store,upperdir={}/active/upper,workdir={}/active/work",
        host::HOST,
        host::HOST,
        host::HOST
    );
    rustix::process::chroot(sysroot)?;
    std::env::set_current_dir("/")?;
    overlay(Path::new("/nix/store"), &options, false)
}

pub(super) fn boot_system(cmdline: &str) -> Result<String> {
    let init: Vec<_> = cmdline
        .split_whitespace()
        .filter_map(|word| word.strip_prefix("init="))
        .collect();
    ensure!(init.len() == 1, "exactly one NixOS init path required");
    let system = init[0]
        .strip_suffix("/init")
        .context("invalid NixOS init path")?;
    let mut parts = system.split("/specialisation/");
    entry(parts.next().context("missing host store root")?)?;
    if let Some(name) = parts.next() {
        component(name)?;
    }
    ensure!(parts.next().is_none(), "invalid specialisation init path");
    Ok(system.to_owned())
}

fn report_failure(sysroot: &Path, error: &anyhow::Error) {
    #[derive(Serialize)]
    struct BootFailure {
        /// Assembly error including context.
        error: String,
        /// Mount table at the time of failure.
        #[serde(rename = "/proc/self/mountinfo")]
        mounts: String,
        /// Filesystems known to the boot kernel.
        #[serde(rename = "/proc/filesystems")]
        filesystems: String,
        /// Command line selecting the host system.
        #[serde(rename = "/proc/cmdline")]
        command_line: String,
    }

    let report = (|| -> Result<()> {
        let observe = |name| fs::read_to_string(name).unwrap_or_else(|error| error.to_string());
        let value = BootFailure {
            error: format!("{error:#}"),
            mounts: observe("/proc/self/mountinfo"),
            filesystems: observe("/proc/filesystems"),
            command_line: observe("/proc/cmdline"),
        };
        let boot = fs::read_to_string("/proc/sys/kernel/random/boot_id")?;
        component(boot.trim())?;
        write(
            &sysroot
                .join("var/log/airlock-boot")
                .join(format!("{id}-host-store-failure.json", id = boot.trim())),
            &value,
            0o600,
        )
    })();
    if let Err(error) = report {
        eprintln!("could not save host mount failure evidence: {error:#}");
    }
}

use super::{ValidatedHost, exec::host as effects, mounts, views::MapGeometry};

#[derive(Serialize)]
struct AssembledBase<'a> {
    /// Host base record format.
    schema: &'static str,
    /// System installed in the newly assembled host store.
    systems: [&'a str; 1],
    /// Selected host generation.
    generation: u64,
    /// Identity of the retained host closure.
    closure_hash: &'a airlock_nix_core::identity::ClosureHash,
}

#[derive(Serialize)]
pub(super) struct AssembleReport {
    /// System mounted by the host store assembly.
    assembled: String,
    /// Selected host generation.
    generation: u64,
}

/// The pool lock covers every mount, the running record and rollback on failure.
struct Assembly<'a> {
    // Staged filesystem seen by the initrd.
    sysroot: &'a Path,
    // Physical admission pool inside the staged filesystem.
    root: PathBuf,
    // Generation-independent host mount points.
    storage: PathBuf,
    // Prevent admission and retirement while assembling a generation.
    _lock: PoolLock,
}

/// Generation and mapping authenticated together under the assembly lock.
struct Selected {
    // Only a validated host receipt may supply boot inputs.
    checked: ValidatedHost,
    // Map whose backing paths have been relocated to this sysroot.
    map: MapGeometry,
    // Per-generation writable layer and database.
    directory: PathBuf,
}

/// Nix metadata and duplicates checked before exposing the writable overlay.
struct Prepared {
    // Unmodified registration for the read-only lower store.
    base: String,
    // Registration including the live upper closure.
    merged: String,
    // Verified upper copies also present in the immutable base.
    duplicates: Vec<PathBuf>,
}

fn physical(sysroot: &Path, path: &Path) -> Result<PathBuf> {
    ensure!(
        path.is_absolute()
            && !path
                .components()
                .any(|c| c == std::path::Component::ParentDir),
        "invalid absolute host path"
    );
    Ok(sysroot.join(path.strip_prefix("/")?))
}

impl<'a> Assembly<'a> {
    fn lock(sysroot: &'a Path) -> Result<Self> {
        let root = sysroot.join(host::POOL.trim_start_matches('/'));
        let storage = sysroot.join(host::HOST.trim_start_matches('/'));
        mkdir_all(&storage)?;
        ensure_pool(&root)?;
        let lock = PoolLock::acquire(&root.join("admission.lock"))?;
        Ok(Assembly {
            sysroot,
            root,
            storage,
            _lock: lock,
        })
    }

    fn select(&self, mut system: String) -> Result<Selected> {
        let root = &self.root;
        if system.contains("/specialisation/") {
            let aliases: host::HostAliases = read(&root.join("host/aliases.json"))?;
            system = aliases
                .get(&system)
                .context("unknown host boot specialisation")?
                .to_string();
        }

        let (checked, map) = host::boot_view(root, &system)?;

        let generation = checked.receipt().generation.get();
        let directory = self
            .storage
            .join("generations")
            .join(generation.to_string());
        mkdir_all(directory.join("upper"))?;
        mkdir_all(directory.join("work"))?;
        Ok(Selected {
            checked,
            map,
            directory,
        })
    }

    fn prepare(&self, selected: &Selected) -> Result<Prepared> {
        let generation_root = &selected.directory;
        let upper = generation_root.join("upper");
        let record = selected.checked.receipt();
        let registration = fs::read_to_string(physical(self.sysroot, &record.registration)?)?;
        let registered = crate::registration::parse(&registration)?;
        database::recover(generation_root)?;
        let old = if generation_root
            .join("nix/var/nix/db/db.sqlite")
            .try_exists()?
        {
            crate::registration::parse(&database::dump(generation_root)?)?
        } else {
            Default::default()
        };

        let mut saved = BTreeSet::new();
        let mut duplicates = Vec::new();
        for path in children(&upper)? {
            let name = path
                .file_name()
                .and_then(|s| s.to_str())
                .context("invalid upper object filename")?;
            let store = format!("/nix/store/{name}");
            if old.contains_key(&store) {
                saved.insert(store.clone());
            }
            if registered.contains_key(&store) {
                let metadata: segments::ObjectRecord = read(
                    &self
                        .root
                        .join("objects/metadata")
                        .join(format!("{name}.json")),
                )?;
                metadata.identity.check_name(name)?;
                ensure!(
                    tree_hash(&path)? == metadata.identity.tree_hash.as_str(),
                    "upper differs from immutable object: {name}"
                );
                duplicates.push(path);
            }
        }
        let needed = crate::registration::reference_closure(&old, &saved)?;
        ensure!(
            needed
                .iter()
                .all(|path| saved.contains(path) || registered.contains_key(path)),
            "host upper references objects outside fixed view"
        );
        let upper_registration: String =
            needed.iter().map(|path| old[path].text.as_str()).collect();
        let merged_registration = if needed.is_empty() {
            registration.clone()
        } else {
            crate::registration::merge(&[&registration, &upper_registration])?
        };

        Ok(Prepared {
            base: registration,
            merged: merged_registration,
            duplicates,
        })
    }

    fn mount_base(
        &self,
        selected: &Selected,
        registration: &str,
        mounts: &mut Mounts,
    ) -> Result<()> {
        let storage = &self.storage;
        let record = selected.checked.receipt();
        let generation = record.generation.get();
        let target = storage.join("bases").join(generation.to_string());
        mkdir_all(&target)?;
        mounts::ensure_unmounted(&fs::canonicalize(&target)?)?;
        let metadata = physical(self.sysroot, &record.metadata_image)?;
        let device = selected
            .map
            .attach(&self.root, &format!("airlock-host-{generation}"))?;
        eprintln!("Airlock host store: mounting EROFS base {generation}");
        mounts.install(&target, || {
            effects::mount_base(&device.device, &metadata, &target)
        })?;
        let lower = storage.join("lower");
        let lower_store = lower.join("nix/store");
        mkdir_all(&lower_store)?;
        remove(&lower.join("nix/var/nix/db"))?;
        let scaffold = storage.join("lower-scaffold");
        mkdir_all(scaffold.join(".links"))?;

        mounts.install(&lower_store, || {
            overlay(
                &lower_store,
                &format!(
                    "index=off,metacopy=off,redirect_dir=nofollow,lowerdir={base}:{scaffold}",
                    base = target.display(),
                    scaffold = scaffold.display()
                ),
                true,
            )
        })?;
        effects::load_database(&lower, registration)?;
        let db = lower.join("nix/var/nix/db");
        mounts.bind(&db, &db)?;
        effects::read_only(&db)?;
        let active = storage.join("active");
        mkdir_all(&active)?;
        mounts.bind(&selected.directory, &active)
    }

    fn mount_writable(
        &self,
        selected: &Selected,
        prepared: Prepared,
        mounts: &mut Mounts,
    ) -> Result<()> {
        let root = &self.root;
        let sysroot = self.sysroot;
        let generation_root = &selected.directory;
        let record = selected.checked.receipt();
        let generation = record.generation.get();
        let trash = generation_root.join("published-copies");
        mkdir_all(&trash)?;
        for path in prepared.duplicates {
            let destination = trash.join(path.file_name().context("upper object filename")?);
            remove(&destination)?;
            fs::rename(&path, &destination)?;
            sync_dir(&trash)?;
            sync_dir(&generation_root.join("upper"))?;
        }
        // A failed assembly may leave a conservative pin. Release older pins only after publication.
        let pin = records::running_path(root, "dom0", generation, "host-upper")?;
        let reference = records::running::RunningRef::new(
            "dom0",
            generation,
            "host-upper",
            record.manifest.clone(),
            record.closure_hash.clone(),
            selected.map.references("host-upper")?,
        )?;
        write(&pin, &reference, 0o644)?;
        let merged = sysroot.join("nix/store");
        mkdir_all(&merged)?;

        mounts.install(&merged, || effects::mount_overlay(sysroot))?;
        require_init(sysroot, record.system.as_str())?;
        let own = generation_root.join("nix/var/nix/db/db.sqlite");
        let metadata_source = if own.try_exists()? {
            own
        } else {
            generation_root.join("seed-metadata.sqlite")
        };
        database::replace(sysroot, &prepared.merged, generation_root, &metadata_source)?;
        let database = sysroot.join("nix/var/nix/db");
        mkdir_all(&database)?;

        mounts.bind(&generation_root.join("nix/var/nix/db"), &database)
    }

    fn publish(&self, selected: Selected) -> Result<AssembleReport> {
        let root = &self.root;
        let record = selected.checked.receipt();
        let generation = record.generation.get();
        let system = record.system.to_string();
        host_machine::restore(self.sysroot, &selected.checked)?;
        remove(&selected.directory.join("published-copies"))?;
        clean_links(&selected.directory.join("upper/.links"))?;
        write(
            &self.storage.join("base.json"),
            &AssembledBase {
                schema: "airlock.host-base.v2",
                systems: [&system],
                generation,
                closure_hash: &record.closure_hash,
            },
            0o644,
        )?;

        write(&root.join("host/running.json"), record, 0o644)?;
        for directory in children(&root.join("running/dom0"))? {
            let old = directory
                .file_name()
                .and_then(|s| s.to_str())
                .context("invalid host pin generation")?
                .parse::<u64>()?;
            if old != generation && directory.join("host-upper.json").try_exists()? {
                records::running(root, "dom0", old, "host-upper", false)?;
            }
        }
        Ok(AssembleReport {
            assembled: system,
            generation,
        })
    }

    fn run(&self, system: String, mounts: &mut Mounts) -> Result<AssembleReport> {
        let selected = self.select(system)?;
        let prepared = self.prepare(&selected)?;
        self.mount_base(&selected, &prepared.base, mounts)?;
        self.mount_writable(&selected, prepared, mounts)?;
        self.publish(selected)
    }
}

fn require_init(sysroot: &Path, system: &str) -> Result<()> {
    ensure!(
        physical(sysroot, Path::new(system))?.join("init").is_file(),
        "selected init missing from assembled view"
    );
    Ok(())
}

fn clean_links(links: &Path) -> Result<()> {
    if links.is_dir() && !links.is_symlink() {
        for link in children(links)? {
            let meta = fs::symlink_metadata(&link)?;
            if meta.is_file() && meta.nlink() == 1 {
                remove(&link)?;
            }
        }
        sync_dir(links)?;
    }

    Ok(())
}

/// A failed mount is never ours to unmount. Release successful mounts in reverse order.
#[derive(Default)]
struct Mounts {
    // Successful mount points, in dependency order.
    targets: Vec<PathBuf>,
}

impl Mounts {
    fn install(&mut self, target: &Path, mount: impl FnOnce() -> Result<()>) -> Result<()> {
        mount()?;
        self.targets.push(target.to_owned());
        Ok(())
    }

    fn bind(&mut self, source: &Path, target: &Path) -> Result<()> {
        self.install(target, || effects::bind(source, target))
    }

    fn rollback(self, mut unmount: impl FnMut(&Path) -> Result<()>) {
        for path in self.targets.iter().rev() {
            if let Err(error) = unmount(path) {
                eprintln!("host mount cleanup failed: {error:#}");
            }
        }
    }
}

pub(super) fn assemble(sysroot: &Path, cmdline: &str) -> Result<AssembleReport> {
    let mut mounts = Mounts::default();
    let request = boot_system(cmdline).and_then(|system| Ok((system, Assembly::lock(sysroot)?)));
    let (system, assembly) = request.inspect_err(|error| report_failure(sysroot, error))?;
    let result = assembly.run(system, &mut mounts);
    if let Err(error) = &result {
        report_failure(sysroot, error);
        mounts.rollback(effects::unmount);
    }
    result
}

#[cfg(test)]
mod tests;
