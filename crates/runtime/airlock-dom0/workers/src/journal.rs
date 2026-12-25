//! Write ahead of Qubes creation, then bind the allocated names to their UUIDs.
//! A fresh random template makes even an unanswered CreateDisposable recoverable.
use super::{absent, disposable, registration, retire, template, tool};
use airlock_nix_core::identity::{BootId, GenerationId};
use anyhow::{Context, Result, ensure};
use serde::{Deserialize, Serialize};
use std::{
    fs::{self, File, Permissions},
    io::Write,
    os::unix::fs::PermissionsExt,
    path::{Path, PathBuf},
};

const RECORD: &str = "/var/lib/airlock/worker-v1.json";
const POLICY: &str = "/var/lib/airlock/qubes-policy.d";
const XML: &str = "/etc/qubes/templates/libvirt/xen/by-name";

#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Registration {
    // Qubes-allocated disposable name, checked before interpolating into paths or policy.
    pub name: String,
    // Registration observed before permitting any guest start.
    pub uuid: BootId,
}

impl Registration {
    pub(super) fn grant(&self) -> PathBuf {
        Path::new(POLICY).join(format!("00-worker-{}.policy", self.name))
    }

    pub(super) fn deny(&self) -> PathBuf {
        Path::new(POLICY).join(format!("01-worker-{}.policy", self.name))
    }

    pub(super) fn route(&self) -> String {
        format!(
            "airlock.Worker.Build +{id} sys-ctrl {name} allow user=user autostart=no\n",
            id = self.uuid,
            name = self.name
        )
    }

    pub(super) fn denials(&self) -> String {
        format!(
            "* * {name} * deny\n* * @anyvm {name} deny\n",
            name = self.name
        )
    }

    fn revoke(&self) -> Result<()> {
        remove_owned(&self.grant(), &self.route())
    }

    fn cleanup(&self, pool: &Path) -> Result<()> {
        self.revoke()?;
        retire(&self.name, &self.uuid, pool)?;
        let xml = Path::new(XML).join(format!("{}.xml", self.name));
        if xml.try_exists()? {
            let text = fs::read_to_string(&xml)?;
            ensure!(
                text.contains(&format!("vm.uuid|string == '{}'", self.uuid)),
                "foreign XML override"
            );
            unlink(&xml)?;
        }
        remove_owned(&self.deny(), &self.denials())
    }
}

pub(super) fn unlink(path: &Path) -> Result<()> {
    fs::remove_file(path)?;
    airlock_fs::sync_published_parent(path)?;
    Ok(())
}

fn remove_owned(path: &Path, expected: &str) -> Result<()> {
    if path.try_exists()? {
        ensure!(
            fs::read_to_string(path)? == expected,
            "worker policy changed"
        );
        fs::remove_file(path)?;
    }
    airlock_fs::sync_published_parent(path)?;
    Ok(())
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Lease {
    // Random prefix reserved before creating a pool or registration.
    token: BootId,
    // Exact base pinned before publishing the worker mapper.
    pub generation: Option<GenerationId>,
    // Set before asking qubesd to create any disposable.
    pub template: Option<BootId>,
    // Set before installing policy or attempting startup.
    pub vm: Option<Registration>,
}

pub(super) fn lock() -> Result<Option<File>> {
    ensure!(
        rustix::process::geteuid().is_root(),
        "worker supervisor requires dom0 root"
    );
    let lock = File::create("/run/airlock-worker.lock")?;
    match lock.try_lock() {
        Ok(()) => Ok(Some(lock)),
        Err(std::fs::TryLockError::WouldBlock) => Ok(None),
        Err(error) => Err(error.into()),
    }
}

fn pool_exists(base: &str) -> Result<bool> {
    let list = tool("qvm-pool", &["list"])?;
    ensure!(
        list.lines().any(|line| line.contains("file")
            || line.contains("lvm")
            || line.contains("linux-kernel")),
        "incomplete pool inventory"
    );
    Ok(list
        .lines()
        .any(|line| line.split_ascii_whitespace().next() == Some(base)))
}

fn owned_pool(info: &str, name: &str, pool: &Path) -> bool {
    let matches = |key: &str, expected: &str| {
        let mut entries = info
            .lines()
            .map(str::split_ascii_whitespace)
            .filter(|line| line.clone().next() == Some(key));
        entries.next().is_some_and(|line| line.eq([key, expected])) && entries.next().is_none()
    };
    matches("name", name)
        && matches("driver", "file-reflink")
        && pool.to_str().is_some_and(|path| matches("dir_path", path))
}

impl Lease {
    pub(super) fn base(&self) -> String {
        format!("airlock-w-{}", &self.token.as_str()[..18])
    }

    pub(super) fn pool(&self) -> PathBuf {
        Path::new("/var/lib").join(self.base())
    }

    pub(super) fn new() -> Result<Self> {
        let token = fs::read_to_string("/proc/sys/kernel/random/uuid")?
            .trim()
            .parse()?;
        let lease = Self {
            token,
            generation: None,
            template: None,
            vm: None,
        };
        let name = lease.base();
        ensure!(
            absent(&name)? && !pool_exists(&name)? && !lease.pool().try_exists()?,
            "worker namespace occupied"
        );
        lease.save()?;
        Ok(lease)
    }

    pub(super) fn save(&self) -> Result<()> {
        let bytes = serde_json::to_vec(self)?;
        airlock_fs::replace(
            Path::new(RECORD),
            airlock_fs::ParentSymlinks::Reject,
            Permissions::from_mode(0o600),
            |f| f.write_all(&bytes),
            || Ok(()),
        )?;
        Ok(())
    }

    // A reply lost after qubesd commits leaves a halted orphan. Only a
    // disposable owned by this exact template can close that gap.
    fn discover(&self, rows: &str) -> Result<Option<String>> {
        let base = self.base();
        let mut found = None;
        let mut complete = false;
        for row in rows.lines() {
            let (name, parent) = row.split_once('|').context("invalid Qubes inventory")?;
            complete |= name == "dom0";
            if parent == base {
                disposable(&format!("0\0{name}"))?;
                ensure!(found.is_none(), "ambiguous worker ownership");
                found = Some(name.to_owned());
            }
        }
        ensure!(complete, "incomplete Qubes inventory");
        Ok(found)
    }

    // The UUID may not yet be journaled if qvm-create was interrupted.
    // Check the private pool even for that first observation.
    fn check_template(&self) -> Result<BootId> {
        let base = self.base();
        let uuid = registration(&base)?;
        ensure!(
            self.template
                .as_ref()
                .is_none_or(|expected| *expected == uuid)
                && tool("qvm-volume", &["info", &format!("{base}:root"), "pool"])? == base
                && tool("qvm-prefs", &[&base, "xid"])? == "-1",
            "worker template replaced or running"
        );
        Ok(uuid)
    }

    fn recover_disposable(&mut self) -> Result<()> {
        let base = self.base();
        if self.vm.is_some() || absent(&base)? {
            return Ok(());
        }
        self.template = Some(self.check_template()?);
        let rows = tool(
            "qvm-ls",
            &["--raw-data", "--fields", "NAME,TEMPLATE", "--no-spinner"],
        )?;
        if let Some(name) = self.discover(&rows)? {
            ensure!(
                tool("qvm-prefs", &[&name, "auto_cleanup"])? == "True"
                    && tool("qvm-prefs", &[&name, "xid"])? == "-1",
                "unexpected orphan"
            );
            self.vm = Some(Registration {
                uuid: registration(&name)?,
                name,
            });
        }
        self.save()
    }

    fn cleanup(&mut self) -> Result<()> {
        let base = self.base();
        let pool = self.pool();
        self.recover_disposable()?;
        if let Some(vm) = &self.vm {
            disposable(&format!("0\0{}", vm.name))?;
            vm.cleanup(&pool)?;
        }
        if !absent(&base)? {
            self.check_template()?;
            tool("qvm-remove", &["--force", &base])?;
            ensure!(absent(&base)?, "worker template remains");
        }
        ensure!(template::detached(&pool)?, "worker volume still attached");
        if pool_exists(&base)? {
            let info = tool("qvm-pool", &["info", &base])?;
            ensure!(owned_pool(&info, &base, &pool), "worker pool replaced");
            let blob = pool.join("runtime.blob");
            if blob.try_exists()? {
                ensure!(
                    blob.symlink_metadata()?.is_file(),
                    "unexpected runtime backing"
                );
                unlink(&blob)?;
            }
            tool("qvm-pool", &["remove", &base])?;
            ensure!(!pool_exists(&base)?, "worker pool remains");
        }
        for dir in ["appvms", "vm-templates", ""] {
            let path = pool.join(dir);
            if path.try_exists()? {
                fs::remove_dir(path)?;
            }
        }
        if let Some(generation) = self.generation {
            airlock_dom0_storage::worker::release(generation)?;
        }
        unlink(Path::new(RECORD))
    }
}

pub(super) fn recover() -> Result<()> {
    if Path::new(RECORD).try_exists()? {
        let mut lease: Lease = airlock_nix_core::state::read_json(Path::new(RECORD), 4096)?;
        lease.cleanup()?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn recovery_requires_the_original_scratch_pool() {
        let info = "name  w\ndir_path   /var/lib/w\ndriver file-reflink\n";
        let owns = |text: &str| owned_pool(text, "w", Path::new("/var/lib/w"));
        assert!(owns(info));
        assert!(!owns(&format!("{info}dir_path /another")));
        assert!(!owns(&info.replace("file-reflink", "file")));
        assert!(!owns(&info.replace("/var/lib/w", "/other")));
    }

    #[test]
    fn interrupted_creation_only_selects_one_owned_disposable() -> Result<()> {
        let token = "00000000-0000-0000-0000-000000000001".parse()?;
        let lease = Lease {
            token,
            template: None,
            generation: None,
            vm: None,
        };
        let base = lease.base();
        assert_eq!(
            lease
                .discover(&format!("dom0|-\ndisp1|other\ndisp2|{base}"))?
                .as_deref(),
            Some("disp2")
        );
        assert!(lease.discover(&format!("disp2|{base}")).is_err());
        assert!(
            lease
                .discover(&format!("dom0|-\ndisp1|{base}\ndisp2|{base}"))
                .is_err()
        );
        assert!(lease.discover(&format!("dom0|-\nsys-ctrl|{base}")).is_err());
        Ok(())
    }
}
