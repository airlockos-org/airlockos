//! Borrow only the live controller's immutable software and builder views.
//! Keep sys-ctrl running and deployments stopped for this trial. A production
//! profile needs its own storage pins independent of the controller lifetime.

use super::{tool, xml};
use airlock_nix_core::identity::{BootId, FileHash};
use anyhow::{Context, Result, ensure};
use serde::Serialize;
use std::{
    fs,
    io::Write,
    num::NonZeroU32,
    path::{Path, PathBuf},
    time::{Duration, Instant},
};

/// Resource and connectivity policy belongs to the profile, never the job.
pub(super) struct Profile {
    /// Temporary, never-booted Qubes template owned by the lab run.
    template: &'static str,
    /// Fixed RAM allocation in MiB.
    memory: u32,
    /// Xen virtual processors available to a single instance.
    cpus: u8,
    /// Writable private volume capacity in GiB.
    scratch: u8,
}

/// Offline guest system builds fit within a smaller allocation than whole machines.
pub(super) const BUILD: Profile = Profile {
    template: "worker-build-base",
    memory: 8192,
    cpus: 4,
    scratch: 12,
};

/// Return results only when Qubes has retired the associated instance.
#[derive(Serialize)]
pub(super) struct Observation<T> {
    /// Name allocated by qubesd.
    name: String,
    /// Qubes identity independent of eventual disposable name reuse.
    pub(super) uuid: BootId,
    /// Time to allocate the disposable and reach qrexec readiness.
    startup_ms: u128,
    /// Time inside the profile operation including input transfer.
    job_ms: u128,
    /// Time to stop the guest and observe removal.
    teardown_ms: u128,
    /// Profile-specific bounded response.
    pub(super) result: T,
}

/// Require the Qubes registration to be absent before creating or after retiring it.
fn absent(name: &str) -> Result<bool> {
    let names = tool(
        "qvm-ls",
        &["--raw-data", "--fields", "NAME", "--no-spinner"],
    )?;
    ensure!(
        names.lines().any(|line| line == "dom0"),
        "incomplete Qubes inventory"
    );
    Ok(!names.lines().any(|line| line == name))
}

/// Parse the successful qubesd response without accepting whitespace or extra fields.
fn disposable(reply: &str) -> Result<&str> {
    let name = reply
        .strip_prefix("0\0")
        .context("failed to create disposable")?;
    let digits = name
        .strip_prefix("disp")
        .context("expected disposable name")?;
    ensure!(
        (1..=10).contains(&digits.len()) && digits.bytes().all(|b| b.is_ascii_digit()),
        "invalid disposable ID"
    );
    Ok(name)
}

/// Inspect the live Xen instance, excluding stale persistent XML definitions.
fn inventory(name: &str) -> Result<xml::Inventory> {
    let xid: NonZeroU32 = tool("qvm-prefs", &[name, "xid"])?.parse()?;
    let document = tool("virsh", &["-c", "xen:///", "dumpxml", &xid.to_string()])?;
    xml::Inventory::read(&document, name, xid)
}

/// Fixed frontends for two Airlock EROFS views. No root, private or volatile disks.
const SLOTS: [&str; 4] = ["xvde", "xvdf", "xvdg", "xvdh"];

/// Select only Airlock indices and filtered device-mapper views from a running controller.
fn stores() -> Result<Vec<PathBuf>> {
    let vm = inventory("sys-ctrl")?;
    SLOTS
        .into_iter()
        .zip(["runtime", "runtime", "build", "build"])
        .map(|(slot, kind)| {
            let path = vm
                .readonly_source(slot)?
                .context("missing immutable store")?;
            let pool =
                format!("/var/lib/airlock/closure-store/domains/sys-ctrl-{kind}-store/generations");
            let mapper = format!("/dev/mapper/airlock-sys-ctrl-{kind}-store-");
            let spelling = path.to_str().context("invalid device path")?;
            ensure!(
                !spelling.contains("..")
                    && spelling
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || b"/-.".contains(&b))
                    && if matches!(slot, "xvde" | "xvdg") {
                        path.starts_with(pool) && path.extension().is_some_and(|e| e == "erofs")
                    } else {
                        path.parent() == Some(Path::new("/dev/mapper"))
                            && spelling.starts_with(&mapper)
                    },
                "unexpected controller disk at {slot}"
            );
            Ok(path.to_owned())
        })
        .collect()
}

/// Publish complete lab configuration without replacing any installed file.
fn publish(path: &Path, text: &str) -> Result<()> {
    let mut staging = tempfile::NamedTempFile::new_in(path.parent().context("missing parent")?)?;
    staging.write_all(text.as_bytes())?;
    staging.persist_noclobber(path)?;
    Ok(())
}

/// Install only for this UUID and remove the override immediately after startup.
fn start(name: &str, uuid: &BootId) -> Result<()> {
    let paths = stores()?;
    let mut template = format!(
        r#"{{% extends "libvirt/xen.xml" %}}
{{% block devices %}}
{{{{ super() }}}}
{{% if vm.klass == 'DispVM' and vm.uuid|string == '{uuid}' %}}
"#
    );
    for (slot, path) in SLOTS.into_iter().zip(&paths) {
        template.push_str(&xml::attachment(slot, path)?);
    }
    template.push_str("{% endif %}{% endblock %}");
    let directory = Path::new("/etc/qubes/templates/libvirt/xen/by-name");
    fs::create_dir_all(directory)?;
    let file = directory.join(format!("{name}.xml"));
    publish(&file, &template)?;
    let started = tool("qvm-start", &[name]);
    fs::remove_file(file)?;
    started?;

    let vm = inventory(name)?;
    ensure!(vm.vacant(("xvdi", "xvdj")), "unexpected extra disks");
    for (slot, path) in SLOTS.into_iter().zip(&paths) {
        ensure!(vm.attached(slot, path)?, "missing disk at {slot}");
    }
    Ok(())
}

/// The file driver's snapshot cleanup can leave deleted template images mapped.
/// Give the trial its own Qubes file-reflink pool, allowing sparse copies on ext4.
const POOL: &str = "/var/lib/worker-trial";

/// Do not count a missing Qubes registration as proof of disk retirement.
fn detached() -> Result<bool> {
    let paths = tool(
        "losetup",
        &["--list", "--noheadings", "--output", "BACK-FILE"],
    )?;
    Ok(!paths.lines().any(|line| line.trim().starts_with(POOL)))
}

/// Stop even a failed job. Qubes removes an auto-cleanup DispVM on shutdown.
fn retire(name: &str) -> Result<()> {
    if !absent(name)? {
        if tool("qvm-prefs", &[name, "xid"])? == "-1" {
            tool("qvm-remove", &["--force", name])?;
        } else {
            tool("qvm-kill", &[name])?;
        }
    }
    let deadline = Instant::now() + Duration::from_secs(20);
    while !absent(name)?
        || Path::new("/var/lib/qubes/appvms").join(name).try_exists()?
        || Path::new(POOL).join("appvms").join(name).try_exists()?
        || !detached()?
    {
        ensure!(Instant::now() < deadline, "worker retirement incomplete");
        std::thread::sleep(Duration::from_millis(200));
    }
    Ok(())
}

impl Profile {
    /// Start with the admitted factory root and an empty private volume. Never clone sys-ctrl.
    fn prepare(&self) -> Result<()> {
        let root: FileHash =
            tool("qvm-features", &["sys-ctrl", "airlock-root-artifact"])?.parse()?;
        let kernel = tool("qvm-prefs", &["sys-ctrl", "kernel"])?;
        let options = tool("qvm-prefs", &["sys-ctrl", "kernelopts"])?;
        let ram = self.memory;
        tool(
            "qvm-create",
            &[
                "--standalone",
                "--pool",
                "root=worker-trial",
                "--pool",
                "private=worker-trial",
                "--pool",
                "volatile=worker-trial",
                "--label",
                "red",
                "--property",
                "netvm=",
                "--property",
                "guivm=",
                "--property",
                "audiovm=",
                "--property",
                "virt_mode=pvh",
                "--property",
                "default_user=user",
                "--property",
                &format!("memory={ram}"),
                "--property",
                &format!("maxmem={ram}"),
                "--property",
                &format!("vcpus={cpus}", cpus = self.cpus),
                "--property",
                &format!("kernel={kernel}"),
                "--property",
                &format!("kernelopts={options}"),
                "--root-copy-from",
                &format!("/var/lib/airlock/closure-store/root-artifacts/{root}/root.img"),
                self.template,
            ],
        )?;
        tool(
            "qvm-volume",
            &[
                "resize",
                &format!("{base}:private", base = self.template),
                &format!("{size}GiB", size = self.scratch),
            ],
        )?;
        tool("qvm-features", &[self.template, "qrexec", "1"])?;
        tool(
            "qvm-prefs",
            &[self.template, "template_for_dispvms", "True"],
        )?;
        Ok(())
    }

    /// Keep the clean template only across the jobs of one serialized experiment.
    pub(super) fn trial<T>(&self, jobs: impl FnOnce(&Self) -> Result<T>) -> Result<T> {
        ensure!(absent(self.template)?, "trial template already exists");
        ensure!(
            !Path::new(POOL).try_exists()? && detached()?,
            "trial storage already exists"
        );
        tool(
            "qvm-pool",
            &[
                "add",
                "worker-trial",
                "file-reflink",
                "-o",
                &format!("dir_path={POOL}"),
                "-o",
                "setup_check=False",
                "-o",
                "revisions_to_keep=0",
            ],
        )?;
        let result = self.prepare().and_then(|()| jobs(self));
        if !absent(self.template)? {
            tool("qvm-remove", &["--force", self.template])?;
            ensure!(absent(self.template)?, "template cleanup failed");
        }
        ensure!(detached()?, "trial loop devices remain");
        tool("qvm-pool", &["remove", "worker-trial"])?;
        for directory in ["appvms", "vm-templates", ""] {
            fs::remove_dir(Path::new(POOL).join(directory))?;
        }
        result
    }

    /// Allocate one fresh guest, block outgoing RPCs and wait for teardown on every return.
    pub(super) fn execute<T>(&self, job: impl FnOnce(&str) -> Result<T>) -> Result<Observation<T>> {
        let started = Instant::now();
        let reply = tool(
            "qubesd-query",
            &[
                "--fail",
                "--empty",
                "dom0",
                "admin.vm.CreateDisposable",
                self.template,
            ],
        )?;
        let name = disposable(&reply)?;
        let policy =
            Path::new("/var/lib/airlock/qubes-policy.d").join(format!("01-worker-{name}.policy"));
        let mut installed = false;
        let result: Result<Observation<T>> = (|| {
            let uuid: BootId = tool("qvm-prefs", &[name, "uuid"])?.parse()?;
            ensure!(
                tool("qvm-prefs", &[name, "template"])? == self.template
                    && tool("qvm-prefs", &[name, "auto_cleanup"])? == "True"
                    && tool("qvm-prefs", &[name, "netvm"])?.is_empty(),
                "unexpected disposable profile"
            );
            publish(
                &policy,
                &format!("* * {name} * deny\n* * @anyvm {name} deny\n"),
            )?;
            installed = true;
            start(name, &uuid)?;
            let startup_ms = started.elapsed().as_millis();
            let begin = Instant::now();
            let result = job(name)?;
            Ok(Observation {
                name: name.into(),
                uuid,
                startup_ms,
                job_ms: begin.elapsed().as_millis(),
                teardown_ms: 0,
                result,
            })
        })();
        let cleanup = Instant::now();
        retire(name)?;
        if installed {
            fs::remove_file(policy)?;
        }
        let mut observation = result?;
        observation.teardown_ms = cleanup.elapsed().as_millis();
        Ok(observation)
    }
}

#[cfg(test)]
mod tests {
    use super::disposable;

    #[test]
    /// Reject aliases and extra fields before interpolating the name into policy.
    fn only_accepts_a_single_allocated_disposable_name() {
        assert_eq!(disposable("0\0disp123").unwrap(), "disp123");
        for reply in [
            "2\0disp123",
            "0\0sys-ctrl",
            "0\0disp",
            "0\0disp1\0",
            "0\0disp1\n*",
            "0\0disp../1",
        ] {
            assert!(disposable(reply).is_err());
        }
    }
}
