//! Run a bounded operation in one offline Qubes DispVM. This lab API requires
//! a disposable QEMU host because it has no persistent recovery journal.
#![warn(missing_docs)]
#![forbid(unsafe_code)]

mod template;

use airlock_dom0_storage::xen as xml;
use airlock_nix_core::identity::BootId;
use anyhow::{Context, Result, ensure};
use std::{
    fs,
    io::Write,
    num::NonZeroU32,
    path::{Path, PathBuf},
    process::Command,
    time::{Duration, Instant},
};
use template::{POOL, detached};

const TEMPLATE: &str = "worker-trial-base";
/// Guest frontends reserved for profile disks, in attachment order.
pub const SLOTS: [&str; 4] = ["xvde", "xvdf", "xvdg", "xvdh"];

/// Local resource policy. Construct only from trusted dom0 configuration.
/// No part of this type is decoded from the controller's request.
pub struct Profile {
    /// Clean image copied to the template root.
    pub image: PathBuf,
    /// Qubes kernel package selected for the image.
    pub kernel: String,
    /// Fixed boot options for that kernel.
    pub options: String,
    /// Read-only dom0 block sources in frontend order starting at xvde.
    pub disks: Vec<PathBuf>,
    /// Fixed RAM allocation in MiB.
    pub memory: u32,
    /// Virtual processors for the disposable.
    pub cpus: u8,
    /// Private scratch capacity in GiB.
    pub scratch: u8,
}

/// Require the disposable development host before making privileged changes.
pub fn check_lab() -> Result<()> {
    ensure!(
        rustix::process::geteuid().is_root()
            && Path::new("/etc/airlock/dev-mode").is_file()
            && fs::read_to_string("/etc/airlock/machine-profile")?.trim() == "qemu-lab"
            && fs::read_to_string("/sys/class/dmi/id/sys_vendor")?.trim() == "QEMU",
        "only available in disposable QEMU lab dom0"
    );
    Ok(())
}

/// Supervise each Qubes tool independently of the caller's standard streams.
fn tool(program: &str, args: &[&str]) -> Result<String> {
    let mut command = Command::new(Path::new("/run/current-system/sw/bin").join(program));
    command.args(args).stdin(std::process::Stdio::null());
    airlock_dom0_process::capture(command, Duration::from_secs(90))?
        .checked_text(program.as_ref(), |_| None)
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

/// Publish complete lab configuration without replacing any installed file.
fn publish(path: &Path, text: &str) -> Result<()> {
    let mut staging = tempfile::NamedTempFile::new_in(path.parent().context("missing parent")?)?;
    staging.write_all(text.as_bytes())?;
    staging.persist_noclobber(path)?;
    Ok(())
}

/// Install only for this UUID and remove the override immediately after startup.
fn start(name: &str, uuid: &BootId, paths: &[PathBuf]) -> Result<()> {
    let mut template = format!(
        r#"{{% extends "libvirt/xen.xml" %}}
{{% block devices %}}
{{{{ super() }}}}
{{% if vm.klass == 'DispVM' and vm.uuid|string == '{uuid}' %}}
"#
    );
    for (slot, path) in SLOTS.into_iter().zip(paths) {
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

    let xid: NonZeroU32 = tool("qvm-prefs", &[name, "xid"])?.parse()?;
    let document = tool("virsh", &["-c", "xen:///", "dumpxml", &xid.to_string()])?;
    let vm = xml::Inventory::read(&document, name, xid)?;
    ensure!(vm.vacant(("xvdi", "xvdj")), "unexpected extra disks");
    for (slot, path) in SLOTS.into_iter().zip(paths) {
        ensure!(vm.attached(slot, path)?, "missing disk at {slot}");
    }
    Ok(())
}

/// Stop even a failed job. Qubes removes an auto-cleanup DispVM on shutdown.
fn retire(name: &str, uuid: &BootId) -> Result<()> {
    if !absent(name)? {
        ensure!(registration(name)? == *uuid, "worker registration changed");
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

/// Bind all lifecycle actions to the Qubes registration first observed.
fn registration(name: &str) -> Result<BootId> {
    Ok(tool("qvm-prefs", &[name, "uuid"])?.parse()?)
}

/// Run a local adapter once in a fresh disposable. All VM traffic is denied
/// unless the trusted adapter grants a narrower route during the operation.
/// Return success only after the VM, template and scratch pool have gone.
pub fn run(profile: Profile, operation: impl FnOnce(&str, &BootId) -> Result<()>) -> Result<()> {
    check_lab()?;
    ensure!(profile.disks.len() <= SLOTS.len(), "too many worker disks");
    // These paths become literals in a Jinja template before libvirt parses XML.
    for disk in &profile.disks {
        let path = disk.to_str().context("invalid worker disk")?;
        ensure!(
            disk.is_absolute()
                && !path.contains("..")
                && path
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b"/-._".contains(&b)),
            "invalid worker disk"
        );
    }
    let lock = fs::File::create("/run/airlock-worker-trial.lock")?;
    lock.try_lock()?;
    profile.with_template(|| {
        let reply = tool(
            "qubesd-query",
            &[
                "--fail",
                "--empty",
                "dom0",
                "admin.vm.CreateDisposable",
                TEMPLATE,
            ],
        )?;
        let name = disposable(&reply)?;
        let uuid = registration(name)?;
        let path =
            Path::new("/var/lib/airlock/qubes-policy.d").join(format!("01-worker-{name}.policy"));
        let mut installed = false;
        let result = (|| {
            ensure!(
                tool("qvm-prefs", &[name, "template"])? == TEMPLATE
                    && tool("qvm-prefs", &[name, "auto_cleanup"])? == "True"
                    && tool("qvm-prefs", &[name, "netvm"])?.is_empty(),
                "unexpected disposable profile"
            );
            publish(
                &path,
                &format!(
                    "* * {name} * deny
* * @anyvm {name} deny
"
                ),
            )?;
            installed = true;
            let options = format!("{base} airlock.worker={uuid}", base = profile.options);
            tool("qvm-prefs", &[name, "kernelopts", &options])?;
            ensure!(
                tool("qvm-prefs", &[name, "kernelopts"])? == options,
                "worker boot options changed"
            );
            start(name, &uuid, &profile.disks)?;
            ensure!(registration(name)? == uuid, "worker registration changed");
            operation(name, &uuid)
        })();
        retire(name, &uuid)?;
        if installed {
            fs::remove_file(path)?;
        }
        result
    })
}

#[cfg(test)]
mod tests {
    use super::disposable;

    /// Reject aliases and extra fields before interpolating the name into policy.
    #[test]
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
