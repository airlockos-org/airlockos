//! Supervise one Qubes disposable. The durable lease owns its Qubes
//! namespace, policy and independent immutable storage until verified retirement.
#![warn(missing_docs)]
#![forbid(unsafe_code)]

mod journal;
mod profile;
mod template;

use airlock_dom0_storage::xen as xml;
use airlock_nix_core::identity::{BootId, GuestName};
use anyhow::{Context, Result, ensure};
use journal::{Lease, Registration};
use profile::Profile;
use std::{
    fs,
    io::Write,
    num::NonZeroU32,
    path::{Path, PathBuf},
    process::Command,
    time::{Duration, Instant},
};

const SLOTS: [&str; 4] = ["xvde", "xvdf", "xvdg", "xvdh"];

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
    airlock_nix_core::runtime::protocol::worker::Destination::check_name(name)?;
    Ok(name)
}

/// Publish complete configuration without replacing any installed file.
fn publish(path: &Path, text: &str) -> Result<()> {
    let mut staging = tempfile::NamedTempFile::new_in(path.parent().context("missing parent")?)?;
    staging.write_all(text.as_bytes())?;
    staging.as_file().sync_all()?;
    staging.persist_noclobber(path)?;
    airlock_fs::sync_published_parent(path)?;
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
    journal::unlink(&file)?;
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
fn retire(name: &str, uuid: &BootId, pool: &Path) -> Result<()> {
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
        || pool.join("appvms").join(name).try_exists()?
        || !template::detached(pool)?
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

/// Recover on boot, periodically, and before starting another operation.
/// A live supervisor owns the lock throughout startup, use and teardown.
pub fn recover() -> Result<()> {
    let Some(_lock) = journal::lock()? else {
        return Ok(());
    };
    journal::recover()
}

/// Start one instance from the installed worker image. A successful return
/// proves that release, registration removal and physical cleanup all succeeded.
pub fn run(operation: impl FnOnce(&str, &BootId) -> Result<()>) -> Result<()> {
    let _lock = journal::lock()?.context("another disposable is active")?;
    journal::recover()?;
    let mut lease = Lease::new()?;
    let result = provision(&mut lease, operation);
    // Read back the journal even after a failed publication. A rename may
    // have succeeded before directory fsync reported an error.
    journal::recover()?;
    result
}

fn provision(lease: &mut Lease, operation: impl FnOnce(&str, &BootId) -> Result<()>) -> Result<()> {
    let profile = Profile::installed()?;
    // An inherited default is a real connection. Refuse to start a build if
    // live Qubes settings drifted from the reviewed isolation boundary.
    ensure!(
        tool("qvm-prefs", &["sys-ctrl", "netvm"])?.is_empty(),
        "sys-ctrl must have no NetVM"
    );
    let provider: GuestName = fs::read_to_string("/etc/airlock/worker-firewall")?
        .trim()
        .parse()?;
    let firewall = provider.as_str();
    ensure!(
        tool("qvm-prefs", &[firewall, "provides_network"])? == "True"
            && !tool("qvm-prefs", &[firewall, "netvm"])?.is_empty(),
        "worker requires an installed firewall with an upstream network"
    );
    let [index, blob] = airlock_dom0_storage::worker::attach(|generation| {
        lease.generation = Some(generation);
        lease.save()
    })?;
    let disks = [
        profile.runtime.clone(),
        lease.pool().join("runtime.blob"),
        index,
        blob,
    ];
    for disk in &disks {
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
    let base = lease.base();
    profile.prepare(&base, &lease.pool())?;
    lease.template = Some(registration(&base)?);
    lease.save()?;
    let reply = tool(
        "qubesd-query",
        &[
            "--fail",
            "--empty",
            "dom0",
            "admin.vm.CreateDisposable",
            &base,
        ],
    )?;
    let name = disposable(&reply)?;
    let uuid = registration(name)?;
    tool("qvm-prefs", &[name, "netvm", firewall])?;
    ensure!(
        tool("qvm-prefs", &[name, "template"])? == base
            && tool("qvm-prefs", &[name, "auto_cleanup"])? == "True"
            && tool("qvm-prefs", &[name, "netvm"])? == firewall
            && tool("qvm-prefs", &[name, "guivm"])?.is_empty()
            && tool("qvm-prefs", &[name, "audiovm"])?.is_empty(),
        "unexpected disposable profile"
    );
    let vm = Registration {
        name: name.to_owned(),
        uuid: uuid.clone(),
    };
    lease.vm = Some(vm.clone());
    lease.save()?;
    publish(&vm.deny(), &vm.denials())?;
    let options = format!("{base} airlock.worker={uuid}", base = profile.options);
    tool("qvm-prefs", &[name, "kernelopts", &options])?;
    ensure!(
        tool("qvm-prefs", &[name, "kernelopts"])? == options,
        "worker boot options changed"
    );
    start(name, &uuid, &disks)?;
    ensure!(registration(name)? == uuid, "worker registration changed");
    publish(&vm.grant(), &vm.route())?;
    operation(name, &uuid)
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
