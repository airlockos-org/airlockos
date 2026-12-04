//! Read-only observation of the host's existing Xen and Qubes control stack.

use serde::Serialize;
use std::{env, fs, os::unix::fs::PermissionsExt, path::Path, process::Command};

/// A read-only snapshot of the host control stack for development diagnostics.
#[derive(Serialize)]
struct Dom0Observation {
    /// Identity reported by the running operating system.
    host: HostObservation,
    /// Availability of the Qubes command-line tools.
    qubes: QubesObservation,
    /// Wire format understood by readers of the observation log.
    schema: &'static str,
    /// State of host services involved in Qubes and Xen operation.
    services: Vec<ServiceObservation>,
    /// Control-domain status and Xen version.
    xen: XenObservation,
}

#[derive(Serialize)]
struct HostObservation {
    /// Machine architecture reported by the kernel.
    architecture: String,
    /// Hostname from the running system.
    hostname: String,
    /// Release string of the running kernel.
    kernel: String,
    /// Platform reported by systemd, empty if its probe could not run.
    virtualization: String,
}

#[derive(Serialize)]
struct XenObservation {
    /// Capability words exposed through procfs.
    capabilities: String,
    /// Whether procfs identifies this guest as the Xen control domain.
    control_domain: bool,
    /// Whether the Xen directory exists in procfs.
    proc_xen: bool,
    /// Xen version reported by xl, empty if unavailable.
    xen_version: String,
    /// Whether the xl executable was found.
    xl_available: bool,
}

#[derive(Serialize)]
struct QubesObservation {
    /// Number of domains returned by a successful inventory command.
    domains_count: Option<usize>,
    /// Whether the inventory executable was found.
    qvm_ls_available: bool,
    /// Whether the VM command runner was found.
    qvm_run_available: bool,
}

#[derive(Serialize)]
struct ServiceObservation {
    /// Whether systemd reported the service as active.
    active: bool,
    /// Exact systemd service name requested by the probe.
    name: &'static str,
    /// State reported by systemd, or unknown if it supplied no state.
    state: String,
}

/// Find an executable without invoking a shell or changing host state.
fn available(name: &str) -> bool {
    env::split_paths(&env::var_os("PATH").unwrap_or_default()).any(|directory| {
        fs::metadata(directory.join(name))
            .is_ok_and(|metadata| metadata.is_file() && metadata.permissions().mode() & 0o111 != 0)
    })
}

/// Capture a probe's output; failed probes have no observation, rather than a false zero.
fn probe(program: &str, args: &[&str], accept_failure: bool) -> Option<String> {
    let output = Command::new(program).args(args).output().ok()?;
    if !accept_failure && !output.status.success() {
        return None;
    }
    Some(
        String::from_utf8_lossy(&output.stdout)
            .trim_end()
            .to_owned(),
    )
}

/// Collect one state snapshot using only filesystem reads and upstream query commands.
fn observation() -> Dom0Observation {
    let capabilities = fs::read_to_string("/proc/xen/capabilities").unwrap_or_default();
    let version = probe("xl", &["info"], false).and_then(|text| {
        text.lines().find_map(|line| {
            let (key, value) = line.split_once(':')?;
            (key.trim() == "xen_version").then(|| value.trim().to_owned())
        })
    });
    let domains = probe(
        "qvm-ls",
        &["--raw-data", "--fields", "NAME", "--no-spinner"],
        false,
    );
    let services = [
        "qubes-db-dom0.service",
        "qubesd.service",
        "qubes-qrexec-policy-daemon.service",
        "qubes-core.service",
        "xenstored.service",
        "libvirtd.service",
    ]
    .into_iter()
    .map(|name| {
        let state = probe("systemctl", &["is-active", name], true)
            .filter(|state| !state.is_empty())
            .unwrap_or_else(|| "unknown".into());
        ServiceObservation {
            active: state == "active",
            name,
            state,
        }
    })
    .collect();
    Dom0Observation {
        host: HostObservation {
            architecture: probe("uname", &["-m"], false).unwrap_or_default(),
            hostname: probe("hostname", &[], false).unwrap_or_default(),
            kernel: probe("uname", &["-r"], false).unwrap_or_default(),
            virtualization: probe("systemd-detect-virt", &[], true).unwrap_or_default(),
        },
        qubes: QubesObservation {
            domains_count: domains.map(|text| text.lines().count()),
            qvm_ls_available: available("qvm-ls"),
            qvm_run_available: available("qvm-run"),
        },
        schema: "airlock.dom0-observation.v1",
        services,
        xen: XenObservation {
            capabilities: capabilities.trim_end().to_owned(),
            control_domain: capabilities
                .split_whitespace()
                .any(|word| word == "control_d"),
            proc_xen: Path::new("/proc/xen").exists(),
            xen_version: version.unwrap_or_default(),
            xl_available: available("xl"),
        },
    }
}

fn main() -> Result<(), serde_json::Error> {
    println!("{report}", report = serde_json::to_string(&observation())?);
    Ok(())
}
