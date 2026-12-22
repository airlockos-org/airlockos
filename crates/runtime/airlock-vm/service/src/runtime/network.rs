//! Local guest network reconciliation and bounded enrollment operations.

use super::{run, text};
use airlock_nix_core::runtime::process;
use anyhow::{Context, Result, ensure};
use std::{
    fs,
    os::unix::fs::PermissionsExt,
    path::{Path, PathBuf},
    process::Command,
    time::Duration,
};

/// Move only the old visible connection entries, retaining existing private entries on name conflicts.
pub(super) fn network_state() -> Result<()> {
    let target = Path::new("/rw/config/NM-system-connections");
    let link = Path::new("/etc/NetworkManager/system-connections");
    fs::create_dir_all(target)?;
    fs::set_permissions(target, fs::Permissions::from_mode(0o700))?;
    fs::create_dir_all(link.parent().unwrap())?;
    if let Ok(metadata) = fs::symlink_metadata(link) {
        if metadata.is_dir() {
            for entry in fs::read_dir(link)? {
                let entry = entry?;
                if entry.file_name().as_encoded_bytes().starts_with(b".") {
                    continue;
                }
                let destination = target.join(entry.file_name());
                if fs::symlink_metadata(&destination).is_err() {
                    fs::rename(entry.path(), destination)?;
                }
            }
            fs::remove_dir_all(link)?;
        } else {
            fs::remove_file(link)?;
        }
    }
    std::os::unix::fs::symlink(target, link)?;
    Ok(())
}

/// Check direct caller admission before any network or enrollment operation.
pub(super) fn tailscale() -> Result<()> {
    ensure!(
        std::env::var("QREXEC_REMOTE_DOMAIN").as_deref() == Ok("sys-gui")
            && std::env::var("QREXEC_SERVICE_ARGUMENT")
                .unwrap_or_default()
                .is_empty(),
        "unauthorized Tailscale enrollment caller or argument"
    );

    enroll_tailscale()
}

/// Perform the same bounded enrollment for the fixed local sudo helper.
pub(super) fn tailscale_local() -> Result<()> {
    ensure!(
        rustix::process::geteuid().is_root(),
        "local Tailscale enrollment requires the installed privileged helper"
    );

    enroll_tailscale()
}

/// Check this VM's network path before invoking the upstream interactive login once.
fn enroll_tailscale() -> Result<()> {
    println!("Checking the Internet connection from this VM...");
    ensure!(
        !text(Command::new("ip").args(["-4", "route", "show", "default"]))?.is_empty(),
        "No network route in this VM. Check sys-net and sys-firewall, then retry."
    );
    ensure!(
        process::run(
            Command::new("getent").args(["ahostsv4", "controlplane.tailscale.com"]),
            None,
            Some(Duration::from_secs(5))
        )?
        .status
        .success(),
        "DNS is not working from this VM. Check sys-net and sys-firewall, then retry."
    );
    run(Command::new("curl").args([
        "--silent",
        "--show-error",
        "--output",
        "/dev/null",
        "--connect-timeout",
        "5",
        "--max-time",
        "15",
        "https://controlplane.tailscale.com/",
    ]))
    .context("Cannot reach Tailscale over HTTPS. Check sys-net and sys-firewall, then retry.")?;
    println!("Connection available. Starting Tailscale login (two-minute limit)...");
    // Keep interactive/browser login output live; upstream timeout owns its foreground cancellation behavior.
    let status = Command::new("timeout")
        .args([
            "--foreground",
            "--kill-after=5s",
            "120s",
            "tailscale",
            "up",
            "--ssh",
        ])
        .status()?;
    if !status.success() {
        if status.code() == Some(124) {
            eprintln!(
                "Tailscale login timed out. Check the connection and complete browser login, then retry."
            );
        }
        return Err(crate::HelperExit {
            code: status
                .code()
                .and_then(|code| u8::try_from(code).ok())
                .unwrap_or(1),
        }
        .into());
    }
    Ok(())
}

pub(super) fn firewall(agent: PathBuf) -> Result<()> {
    for family in ["ipv4", "ipv6"] {
        let file = if family == "ipv6"
            && text(Command::new("qubesdb-read").arg("/qubes-ip6")).is_err()
            && text(Command::new("qubesdb-read").arg("/qubes-netvm-gateway6")).is_err()
        {
            "qubes-ipv6-disabled.nft".to_owned()
        } else {
            format!("qubes-{family}.nft")
        };
        let rules = agent.join("etc/qubes").join(file);
        ensure!(rules.is_file(), "upstream firewall rules are missing");
        run(Command::new("nft").arg("-f").arg(rules))?;
    }
    Ok(())
}

pub(super) fn network_hook(dnat: PathBuf, event: Option<String>) -> Result<()> {
    if event
        .is_some_and(|event| ["up", "vpn-up", "vpn-down", "dhcp4-change"].contains(&event.as_str()))
    {
        // NetworkManager hooks deliberately return success; upstream DNAT exit 100 means no proxy refresh.
        let status = Command::new(dnat).status();
        if !status.is_ok_and(|status| status.code() == Some(100)) {
            let _ = Command::new("systemctl")
                .args(["--no-block", "try-restart", "qubes-updates-proxy.service"])
                .status();
        }
    }
    Ok(())
}

pub(super) fn external_ip(interface: Option<String>, event: Option<String>) -> Result<()> {
    match event.as_deref() {
        Some("up") => {
            let interface = interface.context("interface missing for up event")?;
            let addresses = text(Command::new("ip").args(["addr", "show", "dev", &interface]))
                .unwrap_or_default()
                .lines()
                .filter(|line| line.contains("inet"))
                .map(str::to_owned)
                .collect::<Vec<_>>()
                .join("\n");
            run(Command::new("qubesdb-write").args(["/qubes-netvm-external-ip", &addresses]))?;
        }
        Some("down") => run(Command::new("qubesdb-write").args(["/qubes-netvm-external-ip", ""]))?,
        _ => {}
    }
    Ok(())
}

pub(super) fn existing_uplinks() -> Result<()> {
    for entry in fs::read_dir("/sys/class/net")? {
        let entry = entry?;
        let interface = entry.file_name();
        let interface = interface.to_string_lossy();
        if interface.starts_with("vif") {
            continue;
        }
        if fs::canonicalize(entry.path().join("device/driver"))
            .ok()
            .and_then(|path| path.file_name().map(|name| name == "vif"))
            .unwrap_or(false)
        {
            run(Command::new("systemctl").args([
                "start",
                &format!("qubes-network-uplink@{interface}.service"),
            ]))?;
        }
    }
    Ok(())
}
