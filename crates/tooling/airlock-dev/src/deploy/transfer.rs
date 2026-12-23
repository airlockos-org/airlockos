//! Separate binary closure transfer from the small, framed development control channel.

use crate::{
    support::{self, join, quote},
    transport::{self, Session},
};
use airlock_nix_core::{
    admission::AdmissionReceipt,
    path_info::{NarSize, PathInfo},
    runtime::process::OwnedChild,
    state::parse_json,
};
use anyhow::{Context, Result, ensure};
use base64::{Engine, engine::general_purpose::STANDARD};
#[cfg(test)]
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::{
    collections::BTreeSet,
    io::{Read, Write},
    path::Path,
    process::{Command, Stdio},
    time::Duration,
};

pub(super) fn send(
    root: &Path,
    target: &str,
    bridge: &str,
    release: &str,
    session: &mut Session,
) -> Result<()> {
    let (mut command, _source) =
        crate::repository::command(root, &["path-info", "--recursive", "--json", release])?;
    let output = support::output(command.current_dir(root))?;
    let value: PathInfo<NarSize> = parse_json(&output, Path::new("workstation Nix output"))?;
    let paths = value.into_paths()?;
    ensure!(
        paths.contains_key(&release.parse()?),
        "workstation closure omits selected release"
    );
    let listed = inventory(session)?;
    let valid: BTreeSet<_> = listed.lines().collect();
    let mut missing = Vec::new();
    let mut needed = 0u64;
    for (path, entry) in &paths {
        if !valid.contains(path.as_str()) {
            needed = needed
                .checked_add(entry.nar_size)
                .context("closure size overflow")?;
            missing.push(path.to_string());
        }
    }
    if missing.is_empty() {
        return Ok(());
    }

    let required = needed
        .checked_mul(2)
        .and_then(|n| n.checked_add(2 * 1024 * 1024 * 1024))
        .context("transfer size overflow")?;
    let dom0 = session.run("stat -f -c '%a %S' /nix/store", Duration::from_secs(60))?;
    ensure!(
        space(&dom0)? >= required,
        "dom0 has insufficient free space to safely stage this release. No VMs or partitions changed"
    );
    let report =
        support::text(Command::new("ssh").args(["--", target, "stat -f -c '%a %S' /home/user"]))?;
    ensure!(
        space(&report)?
            >= needed
                .checked_add(512 * 1024 * 1024)
                .context("bridge space overflow")?,
        "usr-assistant needs more private-volume space for the compressed closure transfer"
    );

    let nonce = transport::nonce()?;
    let remote = format!("/home/user/.cache/airlock-deploy/{nonce}.nar.gz");
    let incoming = format!("/var/lib/airlock/machine/incoming-{nonce}.nar.gz");
    eprintln!(
        "Transferring {} missing Nix paths through {target}…",
        missing.len()
    );
    let result = upload(target, &remote, &missing).and_then(|checksum| {
        import(session, bridge, &remote, &incoming, &checksum)?;
        let reply = inventory(session)?;
        let registered: BTreeSet<_> = reply.lines().collect();
        ensure!(
            paths.keys().all(|path| registered.contains(path.as_str())),
            "dom0 import left missing closure paths"
        );
        Ok(())
    });
    let cleanup = Command::new("ssh")
        .args(["--", target, &format!("rm -f -- {}", quote(&remote))])
        .status();
    result?;
    ensure!(
        cleanup?.success(),
        "could not remove transferred closure from usr-assistant"
    );
    Ok(())
}

fn inventory(session: &mut Session) -> Result<String> {
    session.run(
        "nix --extra-experimental-features nix-command path-info --all",
        Duration::from_secs(120),
    )
}

fn import(
    session: &mut Session,
    bridge: &str,
    remote: &str,
    incoming: &str,
    checksum: &str,
) -> Result<()> {
    let fetch = join(&["qrexec-client", "-d", bridge, &format!("user:cat {remote}")]);
    let script = format!(
        "umask 077; mkdir -p /var/lib/airlock/machine; \
         trap 'rm -f -- {incoming}' EXIT; \
         {fetch} > {incoming}; \
         printf '%s\\n' '{checksum}  {incoming}' | sha256sum -c -; \
         gzip -dc {incoming} | nix-store --import > /var/lib/airlock/machine/import.log"
    );
    session.run(&script, Duration::from_secs(3600))?;
    Ok(())
}

fn upload(target: &str, remote: &str, missing: &[String]) -> Result<String> {
    let mut export = OwnedChild(
        Command::new("nix-store")
            .arg("--export")
            .args(missing)
            .stdout(Stdio::piped())
            .spawn()?,
    );
    let mut gzip = OwnedChild(
        Command::new("gzip")
            .arg("-1c")
            .stdin(Stdio::from(
                export.0.stdout.take().context("export output")?,
            ))
            .stdout(Stdio::piped())
            .spawn()?,
    );
    let script = format!(
        "umask 077; mkdir -p /home/user/.cache/airlock-deploy && cat > {}",
        quote(remote)
    );
    let mut upload = OwnedChild(
        Command::new("ssh")
            .args([
                "-oServerAliveInterval=30",
                "-oServerAliveCountMax=3",
                "--",
                target,
                &script,
            ])
            .stdin(Stdio::piped())
            .spawn()?,
    );
    let mut digest = Sha256::new();
    let mut bytes = [0; 65536];
    let input = gzip.0.stdout.as_mut().context("gzip output")?;
    let output = upload.0.stdin.as_mut().context("upload input")?;
    loop {
        let size = input.read(&mut bytes)?;
        if size == 0 {
            break;
        }
        digest.update(&bytes[..size]);
        output.write_all(&bytes[..size])?;
    }
    drop(upload.0.stdin.take());
    let statuses = [export.0.wait()?, gzip.0.wait()?, upload.0.wait()?];
    ensure!(
        statuses.iter().all(|s| s.success()),
        "Nix closure upload failed"
    );
    Ok(format!("{:x}", digest.finalize()))
}

fn space(report: &str) -> Result<u64> {
    let values = report
        .split_whitespace()
        .map(str::parse::<u64>)
        .collect::<std::result::Result<Vec<_>, _>>()
        .context("invalid filesystem space report")?;
    ensure!(
        values.len() == 2 && values[1] > 0,
        "invalid filesystem space report"
    );
    values[0]
        .checked_mul(values[1])
        .context("filesystem space overflow")
}

/// Original admission document whose shape was checked before transport.
pub(super) struct ReceiptDocument(
    /// Original bounded JSON bytes, including optional fields and sender extensions.
    Vec<u8>,
);

pub(super) fn validate_receipt_path(path: &str) -> Result<()> {
    ensure!(
        path.starts_with('/') && !path.contains(['\n', '\r', '\0']),
        "receipt must be an absolute path"
    );
    Ok(())
}

pub(super) fn receipt(target: &str, path: &str) -> Result<ReceiptDocument> {
    validate_receipt_path(path)?;
    let bytes =
        support::output(Command::new("ssh").args(["--", target, &join(&["cat", "--", path])]))?;
    ensure!(
        bytes.len() <= 4 * 1024 * 1024,
        "admission receipt exceeds limit"
    );
    let _: AdmissionReceipt = airlock_nix_core::runtime::decode(&bytes)
        .context("invalid usr-assistant admission receipt")?;
    Ok(ReceiptDocument(bytes))
}

pub(super) fn install_receipt(session: &mut Session, receipt: &ReceiptDocument) -> Result<String> {
    upload_document(session, &receipt.0)
}

fn upload_document(session: &mut Session, bytes: &[u8]) -> Result<String> {
    ensure!(
        bytes.len() <= 4 * 1024 * 1024,
        "admission receipt exceeds limit"
    );
    let digest = support::digest(bytes);
    let encoded = STANDARD.encode(bytes);
    let destination = format!("/var/lib/airlock/machine/receipts/{digest}.json");
    let temporary = format!("{destination}.new-{}", transport::nonce()?);
    session.run(
        &format!(
            "umask 077; mkdir -p /var/lib/airlock/machine/receipts; : > {}",
            quote(&temporary)
        ),
        Duration::from_secs(60),
    )?;
    for chunk in encoded.as_bytes().chunks(1024) {
        let chunk = std::str::from_utf8(chunk)?;
        session.run(
            &format!(
                "printf %s {} | base64 -d >> {}",
                quote(chunk),
                quote(&temporary)
            ),
            Duration::from_secs(60),
        )?;
    }
    session.run(
        &format!(
            "printf '%s\\n' {0} | sha256sum -c - >/dev/null; sync -- {1}; mv -T -- {1} {2}; sync -- /var/lib/airlock/machine/receipts",
            quote(&format!("{digest}  {temporary}")),
            quote(&temporary),
            quote(&destination)
        ),
        Duration::from_secs(60),
    )?;
    Ok(destination)
}

#[cfg(test)]
mod regression;
