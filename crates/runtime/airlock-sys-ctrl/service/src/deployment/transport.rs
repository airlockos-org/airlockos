//! Send a frozen machine or build inventory and only the objects requested by dom0.
use crate::{
    Error, Result,
    process::{self, OwnedChild},
    require,
};
use airlock_nix_core::{
    runtime::protocol::deployment::MachineDeploymentRequest, store_path::StorePath,
};
use flate2::{Compression, write::GzEncoder};
use serde::de::DeserializeOwned;
use std::{
    collections::BTreeMap,
    io::{self, BufRead, BufReader, Read, Write},
    process::{Command, Stdio},
};

pub(super) fn stream<T: DeserializeOwned>(
    service: &str,
    header: &MachineDeploymentRequest,
) -> Result<T> {
    let paths = header
        .paths
        .as_ref()
        .ok_or_else(|| Error::Message("missing release inventory".into()))?;
    send_objects(service, header, header.schema.as_str(), paths)
}

fn response<T: DeserializeOwned>(bytes: &[u8]) -> Result<T> {
    airlock_nix_core::runtime::process::decode_rpc_reply("machine transport", bytes)
}

/// Send only the receiver-requested members of one already approved, frozen inventory.
pub(super) fn send_objects<T: DeserializeOwned>(
    service: &str,
    header: &impl serde::Serialize,
    schema: &str,
    paths: &BTreeMap<StorePath, u64>,
) -> Result<T> {
    let mut child = OwnedChild(
        Command::new("qrexec-client-vm")
            .args(["dom0", service])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()?,
    );

    let mut input = child.0.stdin.take().expect("piped stdin");
    let mut output = BufReader::new(child.0.stdout.take().expect("piped stdout"));
    serde_json::to_writer(&mut input, header)?;
    input.write_all(b"\n")?;
    input.flush()?;

    let mut line = Vec::new();
    output
        .by_ref()
        .take(16 * 1024 * 1024 + 1)
        .read_until(b'\n', &mut line)?;
    require(
        line.len() <= 16 * 1024 * 1024 && line.last() == Some(&b'\n'),
        "invalid or oversized dom0 inventory response",
    )?;
    let inventory: airlock_nix_core::runtime::protocol::deployment::MissingTransferPaths =
        response(&line)?;
    inventory.check(schema, paths)?;
    let missing = inventory.missing;

    let mut gzip = GzEncoder::new(input, Compression::fast());
    if !missing.is_empty() {
        let mut exporter = OwnedChild(
            Command::new("airlock-config-nix-store")
                .arg("--export")
                .args(missing.iter().map(StorePath::as_str))
                .stdout(Stdio::piped())
                .spawn()?,
        );
        io::copy(
            &mut exporter.0.stdout.take().expect("export stdout"),
            &mut gzip,
        )?;
        require(
            exporter.0.wait()?.success(),
            "machine release export failed",
        )?;
    } else {
        gzip.write_all(&[0; 8])?;
    }
    drop(gzip.finish()?);

    let mut bytes = Vec::new();
    output
        .take(process::LIMIT as u64 + 1)
        .read_to_end(&mut bytes)?;
    require(
        bytes.len() <= process::LIMIT,
        "dom0 planning response exceeds limit",
    )?;
    let result = response(&bytes)?;
    require(
        child.0.wait()?.success(),
        "machine transfer or validation failed",
    )?;

    Ok(result)
}
