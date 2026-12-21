//! Check readiness and parameter observations against the current console boundary.

use super::*;

/// Require execution evidence from this boot and this Xen domain, independently of process state.
/// The isolated readiness marker means the service is executing with IPC disabled.
pub fn ready(name: &str, artifact: &Descriptor, xid: u32) -> Result<()> {
    let name = name.parse()?;
    let path = record(&name);
    crate::state::trusted(&path)?;
    let execution: Execution = crate::state::read(&path)?;
    ensure!(
        execution.boot_id == crate::state::boot_id()?.to_string()
            && execution.xid == Some(xid)
            && execution.artifact == *artifact,
        "Hermit execution identity differs from selected generation"
    );
    let (output, metadata) = console_output(&name, &execution)?;
    if artifact.application.networking() {
        // Allow one unchanged heartbeat plus scheduling/console slack. A live
        // Xen domain with an old ready line is insufficient progress evidence.
        ensure!(
            metadata.modified()?.elapsed()?.as_secs()
                <= airlock_qubes_network::status::FRESHNESS_SECONDS,
            "firewall status has expired"
        );
        check_firewall_status(&output, &execution)?;
        return Ok(());
    }
    let mode = match artifact.authority {
        AuthorityMode::Disconnected => "authority=disconnected readiness=isolated",
        AuthorityMode::Normal => "authority=normal readiness=connected",
        AuthorityMode::Laboratory => anyhow::bail!("laboratory artifact is not production-ready"),
    };
    ensure!(
        output.lines().any(|line| console_line(line).trim_end()
            == format!(
                "AIRLOCK_CLIPBOARD_EXECUTING {mode} boot={nonce}",
                nonce = execution.nonce
            )),
        "Hermit application has not reported current-boot readiness"
    );
    Ok(())
}

/// Check the latest lifecycle observation for the protected execution.
fn check_firewall_status(output: &str, execution: &Execution) -> Result<()> {
    use airlock_qubes_network::status::{Report, State, classify};

    let latest = output
        .lines()
        .rev()
        .map(console_line)
        .find(|line| {
            line.starts_with("AIRLOCK_FIREWALL_STATUS ")
                || line.starts_with("AIRLOCK_FIREWALL_STOP")
        })
        .context("firewall has not published current-boot status")?;
    let json = latest
        .strip_prefix("AIRLOCK_FIREWALL_STATUS ")
        .context("firewall stopped")?;
    ensure!(json.len() <= 1024, "oversized firewall status");
    let report: Report = serde_json::from_str(json)?;
    let status = report.snapshot;
    ensure!(
        report.boot == execution.nonce
            && execution.network.is_some()
            && status.revision > 0
            && status.state == State::Ready
            && classify(true, status.expected, status.interfaces, status.admitted) == State::Ready,
        "firewall configuration, policies or native devices are not ready"
    );
    if let Some(expected) = execution.parameters {
        ensure!(
            observed_parameters(output, execution)? == Some(expected),
            "firewall effective parameters differ from the reviewed boot selection"
        );
    }
    Ok(())
}

/// Read a bounded console suffix within the protected boot's original inode.
fn console_output(
    name: &airlock_nix_core::identity::GuestName,
    execution: &Execution,
) -> Result<(String, fs::Metadata)> {
    let path = console(name);
    crate::state::trusted(&path)?;
    let file = fs::File::open(path)?;
    let metadata = file.metadata()?;
    ensure!(
        metadata.is_file()
            && metadata.len() >= execution.offset
            && execution.inode.is_none_or(|inode| inode == metadata.ino()),
        "Hermit console rotated during startup"
    );
    let start = if execution.artifact.application.networking() {
        execution
            .offset
            .max(metadata.len().saturating_sub(64 * 1024))
    } else {
        execution.offset
    };
    let output = read_console_suffix(file, start, execution.offset)?;
    Ok((output, metadata))
}

/// Align a truncated tail to a whole line before interpreting console text.
fn read_console_suffix(
    mut file: impl Read + std::io::Seek,
    start: u64,
    boot_offset: u64,
) -> Result<String> {
    let lookbehind = u64::from(start > boot_offset);
    file.seek(std::io::SeekFrom::Start(start - lookbehind))?;
    let mut output = Vec::new();
    file.take(256 * 1024 + lookbehind)
        .read_to_end(&mut output)?;

    if lookbehind != 0 {
        // The preceding byte distinguishes an exact line boundary from a partial
        // line, which might begin mid-character or resemble a lifecycle marker.
        let first_complete = output
            .iter()
            .position(|&byte| byte == b'\n')
            .map_or(output.len(), |index| index + 1);
        output.drain(..first_complete);
    }
    Ok(String::from_utf8(output)?)
}

/// Decode the latest settings-only observation for this exact boot. The small
/// record precedes each lifecycle heartbeat, independently of resource intervals.
fn observed_parameters(
    output: &str,
    execution: &Execution,
) -> Result<Option<airlock_firewall_parameters::Document>> {
    let Some(json) = output
        .lines()
        .rev()
        .map(console_line)
        .find_map(|line| line.strip_prefix("AIRLOCK_FIREWALL_PARAMETERS "))
    else {
        return Ok(None);
    };
    ensure!(
        json.len() <= airlock_firewall_parameters::MAX_BOOT_REPORT_BYTES,
        "oversized firewall parameter observation"
    );
    let report: airlock_firewall_parameters::BootReport = serde_json::from_str(json)?;
    if report.boot != execution.nonce {
        return Ok(None);
    }
    ensure!(
        airlock_firewall_parameters::Limits::validate(report.settings).is_some(),
        "invalid effective firewall parameters"
    );
    Ok(Some(report.settings))
}

/// Observe effective settings only for a current running Xen identity and ready
/// boot. Missing evidence remains unknown; it never becomes an assumed default.
pub fn parameter_observation(
    name: &str,
    xid: Option<u32>,
) -> Result<Option<airlock_firewall_parameters::Document>> {
    let Some(xid) = xid.filter(|xid| *xid > 0) else {
        return Ok(None);
    };
    let path = record(&name.parse()?);
    match fs::symlink_metadata(&path) {
        Ok(_) => crate::state::trusted(&path)?,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(error.into()),
    }
    let execution: Execution = crate::state::read(&path)?;
    ensure!(
        execution.boot_id == crate::state::boot_id()?.to_string() && execution.xid == Some(xid),
        "stale firewall parameter boot record"
    );
    ready(name, &execution.artifact, xid)?;
    let (output, _) = console_output(&name.parse()?, &execution)?;
    observed_parameters(&output, &execution)
}

/// Remove Xen's optional console timestamp, without accepting arbitrary log prefixes.
/// The timestamp is formatting only; boot identity comes from the protected nonce.
pub(super) fn console_line(line: &str) -> &str {
    let prefix = b"[0000-00-00 00:00:00] ";
    let timestamp = line.as_bytes().get(..prefix.len()).is_some_and(|bytes| {
        bytes.iter().zip(prefix).all(|(byte, expected)| {
            if *expected == b'0' {
                byte.is_ascii_digit()
            } else {
                byte == expected
            }
        })
    });
    if timestamp {
        &line[prefix.len()..]
    } else {
        line
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Real Xen console decoration must preserve exact challenge matching.
    #[test]
    fn xen_timestamps_do_not_hide_application_execution() {
        let marker = "AIRLOCK_CLIPBOARD_EXECUTING authority=disconnected readiness=isolated boot=01234567-89ab-cdef-0123-456789abcdef";
        assert_eq!(console_line(marker), marker);
        assert_eq!(
            console_line(&format!("[2026-10-26 19:03:59] {marker}")),
            marker
        );
        for prefix in ["kernel arguments: ", "[guest] ", "[2026-10-26x19:03:59] "] {
            assert_ne!(console_line(&format!("{prefix}{marker}")), marker);
        }
        assert_ne!(
            console_line(&format!("[2026-10-26 19:03:59] {marker} stale")),
            marker
        );
    }
}
