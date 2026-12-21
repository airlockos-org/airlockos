//! Authenticate a Hermit executable at admission and immediately before Xen loads it.
//! These checks supply evidence; only the existing deployment plan grants start authority.

use airlock_nix_core::hermit_artifact::{AuthorityMode, Descriptor, Image, NetworkAttachment};
use anyhow::{Context, Result, ensure};
use std::{fs, io::Read, os::unix::fs::MetadataExt, path::Path};

/// Validate a store-resident regular executable without following artifact symlinks.
/// Reading is bounded by the descriptor, including one byte to detect concurrent growth.
pub fn verify(artifact: &Descriptor, memory_mib: u64) -> Result<Image> {
    verify_owned(artifact, memory_mib, 0)
}

/// Declared relationships read from the same immutable generation as the artifact.
/// These observations do not grant permission to start or attach a guest.
pub struct NetworkContract {
    /// Explicit reviewed upstream network provider.
    pub provider: airlock_nix_core::identity::GuestName,
    /// Exact bounded downstream VM names in the reviewed topology.
    pub clients: Vec<airlock_nix_core::identity::GuestName>,
    /// Explicit reviewed startup settings; absence preserves legacy defaults.
    pub parameters: Option<airlock_firewall_parameters::Document>,
}

/// Reuse a boot or candidate snapshot for an unchanged VM. Only paths produced
/// by the coordinator are eligible. The firewall's clients can change even
/// when its own domain definition remains the same.
pub(crate) fn matching_generation(
    machine: &Path,
    name: &airlock_nix_core::identity::GuestName,
    target: &airlock_machine_core::model::Topology,
    path: &Path,
) -> bool {
    use airlock_machine_core::{model::Topology, relationships::Relationships};

    let startup = Path::new("/run/airlock/startup");
    let candidate = path.parent().and_then(Path::parent)
        == Some(machine.join("candidates").as_path())
        && path.file_name().is_some_and(|file| file == "topology.json");
    if !(candidate
        || path == machine.join("baseline/topology.json")
        || path == startup.join("gui-topology.json")
        || path == startup.join("background-topology.json")
        || path == startup.join("topology.json"))
    {
        return false;
    }

    let matches = || -> Result<bool> {
        crate::state::trusted(path)?;
        let stored: Topology = crate::state::read(path)?;
        stored.validate()?;
        let domain = target.domains.get(name).context("missing target VM")?;
        if stored.domains.get(name) != Some(domain) {
            return Ok(false);
        }
        Ok(!domain
            .backend
            .hermit()
            .context("expected a Hermit VM")?
            .application
            .networking()
            || Relationships::from(&stored).network_clients(name)?
                == Relationships::from(target).network_clients(name)?)
    };
    matches().unwrap_or(false)
}

/// Resolve network capabilities from protected source, never from guest QubesDB values.
pub fn network_contract(
    name: &str,
    artifact: &Descriptor,
    generation: &str,
) -> Result<NetworkContract> {
    use airlock_machine_core::model::{Topology, VmReference};
    ensure!(
        artifact.application.networking(),
        "artifact is not a network provider"
    );
    // Boot publishes a root-owned snapshot under /run; deployment and rollback
    // may likewise use protected generation records outside the Nix store.
    // A feature names the generation but cannot make its contents trustworthy.
    // Retain the stronger immutable-content checks for store-backed inputs;
    // other records must pass the existing no-symlink, root-only writer boundary.
    let path = Path::new(generation);
    let topology: Topology = if fs::canonicalize(path)?.starts_with("/nix/store") {
        crate::state::immutable_configuration(path)?
    } else {
        crate::state::trusted(path)?;
        crate::state::read(path)?
    };
    topology.validate()?;
    let name = name.parse()?;
    let domain = topology
        .domains
        .get(&name)
        .context("firewall is outside its generation")?;
    ensure!(
        domain.backend.hermit() == Some(artifact),
        "network artifact differs from reviewed generation"
    );
    let VmReference::Named(provider) = &domain.netvm else {
        anyhow::bail!("firewall has no declared upstream");
    };
    let clients = airlock_machine_core::relationships::Relationships::from(&topology)
        .network_clients(&name)?;
    Ok(NetworkContract {
        provider: provider.clone().try_into()?,
        clients,
        parameters: if domain
            .features
            .contains_key(airlock_firewall_parameters::FEATURE)
        {
            domain.firewall_parameters()?
        } else {
            None
        },
    })
}

/// Authenticate build outputs owned by root or the current unprivileged Nix builder.
/// This image check supplies no runtime admission or permission to start a VM.
pub(crate) fn verify_image(artifact: &Descriptor, memory_mib: u64) -> Result<Image> {
    verify_owned(artifact, memory_mib, rustix::process::geteuid().as_raw())
}

/// Keep descriptor, digest and loader checks identical across build and runtime verification.
fn verify_owned(artifact: &Descriptor, memory_mib: u64, owner: u32) -> Result<Image> {
    artifact.validate(false)?;
    ensure!(
        artifact.application.valid_memory(memory_mib)
            && (artifact.authority != AuthorityMode::Normal || memory_mib >= 24),
        "invalid Hermit memory allocation"
    );

    let file = open_executable(
        Path::new(artifact.executable.as_str()),
        artifact.bytes,
        owner,
    )?;
    let mut bytes = Vec::with_capacity(artifact.bytes as usize);
    file.take(artifact.bytes + 1).read_to_end(&mut bytes)?;

    Ok(artifact.verify(&bytes, memory_mib * 1024 * 1024, false)?)
}

/// Open an exact regular read-only file owned by root or the explicitly selected builder.
fn open_executable(path: &Path, bytes: u64, owner: u32) -> Result<fs::File> {
    ensure!(
        fs::canonicalize(path)? == path,
        "Hermit executable must not be a symlink"
    );

    let file = fs::File::open(path)?;
    let metadata = file.metadata()?;
    ensure!(
        metadata.is_file()
            && metadata.len() == bytes
            && (metadata.uid() == 0 || metadata.uid() == owner)
            && metadata.mode() & 0o222 == 0,
        "Hermit executable is not an immutable admitted file"
    );

    Ok(file)
}

/// Current-boot console boundary captured before the guest is spawned.
#[derive(serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct Execution {
    /// Host boot UUID, excluding records from an earlier host session.
    boot_id: String,
    /// Fresh unpredictable challenge emitted by this application boot.
    nonce: String,
    /// Executable selected and authenticated before spawn.
    artifact: Descriptor,
    /// Immutable topology path associated with the machine generation.
    generation: String,
    /// Xen domain ID assigned by the upstream Qubes start operation.
    xid: Option<u32>,
    /// Existing console inode; rotation during startup invalidates this evidence.
    inode: Option<u64>,
    /// Byte boundary separating retained historical output from this boot.
    offset: u64,
    /// Current GUI domain allowed to receive the production control offer.
    #[serde(default)]
    authority: Option<u16>,
    /// Captured upstream relationship; clipboard records always leave it absent.
    #[serde(default)]
    network: Option<NetworkAttachment>,
    /// Settings captured from protected source before spawn, never guest QubesDB.
    #[serde(default)]
    parameters: Option<airlock_firewall_parameters::Document>,
}

/// Fixed protected runtime record, addressed only with a validated VM name.
fn record(name: &airlock_nix_core::identity::GuestName) -> std::path::PathBuf {
    Path::new("/run/airlock/hermit").join(format!("{name}.json"))
}

/// Existing Xen console log; this observer never writes guest console data.
fn console(name: &airlock_nix_core::identity::GuestName) -> std::path::PathBuf {
    Path::new("/var/log/airlock-xen-console").join(format!("guest-{name}.log"))
}

/// Capture a console boundary before Xen starts an already authenticated executable.
pub fn preparing(name: &str, artifact: &Descriptor, generation: &str) -> Result<String> {
    preparing_with_authority(name, artifact, generation, None)
}

/// Capture execution identity together with the already resolved GUI authority domain.
pub fn preparing_with_authority(
    name: &str,
    artifact: &Descriptor,
    generation: &str,
    authority: Option<u16>,
) -> Result<String> {
    preparing_context(name, artifact, generation, authority, None)
}

/// Capture the declared upstream with the same protected boot and console boundary.
pub fn preparing_with_network(
    name: &str,
    artifact: &Descriptor,
    generation: &str,
    network: NetworkAttachment,
) -> Result<String> {
    preparing_context(name, artifact, generation, None, Some(network))
}

/// Bind application-specific relationships without relaxing the clipboard boundary.
fn preparing_context(
    name: &str,
    artifact: &Descriptor,
    generation: &str,
    authority: Option<u16>,
    network: Option<NetworkAttachment>,
) -> Result<String> {
    artifact.validate(false)?;
    ensure!(
        artifact.application.networking() == network.is_some(),
        "Hermit network capability differs from its captured upstream"
    );
    ensure!(
        (artifact.authority == AuthorityMode::Normal) == authority.is_some(),
        "Hermit authority does not match artifact"
    );
    let parameters = if artifact.application.networking() {
        network_contract(name, artifact, generation)?.parameters
    } else {
        None
    };
    let name = name.parse()?;
    let metadata = match fs::symlink_metadata(console(&name)) {
        Ok(metadata) => {
            crate::state::trusted(&console(&name))?;
            ensure!(metadata.is_file(), "Hermit console is not a regular file");
            Some(metadata)
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => None,
        Err(error) => return Err(error.into()),
    };
    let path = record(&name);
    crate::state::directory(path.parent().unwrap())?;
    let nonce = fs::read_to_string("/proc/sys/kernel/random/uuid")?
        .trim()
        .to_owned();
    crate::state::save(
        &path,
        &Execution {
            nonce: nonce.clone(),
            boot_id: crate::state::boot_id()?.to_string(),
            artifact: artifact.clone(),
            generation: generation.into(),
            xid: None,
            inode: metadata.as_ref().map(MetadataExt::ino),
            offset: metadata.as_ref().map_or(0, fs::Metadata::len),
            authority,
            network,
            parameters,
        },
    )?;
    Ok(nonce)
}

/// Return the frozen reviewed startup selection only during the prepared boot.
/// A source rewrite between preparation and QubesDB creation aborts startup.
/// This does not trust a mutable VM feature or a guest's QubesDB claim.
pub fn parameters_for_boot(
    name: &str,
    artifact: &Descriptor,
    generation: &str,
) -> Result<Option<airlock_firewall_parameters::Document>> {
    let path = record(&name.parse()?);
    crate::state::trusted(&path)?;
    let execution: Execution = crate::state::read(&path)?;
    ensure!(
        execution.boot_id == crate::state::boot_id()?.to_string()
            && execution.xid.is_none()
            && execution.artifact == *artifact
            && execution.generation == generation,
        "parameter publication does not match the prepared firewall boot"
    );
    ensure!(
        network_contract(name, artifact, generation)?.parameters == execution.parameters,
        "firewall parameters changed during startup"
    );
    Ok(execution.parameters)
}

/// Associate the prepared observation with the Xen domain that Qubes actually started.
pub fn started(name: &str, xid: u32) -> Result<()> {
    let path = record(&name.parse()?);
    crate::state::trusted(&path)?;
    let mut execution: Execution = crate::state::read(&path)?;
    ensure!(
        execution.boot_id == crate::state::boot_id()?.to_string()
            && execution.xid.is_none()
            && xid > 0,
        "stale Hermit start observation"
    );
    execution.xid = Some(xid);
    crate::state::save(&path, &execution)
}

/// Remove running evidence on stop or failed activation; console history remains available.
pub fn stopped(name: &str) -> Result<()> {
    match fs::remove_file(record(&name.parse()?)) {
        Ok(()) => Ok(()),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(error) => Err(error.into()),
    }
}

/// Match a native control-sync notice against the protected execution record.
/// A QubesDB value alone is untrusted: the selected artifact, host boot and live
/// Xen incarnation must also match. Missing preparation is never readiness.
pub fn control_boot_matches(
    name: &str,
    artifact: &Descriptor,
    xid: u32,
    challenge: &[u8],
) -> Result<bool> {
    if xid == 0 || challenge.len() != 36 {
        return Ok(false);
    }
    let path = record(&name.parse()?);
    if !path.try_exists()? {
        return Ok(false);
    }
    crate::state::trusted(&path)?;
    let execution: Execution = crate::state::read(&path)?;
    Ok(execution.boot_id == crate::state::boot_id()?.to_string()
        && execution.xid == Some(xid)
        && execution.artifact == *artifact
        && execution.nonce.as_bytes() == challenge)
}

/// Original upstream and challenge from an authenticated running native boot.
/// This observation grants no lifecycle effect; Qubes remains the VM authority.
pub struct NetworkBoot {
    /// Upstream Xen domain captured before the guest was spawned.
    pub upstream: u16,
    /// Original boot challenge, separating reuse of a numeric Xen domain ID.
    pub challenge: String,
}

/// Recover a running boot's original upstream after qubesd reloads its objects.
/// Halted guests cannot acquire inferred running intent from historical records.
pub fn running_network_boot(
    name: &str,
    artifact: &Descriptor,
    generation: &str,
    xid: u32,
) -> Result<Option<NetworkBoot>> {
    if !artifact.application.networking() || xid == 0 {
        return Ok(None);
    }
    let path = record(&name.parse()?);
    if !path.try_exists()? {
        return Ok(None);
    }
    crate::state::trusted(&path)?;
    let execution: Execution = crate::state::read(&path)?;
    if execution.boot_id != crate::state::boot_id()?.to_string()
        || execution.xid != Some(xid)
        || execution.artifact != *artifact
        || execution.generation != generation
    {
        return Ok(None);
    }
    Ok(execution
        .network
        .filter(|network| network.xid > 0 && network.xid < 0x7ff0)
        .map(|network| NetworkBoot {
            upstream: network.xid,
            challenge: execution.nonce,
        }))
}

/// Recheck the original upstream incarnation immediately before XML rendering.
pub fn network_boot_matches(
    name: &str,
    artifact: &Descriptor,
    nonce: &str,
    network: &NetworkAttachment,
) -> Result<bool> {
    let path = record(&name.parse()?);
    crate::state::trusted(&path)?;
    let execution: Execution = crate::state::read(&path)?;
    Ok(execution.boot_id == crate::state::boot_id()?.to_string()
        && execution.artifact == *artifact
        && execution.nonce == nonce
        && execution.network.as_ref() == Some(network))
}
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
fn console_line(line: &str) -> &str {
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

/// Read a boot-bound control offer for the authenticated configured GUI caller.
/// This observer returns transport coordinates only; it never sees clipboard data.
pub fn endpoint(config: &Path) -> Result<airlock_machine_core::services::ClipboardEndpoint> {
    let caller = std::env::var("QREXEC_REMOTE_DOMAIN")?.parse()?;
    endpoint_for(config, &caller)
}

/// Read private execution evidence for the caller bound by the installed RPC and exact sudo rule.
pub(crate) fn endpoint_for(
    config: &Path,
    caller: &airlock_nix_core::identity::GuestName,
) -> Result<airlock_machine_core::services::ClipboardEndpoint> {
    use airlock_machine_core::services::{ClipboardConnection, ClipboardEndpoint};
    use std::io::{Seek, SeekFrom};

    ensure!(
        rustix::process::geteuid().is_root(),
        "clipboard endpoint requires root to read execution evidence"
    );
    let connections: Vec<ClipboardConnection> = crate::state::immutable_configuration(config)?;
    let matches: Vec<_> = connections
        .iter()
        .filter(|connection| &connection.gui == caller)
        .collect();
    let [connection] = matches.as_slice() else {
        anyhow::bail!("caller has no unique clipboard authority");
    };
    ensure!(connection.validate(), "invalid clipboard contract");
    let path = record(&connection.service);
    crate::state::trusted(&path)?;
    let execution: Execution = crate::state::read(&path)?;
    ensure!(
        execution.boot_id == crate::state::boot_id()?.to_string()
            && execution.artifact.authority == AuthorityMode::Normal,
        "stale clipboard execution"
    );
    let xid = execution.xid.context("clipboard has not started")?;
    let authority = execution
        .authority
        .context("clipboard has no GUI authority")?;
    for (name, expected) in [
        (connection.service.as_str(), xid),
        (connection.gui.as_str(), u32::from(authority)),
    ] {
        let output = std::process::Command::new("qvm-prefs")
            .args(["--", name, "xid"])
            .output()?;
        ensure!(
            output.status.success()
                && std::str::from_utf8(&output.stdout)?.trim().parse::<u32>()? == expected,
            "clipboard endpoint domain changed"
        );
    }
    let path = console(&connection.service);
    crate::state::trusted(&path)?;
    let mut file = fs::File::open(path)?;
    let metadata = file.metadata()?;
    ensure!(
        metadata.is_file()
            && metadata.len() >= execution.offset
            && execution.inode.is_none_or(|inode| inode == metadata.ino()),
        "clipboard console identity changed"
    );
    file.seek(SeekFrom::Start(execution.offset))?;
    let mut output = String::new();
    file.take(256 * 1024).read_to_string(&mut output)?;
    let prefix = format!(
        "AIRLOCK_CLIPBOARD_OFFER boot={nonce} authority={authority} ",
        nonce = execution.nonce
    );
    let offers: Vec<_> = output
        .lines()
        .filter_map(|line| console_line(line).strip_prefix(&prefix))
        .collect();
    let [offer] = offers.as_slice() else {
        anyhow::bail!("clipboard control offer is unavailable or ambiguous");
    };
    let fields: Vec<_> = offer.split_whitespace().collect();
    ensure!(fields.len() == 3, "malformed clipboard control offer");
    let port = fields[0]
        .strip_prefix("port=")
        .context("missing event port")?
        .parse()?;
    let grant = fields[1]
        .strip_prefix("grant=")
        .context("missing grant")?
        .parse()?;
    let epoch = fields[2]
        .strip_prefix("session=")
        .context("missing epoch")?
        .parse()?;
    Ok(ClipboardEndpoint {
        domain: u16::try_from(xid)?,
        port,
        grant,
        epoch,
        principal: 0,
    })
}

/// Bind the upstream XML to the authenticated executable and a fresh execution challenge.
/// Reuse Qubes' full domain configuration while refusing devices or loader substitutions.
pub fn boot_xml(xml: &str, artifact: &Descriptor, memory: u64, nonce: &str) -> Result<String> {
    boot_xml_with_authority(xml, artifact, memory, nonce, None)
}

/// Supply only the GUI domain resolved by Qubes, never a peer's claimed identity.
pub fn boot_xml_with_authority(
    xml: &str,
    artifact: &Descriptor,
    memory: u64,
    nonce: &str,
    authority: Option<u16>,
) -> Result<String> {
    boot_xml_with_scratch(xml, artifact, memory, nonce, authority, None)
}

/// Admit only the canonical Qubes encrypted volatile disk named by the approved backend.
/// The caller supplies its VM identity, never an independently chosen source path.
pub fn boot_xml_with_scratch(
    xml: &str,
    artifact: &Descriptor,
    memory: u64,
    nonce: &str,
    authority: Option<u16>,
    scratch: Option<(
        &airlock_nix_core::hermit_artifact::ScratchDisk,
        &airlock_nix_core::identity::GuestName,
    )>,
) -> Result<String> {
    boot_xml_context(
        xml,
        artifact,
        memory,
        BootParameters {
            nonce,
            log_filter: None,
        },
        authority,
        scratch,
        None,
    )
}

/// Admit the one standard Qubes upstream vif belonging to this captured relationship.
/// An optional root-controlled upstream log filter configures application and
/// kernel diagnostics at boot without changing the immutable executable.
pub fn boot_xml_with_network(
    xml: &str,
    artifact: &Descriptor,
    memory: u64,
    nonce: &str,
    network: &NetworkAttachment,
    log_filter: Option<&str>,
) -> Result<String> {
    boot_xml_context(
        xml,
        artifact,
        memory,
        BootParameters { nonce, log_filter },
        None,
        None,
        Some(network),
    )
}

/// Kernel environment and application identity are encoded separately. Logging
/// selects diagnostics only and cannot add application arguments or authority.
struct BootParameters<'a> {
    /// Fresh execution challenge retained by the host's startup verifier.
    nonce: &'a str,
    /// Optional upstream log filter from the root-controlled Qubes feature.
    log_filter: Option<&'a str>,
}

/// Keep both profiles on the existing bounded XML reader/writer and loader checks.
fn boot_xml_context(
    xml: &str,
    artifact: &Descriptor,
    memory: u64,
    parameters: BootParameters<'_>,
    authority: Option<u16>,
    scratch: Option<(
        &airlock_nix_core::hermit_artifact::ScratchDisk,
        &airlock_nix_core::identity::GuestName,
    )>,
    network: Option<&NetworkAttachment>,
) -> Result<String> {
    let BootParameters { nonce, log_filter } = parameters;
    let mut environment = String::new();
    if let Some(filter) = log_filter {
        ensure!(filter.len() <= 256, "Hermit log filter exceeds boot limit");
        // The kernel parses boot words with upstream shlex before `--`. Quote
        // each complete word so whitespace/metacharacters cannot add boot flags.
        for name in ["RUST_LOG", "HERMIT_LOG_LEVEL_FILTER"] {
            let word = format!("env={name}={filter}");
            let quoted = shlex::try_quote(&word).context("invalid Hermit log filter")?;
            environment.push_str(&quoted);
            environment.push(' ');
        }
    }

    artifact.validate(false)?;
    ensure!(
        artifact.application.networking() == network.is_some()
            && !(network.is_some() && scratch.is_some()),
        "undeclared Hermit network or scratch device"
    );
    if let Some(network) = network {
        ensure!(
            network.xid > 0
                && network.xid < 0x7ff0
                && network.mac.len() == 17
                && !network.address.is_unspecified()
                && !network.address.is_multicast(),
            "invalid captured Qubes upstream"
        );
    }
    if let Some((disk, _)) = scratch {
        disk.validate()?;
    }
    let disk_source = scratch.map(|(disk, name)| disk.device_path(name));
    let scratch_argument = scratch.map_or_else(String::new, |(disk, _)| {
        format!(" airlock.scratch={bytes}", bytes = disk.bytes)
    });
    ensure!(
        (artifact.authority == AuthorityMode::Normal) == authority.is_some(),
        "Hermit authority does not match artifact"
    );
    ensure!(
        authority.is_none_or(|domain| domain > 0 && domain < 0x7ff0),
        "invalid GUI authority domain"
    );
    let authority_argument =
        authority.map_or_else(String::new, |domain| format!(" airlock.authority={domain}"));
    use quick_xml::{
        Reader, Writer,
        events::{BytesEnd, BytesStart, BytesText, Event},
    };

    ensure!(
        xml.len() <= 1024 * 1024
            && nonce.len() == 36
            && nonce
                .bytes()
                .all(|byte| byte.is_ascii_hexdigit() || byte == b'-'),
        "invalid Hermit boot inputs"
    );
    let mut reader = Reader::from_str(xml);
    let mut writer = Writer::new(Vec::new());
    let mut path = Vec::<String>::new();
    let mut kernel = 0;
    let mut pvh = 0;
    let mut command = 0;
    let mut memories = 0;
    let mut current_memories = 0;
    let mut domains = 0;
    let mut cpus = 0;
    let mut disks = 0;
    use std::collections::BTreeSet;
    let mut disk_fields = BTreeSet::new();
    if disk_source.is_some() {
        disk_fields.extend(["driver", "source", "target", "script"]);
    }

    let mut interfaces = 0;
    let mut network_fields = BTreeSet::new();
    if let Some(network) = network {
        network_fields.extend(["mac", "backenddomain", "script", "ipv4"]);
        if network.address6.is_some() {
            network_fields.insert("ipv6");
        }
    }
    loop {
        let event = reader.read_event()?;
        match &event {
            Event::Start(tag) | Event::Empty(tag) => {
                let name = String::from_utf8(tag.name().as_ref().to_vec())?;
                ensure!(
                    !matches!(
                        name.as_str(),
                        "initrd"
                            | "hostdev"
                            | "cmdline"
                            | "loader"
                            | "maxMemory"
                            | "emulator"
                            | "graphics"
                            | "video"
                            | "sound"
                            | "filesystem"
                            | "redirdev"
                    ),
                    "unsupported Hermit XML device or boot option"
                );
                let attributes = tag
                    .attributes()
                    .map(|attribute| {
                        let attribute = attribute?;
                        Ok((
                            String::from_utf8(attribute.key.as_ref().to_vec())?,
                            attribute
                                .decoded_and_normalized_value(
                                    quick_xml::XmlVersion::Implicit1_0,
                                    reader.decoder(),
                                )?
                                .into_owned(),
                        ))
                    })
                    .collect::<Result<std::collections::BTreeMap<_, _>>>()?;
                if path == ["domain", "devices", "interface"] {
                    let network = network.context("undeclared network interface")?;
                    let address = network.address.to_string();
                    let address6 = network.address6.map(|address| address.to_string());
                    let (field, key, expected) = match name.as_str() {
                        "mac" => (name.as_str(), "address", network.mac.as_str()),
                        "backenddomain" => (name.as_str(), "name", network.provider.as_str()),
                        "script" => (name.as_str(), "path", "vif-route-qubes"),
                        "ip" if attributes.get("family").map(String::as_str) == Some("ipv6") => (
                            "ipv6",
                            "address",
                            address6.as_deref().context("undeclared IPv6 attachment")?,
                        ),
                        "ip" => ("ipv4", "address", address.as_str()),
                        _ => anyhow::bail!("unsupported Hermit network option"),
                    };
                    ensure!(
                        matches!(event, Event::Empty(_))
                            && network_fields.remove(field)
                            && attributes.len() == (if field == "ipv6" { 2 } else { 1 })
                            && attributes.get(key).map(String::as_str) == Some(expected),
                        "network interface differs from captured Qubes relationship"
                    );
                } else if path.iter().any(|part| part == "interface") {
                    anyhow::bail!("nested Hermit network option");
                }
                if path == ["domain", "devices", "disk"] {
                    let (key, expected) = match name.as_str() {
                        "driver" => ("name", "phy"),
                        "source" => (
                            "dev",
                            disk_source.as_deref().context("undeclared Hermit disk")?,
                        ),
                        "target" => ("dev", "xvdc"),
                        "script" => ("path", "/etc/xen/scripts/qubes-block"),
                        _ => anyhow::bail!("unsupported Hermit scratch disk option"),
                    };
                    ensure!(
                        matches!(event, Event::Empty(_))
                            && disk_fields.remove(name.as_str())
                            && attributes.len() == 1
                            && attributes.get(key).map(String::as_str) == Some(expected),
                        "Hermit scratch disk differs from the approved Qubes device"
                    );
                } else if path.iter().any(|part| part == "disk") {
                    anyhow::bail!("nested Hermit disk option");
                }
                match name.as_str() {
                    "interface" => {
                        ensure!(
                            network.is_some()
                                && path == ["domain", "devices"]
                                && interfaces == 0
                                && matches!(event, Event::Start(_))
                                && attributes.len() == 1
                                && attributes.get("type").map(String::as_str) == Some("ethernet"),
                            "undeclared Hermit interface"
                        );
                        interfaces += 1;
                    }
                    "disk" => {
                        ensure!(
                            disk_source.is_some()
                                && path == ["domain", "devices"]
                                && disks == 0
                                && matches!(event, Event::Start(_))
                                && attributes.len() == 2
                                && attributes.get("type").map(String::as_str) == Some("block")
                                && attributes.get("device").map(String::as_str) == Some("disk"),
                            "undeclared or incompatible Hermit scratch disk"
                        );
                        disks += 1;
                    }
                    "domain" => {
                        ensure!(
                            path.is_empty()
                                && attributes.get("type").map(String::as_str) == Some("xen"),
                            "Hermit requires a Xen domain"
                        );
                        domains += 1;
                    }
                    "memory" | "currentMemory" => {
                        ensure!(
                            path == ["domain"]
                                && attributes.len() == 1
                                && attributes.get("unit").map(String::as_str) == Some("MiB"),
                            "Hermit memory must use MiB"
                        );
                    }
                    "vcpu" => ensure!(
                        path == ["domain"]
                            && attributes
                                .iter()
                                .all(|(key, value)| key == "placement" && value == "static"),
                        "unsupported Hermit CPU configuration"
                    ),
                    "type" if path == ["domain", "os"] => {
                        ensure!(
                            attributes.len() == 2
                                && attributes.get("arch").map(String::as_str) == Some("x86_64")
                                && attributes.get("machine").map(String::as_str) == Some("xenpvh"),
                            "Hermit requires x86_64 PVH"
                        );
                    }
                    "kernel" => ensure!(
                        attributes.is_empty(),
                        "unsupported Hermit kernel attributes"
                    ),
                    _ => {}
                }
                if matches!(event, Event::Start(_)) {
                    path.push(name);
                }
            }
            Event::Text(text) => {
                let text = text.decode()?;
                if !text.trim().is_empty() {
                    ensure!(
                        !path.iter().any(|part| part == "interface"),
                        "unexpected network interface text"
                    );
                    ensure!(
                        !path.iter().any(|part| part == "disk"),
                        "unexpected Hermit disk text"
                    );
                    match path.last().map(String::as_str) {
                        Some("kernel") => {
                            ensure!(
                                path == ["domain", "os", "kernel"]
                                    && text == artifact.executable.as_str(),
                                "Hermit kernel substitution"
                            );
                            kernel += 1;
                        }
                        Some("type") if path == ["domain", "os", "type"] => {
                            ensure!(text == "xenpvh", "Hermit requires PVH");
                            pvh += 1;
                        }
                        Some("memory" | "currentMemory") => {
                            ensure!(text.parse::<u64>()? == memory, "Hermit XML memory differs");
                            if path.last().unwrap() == "memory" {
                                memories += 1;
                            } else {
                                current_memories += 1;
                            }
                        }
                        Some("vcpu") => {
                            ensure!(text == "1", "Hermit XML CPU count differs");
                            cpus += 1;
                        }
                        _ => {}
                    }
                }
            }
            Event::End(tag) => {
                if tag.name().as_ref() == b"os" {
                    ensure!(path == ["domain", "os"], "unexpected Hermit OS node");
                    writer.write_event(Event::Start(BytesStart::new("cmdline")))?;
                    writer.write_event(Event::Text(BytesText::new(&format!(
                        "{environment}-- airlock.boot={nonce}{authority_argument}{scratch_argument}"
                    ))))?;
                    writer.write_event(Event::End(BytesEnd::new("cmdline")))?;
                    command += 1;
                }
                path.pop();
            }
            Event::DocType(_) | Event::GeneralRef(_) | Event::CData(_) => {
                anyhow::bail!("unsupported Hermit XML encoding")
            }
            Event::Eof => break,
            _ => {}
        }
        writer.write_event(event)?;
    }
    ensure!(
        domains == 1
            && kernel == 1
            && pvh == 1
            && command == 1
            && memories == 1
            && current_memories == 1
            && cpus == 1
            && disks == usize::from(disk_source.is_some())
            && disk_fields.is_empty()
            && interfaces == usize::from(network.is_some())
            && network_fields.is_empty()
            && path.is_empty(),
        "incomplete Hermit XML"
    );
    Ok(String::from_utf8(writer.into_inner())?)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Image verification admits the builder's sealed output while runtime keeps root ownership.
    #[test]
    fn image_ownership_does_not_grant_runtime_admission() -> Result<()> {
        use std::os::unix::fs::PermissionsExt;

        let directory = tempfile::tempdir()?;
        let path = directory.path().join("kernel.elf");
        fs::write(&path, b"build output")?;
        fs::set_permissions(&path, fs::Permissions::from_mode(0o555))?;
        let owner = rustix::process::geteuid().as_raw();
        assert!(open_executable(&path, 12, owner).is_ok());
        assert_eq!(open_executable(&path, 12, 0).is_ok(), owner == 0);

        // Build ownership never permits writable, substituted or incorrectly sized files.
        assert!(open_executable(&path, 13, owner).is_err());
        let link = directory.path().join("linked.elf");
        std::os::unix::fs::symlink(&path, &link)?;
        assert!(open_executable(&link, 12, owner).is_err());
        fs::set_permissions(&path, fs::Permissions::from_mode(0o755))?;
        assert!(open_executable(&path, 12, owner).is_err());
        Ok(())
    }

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

    /// A structurally valid identity; XML checks do not open this test artifact.
    fn artifact() -> Descriptor {
        serde_json::from_value(serde_json::json!({
            "schema":"airlock.hermit-pvh.v1","application":"clipboard", "executable":"/nix/store/00000000000000000000000000000000-clipboard/kernel.elf",
            "sha256":"a".repeat(64), "bytes":1024, "source_revision":"b".repeat(40),
            "integration_revision":"c".repeat(40), "build_lock":"d".repeat(64), "authority":"disconnected"
        })).unwrap()
    }

    /// Minimal upstream PVH XML with the same units and boot elements as Qubes.
    fn xml() -> String {
        format!(
            r#"<domain type="xen"><name>sys-clipboard</name>
            <memory unit="MiB">32</memory><currentMemory unit="MiB">32</currentMemory>
            <vcpu placement="static">1</vcpu><os><type arch="x86_64" machine="xenpvh">xenpvh</type>
            <kernel>{executable}</kernel></os><devices><console type="pty"><target type="xen" port="0"/></console></devices></domain>"#,
            executable = artifact().executable
        )
    }

    /// Exercise the admission adapter against an explicitly built immutable PVH executable.
    #[test]
    #[ignore = "requires AIRLOCK_HERMIT_ARTIFACT from the production Nix constructor"]
    fn built_executable_passes_admission() {
        let path = std::env::var_os("AIRLOCK_HERMIT_ARTIFACT").expect("artifact.json path");
        let descriptor: Descriptor = serde_json::from_slice(&fs::read(path).unwrap()).unwrap();
        let image = verify_image(&descriptor, 32).unwrap();
        assert!(image.entry > 0 && image.memory_end <= 32 * 1024 * 1024);
        let root_owned = fs::metadata(descriptor.executable.as_str()).unwrap().uid() == 0;
        assert_eq!(verify(&descriptor, 32).is_ok(), root_owned);
        let mut substituted = descriptor;
        substituted.sha256 = "0".repeat(64).parse().unwrap();
        assert!(verify_image(&substituted, 32).is_err());
    }

    /// Only the declared encrypted device can accompany a Hermit executable.
    #[test]
    fn scratch_disk_is_exact_and_cannot_substitute_persistent_data() {
        use airlock_nix_core::hermit_artifact::ScratchDisk;
        let disk = ScratchDisk {
            bytes: 128 * 1024 * 1024,
        };
        let name = "sys-clipboard".parse().unwrap();
        let nonce = "01234567-89ab-cdef-0123-456789abcdef";
        let source = disk.device_path(&name);
        let device = format!(
            r#"<disk type="block" device="disk"><driver name="phy"/><source dev="{source}"/><target dev="xvdc"/><script path="/etc/xen/scripts/qubes-block"/></disk>"#
        );
        let input = xml().replace("<devices>", &format!("<devices>{device}"));
        let check = |xml: &str| {
            boot_xml_with_scratch(xml, &artifact(), 32, nonce, None, Some((&disk, &name)))
        };
        assert!(check(&input).is_ok());
        assert!(check(&xml()).is_err());
        assert!(boot_xml(&input, &artifact(), 32, nonce).is_err());
        for replacement in [
            input.replace(&source, "/dev/mapper/user-data"),
            input.replace("xvdc", "xvda"),
            input.replace("name=\"phy\"", "name=\"qemu\""),
            input.replace("/etc/xen/scripts/qubes-block", "/other/script"),
            input.replace("</disk>", "<readonly/></disk>"),
            input.replace("</disk>", "<backenddomain name=\"other\"/></disk>"),
            input.replace("</disk>", "<source dev=\"/other\"/></disk>"),
            input.replace("</devices>", &format!("{device}</devices>")),
        ] {
            assert!(check(&replacement).is_err());
        }
    }

    #[test]
    fn challenge_is_bound_without_changing_upstream_devices() {
        let nonce = "01234567-89ab-cdef-0123-456789abcdef";
        let output = boot_xml(&xml(), &artifact(), 32, nonce).unwrap();
        assert!(output.contains(&format!("<cmdline>-- airlock.boot={nonce}</cmdline>")));
        assert!(output.contains(r#"<console type="pty">"#));
        assert!(boot_xml(&output, &artifact(), 32, nonce).is_err());
        assert!(boot_xml_with_authority(&xml(), &artifact(), 32, nonce, Some(7)).is_err());
        let mut normal = artifact();
        normal.authority = AuthorityMode::Normal;
        let xml = xml().replace(">32<", ">24<");
        assert!(boot_xml(&xml, &normal, 24, nonce).is_err());
        assert!(boot_xml_with_authority(&xml, &normal, 24, nonce, Some(0)).is_err());
        assert!(
            boot_xml_with_authority(&xml, &normal, 24, nonce, Some(7))
                .unwrap()
                .contains("airlock.authority=7")
        );
    }

    #[test]
    fn boot_substitutions_and_resource_expansion_fail_closed() {
        for (from, to) in [
            ("kernel.elf", "other.elf"),
            ("MiB", "GiB"),
            (">32<", ">64<"),
            (">1</vcpu>", ">2</vcpu>"),
            ("x86_64", "aarch64"),
            ("<devices>", "<devices><disk/>"),
            ("<devices>", "<devices><interface/>"),
            ("<devices>", "<devices><hostdev/>"),
            ("</os>", "<initrd>/other</initrd></os>"),
            ("<devices>", "<devices><emulator>/other</emulator>"),
            ("<currentMemory", "<memory"),
            ("</currentMemory>", "</memory>"),
        ] {
            assert!(
                boot_xml(
                    &xml().replace(from, to),
                    &artifact(),
                    32,
                    "01234567-89ab-cdef-0123-456789abcdef"
                )
                .is_err(),
                "{from} -> {to}"
            );
        }
    }
}
