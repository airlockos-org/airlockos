//! Record and observe each Xen instance and its boot challenge.

use super::*;

pub(super) mod clipboard;
pub(super) mod evidence;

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
