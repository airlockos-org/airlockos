//! Bind a clipboard offer to the calling VM and current Xen domain.

use super::*;

use super::evidence::console_line;
use airlock_dom0_process::helper;
use std::{ffi::OsStr, time::Duration};

fn check_clipboard_xid(name: &str, expected: u32) -> Result<()> {
    // This public Hermit adapter can be hosted in a process with unrelated children.
    let output = airlock_nix_core::runtime::process::run(
        helper(OsStr::new("qvm-prefs"), &[], &[]).args(["--", name, "xid"]),
        None,
        Some(Duration::from_secs(60)),
    )?
    .checked("observe clipboard endpoint")?;
    let xid = std::str::from_utf8(&output)?.trim();
    ensure!(
        xid.parse::<u32>()? == expected,
        "clipboard endpoint domain changed"
    );
    Ok(())
}

/// Read a boot-bound control offer for the authenticated configured GUI caller.
/// This observer returns transport coordinates only; it never sees clipboard data.
pub fn endpoint(config: &Path) -> Result<airlock_machine_core::services::ClipboardEndpoint> {
    let caller = std::env::var("QREXEC_REMOTE_DOMAIN")?.parse()?;
    endpoint_for(config, &caller)
}

/// Read private execution evidence for the caller bound by the installed RPC and exact sudo rule.
pub fn endpoint_for(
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
        check_clipboard_xid(name, expected)?;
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
