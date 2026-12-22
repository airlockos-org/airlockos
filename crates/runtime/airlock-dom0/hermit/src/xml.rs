//! Validate upstream Xen XML and bind the checked executable and boot parameters.

use super::*;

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

mod devices;
mod reader;

use airlock_boot_core::{Challenge, hermit::Elements};

/// Exact optional device selected before reading upstream XML.
enum Device<'a> {
    None,
    Scratch(
        // Canonical encrypted volatile mapping.
        String,
    ),
    Network(
        // Provider and addresses captured through Qubes.
        &'a NetworkAttachment,
    ),
}

/// Only these values may influence validation and the single injected command.
struct Contract<'a> {
    // Admitted executable and application profile.
    artifact: &'a Descriptor,
    // Exact fixed memory in MiB.
    memory: u64,
    // Captured attachment, independent of the untrusted XML.
    device: Device<'a>,
}

impl BootParameters<'_> {
    fn command(&self, authority: Option<u16>, scratch_bytes: Option<u64>) -> Result<String> {
        ensure!(
            Challenge::parse(self.nonce.as_bytes()).is_some(),
            "invalid Hermit boot inputs"
        );
        let nonce = self.nonce;
        let mut environment = String::new();
        if let Some(filter) = self.log_filter {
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

        let authority_argument =
            authority.map_or_else(String::new, |domain| format!(" airlock.authority={domain}"));
        let scratch_argument =
            scratch_bytes.map_or_else(String::new, |bytes| format!(" airlock.scratch={bytes}"));
        Ok(format!(
            "{environment}-- airlock.boot={nonce}{authority_argument}{scratch_argument}"
        ))
    }
}

/// Check capabilities and the complete original document before binding the command.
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
    artifact.validate(false)?;
    ensure!(
        artifact.application.networking() == network.is_some(),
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
    ensure!(
        (artifact.authority == AuthorityMode::Normal) == authority.is_some(),
        "Hermit authority does not match artifact"
    );
    ensure!(
        authority.is_none_or(|domain| domain > 0 && domain < 0x7ff0),
        "invalid GUI authority domain"
    );
    ensure!(
        artifact.application.valid_memory(memory),
        "invalid Hermit memory profile"
    );
    let command = parameters.command(authority, scratch.map(|(disk, _)| disk.bytes))?;
    let device = match (scratch, network) {
        (Some((disk, name)), None) => Device::Scratch(disk.device_path(name)),
        (None, Some(network)) => Device::Network(network),
        (None, None) => Device::None,
        _ => anyhow::bail!("incompatible Hermit attachments"),
    };
    let contract = Contract {
        artifact,
        memory,
        device,
    };
    let checked = reader::validate(xml, &contract)?;
    Ok(checked.bind(&command))
}

#[cfg(test)]
mod tests;
