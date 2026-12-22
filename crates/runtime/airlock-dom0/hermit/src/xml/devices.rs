//! Match every attachment field to the captured Qubes device before counting it.

use super::reader::Attributes;
use super::*;

impl Device<'_> {
    pub(super) fn complete(&self, artifact: &Descriptor, counts: &Elements) -> bool {
        counts.complete(
            artifact.application,
            matches!(self, Self::Scratch(_)),
            matches!(self, Self::Network(network) if network.address6.is_some()),
        )
    }

    pub(super) fn disk(&self, name: &str, attrs: &Attributes, counts: &mut Elements) -> Result<()> {
        let Self::Scratch(source) = self else {
            anyhow::bail!("undeclared Hermit disk")
        };
        let (field, key, expected) = match name {
            "driver" => (&mut counts.driver, "name", "phy"),
            "source" => (&mut counts.source, "dev", source.as_str()),
            "target" => (&mut counts.target, "dev", "xvdc"),
            "script" => (
                &mut counts.block_script,
                "path",
                "/etc/xen/scripts/qubes-block",
            ),
            _ => anyhow::bail!("unsupported Hermit scratch disk option"),
        };
        ensure!(
            attrs.len() == 1 && attrs.get(key).map(String::as_str) == Some(expected),
            "Hermit scratch disk differs from the approved Qubes device"
        );
        *field += 1;
        Ok(())
    }

    pub(super) fn interface(
        &self,
        name: &str,
        attrs: &Attributes,
        counts: &mut Elements,
    ) -> Result<()> {
        let Self::Network(network) = self else {
            anyhow::bail!("undeclared network interface")
        };
        let address;
        let (field, key, expected, size) = match name {
            "mac" => (&mut counts.mac, "address", network.mac.as_str(), 1),
            "backenddomain" => (&mut counts.backend, "name", network.provider.as_str(), 1),
            "script" => (&mut counts.vif_script, "path", "vif-route-qubes", 1),
            "ip" if attrs.get("family").map(String::as_str) == Some("ipv6") => {
                address = network
                    .address6
                    .context("undeclared IPv6 attachment")?
                    .to_string();
                (&mut counts.ipv6, "address", address.as_str(), 2)
            }
            "ip" => {
                address = network.address.to_string();
                (&mut counts.ipv4, "address", address.as_str(), 1)
            }
            _ => anyhow::bail!("unsupported Hermit network option"),
        };
        ensure!(
            attrs.len() == size && attrs.get(key).map(String::as_str) == Some(expected),
            "network interface differs from captured Qubes relationship"
        );
        *field += 1;
        Ok(())
    }
}
