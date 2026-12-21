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
