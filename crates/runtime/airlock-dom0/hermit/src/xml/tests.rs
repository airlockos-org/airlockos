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
    let check =
        |xml: &str| boot_xml_with_scratch(xml, &artifact(), 32, nonce, None, Some((&disk, &name)));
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

/// The attempted XML stays byte-for-byte intact except for the one boot command.
#[test]
fn complete_document_precedes_command_insertion() -> Result<()> {
    let nonce = "01234567-89ab-cdef-0123-456789abcdef";
    let input = xml().replace("</os>", "\n<!-- Upstream -->\n</os>");
    let output = boot_xml(&input, &artifact(), 32, nonce)?;
    assert_eq!(
        output,
        input.replace(
            "</os>",
            &format!("<cmdline>-- airlock.boot={nonce}</cmdline></os>")
        )
    );
    assert!(boot_xml(&input, &artifact(), 32, &"-".repeat(36)).is_err());
    for ambiguous in [
        input.replace("</os>", "<kernel/></os>"),
        input.replace("</os>", "</os><os/>"),
        input.replace("</domain>", "<memory unit=\"MiB\"/></domain>"),
        input.replace("</domain>", "<devices/></domain>"),
        input.replace("kernel.elf", "kernel<!-- split -->.elf"),
        format!("{input}<extra/>"),
    ] {
        assert!(
            boot_xml(&ambiguous, &artifact(), 32, nonce).is_err(),
            "{ambiguous}"
        );
    }
    Ok(())
}

/// Network evidence belongs to a single captured upstream and an exact address family set.
#[test]
fn firewall_requires_the_complete_captured_interface() -> Result<()> {
    let mut firewall = artifact();
    firewall.application = airlock_nix_core::hermit_artifact::Application::Firewall;
    let mut network = NetworkAttachment {
        provider: "sys-net".parse()?,
        xid: 5,
        mac: "00:16:3e:01:02:03".into(),
        address: "10.137.0.4".parse()?,
        address6: Some("fd00::4".parse()?),
    };
    let nonce = "01234567-89ab-cdef-0123-456789abcdef";
    let vif = r#"<interface type="ethernet"><mac address="00:16:3e:01:02:03"/><backenddomain name="sys-net"/><script path="vif-route-qubes"/><ip address="10.137.0.4"/><ip family="ipv6" address="fd00::4"/></interface>"#;
    let input = xml()
        .replace(">32<", ">256<")
        .replace("<devices>", &format!("<devices>{vif}"));
    let check = |xml: &str, network: &NetworkAttachment| {
        boot_xml_with_network(xml, &firewall, 256, nonce, network, Some("info & trace"))
    };
    let output = check(&input, &network)?;
    assert!(output.contains("info &amp; trace"));
    let ipv4 = input.replace(r#"<ip family="ipv6" address="fd00::4"/>"#, "");
    for invalid in [
        ipv4.clone(),
        input.replace("sys-net", "sys-other"),
        input.replace("10.137.0.4", "10.137.0.5"),
        input.replace("</interface>", r#"<ip address="10.137.0.4"/></interface>"#),
        input.replace(vif, ""),
    ] {
        assert!(check(&invalid, &network).is_err());
    }
    network.address6 = None;
    assert!(check(&input, &network).is_err());
    check(&ipv4, &network)?;
    Ok(())
}
