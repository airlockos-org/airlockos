use super::*;
use serde_json::json;

/// Omitting the controller's NetVM inherits a connected machine default.
#[test]
fn controller_needs_explicit_disconnection() -> Result<()> {
    let mut topology: Topology = serde_json::from_value(json!({
        "prefs":{"default_netvm":"sys-firewall"},
        "domains":{"sys-ctrl":{}, "sys-firewall":{"netvm":null}}
    }))?;
    let required = serde_json::from_value(json!({"sys-ctrl":{"netvm":null,"role":"guest"}}))?;
    let failure = check(&topology, &required).unwrap_err().to_string();
    assert!(
        failure.contains("sys-ctrl should be disconnected"),
        "{failure}"
    );
    topology
        .domains
        .get_mut(&"sys-ctrl".parse()?)
        .unwrap()
        .netvm = VmReference::Disabled;
    check(&topology, &required)
}

/// A client still points through its firewall after forwarding is turned off.
#[test]
fn disabled_forwarding_names_the_broken_hop() -> Result<()> {
    let system = "/nix/store/00000000000000000000000000000000-guest";
    let topology = serde_json::from_value(json!({
        "prefs":{"default_netvm":"sys-firewall-old"},
        "domains":{
            "usr-assistant":{},
            "sys-firewall-old":{"netvm":"sys-net","class":"StandaloneVM","prefs":{"provides_network":true, "kernelopts":format!("airlock.system={system}")},
                "services":{"qubes-network":false,"qubes-firewall":true},
                "backend":{"type":"nix-closure","system":{"source":system}}},
            "sys-net":{"netvm":null}
        }
    }))?;
    let required = serde_json::from_value(json!({
        "usr-assistant":{"netvm":"sys-firewall-old","role":"guest"},
        "sys-firewall-old":{"netvm":"sys-net","role":"linux-firewall","system":system},
        "sys-net":{"role":"driver"}
    }))?;
    let failure = check(&topology, &required).unwrap_err().to_string();
    assert!(
        failure.contains("usr-assistant requires network provider sys-firewall-old: qubes-network"),
        "{failure}"
    );
    let mut topology = topology;
    topology
        .domains
        .get_mut(&"usr-assistant".parse()?)
        .unwrap()
        .netvm = VmReference::Disabled;
    assert!(
        check(&topology, &required)
            .unwrap_err()
            .to_string()
            .contains("usr-assistant requires netvm sys-firewall-old, installed netvm is none")
    );
    Ok(())
}

/// Connected clients require a hotplug template and an active uplink. Only drivers require NetworkManager.
#[test]
fn guest_network_services_follow_the_declared_role() -> Result<()> {
    let etc = tempfile::tempdir()?;
    let units = etc.path().join("systemd/system");
    let driver: Required = serde_json::from_value(json!({"role":"driver"}))?;
    let firewall: Required =
        serde_json::from_value(json!({"role":"linux-firewall","netvm":"sys-net"}))?;
    let client: Required = serde_json::from_value(json!({"role":"guest","netvm":"sys-net"}))?;
    fs::create_dir_all(&units)?;
    for service in firewall.role.services(true) {
        let (name, target) = service.installation();
        let unit = format!("{name}.service");
        fs::write(units.join(&unit), "[Service]\nExecStart=/bin/true\n")?;
        if let Some(target) = target {
            let wants = units.join(format!("{target}.target.wants"));
            fs::create_dir_all(&wants)?;
            std::os::unix::fs::symlink(Path::new("..").join(&unit), wants.join(&unit))?;
        }
    }
    linux_services(etc.path(), &firewall)?;
    linux_services(etc.path(), &client)?;

    let manager = "NetworkManager.service";
    fs::write(units.join(manager), "[Service]\nExecStart=/bin/true\n")?;
    let link = units.join("multi-user.target.requires").join(manager);
    fs::create_dir_all(link.parent().unwrap())?;
    assert!(
        linux_services(etc.path(), &driver)
            .unwrap_err()
            .to_string()
            .contains("NetworkManager.service is disabled")
    );
    std::os::unix::fs::symlink(Path::new("..").join(manager), link)?;
    linux_services(etc.path(), &driver)?;
    fs::remove_file(units.join(manager))?;
    std::os::unix::fs::symlink("/dev/null", units.join(manager))?;
    assert!(
        linux_services(etc.path(), &driver)
            .unwrap_err()
            .to_string()
            .contains("NetworkManager.service is masked")
    );

    fs::remove_file(units.join("qubes-network-uplink@.service"))?;
    assert!(
        linux_services(etc.path(), &client)
            .unwrap_err()
            .to_string()
            .contains("missing qubes-network-uplink@.service")
    );
    Ok(())
}
