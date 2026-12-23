//! The real coordinator talks to this disposable Qubes API over a Unix socket.

use super::*;
use crate::common::server::Server;
use std::{
    io::{Read, Write},
    os::unix::net::UnixStream,
};

pub(super) fn serve(machine: &Machine) -> Result<Server> {
    let root = machine.path("");
    Server::bind(&machine.path("runtime/qubesd.sock"), move |peer| {
        reply(&root, peer)
    })
}

fn reply(root: &Path, mut peer: UnixStream) -> Result<()> {
    let mut wire = Vec::new();
    const LIMIT: u64 = 1024 * 1024;
    Read::by_ref(&mut peer)
        .take(LIMIT + 1)
        .read_to_end(&mut wire)?;
    ensure!(
        wire.len() as u64 <= LIMIT,
        "oversized fixture Qubes request"
    );
    let boundary = wire
        .iter()
        .position(|byte| *byte == 0)
        .context("Qubes request framing")?;
    let payload = &wire[boundary + 1..];
    let header = std::str::from_utf8(&wire[..boundary])?
        .split_whitespace()
        .collect::<Vec<_>>();
    let [operation, caller, kind, domain] = header[..] else {
        anyhow::bail!("invalid Qubes header");
    };
    let (method, argument) = operation.split_once('+').context("Qubes method")?;
    let mut data = read(root.join("data.json"))?;
    let response = match method {
        "admin.vm.feature.Get" | "admin.vm.property.Get" => {
            ensure!(
                caller == "dom0" && kind == "name" && !argument.is_empty() && payload.is_empty(),
                "invalid VM setting query"
            );
            if method == "admin.vm.feature.Get" {
                airlock_tests::peers::machine_feature(&data, domain, argument)
            } else {
                let value = data["prefs"][domain][argument].as_str().unwrap_or_default();
                format!("default=False type=str {value}")
            }
        }
        "admin.vm.List" => {
            ensure!(domain == "dom0", "expected global inventory");
            inventory(&data)
        }
        "admin.vm.Remove" => {
            ensure!(
                caller == "dom0" && kind == "name" && argument.is_empty() && payload.is_empty(),
                "invalid removal request"
            );
            if !remove(root, &mut data, domain)? {
                peer.write_all(b"2\0QubesVMNotFoundError\0")?;
                return Ok(());
            }
            String::new()
        }
        name if name.starts_with("admin.vm.device.pci.") => {
            pci(root, &mut data, name, domain, argument, payload)?
        }
        name if name.starts_with("admin.vm.volume.") => {
            volume(root, &mut data, name, domain, argument, payload)?
        }
        _ => anyhow::bail!("unexpected Qubes method {method}"),
    };

    // Fault injection drops a reply only after committing the external effect.
    let lost = match method {
        "admin.vm.volume.CloneTo" => data["clone_reply_lost"] == true,
        "admin.vm.device.pci.Assign" => data["pci_reply_lost"] == true,
        "admin.vm.Remove" => data["remove_reply_lost"] == true,
        _ => false,
    };
    if !lost {
        peer.write_all(b"0\0")?;
        peer.write_all(response.as_bytes())?;
    }
    Ok(())
}

fn inventory(data: &Value) -> String {
    let names = data["selected"]
        .as_object()
        .unwrap()
        .keys()
        .cloned()
        .chain(
            data["pci_assigned"]
                .as_object()
                .into_iter()
                .flat_map(|m| m.keys().cloned()),
        )
        .chain(["dom0".to_owned()])
        .collect::<std::collections::BTreeSet<_>>();
    names
        .into_iter()
        .map(|name| {
            format!(
                "{name} class=AppVM state=Halted uuid={uuid}\n",
                uuid = airlock_tests::peers::registration_uuid(data, &name)
            )
        })
        .collect()
}

fn remove(root: &Path, data: &mut Value, domain: &str) -> Result<bool> {
    if let Some(replacement) = data["registration_at_remove"].as_object().cloned() {
        data["uuids"] = json!(replacement);
        save(root.join("data.json"), data)?;
    }
    let uuid = domain
        .strip_prefix("uuid:")
        .context("removal requires a UUID")?;
    let target = data["selected"]
        .as_object()
        .unwrap()
        .keys()
        .find(|name| airlock_tests::peers::registration_uuid(data, name) == uuid)
        .cloned();
    let Some(target) = target else {
        return Ok(false);
    };
    data["selected"].as_object_mut().unwrap().remove(&target);
    save(root.join("data.json"), data)?;

    Ok(true)
}

fn pci(
    root: &Path,
    data: &mut Value,
    method: &str,
    domain: &str,
    volume: &str,
    payload: &[u8],
) -> Result<String> {
    // This fixture assigns by port. Qubes serializes wildcard assignments
    // differently in its Assigned response and the corresponding command.
    let assignment_head = || -> Result<String> {
        let port = volume
            .strip_suffix("+_")
            .context("expected a wildcard PCI assignment")?;
        Ok(format!("{port}:*"))
    };
    Ok(match method {
        "admin.vm.device.pci.Available" => data["pci_available"]
            .as_str()
            .context("missing fake PCI inventory")?
            .into(),
        "admin.vm.device.pci.Assigned" => {
            data["pci_assigned"][domain].as_str().unwrap_or("").into()
        }
        "admin.vm.device.pci.Attached" => String::new(),
        "admin.vm.device.pci.Assign" => {
            let payload = std::str::from_utf8(payload)?;
            if data["pci_assigned"].is_null() {
                data["pci_assigned"] = json!({});
            }
            data["pci_assigned"][domain] = json!(format!("{} {payload}", assignment_head()?));
            data["pci_assign_count"] = json!(data["pci_assign_count"].as_u64().unwrap_or(0) + 1);
            save(root.join("data.json"), data)?;
            String::new()
        }
        "admin.vm.device.pci.Unassign" => {
            let head = assignment_head()?;
            ensure!(
                data["pci_assigned"][domain]
                    .as_str()
                    .is_some_and(|s| s.starts_with(&format!("{head} "))),
                "unexpected PCI unassignment"
            );
            data["pci_assigned"].as_object_mut().unwrap().remove(domain);
            data["pci_unassign_count"] =
                json!(data["pci_unassign_count"].as_u64().unwrap_or(0) + 1);
            save(root.join("data.json"), data)?;
            String::new()
        }

        _ => anyhow::bail!("unexpected Qubes method {method}"),
    })
}

fn volume(
    root: &Path,
    data: &mut Value,
    method: &str,
    domain: &str,
    volume: &str,
    payload: &[u8],
) -> Result<String> {
    Ok(match method {
        "admin.vm.volume.List" => "root\nprivate\nstore\nstore-data\n".to_owned(),
        "admin.vm.volume.Info" => {
            let source = if data["alias"] == json!([domain, volume]) {
                "usr-home-private"
            } else {
                ""
            };
            format!(
                "pool=file\nvid={domain}-{volume}\nsource={source}\nrw=True\nsave_on_stop=True\nsnap_on_start=False\nsize=4096"
            )
        }
        "admin.vm.volume.CloneFrom" => {
            data["clone_from_count"] = json!(data["clone_from_count"].as_u64().unwrap_or(0) + 1);
            save(root.join("data.json"), data)?;
            "private-clone-token".to_owned()
        }
        "admin.vm.volume.CloneTo" => {
            ensure!(payload == b"private-clone-token", "clone token changed");
            data["clone_count"] = json!(data["clone_count"].as_u64().unwrap_or(0) + 1);
            fs::write(root.join("private-data"), "copied original")?;
            save(root.join("data.json"), data)?;
            String::new()
        }

        _ => anyhow::bail!("unexpected Qubes method {method}"),
    })
}
