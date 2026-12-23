//! Qubes registration, power, feature and volume operations in a disposable machine.

use super::{option, target};
use anyhow::{Context, Result, bail, ensure};
use serde_json::{Value, json};
use std::path::Path;

pub(super) fn running(data: &Value, name: &str) -> Result<bool> {
    Ok(data["running"]
        .as_array()
        .context("fixture running guests")?
        .iter()
        .any(|guest| guest == name))
}

pub(super) fn start(data: &mut Value, name: &str) -> Result<()> {
    if !running(data, name)? {
        data["running"]
            .as_array_mut()
            .context("fixture running guests")?
            .push(json!(name));
    }
    Ok(())
}

pub(super) fn execute(
    root: &Path,
    data: &mut Value,
    program: &str,
    arguments: &[String],
) -> Result<()> {
    match program {
        "qvm-create" => {
            let name = target(arguments)?;
            ensure!(
                data["selected"].get(name).is_none(),
                "VM already registered"
            );
            data["selected"][name] = Value::Null;
        }
        "qvm-check" => ensure!(
            running(data, target(arguments)?)?,
            "fixture guest is not running"
        ),
        "qvm-ls" => list(data, arguments)?,
        "qvm-features" => features(data, arguments)?,
        "qvm-volume" => volume(root, data, arguments)?,
        "qvm-start" => {
            let name = target(arguments)?;
            ensure!(
                data["features"][name]["prohibit-start"]
                    .as_str()
                    .unwrap_or_default()
                    .is_empty(),
                "Qubes start prohibited"
            );
            start(data, name)?;
        }
        "qvm-shutdown" => {
            let name = target(arguments)?;
            data["running"]
                .as_array_mut()
                .context("fixture running guests")?
                .retain(|value| value != name);
            // Independent restart before the next observation.
            if data["restart_after_shutdown"] == true {
                start(data, name)?;
            }
        }
        "qvm-prefs" => {
            if let [name, key] = arguments {
                match key.as_str() {
                    "xid" if running(data, name)? => println!("1"),
                    "uuid" => println!(
                        "{uuid}",
                        uuid = airlock_tests::peers::registration_uuid(data, name)
                    ),
                    _ if let Some(value) = data["prefs"][name][key].as_str() => println!("{value}"),
                    _ => {}
                }
            }
        }
        "qvm-tags" => tags(data, arguments)?,
        "qrexec-client" => probe(root, data, arguments)?,
        _ => bail!("unexpected Qubes peer {program}"),
    }
    Ok(())
}

fn list(data: &mut Value, arguments: &[String]) -> Result<()> {
    let fields = option(arguments, "--fields").ok();
    if fields == Some("XID")
        || (fields == Some("NAME,STATE,XID") && data["selected"].get(target(arguments)?).is_some())
    {
        let name = target(arguments)?;
        let xid = if let Some(values) = data["xid_observations"][name].as_array_mut() {
            let value = values.first().context("fixture Xen identity")?.clone();
            if values.len() > 1 {
                values.remove(0);
            }
            value.as_u64().context("fixture Xen identity number")?
        } else {
            1
        };
        if fields == Some("XID") {
            println!("{xid}");
        } else {
            let state = if running(data, name)? {
                "Running"
            } else {
                "Halted"
            };
            println!("{name}|{state}|{xid}");
        }
    } else if arguments.iter().any(|value| value == "--raw-list") {
        println!("dom0");
        for name in data["selected"]
            .as_object()
            .context("registered guests")?
            .keys()
        {
            println!("{name}");
        }
    } else {
        let selected = data["selected"].as_object().context("registered guests")?;
        let names: Vec<_> = if selected.contains_key(target(arguments)?) {
            vec![target(arguments)?]
        } else {
            selected.keys().map(String::as_str).collect()
        };
        for name in names {
            let state = if let Some(state) = data["power_states"][name].as_str() {
                state
            } else if running(data, name)? {
                "Running"
            } else {
                "Halted"
            };
            match fields.unwrap_or("NAME,STATE") {
                "NAME" => println!("{name}"),
                "NAME,CLASS" => println!("{name}|StandaloneVM"),
                _ => println!("{name}|{state}"),
            }
        }
    }

    Ok(())
}

fn features(data: &mut Value, arguments: &[String]) -> Result<()> {
    ensure!(
        matches!(arguments.len(), 2 | 3),
        "expected a feature name and optional value"
    );
    let name = &arguments[0];
    let key = &arguments[1];
    if arguments.len() == 3 {
        if data["features"].is_null() {
            data["features"] = json!({});
        }
        if data["features"][name].is_null() {
            data["features"][name] = json!({});
        }
        use airlock_deployment_core::storage::root_import::{BEGIN, FEATURE, FINISH, PENDING};
        if key == BEGIN {
            data["features"][name][FEATURE] = json!(PENDING);
        } else if key == FINISH {
            ensure!(
                data["features"][name][BEGIN] == arguments[2],
                "stale root import completion"
            );
            let features = data["features"][name]
                .as_object_mut()
                .context("guest features")?;
            features.remove(FEATURE);
            features.remove(BEGIN);
        }
        data["features"][name][key] = json!(arguments[2]);
    } else if let Some(value) = data["features"][name][key].as_str() {
        println!("{value}");
    } else {
        let generation = &data["selected"][name];
        let info = &data["generations"][format!("{name}:{generation}")];
        let value = match key.as_str() {
            "prohibit-start" => json!(""),
            "airlock-store-generation" => generation.clone(),
            "airlock-root-source" => info["root_source"].clone(),
            "airlock-root-artifact" => info["root_artifact"]["sha256"].clone(),
            "airlock-store-source" => info["closure_source"].clone(),
            "airlock-store-mode" => json!("shared-closure"),
            _ => info["system"].clone(),
        };
        println!(
            "{value}",
            value = value
                .as_str()
                .map(str::to_owned)
                .unwrap_or_else(|| value.to_string())
        );
    }

    Ok(())
}

fn volume(root: &Path, data: &mut Value, arguments: &[String]) -> Result<()> {
    ensure!(arguments.len() >= 2, "missing volume operation or target");
    let name = arguments[1].split_once(':').context("volume target")?.0;
    match arguments[0].as_str() {
        "info" => println!(
            "size  {size}",
            size = data["private_sizes"][name].as_u64().unwrap_or(100)
        ),
        "resize" => {
            if data["private_sizes"].is_null() {
                data["private_sizes"] = json!({});
            }
            data["private_sizes"][name] =
                json!(arguments.get(2).context("resize length")?.parse::<u64>()?);
            data["resize_count"] = json!(data["resize_count"].as_u64().unwrap_or(0) + 1);
        }
        "import" => {
            ensure!(
                data["features"][name]["prohibit-start"]
                    == airlock_deployment_core::storage::root_import::PENDING,
                "unprotected root import"
            );
            data["installed_root"][name] = json!(arguments.get(2).context("root import path")?);
            data["root_import_count"] = json!(data["root_import_count"].as_u64().unwrap_or(0) + 1);
            if data["lose_root_reply"] == true {
                super::save(root, data)?;
                bail!("simulated lost root-import reply");
            }
        }
        _ => bail!("unexpected volume operation"),
    }

    Ok(())
}

fn tags(data: &mut Value, arguments: &[String]) -> Result<()> {
    ensure!(arguments.len() >= 2, "missing tag operation or target");
    let name = &arguments[0];
    if data["tags"].is_null() {
        data["tags"] = json!({});
    }
    if data["tags"][name].is_null() {
        data["tags"][name] = json!([]);
    }
    let tags = data["tags"][name].as_array_mut().context("guest tags")?;
    let tag = || arguments.get(2).context("tag name");
    match arguments[1].as_str() {
        "add" => {
            let tag = json!(tag()?);
            if !tags.contains(&tag) {
                tags.push(tag);
            }
        }
        "del" => {
            let removed = tag()?;
            tags.retain(|tag| tag != removed);
        }
        "list" => {
            for tag in tags {
                println!("{tag}", tag = tag.as_str().context("guest tag")?);
            }
        }
        _ => bail!("unexpected tag operation"),
    }

    Ok(())
}

fn probe(root: &Path, data: &mut Value, arguments: &[String]) -> Result<()> {
    let name = option(arguments, "-d")?;
    let command = target(arguments)?;
    let health = if command.contains("boot-health build-store") {
        Some((
            "health_probes",
            "health_failures",
            "worker build store not ready",
        ))
    } else if command.contains("qubes-network") {
        Some((
            "network_probes",
            "network_failures",
            "qubes-network.service is inactive",
        ))
    } else {
        None
    };
    if let Some((probes, failures, message)) = health {
        data[probes] = json!(data[probes].as_u64().unwrap_or(0) + 1);
        let remaining = data[failures].as_u64().unwrap_or(0);
        data[failures] = json!(remaining.saturating_sub(1));
        super::save(root, data)?;
        ensure!(remaining == 0, "{message}");
        return Ok(());
    }
    let generation = &data["selected"][name];
    let system = data["reported_systems"][name]
        .as_str()
        .or_else(|| data["generations"][format!("{name}:{generation}")]["system"].as_str())
        .context("fixture system for guest probe")?;
    println!("{system}");
    Ok(())
}
