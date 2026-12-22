//! Stateful Qubes command replies for native machine transaction scenarios in a disposable namespace.

use airlock_vm_service::support;
use anyhow::{Context, Result, bail, ensure};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::{
    fs,
    io::Write,
    os::unix::{fs::symlink, process::CommandExt},
    path::Path,
    process::Command,
    time::Duration,
};

/// Read one named command argument without guessing a Qubes command's option order.
fn option<'a>(arguments: &'a [String], option: &str) -> Result<&'a str> {
    arguments
        .iter()
        .position(|value| value == option)
        .and_then(|index| arguments.get(index + 1))
        .map(String::as_str)
        .with_context(|| format!("missing argument {option}"))
}

/// Persist only fixture data and return supplied upstream replies; production code owns every decision.
pub fn execute(root: &Path, program: &str, original: &[String]) -> Result<()> {
    let path = root.join("data.json");
    let mut data: Value = serde_json::from_slice(&fs::read(&path)?)?;
    let mut program = program.to_owned();
    let mut arguments = original;
    if program == "airlock-dom0-service" {
        if arguments.first().map(String::as_str) != Some("storage") {
            return Err(Command::new(
                std::env::var_os("AIRLOCK_FIXTURE_DOM0_BINARY").context("native dom0 binary")?,
            )
            .args(arguments)
            .exec()
            .into());
        }
        program = format!(
            "storage-{action}",
            action = arguments.get(1).context("storage action")?
        );
        arguments = &arguments[2..];
    }
    let mut row = vec![json!(program)];
    row.extend(arguments.iter().map(|value| json!(value)));
    let mut calls = fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(root.join("calls.jsonl"))?;
    let call = Value::Array(row);
    writeln!(calls, "{call}")?;
    if program == "airlock-setup-config" && arguments == ["--protocol"] {
        println!("airlock.setup.v4");
        return Ok(());
    }
    if data["delay"] == program {
        std::thread::sleep(Duration::from_secs(2));
    }
    ensure!(data["fail"] != program, "simulated helper failure");

    let last = || {
        arguments
            .last()
            .map(String::as_str)
            .context("command target")
    };
    match program.as_str() {
        "qvm-create" => {
            let name = last()?;
            ensure!(
                data["selected"].get(name).is_none(),
                "VM already registered"
            );
            data["selected"][name] = Value::Null;
        }
        "qvm-check" => {
            ensure!(
                data["running"]
                    .as_array()
                    .unwrap()
                    .contains(&json!(last()?)),
                "fixture guest is not running"
            );
        }
        "qvm-ls" => {
            let fields = option(arguments, "--fields").ok();
            if fields == Some("XID")
                || (fields == Some("NAME,STATE,XID") && data["selected"].get(last()?).is_some())
            {
                let name = last()?;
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
                    let state = if data["running"].as_array().unwrap().contains(&json!(name)) {
                        "Running"
                    } else {
                        "Halted"
                    };
                    println!("{name}|{state}|{xid}");
                }
            } else if arguments.iter().any(|value| value == "--raw-list") {
                println!("dom0");
                for name in data["selected"].as_object().unwrap().keys() {
                    println!("{name}");
                }
            } else {
                let selected = data["selected"].as_object().unwrap();
                let names: Vec<_> = if selected.contains_key(last()?) {
                    vec![last()?]
                } else {
                    selected.keys().map(String::as_str).collect()
                };
                for name in names {
                    let state = if let Some(state) = data["power_states"][name].as_str() {
                        state
                    } else if data["running"].as_array().unwrap().contains(&json!(name)) {
                        "Running"
                    } else {
                        "Halted"
                    };
                    match option(arguments, "--fields").unwrap_or("NAME,STATE") {
                        "NAME" => println!("{name}"),
                        "NAME,CLASS" => println!("{name}|StandaloneVM"),
                        _ => println!("{name}|{state}"),
                    }
                }
            }
        }
        "qvm-features" => {
            let name = &arguments[0];
            let key = &arguments[1];
            if arguments.len() == 3 {
                if data["features"].is_null() {
                    data["features"] = json!({});
                }
                if data["features"][name].is_null() {
                    data["features"][name] = json!({});
                }
                use airlock_deployment_core::storage::root_import::{
                    BEGIN, FEATURE, FINISH, PENDING,
                };
                if key == BEGIN {
                    data["features"][name][FEATURE] = json!(PENDING);
                } else if key == FINISH {
                    ensure!(
                        data["features"][name][BEGIN] == arguments[2],
                        "stale root import completion"
                    );
                    let features = data["features"][name].as_object_mut().unwrap();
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
        }
        "qvm-volume" => {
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
                    data["private_sizes"][name] = json!(arguments[2].parse::<u64>()?);
                    data["resize_count"] = json!(data["resize_count"].as_u64().unwrap_or(0) + 1);
                }
                "import" => {
                    ensure!(
                        data["features"][name]["prohibit-start"]
                            == airlock_deployment_core::storage::root_import::PENDING,
                        "unprotected root import"
                    );
                    data["installed_root"][name] = json!(arguments[2]);
                    data["root_import_count"] =
                        json!(data["root_import_count"].as_u64().unwrap_or(0) + 1);
                    if data["lose_root_reply"] == true {
                        fs::write(&path, serde_json::to_vec(&data)?)?;
                        bail!("simulated lost root-import reply");
                    }
                }
                _ => bail!("unexpected volume operation"),
            }
        }
        "storage-domain" => match arguments[0].as_str() {
            "verify-native-volumes" => println!("{}", json!({"native_volume_isolation":"passed"})),
            "ensure-store" => {
                let name = &arguments[1];
                let supplied = std::env::var_os("AIRLOCK_STAGED_GENERATIONS")
                    .map(|path| -> Result<Option<u64>> {
                        let staged: Value = serde_json::from_slice(&fs::read(path)?)?;
                        staged
                            .get(name)
                            .map(|value| {
                                value
                                    .as_u64()
                                    .or_else(|| value.as_str()?.parse().ok())
                                    .context("invalid fixture generation")
                            })
                            .transpose()
                    })
                    .transpose()?
                    .flatten();
                let explicit = arguments
                    .iter()
                    .position(|arg| arg == "--generation")
                    .map(|index| {
                        arguments
                            .get(index + 1)
                            .context("generation value")?
                            .parse::<u64>()
                            .context("invalid requested generation")
                    })
                    .transpose()?;
                if let (Some(expected), Some(supplied)) = (explicit, supplied) {
                    ensure!(
                        expected == supplied,
                        "staged generation differs from request"
                    );
                }
                let generation = json!(
                    explicit
                        .or(supplied)
                        .context("missing fixture generation")?
                );
                ensure!(!generation.is_null(), "missing staged fixture generation");
                let mut receipt = data["generations"][format!("{name}:{generation}")].clone();
                receipt["schema"] = json!("airlock.nix-domain-storage.v1");
                receipt["domain"] = json!(name);
                // Installation projects the generation's storage fields into the receipt.
                let store = receipt
                    .as_object_mut()
                    .and_then(|fields| fields.remove("store"))
                    .context("fixture generation storage")?;
                for key in [
                    "mode",
                    "device",
                    "blob_device",
                    "mountpoint",
                    "view_backend",
                ] {
                    receipt[key] = store[key].clone();
                }
                data["selected"][name] = generation;
                data["store_install_count"] =
                    json!(data["store_install_count"].as_u64().unwrap_or(0) + 1);
                receipt["source"] = if data["wrong_store_receipt"] == true {
                    json!("/different-closure")
                } else {
                    receipt["closure_source"].clone()
                };
                receipt["qubesd_restart_required"] = json!(data["store_restart_required"] == true);
                receipt["qubesd_restarted"] = json!(false);
                receipt["closure_hash"] = store["closure_hash"].clone();
                receipt["view_image"] = json!("/var/lib/airlock/pool/metadata.img");
                if data["lose_store_reply"] == true {
                    fs::write(&path, serde_json::to_vec(&data)?)?;
                    bail!("simulated lost store-install reply");
                }
                println!("{receipt}");
            }
            _ => bail!("unexpected domain storage operation"),
        },
        "storage-pool" => match arguments.first().map(String::as_str) {
            Some("find-generation") => {
                let namespace = option(arguments, "--domain")?;
                let system = option(arguments, "--system")?;
                let source = option(arguments, "--closure-source")?;
                let root = option(arguments, "--root-source")?;
                let kernel = option(arguments, "--kernel-name")?;
                let approved_by = option(arguments, "--approved-by")?;
                let matches = data["generations"]
                    .as_object()
                    .context("fixture generations")?
                    .values()
                    .filter(|info| {
                        info["domain"] == namespace
                            && info["system"] == system
                            && info["closure_source"] == source
                            && info["root_source"] == root
                            && info["kernel_name"] == kernel
                            && info["approval"]["approved_by"] == approved_by
                    })
                    .max_by_key(|info| info["generation"].as_u64());
                let reply = match matches {
                    Some(info) => {
                        json!({"schema":"airlock.closure-store.generation-match.v1", "domain":namespace,
                        "status":"found", "generation":info["generation"], "manifest":info["manifest"],
                        "closure_hash":info["store"]["closure_hash"]})
                    }
                    None => {
                        json!({"schema":"airlock.closure-store.generation-match.v1", "domain":namespace, "status":"missing"})
                    }
                };
                println!("{reply}");
            }
            Some("guest-account") => {
                let namespace = option(arguments, "--domain")?;
                let name = namespace
                    .strip_suffix("-runtime-store")
                    .context("runtime namespace required")?;
                let generation = option(arguments, "--generation")?;
                let info = &data["generations"][format!("{name}:{generation}")];
                ensure!(
                    info["system"] == option(arguments, "--system")?,
                    "unexpected account lookup"
                );
                println!("{}", info["primary_account"]);
            }
            Some("describe-generation") => {
                let namespace = option(arguments, "--domain")?;
                let name = namespace
                    .strip_suffix("-runtime-store")
                    .context("runtime namespace required")?;
                let generation: u64 = option(arguments, "--generation")?.parse()?;
                let mut info = data["generations"][format!("{name}:{generation}")].clone();
                info["selected"] = json!(data["selected"][name] == generation);
                println!("{info}");
            }
            Some("resolve-root") => {
                let name = option(arguments, "--domain")?;
                let source = option(arguments, "--root-source")?;
                let generation = data["generations"]
                    .as_object()
                    .context("missing fixture generations")?
                    .values()
                    .find(|info| info["domain"] == name && info["root_source"] == source)
                    .context("missing root fixture")?;
                println!(
                    "{}",
                    json!({"domain":name, "root_source":source,
                    "image":format!("/var/lib/airlock/pool/{version}/root.img",version=generation["generation"]), "artifact":generation["root_artifact"]})
                );
            }
            Some("gc") => {
                let root = Path::new(option(arguments, "--pool-root")?);
                println!(
                    "{}",
                    json!({
                        "schema": "airlock.closure-store.gc.v1",
                        "status": "passed",
                        "pool_root": root,
                        "retained_generations": [],
                        "stale_running_refs": [],
                        "stale_runtime_view_refs": [],
                        "in_progress_generations": [],
                        "active_transaction_ids": [],
                        "removed_generations": [],
                        "removed_object_metadata": [],
                        "removed_object_blobs": [],
                        "removed_special_extents": [],
                        "removed_views": [],
                        "removed_root_artifacts": [],
                        "segments_dir": root.join("objects/segments"),
                        "segment_store_append_only": true,
                        "segment_compaction": "available",
                        "removed_segments": [],
                        "retained_segments": [],
                        "partially_live_segments": [],
                        "blocked_segments": [],
                        "bytes_reclaimed": 0,
                    })
                );
            }
            Some("retire-generation" | "set-retention" | "release-automatic") => {
                println!("{}", json!({"status": "passed"}))
            }
            _ => bail!("unexpected pool operation"),
        },
        "storage-host" => {
            if ["validate", "publish"].contains(&arguments[0].as_str()) {
                let count = data["host_validations"].as_u64().unwrap_or(0) + 1;
                data["host_validations"] = json!(count);
                let response = if count > 1 && !data["host_response_after_preflight"].is_null() {
                    &data["host_response_after_preflight"]
                } else {
                    &data["host_pool"]
                };
                println!("{response}");
            } else if arguments[0] == "bind-machine" {
                let load = |path: &Path| -> Result<Value> {
                    Ok(serde_json::from_slice(&fs::read(path)?)?)
                };
                let selection = load(&root.join("machine/selection.json"))?;
                let status = load(&root.join("machine/latest.json"))?;
                let release = Path::new(selection["release"].as_str().context("selected release")?);
                let generations = load(&release.join("staged.json"))?;
                let mut binding = json!({
                    "schema":"airlock.host-machine.v2", "system":data["host_pool"]["system"],
                    "generation":data["host_pool"]["generation"], "host_record":option(arguments, "--expected-record")?,
                    "selection":selection, "release_fingerprint":status["release_fingerprint"], "staged":generations
                });
                if let Some(staged) = data.get("saved_guest_override") {
                    binding["staged"] = staged.clone();
                }
                data["pending_boot_digest"] =
                    json!(airlock_nix_core::configuration::record_digest(&binding)?);
                println!(
                    "{}",
                    json!({"bound":data["host_pool"]["system"], "binding":binding})
                );
            } else if arguments[0] == "select" {
                let digest = option(arguments, "--binding")?;
                let latest: Value =
                    serde_json::from_slice(&fs::read(root.join("machine/latest.json"))?)?;
                let attempt = latest["id"].as_str().context("select attempt")?;
                let history: Value = serde_json::from_slice(&fs::read(
                    root.join("machine/transactions")
                        .join(attempt)
                        .join("status.json"),
                )?)?;
                ensure!(
                    data["pending_boot_digest"] == digest
                        && history["boot_binding"] == digest
                        && history == latest
                        && history["phase"] == "host-boot-selection",
                    "switch preceded its durable verified intent"
                );
            }
        }
        "storage-artifact" => {
            if data["artifact_error"] == true {
                println!(
                    "{}",
                    json!({"schema": "airlock.pool-artifact-error.v1", "error": "simulated storage rejection"})
                );
                std::process::exit(1);
            }
            println!(
                "{}",
                json!({"schema": "airlock.closure-store.admission.v1", "status": "passed", "activated": false})
            );
        }
        "nix-store" => {
            if arguments.iter().any(|value| value == "--add-root") {
                let link = Path::new(option(arguments, "--add-root")?);
                fs::create_dir_all(link.parent().context("GC root parent")?)?;
                if fs::symlink_metadata(link).is_ok() {
                    fs::remove_file(link)?;
                }
                symlink(last()?, link)?;
                println!("{target}", target = last()?);
            } else if arguments.iter().any(|value| value == "--print-live") {
                println!(
                    "{host}",
                    host = data["host_pool"]["system"].as_str().unwrap()
                );
            }
        }
        "qvm-shutdown" => {
            data["running"]
                .as_array_mut()
                .unwrap()
                .retain(|value| value != last().unwrap());
            // Model an independent administrator restarting the target before the next observation.
            if data["restart_after_shutdown"] == true {
                data["running"].as_array_mut().unwrap().push(json!(last()?));
            }
        }
        "qvm-start" => {
            ensure!(
                data["features"][last()?]["prohibit-start"]
                    .as_str()
                    .unwrap_or_default()
                    .is_empty(),
                "Qubes start prohibited"
            );
            let name = json!(last()?);
            let running = data["running"].as_array_mut().unwrap();
            if !running.contains(&name) {
                running.push(name);
            }
        }
        "qvm-prefs" => {
            if arguments.len() == 2
                && arguments[1] == "xid"
                && data["running"]
                    .as_array()
                    .unwrap()
                    .contains(&json!(arguments[0]))
            {
                println!("1");
            }
            if arguments.len() == 2 && arguments[1] == "uuid" {
                println!(
                    "{uuid}",
                    uuid = airlock_tests::peers::registration_uuid(&data, &arguments[0])
                );
            }
        }
        "qvm-tags" => {
            let name = &arguments[0];
            if data["tags"].is_null() {
                data["tags"] = json!({});
            }
            if data["tags"][name].is_null() {
                data["tags"][name] = json!([]);
            }
            let tags = data["tags"][name].as_array_mut().unwrap();
            match arguments[1].as_str() {
                "add" => {
                    let tag = json!(arguments[2]);
                    if !tags.contains(&tag) {
                        tags.push(tag);
                    }
                }
                "del" => tags.retain(|tag| tag != &arguments[2]),
                "list" => {
                    for tag in tags {
                        println!("{tag}", tag = tag.as_str().unwrap());
                    }
                }
                _ => bail!("unexpected tag operation"),
            }
        }
        "qrexec-client" => {
            let name = option(arguments, "-d")?;
            let command = last()?;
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
                fs::write(&path, serde_json::to_vec(&data)?)?;
                ensure!(remaining == 0, "{message}");
                return Ok(());
            }
            let generation = &data["selected"][name];
            println!(
                "{system}",
                system = data["reported_systems"][name].as_str().unwrap_or_else(|| {
                    data["generations"][format!("{name}:{generation}")]["system"]
                        .as_str()
                        .unwrap()
                })
            );
        }
        "airlock-setup-config" => {
            if let Ok(topology) = option(arguments, "--topology") {
                let topology: Value = serde_json::from_slice(&fs::read(topology)?)?;
                for (name, domain) in topology["domains"].as_object().context("fixture domains")? {
                    if domain["backend"]["type"] == "hermit" {
                        let artifact: airlock_nix_core::hermit_artifact::Descriptor =
                            serde_json::from_value(domain["backend"]["artifact"].clone())?;
                        data["features"][name] = json!({
                            "airlock-system-source":domain["backend"]["system"]["source"],
                            "airlock-hermit-artifact":serde_json::to_string(&artifact)?
                        });
                    }
                }
            }
            let output = std::env::var_os("AIRLOCK_LOG_DIR")
                .map(std::path::PathBuf::from)
                .unwrap_or_else(|| root.join("log"));
            let phase = if arguments.iter().any(|a| a == "--prepare-only") {
                "prepare-only"
            } else if arguments.iter().any(|a| a == "--finish-only") {
                "finish-only"
            } else {
                "all"
            };
            if phase == "prepare-only"
                && let Some(mapping) = data["staged_after_prepare"].as_object()
            {
                // Simulate a changed compatibility file after checked staging was captured.
                fs::write(
                    output
                        .parent()
                        .context("transaction directory")?
                        .join("staged.json"),
                    serde_json::to_vec(mapping)?,
                )?;
            }

            if phase == "finish-only"
                && let Some(mapping) = data["selected_after_setup"].as_object().cloned()
            {
                // External selection can drift after setup succeeded but before final verification.
                for (name, generation) in mapping {
                    data["selected"][&name] = generation.clone();
                    data["features"][&name]["airlock-store-generation"] =
                        json!(generation.to_string());
                }
            }

            // Qubes may save guest changes after the coordinator's initial cache comparison.
            if let Some(xml) = data["xml_during_setup"].as_str() {
                fs::write(root.join("qubes.xml"), xml)?;
            }
            setup_report(
                &output,
                Path::new(option(arguments, "--topology")?),
                phase,
                Path::new(
                    &std::env::var_os("AIRLOCK_FIXTURE_DOM0_BINARY")
                        .context("native dom0 binary")?,
                ),
                &data,
            )?;
        }
        "machine-lock-race" => {
            let binary =
                std::env::var_os("AIRLOCK_FIXTURE_DOM0_BINARY").context("native dom0 binary")?;
            let mut worker = Command::new(&binary)
                .args(["prepared-check", &arguments[0]])
                .stdout(std::process::Stdio::null())
                .stderr(std::process::Stdio::null())
                .spawn()?;
            let result = (|| -> Result<()> {
                for _ in 0..100 {
                    if root.join("machine/lock.owner.json").exists() {
                        break;
                    }
                    std::thread::sleep(Duration::from_millis(20));
                }
                let mut replies = Vec::new();
                for operation in ["status", "check"] {
                    let mut request = json!({"op": operation, "request_id": arguments[1]});
                    if operation == "check" {
                        request["revision"] = json!("e".repeat(40));
                        request["lock_hash"] = json!("b".repeat(64));
                    }
                    let mut frame = serde_json::to_vec(&request)?;
                    frame.push(b'\n');
                    let output = support::run(
                        Command::new(&binary).arg("review-control"),
                        Some(support::Input::bytes(frame)),
                        Duration::from_secs(5),
                    )?;
                    replies.push(serde_json::from_slice::<Value>(&output.stdout)?);
                }
                println!("{}", Value::Array(replies));
                Ok(())
            })();
            if result.is_err() {
                worker.kill()?;
            }
            ensure!(worker.wait()?.success(), "prepared validation failed");
            result?;
        }
        "systemctl" => {
            if arguments.first().map(String::as_str) == Some("show")
                && let Some(name) = last()?
                    .strip_prefix("airlock-boot-guest@")
                    .and_then(|name| name.strip_suffix(".service"))
            {
                let states = data["boot_unit_states"][name]
                    .as_array_mut()
                    .context("supply boot unit states for the scoped boot fixture")?;
                let state = states
                    .first()
                    .and_then(Value::as_str)
                    .context("boot unit state")?
                    .to_owned();
                if states.len() > 1 {
                    states.remove(0);
                }
                println!("ActiveState={state}");
                // An inactive unit may still have its submitted start job queued.
                println!(
                    "Job={job}",
                    job = if state == "inactive" {
                        "1 /fixture/job/1"
                    } else {
                        ""
                    }
                );
                if state == "active" && !data["running"].as_array().unwrap().contains(&json!(name))
                {
                    data["running"].as_array_mut().unwrap().push(json!(name));
                }
            }
        }
        "airlock-start-qube-ready" => {
            let topology: Value =
                serde_json::from_slice(&fs::read(arguments.get(1).context("boot topology")?)?)?;
            let domain = &topology["domains"][&arguments[0]];
            if domain["backend"]["artifact"]["authority"] == "normal" {
                let gui = domain["features"]["airlock-clipboard-authority"]
                    .as_str()
                    .context("clipboard GUI authority")?;
                ensure!(
                    data["running"].as_array().unwrap().contains(&json!(gui)),
                    "clipboard GUI authority must be running"
                );
            }
            if !data["running"]
                .as_array()
                .unwrap()
                .contains(&json!(arguments[0]))
            {
                data["running"]
                    .as_array_mut()
                    .unwrap()
                    .push(json!(arguments[0]));
            }
            if data["restart_gui_after_start"] == arguments[0] {
                data["xid_observations"] = json!({"sys-gui":[2]});
            }
        }
        "nix-env" => {}
        _ => bail!("unexpected machine peer {program}"),
    }
    // The concurrent validation driver must not overwrite data its child updated.
    if program != "machine-lock-race" {
        fs::write(path, serde_json::to_vec(&data)?)?;
        // A fixed command/target prefix still identifies the interruption boundary
        // when production carries additional checked identity arguments.
        let matches = |key: &str| {
            data[key] == program
                || data[key] == call
                || data[key]
                    .as_array()
                    .is_some_and(|prefix| row_prefix(&call, prefix))
        };
        if matches("crash_after") {
            // The inert peer runs only in the disposable namespace. Kill the actual coordinator,
            // after the external outcome was saved but before its phase can be acknowledged.
            let parent = rustix::process::getppid().context("fixture coordinator PID")?;
            rustix::process::kill_process(parent, rustix::process::Signal::KILL)?;
            std::process::exit(86);
        }
        ensure!(!matches("fail_after"), "simulated uncertain helper outcome");
    }
    Ok(())
}

/// Match an explicit fault-injection command prefix, including the exact named target when supplied.
fn row_prefix(call: &Value, prefix: &[Value]) -> bool {
    !prefix.is_empty()
        && call
            .as_array()
            .is_some_and(|arguments| arguments.starts_with(prefix))
}

/// Build an inert task set and let the production finalizer assemble the helper receipt.
pub(crate) fn setup_report(
    output: &Path,
    path: &Path,
    phase: &str,
    program: &Path,
    data: &Value,
) -> Result<()> {
    fs::create_dir_all(output)?;
    let mut report = json!({"schema":"airlock.setup-config.v1", "status":"passed",
        "restart_required":false, "unsupported_domains_count":0});
    let topology: Value = serde_json::from_slice(&fs::read(path)?)?;
    let run = std::env::var("AIRLOCK_SETUP_RUN_ID")?;
    let topology_hash = format!("{:x}", Sha256::digest(serde_json::to_vec(&topology)?));
    if matches!(phase, "prepare-only" | "all") {
        fs::write(output.join("rust-vm-actions.jsonl"), "")?;
        fs::write(output.join("rust-setup-helpers.jsonl"), "")?;
        fs::write(
            output.join("task-preparation.json"),
            serde_json::to_vec(&json!({
                "task":"preparation", "run_id":run, "topology_hash":topology_hash,
                "scope":"all", "mode":"apply", "status":"passed", "pending":false, "unsupported":0
            }))?,
        )?;
    }
    if phase == "all" {
        // Scoped boot supplies an effective topology containing just the applicable VMs.
        for domain in topology["domains"]
            .as_object()
            .context("fixture domains")?
            .keys()
        {
            for kind in ["configuration", "backend", "devices"] {
                fs::write(
                    output.join(format!("task-{domain}-{kind}.json")),
                    serde_json::to_vec(&json!({
                        "task":{"vm":{"domain":domain, "kind":kind}},
                        "run_id":run, "topology_hash":topology_hash, "scope":"single",
                        "mode":"apply", "status":"passed", "pending":false, "unsupported":0
                    }))?,
                )?;
            }
        }
    }
    report["topology"] = json!(path);
    for (key, value) in json!({"mode":"apply", "scope":"all", "phase":phase,
        "run_id":run, "topology_hash":topology_hash,
        "reason":"fixture completed", "live_actions":[], "restart_actions":[], "unsupported_domains":[]}).as_object().unwrap() {
        report[key] = value.clone();
    }
    for counter in [
        "templates_changed",
        "kernels_changed",
        "domains_changed",
        "prefs_changed",
        "features_changed",
        "services_changed",
        "devices_changed",
        "qrexec_policy_changed",
        "root_images_changed",
        "store_volumes_changed",
        "state_volumes_changed",
        "store_views_changed",
        "qubesd_restarts",
    ] {
        report[counter] = json!(0);
    }
    fs::write(
        output.join("setup-config.json"),
        serde_json::to_vec(&report)?,
    )?;
    let result = Command::new(program)
        .args(["setup-config", "finalize", "--result"])
        .arg(output.join("setup-config.json"))
        .output()?;
    ensure!(
        result.status.success(),
        "native report finalization: {error}",
        error = String::from_utf8_lossy(&result.stderr)
    );
    if let Some(overrides) = data["setup_report_override"].as_object() {
        let path = output.join("setup-config.json");
        let mut report: Value = serde_json::from_slice(&fs::read(&path)?)?;
        for (key, value) in overrides {
            report[key] = value.clone();
        }
        fs::write(path, serde_json::to_vec(&report)?)?;
    }
    Ok(())
}
