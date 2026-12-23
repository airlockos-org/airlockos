//! Domain storage selection, pool lookups and host boot binding.

use super::{option, target};
use anyhow::{Context, Result, bail, ensure};
use serde_json::{Value, json};
use std::os::unix::fs::symlink;
use std::{fs, path::Path};

pub(super) fn domain(root: &Path, data: &mut Value, arguments: &[String]) -> Result<()> {
    match arguments.first().map(String::as_str) {
        Some("verify-native-volumes") => {
            println!("{}", json!({"native_volume_isolation":"passed"}))
        }
        Some("ensure-store") => install(root, data, arguments)?,
        _ => bail!("unexpected domain storage operation"),
    }
    Ok(())
}

fn install(root: &Path, data: &mut Value, arguments: &[String]) -> Result<()> {
    let name = arguments.get(1).context("domain name")?;
    let generation = json!(requested_generation(name, arguments)?);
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
    data["store_install_count"] = json!(data["store_install_count"].as_u64().unwrap_or(0) + 1);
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
        super::save(root, data)?;
        bail!("simulated lost store-install reply");
    }
    println!("{receipt}");

    Ok(())
}

fn requested_generation(name: &str, arguments: &[String]) -> Result<u64> {
    let staged = if let Some(path) = std::env::var_os("AIRLOCK_STAGED_GENERATIONS") {
        let staged: Value = serde_json::from_slice(&fs::read(path)?)?;
        staged
            .get(name)
            .map(|value| {
                value
                    .as_u64()
                    .or_else(|| value.as_str()?.parse().ok())
                    .context("invalid fixture generation")
            })
            .transpose()?
    } else {
        None
    };
    let explicit = if arguments.iter().any(|arg| arg == "--generation") {
        Some(
            option(arguments, "--generation")?
                .parse::<u64>()
                .context("invalid requested generation")?,
        )
    } else {
        None
    };
    if let (Some(requested), Some(selected)) = (explicit, staged) {
        ensure!(
            requested == selected,
            "staged generation differs from request"
        );
    }
    explicit.or(staged).context("missing fixture generation")
}

pub(super) fn pool(data: &Value, arguments: &[String]) -> Result<()> {
    match arguments.first().map(String::as_str) {
        Some("find-generation") => find(data, arguments)?,
        Some("gc") => gc(arguments)?,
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
        Some("retire-generation" | "set-retention" | "release-automatic") => {
            println!("{}", json!({"status": "passed"}))
        }
        _ => bail!("unexpected pool operation"),
    }
    Ok(())
}

fn find(data: &Value, arguments: &[String]) -> Result<()> {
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

    Ok(())
}

fn gc(arguments: &[String]) -> Result<()> {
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

    Ok(())
}

pub(super) fn host(root: &Path, data: &mut Value, arguments: &[String]) -> Result<()> {
    let action = arguments.first().context("host action")?.as_str();
    if matches!(action, "validate" | "publish") {
        let count = data["host_validations"].as_u64().unwrap_or(0) + 1;
        data["host_validations"] = json!(count);
        let response = if count > 1 && !data["host_response_after_preflight"].is_null() {
            &data["host_response_after_preflight"]
        } else {
            &data["host_pool"]
        };
        println!("{response}");
    } else if action == "bind-machine" {
        let load = |path: &Path| -> Result<Value> { Ok(serde_json::from_slice(&fs::read(path)?)?) };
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
    } else if action == "select" {
        let digest = option(arguments, "--binding")?;
        let latest: Value = serde_json::from_slice(&fs::read(root.join("machine/latest.json"))?)?;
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

    Ok(())
}

pub(super) fn artifact(data: &Value) -> Result<()> {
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

    Ok(())
}

pub(super) fn nix_store(data: &Value, arguments: &[String]) -> Result<()> {
    if arguments.iter().any(|value| value == "--add-root") {
        let link = Path::new(option(arguments, "--add-root")?);
        fs::create_dir_all(link.parent().context("GC root parent")?)?;
        if fs::symlink_metadata(link).is_ok() {
            fs::remove_file(link)?;
        }
        symlink(target(arguments)?, link)?;
        println!("{target}", target = target(arguments)?);
    } else if arguments.iter().any(|value| value == "--print-live") {
        println!(
            "{host}",
            host = data["host_pool"]["system"]
                .as_str()
                .context("host system")?
        );
    }

    Ok(())
}
