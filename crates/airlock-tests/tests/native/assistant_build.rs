//! Build orchestration must stop before sending artifacts when preflight, the builder or closure metadata fails.

use crate::common::{self, peers::Peers};
use airlock_tests::repository::{Repository, git};
use anyhow::Result;
use serde_json::json;
use sha2::{Digest, Sha256};
use std::{fs, os::unix::fs::PermissionsExt};

/// Run the installed native worker with isolated source, store and manifest paths.
fn command(peers: &Peers) -> Result<std::process::Command> {
    let mut command = peers.command(
        common::binary("AIRLOCK_VM_SERVICE_BIN", "airlock-vm-service")
            .to_str()
            .unwrap(),
    )?;
    command
        .arg("worker")
        .arg("--repo")
        .arg(peers.path("repo"))
        .arg("--state")
        .arg(peers.path("state"))
        .arg("--cache")
        .arg(peers.path("cache"))
        .arg("--store")
        .arg(peers.path("store"))
        .arg("--offline-inputs")
        .arg(peers.path("inputs.json"))
        .arg("--applications-binding")
        .arg(peers.path("applications.json"));
    Ok(command)
}

/// Populate the separate outputs of a built guest bundle in the private store.
fn guest_outputs(peers: &Peers) -> Result<serde_json::Value> {
    let object = |name: &str| format!("/nix/store/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa-{name}");
    let artifacts = json!({
        "domain": "usr-home", "system": object("test-system"),
        "root_source": format!("{root}/root.img", root = object("root")),
        "root_metadata": format!("{metadata}/root.json", metadata = object("root-metadata")),
        "closure_source": object("closure"), "kernel_name": "fixture-kernel"
    });
    let root = json!({
        "schema":"airlock.root-artifact.v1", "sha256":"a".repeat(64),
        "logical_bytes":4096, "payload_bytes":128,
        "format":"ext4", "boot_abi":"airlock.nix-closure-root.v1"
    });
    for (path, bytes) in [
        (
            object("guest-artifacts.json"),
            serde_json::to_vec(&artifacts)?,
        ),
        (
            artifacts["root_metadata"].as_str().unwrap().into(),
            serde_json::to_vec(&root)?,
        ),
        (
            artifacts["root_source"].as_str().unwrap().into(),
            vec![0; 4096],
        ),
        (
            format!("{closure}/store-paths", closure = object("closure")),
            format!("{system}\n", system = object("test-system")).into_bytes(),
        ),
    ] {
        let physical = peers.path("store").join(path.trim_start_matches('/'));
        fs::create_dir_all(physical.parent().unwrap())?;
        fs::write(physical, bytes)?;
    }
    Ok(root)
}

/// Fake only the build tools; Git identity, native failure propagation, metadata parsing and the sender barrier remain real.
fn setup(peers: &mut Peers, failure: &str, machine: &std::path::Path) -> Result<()> {
    fs::create_dir(peers.path("store"))?;
    let locked = json!({"type":"git","url":"https://example.invalid/applications",
        "dir":"crates","rev":"b".repeat(40),"narHash":"sha256-AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="});
    if !machine.join("application-revision").is_file() {
        fs::write(
            machine.join("application-revision"),
            format!("{revision}\n", revision = "b".repeat(40)),
        )?;
        fs::write(
            machine.join("flake.lock"),
            serde_json::to_vec(&json!({"root":"root","nodes":{
                "root":{"inputs":{"airlock-apps":"applications","nixpkgs":"packages"}},
                "packages":{"locked":{"type":"github","rev":"c".repeat(40),
                    "lastModified":1788531059,"narHash":"sha256-AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="}},
                "applications":{"locked":locked}
            }}))?,
        )?;
        git(machine, &["add", "application-revision", "flake.lock"])?;
        git(machine, &["commit", "-qm", "Select authoring source"])?;
    }
    let applications = "/nix/store/cccccccccccccccccccccccccccccccc-applications";
    fs::create_dir_all(
        peers
            .path("store")
            .join(applications.trim_start_matches('/')),
    )?;
    fs::write(
        peers.path("applications.json"),
        serde_json::to_vec(&json!({
            "schema":"airlock.authoring-applications.v1", "locked":locked, "applications":applications
        }))?,
    )?;
    guest_outputs(peers)?;
    if failure == "closure" {
        fs::remove_file(
            peers.path("store/nix/store/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa-closure/store-paths"),
        )?;
    }

    peers.rules(
        "make",
        json!([{"stdout": "path:/prepared-machine\n",
        "env":{"AIRLOCK_APPS":peers.path("store").join(applications.trim_start_matches('/')),
            "AIRLOCK_APPLICATION_REVISION":"b".repeat(40)}}]),
    )?;
    peers.rules(
        "stat",
        json!([{"contains": "%a", "stdout": "10000000\n"}, {"contains": "%S", "stdout": "4096\n"}]),
    )?;
    peers.rules("airlock-config-nix", json!([
        {"contains": "metadata", "exit": if failure == "preflight" {1} else {0}},
        {"contains": "path:/prepared-machine#nixosConfigurations.airlock-domain-usr-home.config.system.build.airlockGuestArtifacts", "exit": match failure {"build" => 23, "interrupt" => 130, _ => 0},
            "stdout": if failure == "json" {"{invalid"} else {"[{\"outputs\":{\"out\":\"/nix/store/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa-guest-artifacts.json\"}}]"}},
        {"contains": "build", "exit": match failure {"build" => 23, "interrupt" => 130, _ => 0},
            "stdout": if failure == "json" {"{invalid"} else {"[{\"outputs\":{\"out\":\"/nix/store/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa-test-system\"}}]"}},
        {"contains": "path-info", "stdout": "[{\"path\":\"/nix/store/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa-test-system\",\"narHash\":\"fixture\",\"narSize\":1,\"references\":[]}]"}
    ]))?;
    peers.rules(
        "qrexec-client-vm",
        json!([{"write": {"unexpected-send": "sent"}}]),
    )
}

/// Preflight/build/interruption/JSON/closure failures cannot cross the artifact sender boundary, even with partial valid-looking output.
#[test]
fn assistant_admission_stops_before_sending_on_failure() -> Result<()> {
    let source = Repository::new()?;
    let machine = source.root.join("airlock-machine");
    for failure in [
        "store-missing",
        "store-file",
        "preflight",
        "build",
        "interrupt",
        "json",
        "closure",
    ] {
        let mut peers = Peers::new()?;
        setup(&mut peers, failure, &machine)?;
        if matches!(failure, "store-missing" | "store-file") {
            fs::remove_dir_all(peers.path("store"))?;
            if failure == "store-file" {
                fs::write(peers.path("store"), b"not a mounted store")?;
            }
        }

        let mut command = command(&peers)?;
        command
            .args(["build", "admit", "usr-home"])
            .env("AIRLOCK_MACHINE_REPO", &machine)
            .env("AIRLOCK_MACHINE_BUILD_STATE", peers.path("state"))
            .env("AIRLOCK_CONFIG_NIX_STORE_ROOT", peers.path("store"));
        let result = common::run(&mut command, None)?;
        assert!(!result.status.success(), "{failure}");
        assert!(!peers.path("unexpected-send").exists());
        if matches!(failure, "store-missing" | "store-file") {
            assert!(peers.calls()?.is_empty());
            assert!(
                String::from_utf8_lossy(&result.stderr)
                    .contains("private Nix store root is missing or not a directory")
            );
        }
        if failure != "closure" {
            assert!(!peers.calls()?.iter().any(|call| {
                call["args"]
                    .as_array()
                    .unwrap()
                    .contains(&json!("path-info"))
            }));
        }
        if failure == "build" {
            assert_eq!(result.status.code(), Some(23));
        }
        if failure == "interrupt" {
            assert_eq!(result.status.code(), Some(130));
        }
    }
    Ok(())
}

/// Offline builds preserve protected mount permissions, pass exact pinned inputs and reject a changed lock.
#[test]
fn assistant_offline_build_binds_input_lock() -> Result<()> {
    let source = Repository::new()?;
    let machine = source.root.join("airlock-machine");
    let mut peers = Peers::new()?;
    setup(&mut peers, "", &machine)?;
    let input = "/nix/store/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa-source";
    fs::create_dir_all(peers.path("store").join(input.trim_start_matches('/')))?;
    fs::set_permissions(peers.path("store"), fs::Permissions::from_mode(0o555))?;
    let hash = format!(
        "{hash:x}",
        hash = Sha256::digest(fs::read(machine.join("flake.lock"))?)
    );
    fs::create_dir(
        peers
            .path("store")
            .join(input.trim_start_matches('/'))
            .join("crates"),
    )?;
    let mut manifest = json!({"schema": "airlock.sys-agent-offline-inputs.v1", "lock_hash": hash,
        "inputs": {"nixpkgs": input, "airlock-apps":format!("{input}/crates")}});
    fs::write(peers.path("inputs.json"), serde_json::to_vec(&manifest)?)?;
    let execute = || -> Result<airlock_vm_service::support::Output> {
        let mut command = command(&peers)?;
        command
            .args(["build", "build", "--offline"])
            .env("AIRLOCK_MACHINE_REPO", &machine)
            .env("AIRLOCK_MACHINE_BUILD_STATE", peers.path("state"))
            .env("AIRLOCK_CONFIG_NIX_STORE_ROOT", peers.path("store"));
        common::run(&mut command, None)
    };
    assert_eq!(
        String::from_utf8(execute()?.checked()?)?.trim(),
        "/nix/store/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa-test-system"
    );
    let store_mode = fs::metadata(peers.path("store"))?.permissions().mode() & 0o777;
    fs::set_permissions(peers.path("store"), fs::Permissions::from_mode(0o755))?;
    assert_eq!(
        store_mode, 0o555,
        "preflight must preserve the builder service's protected mount hierarchy"
    );

    let calls = peers.calls()?;
    let args = calls
        .iter()
        .find(|call| call["args"].as_array().unwrap().contains(&json!("build")))
        .unwrap()["args"]
        .as_array()
        .unwrap();
    for option in [
        "--offline",
        "--no-write-lock-file",
        "--override-input",
        "nixpkgs",
        &format!(
            "path:{input}?rev={revision}&narHash=sha256-AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA%3D&lastModified=1788531059",
            revision = "c".repeat(40)
        ),
        &format!(
            "path:{input}?rev={revision}&narHash=sha256-AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA%3D&dir=crates",
            revision = "b".repeat(40)
        ),
    ] {
        assert!(args.contains(&json!(option)));
    }
    manifest["inputs"]["airlock-apps"] = json!(input);
    fs::write(peers.path("inputs.json"), serde_json::to_vec(&manifest)?)?;
    let mismatch = execute()?;
    assert!(!mismatch.status.success());
    assert!(String::from_utf8_lossy(&mismatch.stderr).contains("directory mismatch"));

    manifest["lock_hash"] = json!("b".repeat(64));
    fs::write(peers.path("inputs.json"), serde_json::to_vec(&manifest)?)?;
    let count = calls
        .iter()
        .filter(|call| call["command"] == "airlock-config-nix")
        .count();
    let failure = execute()?;
    assert!(!failure.status.success());
    assert!(
        String::from_utf8_lossy(&failure.stderr).contains("differs from the image offline inputs")
    );
    assert_eq!(
        peers
            .calls()?
            .iter()
            .filter(|call| call["command"] == "airlock-config-nix")
            .count(),
        count
    );
    assert!(!git(&machine, &["rev-parse", "HEAD"])?.is_empty());
    Ok(())
}

/// The offline application operation only realizes the selected personal profile.
/// Neither a source mismatch nor a non-personal target may reach evaluation.
#[test]
fn offline_application_job_returns_one_profile_without_admission() -> Result<()> {
    let source = Repository::new()?;
    let machine = source.root.join("airlock-machine");
    let mut peers = Peers::new()?;
    setup(&mut peers, "", &machine)?;
    let revision = git(&machine, &["rev-parse", "HEAD"])?;
    let hash = format!(
        "{hash:x}",
        hash = Sha256::digest(fs::read(machine.join("flake.lock"))?)
    );
    let input = "/nix/store/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa-source";
    fs::create_dir_all(peers.path("store").join(input.trim_start_matches('/')))?;
    fs::write(
        peers.path("inputs.json"),
        serde_json::to_vec(&json!({
            "schema": "airlock.sys-agent-offline-inputs.v1", "lock_hash": hash,
            "inputs": {"nixpkgs": input}
        }))?,
    )?;
    let drv = "/nix/store/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa-applications.drv";
    let output = "/nix/store/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa-airlock-applications-v1";
    peers.rules("airlock-config-nix", json!([
        {"contains":"metadata"},
        {"contains":"path:/prepared-machine#nixosConfigurations.airlock-qemu-lab-domain-usr-home.config.system.build.airlockApplicationRoots","stdout":drv},
        {"contains":format!("{drv}^out"),"stdout":json!([{"outputs":{"out":output}}]).to_string()}
    ]))?;
    let run = |target: &str, commit: &str| {
        let mut command = command(&peers)?;
        command
            .args(["build", "applications", "qemu-lab", target, commit, &hash])
            .env("AIRLOCK_MACHINE_REPO", &machine);
        common::run(&mut command, None)
    };
    assert!(!run("sys-ctrl", &revision)?.status.success());
    assert!(!run("usr-home", &"a".repeat(40))?.status.success());
    assert!(peers.calls()?.is_empty());
    assert_eq!(
        String::from_utf8(run("usr-home", &revision)?.checked()?)?.trim(),
        output
    );
    for call in peers
        .calls()?
        .iter()
        .filter(|c| c["command"] == "airlock-config-nix")
    {
        assert!(
            call["args"]
                .as_array()
                .unwrap()
                .contains(&json!("--offline"))
        );
    }
    assert!(!peers.path("unexpected-send").exists());
    Ok(())
}

/// The native store adapter preserves explicit overrides but refuses implicit fallback from a worker's pinned store.
#[test]
fn native_worker_store_selection_preserves_pinned_boundary() -> Result<()> {
    let mut peers = Peers::new()?;
    peers.rules("upstream-nix", json!([{"stdout":"selected\n"}]))?;
    let native = common::binary("AIRLOCK_VM_SERVICE_BIN", "airlock-vm-service");
    let execute = |pinned: bool, explicit: bool| -> Result<airlock_vm_service::support::Output> {
        let mut command = peers.command(native.to_str().unwrap())?;
        command
            .arg("nix")
            .arg("--executable")
            .arg(peers.path("bin/upstream-nix"))
            .arg("--root")
            .arg(peers.path("store"));
        if pinned {
            command.arg("--pinned");
        }
        command.arg("--");
        if explicit {
            command.args(["--store", "/explicit-alternate-store"]);
        }
        command.arg("--version");
        common::run(&mut command, None)
    };
    assert!(!execute(true, false)?.status.success());
    assert!(peers.calls()?.is_empty());
    execute(true, true)?.checked()?;
    let explicit = peers.calls()?;
    assert!(
        explicit[0]["args"]
            .as_array()
            .unwrap()
            .contains(&json!("/explicit-alternate-store"))
    );
    execute(false, false)?.checked()?;
    assert!(peers.path("store").is_dir());
    let calls = peers.calls()?;
    assert!(
        calls.last().unwrap()["args"]
            .as_array()
            .unwrap()
            .contains(&json!(peers.path("store")))
    );
    Ok(())
}

/// The real worker sends complete immutable artifacts and refuses a rootless or substituted receipt.
#[test]
fn assistant_admission_binds_boot_artifacts() -> Result<()> {
    let source = Repository::new()?;
    let machine = source.root.join("airlock-machine");
    let mut peers = Peers::new()?;
    setup(&mut peers, "", &machine)?;
    let root = guest_outputs(&peers)?;
    let invalid = common::run(
        command(&peers)?
            .args(["build", "admit", "dom0"])
            .env("AIRLOCK_MACHINE_REPO", &machine),
        None,
    )?;
    assert!(!invalid.status.success());
    assert!(peers.calls()?.is_empty());
    peers.rules(
        "installed-compiler",
        json!([{ "stdout": "path:/prepared-machine\n" }]),
    )?;
    let revision = git(&machine, &["rev-parse", "HEAD"])?;
    let lock = format!(
        "{digest:x}",
        digest = Sha256::digest(fs::read(machine.join("flake.lock"))?)
    );
    let mut receipt = json!({
        "schema":"airlock.closure-store.admission.v1", "status":"passed", "transport":"qrexec",
        "domain":"usr-home", "generation":2, "current_generation":1,
        "activated":false, "retained":true, "manifest":"/var/lib/airlock/generation.json",
        "system":"/nix/store/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa-test-system",
        "root_source":"/nix/store/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa-root/root.img",
        "root_artifact":root, "kernel_name":"fixture-kernel", "closure_hash":"b".repeat(64),
        "source_revision":revision, "lock_hash":lock
    });
    let respond = |peers: &mut Peers, receipt: &serde_json::Value| {
        peers.rules("qrexec-client-vm", json!([{
            "inventory_reply":{"schema":"airlock.pool-artifact-request.v2", "missing":[], "missing_root":false,
                "reused_tree_hashes":{"/nix/store/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa-test-system":"c".repeat(64)}},
            "stdout":format!("{receipt}\n")
        }]))
    };
    let execute = |peers: &Peers| -> Result<airlock_vm_service::support::Output> {
        common::run(
            command(peers)?
                .arg("--compiler")
                .arg(peers.path("bin/installed-compiler"))
                .args(["build", "admit", "usr-home"])
                .env("AIRLOCK_MACHINE_REPO", &machine),
            None,
        )
    };
    respond(&mut peers, &receipt)?;
    let accepted: airlock_nix_core::admission::AdmissionReceipt =
        serde_json::from_slice(&execute(&peers)?.checked()?)?;
    accepted.evidence()?;
    let path = accepted.diagnostics["receipt_path"].as_str().unwrap();
    let stored: serde_json::Value = serde_json::from_slice(&fs::read(path)?)?;
    assert_eq!(stored, serde_json::to_value(&accepted)?);
    let calls = peers.calls()?;
    assert!(!calls.iter().any(|call| call["command"] == "make"));
    let send = calls
        .iter()
        .find(|call| call["command"] == "qrexec-client-vm")
        .unwrap();
    assert_eq!(
        send["args"],
        json!(["dom0", "airlock.Pool.AdmitIncremental+usr-home"])
    );
    let inventory = peers.read("inventory.json")?;
    assert_eq!(inventory["root_source"], receipt["root_source"]);
    assert_eq!(inventory["root_artifact"], receipt["root_artifact"]);
    assert_eq!(
        inventory["closure_source"],
        "/nix/store/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa-closure"
    );
    assert_eq!(inventory["kernel_name"], "fixture-kernel");

    let mut substituted = receipt.clone();
    substituted["generation_reused"] = json!(true);
    substituted["source_revision"] = json!("c".repeat(40));
    respond(&mut peers, &substituted)?;
    assert!(!execute(&peers)?.status.success());
    assert_eq!(fs::read_dir(peers.path("state/admissions"))?.count(), 1);

    // A compiler cache miss must use the normal source-owned preparation path.
    peers.rules("installed-compiler", json!([{ "stdout": "" }]))?;
    receipt["root_artifact"] = serde_json::Value::Null;
    respond(&mut peers, &receipt)?;
    assert!(!execute(&peers)?.status.success());
    assert!(peers.calls()?.iter().any(|call| call["command"] == "make"));

    // Malformed build metadata fails before another transfer, even if a sender would accept it.
    fs::write(
        peers.path("store/nix/store/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa-root-metadata/root.json"),
        "{}",
    )?;
    let before = peers.calls()?.len();
    assert!(!execute(&peers)?.status.success());
    assert!(
        !peers.calls()?[before..]
            .iter()
            .any(|call| call["command"] == "qrexec-client-vm")
    );
    // A retired worker's store-only output needs the controller's lease binding.
    let descriptor = "/nix/store/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa-guest-artifacts.json";
    let physical = peers.path("store").join(descriptor.trim_start_matches('/'));
    let mut store_only: serde_json::Value = serde_json::from_slice(&fs::read(&physical)?)?;
    store_only["root_metadata"] = serde_json::Value::Null;
    fs::write(&physical, serde_json::to_vec(&store_only)?)?;
    fs::remove_file(peers.path("store/nix/store/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa-root/root.img"))?;
    receipt["root_artifact"] = inventory["root_artifact"].clone();
    respond(&mut peers, &receipt)?;
    let retained = json!({"domain":"usr-home","system":receipt["system"],"source":receipt["root_source"],
        "artifact":receipt["root_artifact"],"kernel":receipt["kernel_name"]});
    let admit = |hint: &serde_json::Value| {
        common::run(
            command(&peers)?.args([
                "build",
                "admit-result",
                "usr-home",
                descriptor,
                &revision,
                &lock,
                &hint.to_string(),
            ]),
            None,
        )
    };
    let before = peers.calls()?.len();
    assert!(!admit(&serde_json::Value::Null)?.status.success());
    assert_eq!(peers.calls()?.len(), before);
    admit(&retained)?.checked()?;
    assert_eq!(peers.read("inventory.json")?, inventory);
    Ok(())
}

/// Image inputs avoid fetching; a changed approved pin reaches Cargo as the new
/// store source. Missing or substituted source cannot fall back to image code.
#[test]
fn assistant_selects_the_pinned_application_source() -> Result<()> {
    let source = Repository::new()?;
    let machine = source.root.join("airlock-machine");
    let mut peers = Peers::new()?;
    setup(&mut peers, "", &machine)?;
    // Match NixOS's installed /etc entry rather than only a regular-file fixture.
    let binding = peers.path("installed-applications.json");
    fs::rename(peers.path("applications.json"), &binding)?;
    std::os::unix::fs::symlink(&binding, peers.path("applications.json"))?;
    let execute = |peers: &Peers| -> Result<airlock_vm_service::support::Output> {
        common::run(
            command(peers)?
                .args(["build", "preflight"])
                .env("AIRLOCK_MACHINE_REPO", &machine),
            None,
        )
    };
    let original: serde_json::Value = serde_json::from_slice(&execute(&peers)?.checked()?)?;
    assert_eq!(original["application_source_from_image"], true);
    assert!(
        !peers
            .calls()?
            .iter()
            .any(|call| call["args"].as_array().unwrap().contains(&json!("eval")))
    );

    let revision = "d".repeat(40);
    fs::write(
        machine.join("application-revision"),
        format!("{revision}\n"),
    )?;
    let mut lock: serde_json::Value =
        serde_json::from_slice(&fs::read(machine.join("flake.lock"))?)?;
    lock["nodes"]["applications"]["locked"]["rev"] = json!(revision);
    fs::write(machine.join("flake.lock"), serde_json::to_vec(&lock)?)?;
    git(&machine, &["commit", "-qam", "Update authoring library"])?;

    let fetched = "/nix/store/ffffffffffffffffffffffffffffffff-updated-source";
    let workspace = peers
        .path("store")
        .join(fetched.trim_start_matches('/'))
        .join("crates");
    fs::create_dir_all(&workspace)?;
    peers.rules(
        "make",
        json!([{"stdout":"path:/prepared-machine\n",
        "env":{"AIRLOCK_APPS":workspace,"AIRLOCK_PREPARED_APPLICATIONS":workspace,
            "AIRLOCK_APPLICATION_REVISION":revision}}]),
    )?;
    let resolved = json!({"path":fetched,"rev":revision,
        "narHash":"sha256-AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="});
    peers.rules(
        "airlock-config-nix",
        json!([
            {"contains":"eval","stdout":serde_json::to_string(&resolved)?},
            {"contains":"build","stdout":""}, {"contains":"metadata","stdout":"{}"}
        ]),
    )?;
    let updated: serde_json::Value = serde_json::from_slice(&execute(&peers)?.checked()?)?;
    assert_eq!(updated["application_source_from_image"], false);
    assert_eq!(updated["application_source"], json!(workspace));
    assert_eq!(updated["application_revision"], revision);
    assert!(!fs::read_dir(peers.path("state"))?.any(|entry| {
        entry
            .unwrap()
            .file_name()
            .to_string_lossy()
            .starts_with("application-source-")
    }));

    let mut substituted = resolved.clone();
    substituted["narHash"] = json!("different");
    for reply in [
        json!({"contains":"eval","exit":1,"stderr":"source unavailable"}),
        json!({"contains":"eval","stdout":serde_json::to_string(&substituted)?}),
    ] {
        peers.rules("airlock-config-nix", json!([reply]))?;
        let before = peers.calls()?.len();
        assert!(!execute(&peers)?.status.success());
        assert!(
            !peers.calls()?[before..]
                .iter()
                .any(|call| call["command"] == "make")
        );
    }

    fs::write(
        machine.join("application-revision"),
        format!("{revision}\n{padding}", padding = " ".repeat(128)),
    )?;
    git(
        &machine,
        &["commit", "-qam", "Reject oversized application pin"],
    )?;
    let before = peers.calls()?.len();
    let oversized = execute(&peers)?;
    assert!(!oversized.status.success());
    assert!(String::from_utf8_lossy(&oversized.stderr).contains("exceeds its size limit"));
    assert_eq!(peers.calls()?.len(), before);

    fs::write(
        machine.join("application-revision"),
        format!("{revision}\n", revision = "f".repeat(40)),
    )?;
    git(
        &machine,
        &["commit", "-qam", "Select mismatched application pin"],
    )?;
    let before = peers.calls()?.len();
    let rejected = execute(&peers)?;
    assert!(!rejected.status.success());
    assert!(
        String::from_utf8_lossy(&rejected.stderr)
            .contains("differs from the locked application source")
    );
    assert_eq!(peers.calls()?.len(), before);
    Ok(())
}

/// Exercise the actual Nix fetcher, JSON response, private-store mapping and GC
/// root through the production worker. Only the compiler response is inert.
#[test]
#[ignore = "requires explicitly prepared Nix and AIRLOCK_NIX_ROOT; fetches a local Git fixture only"]
fn external_tool_application_source_selection_uses_nix() -> Result<()> {
    use anyhow::{Context, ensure};
    use std::{path::PathBuf, process::Command};

    let store = PathBuf::from(std::env::var_os("AIRLOCK_NIX_ROOT").context("guarded Nix store")?);
    ensure!(
        store.is_absolute() && store != std::path::Path::new("/"),
        "select the guarded store"
    );
    let source = Repository::new()?;
    let machine = source.root.join("airlock-machine");
    let mut peers = Peers::new()?;
    let repository = peers.path("applications");
    fs::create_dir_all(repository.join("crates"))?;
    fs::write(repository.join("crates/Cargo.toml"), "[workspace]\n")?;
    fs::write(
        repository.join("crates/flake.nix"),
        "{ outputs = { self }: {}; }\n",
    )?;
    git(&repository, &["init", "--quiet"])?;
    git(&repository, &["add", "."])?;
    git(
        &repository,
        &[
            "-c",
            "user.name=Fixture",
            "-c",
            "user.email=fixture@example.invalid",
            "commit",
            "-qm",
            "Source fixture",
        ],
    )?;
    let revision = git(&repository, &["rev-parse", "HEAD"])?;
    let url = format!(
        "git+file://{path}?rev={revision}&dir=crates",
        path = repository.display()
    );
    let observed: serde_json::Value = serde_json::from_slice(
        &common::run(
            Command::new("nix").arg("--store").arg(&store).args([
                "flake",
                "metadata",
                "--json",
                "--no-write-lock-file",
                &url,
            ]),
            None,
        )?
        .checked()?,
    )?;
    fs::write(
        machine.join("application-revision"),
        format!("{revision}\n"),
    )?;
    // Metadata includes Nix's internal fetcher-cache flag; its lock writer omits it.
    let mut locked = observed["locked"].clone();
    locked
        .as_object_mut()
        .context("Nix locked source")?
        .remove("__final");
    fs::write(
        machine.join("flake.lock"),
        serde_json::to_vec(&json!({"version":7,"root":"root","nodes":{
            "root":{"inputs":{"airlock-apps":"apps"}},"apps":{"flake":false,"locked":locked}
        }}))?,
    )?;
    git(&machine, &["add", "application-revision", "flake.lock"])?;
    git(&machine, &["commit", "-qm", "Select exact local source"])?;

    let fetched: airlock_nix_core::store_path::StorePath = observed["path"]
        .as_str()
        .context("Nix source path")?
        .parse()?;
    let applications = store
        .join(fetched.as_str().trim_start_matches('/'))
        .join("crates");
    peers.rules("installed-compiler", json!([{
        "env":{"AIRLOCK_APPS":applications,"AIRLOCK_PREPARED_APPLICATIONS":applications,"AIRLOCK_APPLICATION_REVISION":revision},
        "stdout":format!("path:{path}\n", path=applications.display())
    }]))?;
    let nix = std::env::split_paths(&std::env::var_os("PATH").context("native tool PATH")?)
        .map(|path| path.join("nix"))
        .find(|path| path.is_file())
        .context("prepared Nix executable")?;
    std::os::unix::fs::symlink(nix, peers.path("bin/airlock-config-nix"))?;
    let result: serde_json::Value = serde_json::from_slice(
        &common::run(
            command(&peers)?
                .arg("--compiler")
                .arg(peers.path("bin/installed-compiler"))
                .args(["build", "preflight"])
                .env("AIRLOCK_MACHINE_REPO", &machine)
                .env("AIRLOCK_CONFIG_NIX_STORE_ROOT", &store)
                .env("NIX_REMOTE", &store),
            None,
        )?
        .checked()?,
    )?;
    assert_eq!(result["application_revision"], revision);
    assert_eq!(result["application_source"], json!(applications));
    assert_eq!(result["application_source_from_image"], false);
    assert!(!fs::read_dir(peers.path("state"))?.any(|entry| {
        entry
            .unwrap()
            .file_name()
            .to_string_lossy()
            .starts_with("application-source-")
    }));
    Ok(())
}
