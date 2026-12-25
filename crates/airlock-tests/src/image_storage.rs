//! Image storage peers expose finite device observations and validate bind-mount cleanup.

use anyhow::{Context, Result, bail, ensure};
use serde_json::json;
use std::{fs, io::Write, path::Path, process::Command};

pub(super) fn erofs(args: &[String]) -> Result<()> {
    if let Some(path) = std::env::var_os("AIRLOCK_TEST_EROFS_CALLS") {
        airlock_tests::peers::append(Path::new(&path), &json!(args))?;
    }

    let output = match args {
        [_, mode, _, _, _, _, output] if mode == "--tar=i" => {
            // The cache builder streams an ordinary tar archive. Consume it as
            // mkfs does, including the padding beyond the first zero header.
            let mut archive = tar::Archive::new(std::io::stdin().lock());
            let mut count = 0;
            for entry in archive.entries()? {
                entry?.path()?;
                count += 1;
            }
            ensure!(count > 0, "empty EROFS input archive");
            std::io::copy(&mut archive.into_inner(), &mut std::io::sink())?;
            output
        }
        [.., output, _] => output,
        _ => bail!("missing EROFS output and source"),
    };
    fs::write(output, b"index fixture")?;
    Ok(())
}

pub(super) fn mapper(fixture: &Path, args: &[String]) -> Result<()> {
    let report: serde_json::Value = serde_json::from_slice(&fs::read(fixture)?)?;
    if let Some(name) = report["defer"].as_str()
        && args == ["remove", "--deferred", name]
    {
        // Acknowledgement leaves the fixture's mapper in the next inventory.
        return Ok(());
    }
    ensure!(
        args.first().is_some_and(|arg| arg == "info"),
        "unexpected mapper mutation: {args:?}"
    );
    std::io::stdout().write_all(report["stdout"].as_str().unwrap_or("").as_bytes())?;
    std::io::stderr().write_all(report["stderr"].as_str().unwrap_or("").as_bytes())?;
    if report["signal"].as_bool() == Some(true) {
        // A child killed mid-query must not turn partially captured output into absence.
        rustix::process::kill_process(rustix::process::getpid(), rustix::process::Signal::TERM)?;
    }
    std::process::exit(report["exit"].as_i64().unwrap_or(0) as i32)
}

pub(super) fn storage(args: &[String]) -> Result<()> {
    let request: serde_json::Value = if args.iter().any(|arg| arg == "verify-handoff") {
        json!({})
    } else {
        serde_json::from_reader(std::io::stdin())?
    };
    airlock_tests::peers::append(
        Path::new(&std::env::var_os("AIRLOCK_TEST_IMAGE_CALLS").context("peer log")?),
        &json!({"args":args,"request":request}),
    )?;
    let response = if args.iter().any(|arg| arg == "verify-handoff") {
        json!({"schema":"airlock.boot-handoff.v1", "status":"passed", "generations":{"usr-home":7}})
    } else if args.iter().any(|arg| arg == "inspect-prepared") {
        json!({
            "domain": "usr-home-runtime-store",
            "system": request["system"],
            "root_source": request["root_source"],
            "source": "/nix/store/cccccccccccccccccccccccccccccccc-descriptors/usr-home",
            "kernel_name": request["kernel_name"],
            "mode": "shared-closure", "device": "/dev/xvde", "blob_device": "/dev/xvdf",
            "mountpoint": "/nix/store", "view_backend": "erofs-objectmap",
            "manifest": "/pool/manifest.json", "metadata_image": "/view.img", "blob_logical_size": 4096,
            "view_size": 4096,
            "root_image": std::env::var("AIRLOCK_TEST_IMAGE_ROOT")?,
            "generation": 7,
            "root_artifact": {
                "sha256": "a".repeat(64),
                "schema": "airlock.root-artifact.v1", "format": "ext4",
                "boot_abi": "airlock.nix-closure-root.v1",
                "logical_bytes": 4096, "payload_bytes": 4096
            },
            "closure_hash": "b".repeat(64),
            "view_image": "/view.img",
            "blob_map": "/blob.map"
        })
    } else if args.iter().any(|arg| arg == "image-volumes") {
        let volumes = ["store", "store-data"].map(|name| {
            let mut config = json!({
                "name":name,"pool":"airlock-closure",
                "vid":format!("domains/usr-home-runtime-store/generations/7/{name}"),
                "rw":false,"save_on_stop":true,"snap_on_start":false,
                "source":null,"revisions_to_keep":0,"domain_name":"usr-home-runtime-store",
                "generation":"7","closure_hash":"b".repeat(64),
                "manifest_path":"/pool/manifest.json","size":4096,
            });
            if name == "store" {
                config["view_kind"] = json!("metadata-image");
                config["view_path"] = json!("/view.img");
            } else {
                config["view_kind"] = json!("erofs-blob-map");
                config["blob_map_path"] = json!("/blob.map");
                config["blob_logical_size"] = json!(4096);
            }
            config
        });
        json!(volumes)
    } else if args.iter().any(|arg| arg == "verify-snapshot") {
        ensure!(
            std::env::var("AIRLOCK_TEST_IMAGE_DAMAGE").as_deref() != Ok("snapshot"),
            "snapshot rejected"
        );
        json!({})
    } else {
        bail!("unexpected image storage operation");
    };
    println!("{response}");

    Ok(())
}

pub(super) fn recover_mounted(args: &[String]) -> Result<()> {
    let [source, target, program, pool, options @ ..] = args else {
        bail!("expected bind source, target, service and storage pool");
    };
    let operation = match options {
        [] => "recover",
        [operation] if matches!(operation.as_str(), "recover" | "gc") => operation.as_str(),
        _ => bail!("invalid cleanup fixture operation"),
    };
    ensure!(
        Command::new("mount")
            .args(["--bind", source, target])
            .status()?
            .success(),
        "mount failed"
    );
    let result = Command::new(program)
        .args(["storage", "pool", operation, "--pool-root", pool])
        .output();
    let visible = fs::read_to_string(Path::new(target).join("sentinel"));
    let unmounted = Command::new("umount").arg(target).status()?;
    let result = result?;
    ensure!(unmounted.success(), "unmount failed");
    ensure!(
        visible? == "preserve mounted bytes",
        "mounted path lost its contents"
    );
    ensure!(!result.status.success(), "mounted cleanup tree was removed");
    ensure!(
        String::from_utf8_lossy(&result.stderr).contains("refusing cleanup of mounted path")
            || String::from_utf8_lossy(&result.stdout).contains("refusing cleanup of mounted path"),
        "unexpected rejection: {result:?}"
    );
    ensure!(
        fs::read_to_string(Path::new(source).join("sentinel"))? == "preserve mounted bytes",
        "mounted bytes changed"
    );

    Ok(())
}
