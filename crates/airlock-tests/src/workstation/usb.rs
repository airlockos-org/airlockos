//! The simulated USB helper observes the selected sources independently of the build peer.
//! No real device is opened, even when the entire provisioning handshake succeeds.

use crate::option;
use airlock_tests::repository::git;
use anyhow::{Context, Result, ensure};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::{
    fs,
    io::{Read, Write},
    os::unix::fs::{MetadataExt, PermissionsExt, symlink},
    path::{Path, PathBuf},
};

const IMAGE: &str = "/nix/store/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa-usb-image";

/// The build must observe the same source that was presented to the waiting helper.
#[derive(Serialize, Deserialize)]
struct Source {
    // Private checkout containing both commits.
    path: PathBuf,
    // Parent revision supplied in the provisioning request.
    revision: String,
    // Machine gitlink selected by that parent.
    machine_revision: String,
}

impl Source {
    fn verify(&self) -> Result<()> {
        ensure!(
            git(&self.path, &["rev-parse", "HEAD"])? == self.revision
                && git(&self.path.join("airlock-machine"), &["rev-parse", "HEAD"])?
                    == self.machine_revision,
            "USB build inputs differ from the selected revisions"
        );
        Ok(())
    }
}

fn inspect(root: &Path, flow: &Value, args: &[String]) -> Result<()> {
    ensure!(
        args == ["inspect-target", "--serial", "fixture-serial"],
        "unexpected USB preview arguments"
    );
    ensure!(flow["inspect_fail"] != true, "USB target lookup failed");
    let target = json!({
        "name": "/dev/fixture-usb", "model": "Fixture USB disk",
        "serial": "fixture-serial", "bytes": 240057409536_u64,
        "identity": {"device": 123, "sequence": 456},
    });
    fs::write(root.join("usb-target.json"), serde_json::to_vec(&target)?)?;
    println!("{target}");

    Ok(())
}

pub(super) fn helper(root: &Path, flow: &Value, args: &[String]) -> Result<()> {
    if args.first().is_some_and(|arg| arg == "inspect-target") {
        return inspect(root, flow, args);
    }
    ensure!(
        args.first()
            .is_some_and(|arg| arg == "provision-after-build"),
        "unexpected USB action"
    );

    let result = Path::new(option(args, "--result-link")?);
    ensure!(
        matches!(fs::symlink_metadata(result),Err(error) if error.kind()==std::io::ErrorKind::NotFound),
        "existing or inaccessible image was offered before build"
    );
    ensure!(
        serde_json::from_str::<Value>(option(args, "--expected-target")?)?
            == serde_json::from_slice::<Value>(&fs::read(root.join("usb-target.json"))?)?,
        "USB helper did not receive the displayed target identity"
    );
    let source = Source {
        path: option(args, "--repo")?.into(),
        revision: option(args, "--application-revision")?.into(),
        machine_revision: option(args, "--machine-revision")?.into(),
    };
    ensure!(
        source.path != root.join("parent with spaces"),
        "USB helper uses the active checkout"
    );
    source.verify()?;
    fs::write(root.join("usb-source.json"), serde_json::to_vec(&source)?)?;
    if flow["prepare_fail"] == true {
        std::process::exit(19);
    }
    fs::write(root.join("usb-prepared"), b"credentials collected")?;
    if flow["noisy_ready"] == true {
        println!("unexpected helper message");
    }
    println!("airlock-usb-prepared-v2");
    std::io::stdout().flush()?;

    authorize(root, flow, result, &source)?;

    Ok(())
}

fn authorize(root: &Path, flow: &Value, result: &Path, source: &Source) -> Result<()> {
    let mut completion = Vec::new();
    std::io::stdin().read_to_end(&mut completion)?;
    if completion.is_empty() {
        fs::write(root.join("usb-cancelled"), b"no write")?;
        std::process::exit(1);
    }
    let completion: Value = serde_json::from_slice(&completion)?;
    ensure!(
        completion["schema"] == "airlock.usb-build-complete.v2"
            && completion["status"] == "passed"
            && completion["result_link"] == result.to_str().context("result path")?
            && completion["revision"] == source.revision
            && completion["machine_revision"] == source.machine_revision
            && completion["output"] == IMAGE,
        "USB completion did not preserve this run's source and image"
    );
    ensure!(
        fs::read_link(result)? == Path::new(IMAGE),
        "wrong image selected"
    );
    if flow["provision_fail"] == true {
        std::process::exit(23);
    }
    fs::write(
        root.join("usb-provisioned"),
        result.as_os_str().as_encoded_bytes(),
    )?;

    Ok(())
}

pub(super) fn build(root: &Path, flow: &Value, args: &[String]) -> Result<()> {
    ensure!(
        root.join("usb-prepared").is_file(),
        "build started before credentials"
    );
    let result = args
        .iter()
        .find_map(|arg| arg.strip_prefix("AIRLOCK_RESULT_LINK_DIR="))
        .context("private image result directory")?;
    let directory = Path::new(result);
    let info = fs::metadata(directory)?;
    ensure!(
        info.uid() == rustix::process::geteuid().as_raw(),
        "build ran as a different user"
    );
    ensure!(
        info.permissions().mode() & 0o777 == 0o700,
        "result directory is not private"
    );
    if flow["build_fail"] == true {
        std::process::exit(42);
    }

    if flow["source_change"] == true {
        change_active_sources(root, flow)?;
    }
    verify_dependencies(directory, flow)?;
    let source: Source = serde_json::from_slice(&fs::read(root.join("usb-source.json"))?)?;
    let checkout = &source.path;
    ensure!(
        std::env::current_dir()? == *checkout,
        "build did not use the captured checkout"
    );
    source.verify()?;
    ensure!(
        fs::read_to_string(checkout.join("crates/application.rs"))? == "application",
        "active development changed the captured build inputs"
    );
    if flow["snapshot_change"] == true {
        fs::write(checkout.join("README"), "mutated isolated source")?;
    }
    if flow["missing_result"] != true {
        symlink(IMAGE, directory.join("usb-image"))?;
    }

    Ok(())
}

fn change_active_sources(root: &Path, flow: &Value) -> Result<()> {
    let repo = root.join("parent with spaces");
    fs::write(repo.join("README"), "new source commit")?;
    let machine = repo.join("airlock-machine");
    fs::write(machine.join("README"), "new machine commit")?;

    git(&machine, &["commit", "-qam", "Concurrent machine change"])?;
    git(&repo, &["commit", "-qam", "Concurrent source change"])?;
    fs::write(
        repo.join("crates/application.rs"),
        "active uncommitted edit",
    )?;
    let vendor = Path::new(
        flow["vendor_source"]
            .as_str()
            .context("active vendor path")?,
    );
    fs::write(vendor.join("source.txt"), "changed active cache")?;
    let packer = Path::new(
        flow["packer_source"]
            .as_str()
            .context("active packer vendor path")?,
    );
    fs::write(packer.join("source.txt"), "changed active packer cache")?;

    Ok(())
}

fn verify_dependencies(directory: &Path, flow: &Value) -> Result<()> {
    for (variable, key, expected) in [
        (
            "AIRLOCK_CARGO_VENDOR",
            "vendor_source",
            "prepared authoring source",
        ),
        (
            "AIRLOCK_PACKER_CARGO_VENDOR",
            "packer_source",
            "prepared packer source",
        ),
    ] {
        let path = PathBuf::from(
            std::env::var_os(variable).with_context(|| format!("missing {variable}"))?,
        );
        ensure!(
            Some(path.as_path()) != flow[key].as_str().map(Path::new)
                && fs::read_to_string(path.join("source.txt"))? == expected,
            "build did not retain independent {variable}"
        );
    }
    let generator =
        std::env::var_os("AIRLOCK_CRATE2NIX").context("prepared generator was not forwarded")?;
    ensure!(
        Path::new(&generator).is_absolute() && Path::new(&generator).parent() == Some(directory),
        "generator must be captured in this private workspace"
    );

    Ok(())
}

pub(super) fn publish(flow: &Value, args: &[String]) -> Result<()> {
    if flow["publish_fail"] == true {
        std::process::exit(33);
    }
    let link = Path::new(option(args, "--add-root")?);
    fs::remove_file(link)?;
    symlink(args.last().context("built image")?, link)?;
    if flow["replace_private"] == true {
        let private = fs::read_dir(link.parent().context("result parent")?)?
            .filter_map(|e| e.ok())
            .map(|e| e.path())
            .find(|p| p.is_dir())
            .context("private results")?
            .join("usb-image");
        fs::remove_file(&private)?;
        symlink(
            "/nix/store/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa-other",
            &private,
        )?;
    }

    Ok(())
}
