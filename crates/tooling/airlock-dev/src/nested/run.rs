//! QEMU image/overlay preparation; upstream QEMU and Nix retain their existing roles.

use super::*;
use std::os::unix::fs::PermissionsExt;

/// Delete only a generated file or symlink, refusing a directory at a selected state path.
pub(super) fn remove(path: &Path) -> Result<()> {
    match fs::symlink_metadata(path) {
        Ok(metadata) => {
            ensure!(
                metadata.is_file() || metadata.is_symlink(),
                "refusing to remove non-file VM state: {path}",
                path = path.display()
            );
            fs::remove_file(path)?;
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
        Err(error) => return Err(error.into()),
    }
    Ok(())
}

/// Select exactly one root-level disk image; declaration ordering cannot change the choice.
pub(super) fn disk(output: &Path) -> Result<PathBuf> {
    let mut images = Vec::new();
    for entry in fs::read_dir(output)? {
        let entry = entry?;
        let path = entry.path();
        if path.is_file()
            && path
                .extension()
                .is_some_and(|ext| ext == "qcow2" || ext == "img")
        {
            images.push(path);
        }
    }
    ensure!(
        images.len() == 1,
        "expected one qcow2/raw image under {output}, found {count}",
        output = output.display(),
        count = images.len()
    );
    Ok(images.remove(0))
}

/// Retain only the configured number of stale regular overlay backups.
fn prune(directory: &Path, disk: &Path, keep: u64) -> Result<()> {
    let prefix = format!(
        "{name}.",
        name = disk.file_name().context("overlay name")?.to_string_lossy()
    );
    let mut backups = Vec::new();
    for entry in fs::read_dir(directory)? {
        let entry = entry?;
        let name = entry.file_name();
        let name = name.to_string_lossy();
        if name.starts_with(&prefix) && name.ends_with(".bak") && entry.file_type()?.is_file() {
            backups.push(entry.path());
        }
    }
    backups.sort();
    backups.reverse();
    for backup in backups.into_iter().skip(keep.try_into()?) {
        fs::remove_file(backup)?;
    }
    Ok(())
}

fn backing(context: &Context, directory: &Path, attribute: &str, skip: bool) -> Result<PathBuf> {
    let output_link = directory.join(format!("{attribute}-result"));
    let (logical, physical) = if skip {
        let target = match fs::read_link(&output_link) {
            Ok(target) if target.is_absolute() => environment::physical(&target),
            Ok(target) => directory.join(target),
            Err(_) => output_link.clone(),
        };
        let source = fs::canonicalize(target)
            .context("skip-base-build requested but result link is missing")?;
        (source.clone(), source)
    } else {
        let logical = PathBuf::from(context.build(attribute, None)?.as_str());
        let physical = environment::physical(&logical);
        link(&physical, &output_link)?;
        (logical, physical)
    };
    let selected = disk(&physical)?;
    let nix_image = logical.join(selected.strip_prefix(&physical)?);
    let base = path("AIRLOCK_VM_BACKING_IMAGE", &nix_image);
    ensure!(
        environment::physical(&base).is_file(),
        "VM backing image is not a file: {base}",
        base = base.display()
    );

    Ok(base)
}

fn publish(pending: tempfile::NamedTempFile, target: &Path) -> Result<()> {
    ensure!(
        fs::symlink_metadata(pending.path())?.len() > 0,
        "empty nested VM artifact"
    );
    airlock_fs::publish_new(
        target,
        airlock_fs::ParentSymlinks::Follow,
        fs::Permissions::from_mode(0o600),
        pending.into_temp_path(),
    )?;
    Ok(())
}

fn prepare_overlay(
    context: &Context,
    directory: &Path,
    attribute: &str,
    base: &Path,
    image_program: &Path,
    fresh: bool,
    keep: u64,
) -> Result<(PathBuf, String)> {
    let inspect = |source: &Path| -> Result<support::QemuImageInfo> {
        Ok(serde_json::from_slice(&support::output(
            context
                .store(image_program)?
                .args(["info", "--output=json"])
                .arg(source),
        )?)?)
    };
    let format = inspect(base)?.format.context("base image format missing")?;
    ensure!(
        ["raw", "qcow2"].contains(&format.as_str()),
        "unsupported base image format: {format}"
    );
    let overlay = directory.join(format!("{attribute}.qcow2"));
    if fresh {
        remove(&overlay)?;
    }
    if overlay.exists() && inspect(&overlay)?.backing.as_deref() != base.to_str() {
        let nonce = crate::transport::nonce()?;
        fs::rename(
            &overlay,
            overlay.with_file_name(format!(
                "{attribute}.qcow2.{time}-{nonce}.bak",
                time = std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)?
                    .as_secs()
            )),
        )?;
        prune(directory, &overlay, keep)?;
    }
    if !overlay.exists() {
        let pending = tempfile::NamedTempFile::new_in(directory)?;
        support::output(
            context
                .store(image_program)?
                .args(["create", "-f", "qcow2", "-F", &format, "-b"])
                .arg(base)
                .arg(pending.path()),
        )?;
        let built = inspect(pending.path())?;
        ensure!(
            built.format.as_deref() == Some("qcow2") && built.backing.as_deref() == base.to_str(),
            "unexpected overlay format or backing file"
        );
        publish(pending, &overlay)?;
    }
    Ok((overlay, format))
}

fn prepare_variables(
    directory: &Path,
    attribute: &str,
    ovmf: &StorePath,
    fresh: bool,
) -> Result<PathBuf> {
    let variables = directory.join(format!("{attribute}-OVMF_VARS.fd"));
    if fresh {
        remove(&variables)?;
    }
    if !variables.exists() {
        let source = path(
            "AIRLOCK_VM_OVMF_VARS_TEMPLATE",
            environment::physical(Path::new(ovmf.as_str())).join("FV/OVMF_VARS.fd"),
        );
        ensure!(source.is_file(), "OVMF variables template is missing");
        let mut pending = tempfile::NamedTempFile::new_in(directory)?;
        std::io::copy(&mut File::open(source)?, &mut pending)?;
        publish(pending, &variables)?;
    }

    Ok(variables)
}

/// Keep both instance and baseline locks through the complete QEMU child lifetime.
pub(super) fn execute(context: &Context) -> Result<u8> {
    let directory = path("AIRLOCK_VM_DIR", airlock_dev_paths::root()?.join("vm"));
    let links = path(
        "AIRLOCK_RESULT_LINK_DIR",
        airlock_dev_paths::root()?.join("result-links"),
    );
    let attribute = setting("AIRLOCK_VM_IMAGE_ATTR", "airlock-vm-dev-image");
    ensure!(
        !attribute.is_empty()
            && attribute
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"-_.".contains(&b)),
        "invalid image attribute"
    );
    let fresh = toggle("AIRLOCK_VM_FRESH", false)?;
    let skip = toggle("AIRLOCK_VM_SKIP_BASE_BUILD", false)?;
    let iommu = toggle("AIRLOCK_VM_IOMMU", true)?;
    let sysnet = toggle("AIRLOCK_VM_SYSNET_NIC", true)?;
    let keep = number("AIRLOCK_VM_BACKUP_RETENTION", 1)?;
    let display = setting("AIRLOCK_VM_DISPLAY", "none");
    let managed = toggle("AIRLOCK_VM_MANAGED", false)?;
    ensure!(
        ["none", "gtk", "sdl"].contains(&display.as_str()),
        "unsupported VM display: {display}"
    );
    ensure!(
        Path::new("/dev/kvm").exists(),
        "/dev/kvm is missing; nested Xen needs KVM"
    );
    ensure!(
        fs::read_to_string("/proc/cpuinfo")?
            .lines()
            .filter(|line| line.starts_with("flags") || line.starts_with("Features"))
            .any(|line| line
                .split_whitespace()
                .any(|flag| ["vmx", "svm"].contains(&flag))),
        "CPU does not expose vmx or svm"
    );
    let _instance =
        crate::vm_lifecycle::Instance::acquire(&airlock_dev_paths::root()?, &directory)?;
    let _baseline = super::baseline::launch_guard(
        &directory,
        std::env::var("AIRLOCK_BASELINE_REFRESH").ok().as_deref(),
    )?;
    fs::create_dir_all(&links)?;
    let base = backing(context, &directory, &attribute, skip)?;
    let qemu = context.build("qemu-kvm", Some(&links.join("qemu-kvm-result")))?;
    let utils = context.build("qemu-utils", Some(&links.join("qemu-utils-result")))?;
    let ovmf = context.build("ovmf-fd", Some(&links.join("ovmf-fd-result")))?;
    let image_program = PathBuf::from(utils.as_str()).join("bin/qemu-img");
    let (overlay, format) = prepare_overlay(
        context,
        &directory,
        &attribute,
        &base,
        &image_program,
        fresh,
        keep,
    )?;
    let variables = prepare_variables(&directory, &attribute, &ovmf, fresh)?;
    let machine = if iommu {
        "q35,accel=kvm,kernel-irqchip=split"
    } else {
        "q35,accel=kvm"
    };
    let monitor = directory.join(format!("{attribute}.monitor"));
    if let Ok(metadata) = fs::symlink_metadata(&monitor) {
        ensure!(!metadata.is_dir(), "monitor path is a directory");
        fs::remove_file(&monitor)?;
    }
    let mut command =
        context.store(&PathBuf::from(qemu.as_str()).join("bin/qemu-system-x86_64"))?;
    if managed {
        let qmp = directory.join("qmp.sock");
        ensure!(!qmp.exists(), "managed QMP socket already exists");
        command.args([
            "-qmp",
            &format!("unix:{path},server=on,wait=off", path = qmp.display()),
        ]);
        command.args(["-name", &setting("AIRLOCK_VM_NAME", "airlock-qemu-lab")]);
    }
    command.args([
        "-machine",
        machine,
        "-cpu",
        "host,migratable=off",
        "-smp",
        &setting("AIRLOCK_VM_SMP", "4"),
        "-m",
        &setting("AIRLOCK_VM_MEMORY", "12288"),
        "-drive",
        &format!("if=pflash,format=raw,readonly=on,file={ovmf}/FV/OVMF_CODE.fd"),
        "-drive",
        &format!(
            "if=pflash,format=raw,file={path}",
            path = variables.display()
        ),
    ]);
    if iommu {
        command.args(["-device", "intel-iommu,intremap=on,caching-mode=on"]);
    }
    command.args([
        "-drive",
        &format!(
            "if=virtio,format=qcow2,file={path},discard=unmap",
            path = overlay.display()
        ),
        "-vga",
        &setting("AIRLOCK_VM_VGA", "std"),
        "-device",
        "virtio-net-pci,netdev=net0",
        "-netdev",
        &format!(
            "user,id=net0,hostfwd=tcp:127.0.0.1:{port}-:22",
            port = setting("AIRLOCK_VM_SSH_PORT", "2222")
        ),
    ]);
    if sysnet {
        command.args([
            "-device",
            "virtio-net-pci,disable-legacy=on,iommu_platform=on,vectors=0,netdev=sysnet0",
            "-netdev",
            "user,id=sysnet0",
        ]);
    }
    if !managed {
        command.arg("-no-reboot");
    }
    command.args([
        "-device",
        "virtio-rng-pci",
        "-monitor",
        &format!("unix:{path},server=on,wait=off", path = monitor.display()),
        "-display",
        match display.as_str() {
            "gtk" => "gtk,gl=off",
            "sdl" => "sdl",
            _ => "none",
        },
        "-serial",
    ]);
    if display == "none" && !managed {
        command.arg("mon:stdio");
    } else {
        let serial = if managed {
            context.logs.join("serial.log")
        } else {
            directory.join("serial.log")
        };
        File::create(&serial)?;
        command.arg(format!("file:{serial}", serial = serial.display()));
    }
    println!(
        "starting VM\n  image attr: .#{attribute}\n  backing: {base} ({format})\n  disk: {overlay}\n  monitor: {monitor}",
        base = base.display(),
        overlay = overlay.display(),
        monitor = monitor.display()
    );
    use std::io::Write;
    std::io::stdout().flush()?;
    // Keep the lock owner alive across the store wrapper and QEMU. Exec
    // would discard the close-on-exec descriptors before QEMU opens its disk.
    Ok(command.status()?.code().unwrap_or(1).try_into()?)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn publication_requires_content_and_cannot_overwrite_another_disk() -> Result<()> {
        let root = tempfile::tempdir()?;
        let target = root.path().join("disk");
        let create = |bytes: &[u8]| -> Result<()> {
            let pending = tempfile::NamedTempFile::new_in(root.path())?;
            fs::write(pending.path(), bytes)?;
            publish(pending, &target)
        };
        assert!(create(b"").is_err());
        assert!(!target.exists());
        create(b"first")?;
        assert!(create(b"second").is_err());
        assert_eq!(fs::read(target)?, b"first");
        Ok(())
    }
}
