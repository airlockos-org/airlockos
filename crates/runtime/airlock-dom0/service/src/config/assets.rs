//! Administrative installation of existing upstream Qubes kernels and templates with RPM verification.

use super::io::{self, Operation};
use airlock_nix_core::admission::CheckStatus;
use anyhow::{Result, ensure};
use serde::Serialize;
use std::{
    fs,
    os::unix::fs::PermissionsExt,
    path::{Path, PathBuf},
};

/// Stream a single cache entry without running the bootstrap installers.
#[derive(clap::Subcommand)]
pub(super) enum Transfer {
    /// Receive exactly the advertised bytes on standard input.
    Cache {
        /// Single filename under the fixed Qubes RPM cache.
        name: String,
        /// Expected nonzero size of the workstation file.
        size: u64,
    },
}

impl Transfer {
    /// Only the local administrator may populate this cache. Installation still verifies RPMs.
    pub(super) fn execute(self) -> Result<()> {
        ensure!(rustix::process::geteuid().is_root(), "must run as root");
        let Self::Cache { name, size } = self;
        receive(
            Path::new("/var/cache/airlock/qubes-rpms"),
            &name,
            size,
            std::io::stdin().lock(),
        )
    }
}

/// Reject truncated or oversized transfers before the temporary file can be published.
fn receive(directory: &Path, name: &str, size: u64, input: impl std::io::Read) -> Result<()> {
    ensure!(
        Path::new(name).file_name() == Some(name.as_ref()),
        "invalid cache filename"
    );
    ensure!(size > 0 && size < u64::MAX, "invalid asset size");
    crate::store::mkdir_all(directory)?;
    airlock_fs::replace(
        &directory.join(name),
        airlock_fs::ParentSymlinks::Reject,
        fs::Permissions::from_mode(0o644),
        |file| -> std::io::Result<()> {
            let count = std::io::copy(&mut input.take(size + 1), file)?;
            if count != size {
                return Err(std::io::Error::other("bootstrap asset size mismatch"));
            }
            Ok(())
        },
        || Ok(()),
    )?;
    Ok(())
}

/// Check locally supplied packages against the same explicitly selected Qubes signing key.
fn verify(operation: &mut Operation, rpm: &str, key: &Path, enabled: bool) -> Result<()> {
    if enabled {
        let database = tempfile::tempdir()?;
        let db = format!("--dbpath={database}", database = database.path().display());
        operation.text(
            "rpmkeys",
            &[
                &db,
                "--import",
                key.to_str()
                    .ok_or_else(|| anyhow::anyhow!("signing key path is not UTF-8"))?,
            ],
        )?;
        operation.text(
            "rpmkeys",
            &[
                &db,
                "--define=_pkgverify_level all",
                "--define=_pkgverify_flags 0x0",
                "--checksig",
                rpm,
            ],
        )?;
    }
    Ok(())
}

/// Bootstrap reusable Qubes assets through upstream installers without replacing their implementation.
pub(super) fn execute() -> Result<()> {
    let mut operation = Operation::new("qubes-bootstrap")?;
    let template = io::setting("AIRLOCK_QUBES_TEMPLATE", "fedora-43-xfce");
    let template_url = io::setting(
        "AIRLOCK_QUBES_TEMPLATE_URL",
        "https://ftp.qubes-os.org/repo/yum/r4.3/templates-itl/rpm/qubes-template-fedora-43-xfce-4.3.0-202601041226.noarch.rpm",
    );
    let template_rpm = io::setting("AIRLOCK_QUBES_TEMPLATE_RPM", "");
    let kernel = io::setting("AIRLOCK_QUBES_KERNEL_NAME", "6.12.64-1.fc41");
    let version = io::setting("AIRLOCK_QUBES_KERNEL_VERSION", "6.12.64-1");
    let fedora = io::setting("AIRLOCK_QUBES_KERNEL_FEDORA", "fc41");
    let kernel_url = io::setting(
        "AIRLOCK_QUBES_KERNEL_URL",
        "https://ftp.qubes-os.org/repo/yum/r4.3/current/dom0/fc41/rpm/kernel-qubes-vm-6.12.64-1.qubes.fc41.x86_64.rpm",
    );
    let modules_url = io::setting(
        "AIRLOCK_QUBES_KERNEL_MODULES_URL",
        "https://ftp.qubes-os.org/repo/yum/r4.3/current/dom0/fc41/rpm/kernel-modules-6.12.64-1.qubes.fc41.x86_64.rpm",
    );
    let kernel_rpm = io::setting("AIRLOCK_QUBES_KERNEL_RPM", "");
    let modules_rpm = io::setting("AIRLOCK_QUBES_KERNEL_MODULES_RPM", "");
    let key_url = io::setting(
        "AIRLOCK_QUBES_GPG_KEY_URL",
        "https://keys.qubes-os.org/keys/qubes-release-4.3-signing-key.asc",
    );
    let key = io::path(
        "AIRLOCK_QUBES_GPG_KEY",
        "/var/lib/airlock/qubes-release-4.3-signing-key.asc",
    );
    let verified = io::setting("AIRLOCK_QUBES_VERIFY_RPMS", "1") == "1";
    let disposable = io::setting("AIRLOCK_QUBES_DEFAULT_DVM", "default-dvm");
    let update = io::setting("AIRLOCK_QUBES_UPDATEVM", &template);
    let mut kernel_installed = false;
    let mut template_installed = false;
    let result: Result<()> = (|| {
        ensure!(rustix::process::geteuid().is_root(), "must run as root");
        ensure!(
            airlock_nix_core::runtime::kernel_bundle::valid_name(&kernel),
            "invalid Qubes kernel name"
        );
        let _: airlock_nix_core::identity::GuestName = template.parse()?;
        for service in [
            "qubes-db-dom0.service",
            "qubesd.service",
            "qubes-qrexec-policy-daemon.service",
        ] {
            operation.text("systemctl", &["is-active", "--quiet", service])?;
        }
        if verified {
            let parent = key
                .parent()
                .ok_or_else(|| anyhow::anyhow!("signing key has no parent"))?;
            fs::create_dir_all(parent)?;
            if key.metadata().is_ok_and(|metadata| metadata.len() > 0) {
                // A retry may observe the previous download before its directory sync succeeded.
                fs::File::open(parent)?.sync_all()?;
            } else {
                let temporary = tempfile::NamedTempFile::new_in(parent)?;
                operation.text(
                    "curl",
                    &[
                        "--fail",
                        "--location",
                        "--silent",
                        "--show-error",
                        "-o",
                        temporary
                            .path()
                            .to_str()
                            .ok_or_else(|| anyhow::anyhow!("signing key temporary path"))?,
                        &key_url,
                    ],
                )?;
                ensure!(
                    temporary.path().metadata()?.len() > 0,
                    "empty RPM signing key download"
                );
                airlock_fs::replace_prepared(
                    &key,
                    airlock_fs::ParentSymlinks::Follow,
                    fs::Permissions::from_mode(0o644),
                    temporary.into_temp_path(),
                    || Ok(()),
                )?;
            }
        } else {
            eprintln!("WARNING: RPM signature verification disabled by AIRLOCK_QUBES_VERIFY_RPMS");
        }
        ensure!(
            kernel_rpm.is_empty() == modules_rpm.is_empty(),
            "kernel and kernel-modules RPM paths must both be supplied"
        );
        for rpm in [&kernel_rpm, &modules_rpm, &template_rpm]
            .into_iter()
            .filter(|rpm| !rpm.is_empty())
        {
            ensure!(Path::new(rpm).is_file(), "RPM is missing: {rpm}");
        }
        let key_arg = if verified {
            Some(
                key.to_str()
                    .ok_or_else(|| anyhow::anyhow!("signing key path"))?,
            )
        } else {
            None
        };
        let selection = Path::new("/var/lib/qubes/vm-kernels").join(&kernel);
        if !selection.is_dir() {
            if !kernel_rpm.is_empty() {
                verify(&mut operation, &kernel_rpm, &key, verified)?;
                verify(&mut operation, &modules_rpm, &key, verified)?;
                operation.text(
                    "nixos-qubes-install-kernel-rpm",
                    &[&kernel, &version, &fedora, &kernel_rpm, &modules_rpm],
                )?;
            } else {
                let mut args = vec![
                    kernel.as_str(),
                    version.as_str(),
                    fedora.as_str(),
                    kernel_url.as_str(),
                    modules_url.as_str(),
                ];
                args.extend(key_arg);
                operation.text("nixos-qubes-install-kernel-url", &args)?;
            }
            kernel_installed = true;
        }
        airlock_nix_core::runtime::kernel_bundle::check_required(&selection)?;
        operation.text("qubes-prefs", &["default_kernel", &kernel])?;
        let names = operation.text(
            "qvm-ls",
            &["--raw-data", "--fields", "NAME", "--no-spinner"],
        )?;
        if !names.lines().any(|name| name == template)
            && !PathBuf::from("/var/lib/qubes/vm-templates")
                .join(&template)
                .is_dir()
        {
            if !template_rpm.is_empty() {
                verify(&mut operation, &template_rpm, &key, verified)?;
                operation.text(
                    "nixos-qubes-install-template-rpm",
                    &[&template, &template_rpm],
                )?;
            } else {
                let mut args = vec![template.as_str(), template_url.as_str()];
                args.extend(key_arg);
                operation.text("nixos-qubes-install-template-url", &args)?;
            }
            template_installed = true;
        }
        operation.text("qubes-prefs", &["default_template", &template])?;
        if !disposable.is_empty() {
            let _: airlock_nix_core::identity::GuestName = disposable.parse()?;
            let names = operation.text(
                "qvm-ls",
                &["--raw-data", "--fields", "NAME", "--no-spinner"],
            )?;
            if !names.lines().any(|name| name == disposable) {
                operation.text(
                    "qvm-create",
                    &["--template", &template, "--label", "red", &disposable],
                )?;
            }
            operation.text("qvm-prefs", &[&disposable, "template_for_dispvms", "True"])?;
            operation.text("qubes-prefs", &["default_dispvm", &disposable])?;
        }
        if !update.is_empty() {
            let _: airlock_nix_core::identity::GuestName = update.parse()?;
            operation.text("qubes-prefs", &["updatevm", &update])?;
        }
        operation.text("qvm-ls", &[])?;
        Ok(())
    })();
    #[derive(Serialize)]
    struct BootstrapReceipt {
        /// Wire version of the Qubes asset installation result.
        schema: &'static str,
        /// Whether bootstrap finished successfully.
        status: CheckStatus,
        /// Completion message or the most useful failure detail.
        reason: String,
        /// Resulting Qubes template name.
        template: String,
        /// Remote source selected for the template RPM when required.
        template_url: String,
        /// Explicit local template RPM override, empty when unused.
        template_rpm: String,
        /// Whether this invocation installed the template.
        template_installed: bool,
        /// Version selected for the Qubes VM kernel.
        kernel: String,
        /// Explicit local kernel RPM override, empty when unused.
        kernel_rpm: String,
        /// Explicit local kernel modules RPM override, empty when unused.
        kernel_modules_rpm: String,
        /// Whether this invocation installed the kernel.
        kernel_installed: bool,
        /// Whether signatures were required for RPM installation.
        rpm_signature_verification: bool,
        /// Disposable VM template selected as the default.
        default_dvm: String,
        /// VM selected to fetch updates.
        updatevm: String,
        /// Bounded transcript for the bootstrap commands.
        command_log: PathBuf,
    }

    let (status, reason) = match &result {
        Ok(()) => (
            CheckStatus::Passed,
            "Qubes kernel/template bootstrap succeeded".into(),
        ),
        Err(error) => (CheckStatus::Failed, format!("{error:#}")),
    };
    let receipt = BootstrapReceipt {
        schema: "airlock.qubes-bootstrap.v1",
        status,
        reason,
        template,
        template_url,
        template_rpm,
        template_installed,
        kernel,
        kernel_rpm,
        kernel_modules_rpm: modules_rpm,
        kernel_installed,
        rpm_signature_verification: verified,
        default_dvm: disposable,
        updatevm: update,
        command_log: operation.file("qubes-bootstrap.commands.log"),
    };
    io::save(&operation.file("qubes-bootstrap.json"), &receipt)?;
    if result.is_ok() {
        println!("{}", serde_json::to_string(&receipt)?);
    }
    result
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Neither a short stream nor a filename outside the cache may replace a saved asset.
    #[test]
    fn receive_checks_the_complete_stream_before_replacement() -> Result<()> {
        let cache = tempfile::tempdir()?;
        let root = cache.path();
        let file = root.join("key");
        fs::write(&file, "old")?;
        assert!(receive(root, "../key", 3, &b"new"[..]).is_err());
        for input in ["", "ab", "abcd"] {
            assert!(receive(root, "key", 3, input.as_bytes()).is_err());
            assert_eq!(fs::read(&file)?, b"old");
        }
        receive(root, "key", 3, &b"new"[..])?;
        assert_eq!(fs::read(file)?, b"new");
        Ok(())
    }
}
