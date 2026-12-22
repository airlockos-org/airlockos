//! Administrative installation of existing upstream Qubes kernels and templates with RPM verification.

use super::io::Tool;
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
fn verify(operation: &mut Operation, rpm: &str, key: Option<&str>) -> Result<()> {
    if let Some(key) = key {
        let database = tempfile::tempdir()?;
        let db = format!("--dbpath={database}", database = database.path().display());
        operation.text(Tool::RpmKeys, &[&db, "--import", key])?;
        operation.text(
            Tool::RpmKeys,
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

/// Disabling verification requires the administrator's explicit zero.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Verification {
    Required,
    Disabled,
    Invalid,
}

impl Verification {
    fn parse(setting: &str) -> Self {
        match setting {
            "1" => Self::Required,
            "0" => Self::Disabled,
            _ => Self::Invalid,
        }
    }
}

/// Inputs captured before running any installer. Local kernel packages form an indivisible pair.
struct Bootstrap {
    // Qubes template identity.
    template: String,
    // Remote template package.
    template_url: String,
    // Optional local template override.
    template_rpm: String,
    // Qubes kernel identity.
    kernel: String,
    // Kernel package version.
    version: String,
    // Package distribution.
    fedora: String,
    // Remote kernel package.
    kernel_url: String,
    // Matching remote modules.
    modules_url: String,
    // Local kernel override.
    kernel_rpm: String,
    // Matching local modules.
    modules_rpm: String,
    // Signing key download location.
    key_url: String,
    // Signing key on disk.
    key: PathBuf,
    // Explicit verification policy setting.
    verified: Verification,
    // Optional default disposable VM.
    disposable: String,
    // Optional update VM.
    update: String,
}

#[derive(Default)]
struct Installed {
    // Completed kernel installer invocation, even if later steps fail.
    kernel: bool,
    // Completed template installer invocation.
    template: bool,
}

impl Bootstrap {
    fn load() -> Self {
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
        let verified = Verification::parse(&io::setting("AIRLOCK_QUBES_VERIFY_RPMS", "1"));
        let disposable = io::setting("AIRLOCK_QUBES_DEFAULT_DVM", "default-dvm");
        let update = io::setting("AIRLOCK_QUBES_UPDATEVM", &template);
        Self {
            template,
            template_url,
            template_rpm,
            kernel,
            version,
            fedora,
            kernel_url,
            modules_url,
            kernel_rpm,
            modules_rpm,
            key_url,
            key,
            verified,
            disposable,
            update,
        }
    }

    fn validate(&self) -> Result<()> {
        ensure!(
            airlock_nix_core::runtime::kernel_bundle::valid_name(&self.kernel),
            "invalid Qubes kernel name"
        );
        let _: airlock_nix_core::identity::GuestName = self.template.parse()?;
        for name in [&self.disposable, &self.update]
            .into_iter()
            .filter(|name| !name.is_empty())
        {
            let _: airlock_nix_core::identity::GuestName = name.parse()?;
        }
        ensure!(
            self.verified != Verification::Invalid,
            "AIRLOCK_QUBES_VERIFY_RPMS must be 0 or 1"
        );
        ensure!(
            self.kernel_rpm.is_empty() == self.modules_rpm.is_empty(),
            "kernel and kernel-modules RPM paths must both be supplied"
        );
        for rpm in [&self.kernel_rpm, &self.modules_rpm, &self.template_rpm]
            .into_iter()
            .filter(|rpm| !rpm.is_empty())
        {
            ensure!(Path::new(rpm).is_file(), "RPM is missing: {rpm}");
        }
        Ok(())
    }

    fn signing_key(&self, operation: &mut Operation) -> Result<Option<&str>> {
        if self.verified == Verification::Disabled {
            eprintln!("WARNING: RPM signature verification disabled by AIRLOCK_QUBES_VERIFY_RPMS");
            return Ok(None);
        }
        let parent = self
            .key
            .parent()
            .ok_or_else(|| anyhow::anyhow!("signing key has no parent"))?;
        fs::create_dir_all(parent)?;
        if self.key.metadata().is_ok_and(|metadata| metadata.len() > 0) {
            // A retry may observe the previous download before its directory sync succeeded.
            fs::File::open(parent)?.sync_all()?;
        } else {
            let temporary = tempfile::NamedTempFile::new_in(parent)?;
            operation.text(
                Tool::Curl,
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
                    &self.key_url,
                ],
            )?;
            ensure!(
                temporary.path().metadata()?.len() > 0,
                "empty RPM signing key download"
            );
            airlock_fs::replace_prepared(
                &self.key,
                airlock_fs::ParentSymlinks::Follow,
                fs::Permissions::from_mode(0o644),
                temporary.into_temp_path(),
                || Ok(()),
            )?;
        }
        Ok(Some(
            self.key
                .to_str()
                .ok_or_else(|| anyhow::anyhow!("signing key path"))?,
        ))
    }

    fn kernel(
        &self,
        operation: &mut Operation,
        key_arg: Option<&str>,
        installed: &mut Installed,
    ) -> Result<()> {
        let selection = Path::new("/var/lib/qubes/vm-kernels").join(&self.kernel);
        if !selection.is_dir() {
            if !self.kernel_rpm.is_empty() {
                verify(operation, &self.kernel_rpm, key_arg)?;
                verify(operation, &self.modules_rpm, key_arg)?;
                operation.text(
                    Tool::KernelRpm,
                    &[
                        &self.kernel,
                        &self.version,
                        &self.fedora,
                        &self.kernel_rpm,
                        &self.modules_rpm,
                    ],
                )?;
            } else {
                let mut args = vec![
                    self.kernel.as_str(),
                    self.version.as_str(),
                    self.fedora.as_str(),
                    self.kernel_url.as_str(),
                    self.modules_url.as_str(),
                ];
                args.extend(key_arg);
                operation.text(Tool::KernelUrl, &args)?;
            }
            installed.kernel = true;
        }
        airlock_nix_core::runtime::kernel_bundle::check_required(&selection)?;
        operation.text(Tool::Defaults, &["default_kernel", &self.kernel])?;
        Ok(())
    }

    fn template(
        &self,
        operation: &mut Operation,
        key_arg: Option<&str>,
        installed: &mut Installed,
    ) -> Result<()> {
        let names = operation.text(
            Tool::List,
            &["--raw-data", "--fields", "NAME", "--no-spinner"],
        )?;
        if !names.lines().any(|name| name == self.template)
            && !PathBuf::from("/var/lib/qubes/vm-templates")
                .join(&self.template)
                .is_dir()
        {
            if !self.template_rpm.is_empty() {
                verify(operation, &self.template_rpm, key_arg)?;
                operation.text(Tool::TemplateRpm, &[&self.template, &self.template_rpm])?;
            } else {
                let mut args = vec![self.template.as_str(), self.template_url.as_str()];
                args.extend(key_arg);
                operation.text(Tool::TemplateUrl, &args)?;
            }
            installed.template = true;
        }
        Ok(())
    }

    fn defaults(&self, operation: &mut Operation) -> Result<()> {
        operation.text(Tool::Defaults, &["default_template", &self.template])?;
        if !self.disposable.is_empty() {
            let names = operation.text(
                Tool::List,
                &["--raw-data", "--fields", "NAME", "--no-spinner"],
            )?;
            if !names.lines().any(|name| name == self.disposable) {
                operation.text(
                    Tool::Create,
                    &[
                        "--template",
                        &self.template,
                        "--label",
                        "red",
                        &self.disposable,
                    ],
                )?;
            }
            operation.text(
                Tool::Preferences,
                &[&self.disposable, "template_for_dispvms", "True"],
            )?;
            operation.text(Tool::Defaults, &["default_dispvm", &self.disposable])?;
        }
        if !self.update.is_empty() {
            operation.text(Tool::Defaults, &["updatevm", &self.update])?;
        }
        operation.text(Tool::List, &[])?;
        Ok(())
    }

    fn install(&self, operation: &mut Operation, installed: &mut Installed) -> Result<()> {
        ensure!(rustix::process::geteuid().is_root(), "must run as root");
        self.validate()?;
        for service in [
            "qubes-db-dom0.service",
            "qubesd.service",
            "qubes-qrexec-policy-daemon.service",
        ] {
            operation.text(Tool::Systemd, &["is-active", "--quiet", service])?;
        }
        let key = self.signing_key(operation)?;
        self.kernel(operation, key, installed)?;
        self.template(operation, key, installed)?;
        self.defaults(operation)
    }
}

/// Always publish the outcome, including partial installation on a failed attempt.
pub(super) fn execute() -> Result<()> {
    let mut operation = Operation::new("qubes-bootstrap")?;
    let inputs = Bootstrap::load();
    let mut installed = Installed::default();
    let result = inputs.install(&mut operation, &mut installed);
    let Bootstrap {
        template,
        template_url,
        template_rpm,
        kernel,
        kernel_rpm,
        modules_rpm,
        verified,
        disposable,
        update,
        ..
    } = inputs;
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
        template_installed: installed.template,
        kernel,
        kernel_rpm,
        kernel_modules_rpm: modules_rpm,
        kernel_installed: installed.kernel,
        rpm_signature_verification: verified == Verification::Required,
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

    #[test]
    fn a_typo_cannot_disable_package_verification() {
        assert!(Verification::parse("1") == Verification::Required);
        assert!(Verification::parse("0") == Verification::Disabled);
        for malformed in ["false", "off", "00", " 0"] {
            assert!(Verification::parse(malformed) == Verification::Invalid);
        }
    }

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
