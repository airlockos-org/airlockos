//! Bounded file-backed configuration transport and archive handling shared by local protocol commands.

use crate::process::Files;
use anyhow::{Context, Result, ensure};
use serde::{Deserialize, de::DeserializeOwned};
use std::{
    ffi::OsString,
    fs::{self, File, OpenOptions},
    io::{Read, Write},
    os::unix::fs::FileTypeExt,
    path::{Path, PathBuf},
    thread,
    time::{Duration, Instant},
};

pub(super) use airlock_nix_core::artifact::configuration::{ARCHIVE_LIMIT, unpack};

/// Programs available to explicit local configuration operations.
#[derive(Clone, Copy)]
pub(super) enum Tool<'a> {
    Archive,
    Apply,
    RpmKeys,
    Systemd,
    Curl,
    KernelRpm,
    KernelUrl,
    Defaults,
    List,
    TemplateRpm,
    TemplateUrl,
    Create,
    Preferences,
    Nix,
    Copy,
    Git,
    Profile,
    Store,
    Qrexec,
    Start,
    Check,
    Setup,
    /// Activation path selected and checked by the profile installer.
    Activate(&'a Path),
    /// The selected host generation's switch command.
    Switch(&'a Path),
}

impl<'a> Tool<'a> {
    fn program(self) -> Result<std::borrow::Cow<'a, str>> {
        Ok(match self {
            Self::Archive => "airlock-config-archive-candidate",
            Self::Apply => "airlock-config-apply",
            Self::RpmKeys => "rpmkeys",
            Self::Systemd => "systemctl",
            Self::Curl => "curl",
            Self::KernelRpm => "nixos-qubes-install-kernel-rpm",
            Self::KernelUrl => "nixos-qubes-install-kernel-url",
            Self::Defaults => "qubes-prefs",
            Self::List => "qvm-ls",
            Self::TemplateRpm => "nixos-qubes-install-template-rpm",
            Self::TemplateUrl => "nixos-qubes-install-template-url",
            Self::Create => "qvm-create",
            Self::Preferences => "qvm-prefs",
            Self::Nix => "nix",
            Self::Copy => "cp",
            Self::Git => "git",
            Self::Profile => "nix-env",
            Self::Store => "nix-store",
            Self::Qrexec => "qrexec-client",
            Self::Start => "qvm-start",
            Self::Check => "qvm-check",
            Self::Setup => {
                return Ok(setting("AIRLOCK_SETUP_CONFIG_COMMAND", "airlock-setup-config").into());
            }
            Self::Activate(path) => path.to_str().context("profile activation path")?,
            Self::Switch(path) => {
                ensure!(
                    path.ends_with("bin/switch-to-configuration"),
                    "invalid host switch path"
                );
                path.to_str().context("host switch path")?
            }
        }
        .into())
    }
}

/// Only a logged operation can submit the selected tool and its arguments.
pub(crate) struct Invocation<'a> {
    // Tool selected in this configuration module.
    program: &'a str,
    // Literal arguments recorded in the operation log.
    args: &'a [OsString],
}

impl Invocation<'_> {
    pub(crate) fn program(&self) -> &str {
        self.program
    }
    pub(crate) fn args(&self) -> &[OsString] {
        self.args
    }
}

/// Whether a missing qrexec socket warrants a VM start request before waiting.
pub(super) enum Readiness {
    Wait,
    StartIfMissing,
}

/// Local operation evidence, separate from approval and durable deployment authority.
pub(super) struct Operation {
    /// Directory containing this operation's protocol payloads and informational receipts.
    pub directory: PathBuf,
    /// Append-only trace of commands requested by this operation.
    log: File,
}

/// Resolve a nonempty runtime override, retaining shell defaults without requiring UTF-8 paths.
pub(super) fn path(key: &str, default: impl AsRef<Path>) -> PathBuf {
    std::env::var_os(key)
        .filter(|value| !value.is_empty())
        .map_or_else(|| default.as_ref().to_owned(), PathBuf::from)
}

/// Read a nonempty protocol override, preserving its supplied spelling.
pub(super) fn setting(key: &str, default: &str) -> String {
    std::env::var(key)
        .ok()
        .filter(|value| !value.is_empty())
        .unwrap_or_else(|| default.into())
}

/// Publish one complete informational JSON receipt, without claiming filesystem durability.
pub(super) fn save(path: &Path, value: &impl serde::Serialize) -> Result<()> {
    crate::setup_config::report::save(path, value)
}

impl Operation {
    /// Retry only transient endpoint connection errors; protocol failures are never treated as success.
    pub(super) fn retry_rpc(
        &mut self,
        readiness: Readiness,
        vm: &str,
        service: &str,
        input: Option<&Path>,
        output: &Path,
        errors: &Path,
    ) -> Result<()> {
        let runtime = path("AIRLOCK_QREXEC_RUN_DIR", "/var/run/qubes");
        let default_wait = match readiness {
            Readiness::Wait => "120",
            Readiness::StartIfMissing => "60",
        };
        let seconds: u64 =
            setting("AIRLOCK_CONFIG_QREXEC_READY_WAIT_SECONDS", default_wait).parse()?;
        for attempt in 0..3 {
            if runtime.is_dir() {
                let socket = runtime.join(format!("qrexec.{vm}"));
                let ready = || {
                    socket
                        .metadata()
                        .is_ok_and(|metadata| metadata.file_type().is_socket())
                };
                if matches!(readiness, Readiness::StartIfMissing) && !ready() {
                    let _ = self.text(Tool::Start, &[vm]);
                }
                let deadline = Instant::now()
                    .checked_add(Duration::from_secs(seconds))
                    .context("qrexec wait too large")?;
                while !ready() && Instant::now() < deadline {
                    thread::sleep(Duration::from_secs(1));
                }
                ensure!(ready(), "qrexec endpoint did not become ready for {vm}");
            }
            match self.rpc(vm, service, input, output, errors) {
                Ok(()) => return Ok(()),
                Err(error) => {
                    let diagnostic = fs::read_to_string(errors).unwrap_or_default();
                    let transient = diagnostic.contains("connect ")
                        && diagnostic.contains("/qrexec.")
                        && (diagnostic.contains(": No such file or directory")
                            || diagnostic.contains(": Connection refused"));
                    if !transient || attempt == 2 {
                        return Err(error);
                    }
                    thread::sleep(Duration::from_secs(2));
                }
            }
        }
        unreachable!()
    }

    /// Create the fixed log namespace for one installed compatibility command.
    pub fn new(name: &str) -> Result<Self> {
        let directory = path("AIRLOCK_LOG_DIR", "/var/log/airlock");
        fs::create_dir_all(&directory)?;
        let log = File::create(directory.join(format!("{name}.commands.log")))?;
        Ok(Self { directory, log })
    }

    /// Resolve a fixed receipt or payload filename beneath this operation's evidence directory.
    pub fn file(&self, name: &str) -> PathBuf {
        self.directory.join(name)
    }

    /// Run a small textual command with existing bounded process ownership and diagnostics.
    pub fn text(&mut self, tool: Tool<'_>, args: &[&str]) -> Result<String> {
        let program = tool.program()?;
        writeln!(self.log, "+ {program} {args:?}")?;
        let output = Invocation {
            program: &program,
            args: &args.iter().map(OsString::from).collect::<Vec<_>>(),
        }
        .capture()?;
        self.log.write_all(&output.stdout)?;
        self.log.write_all(&output.stderr)?;
        ensure!(
            !output.limited && output.status.success(),
            "{program} failed: {stderr}",
            stderr = String::from_utf8_lossy(&output.stderr)
        );
        Ok(String::from_utf8(output.stdout)?
            .trim_end_matches('\n')
            .into())
    }

    /// Stream a helper's files under a deadline, retaining diagnostics even when the helper fails.
    pub fn transfer(
        &mut self,
        tool: Tool<'_>,
        args: &[OsString],
        files: Files<'_>,
        env: &[(OsString, OsString)],
    ) -> Result<()> {
        let program = tool.program()?;
        writeln!(self.log, "+ {program} {args:?}")?;
        let errors = files.errors.to_owned();
        let status = Invocation {
            program: &program,
            args,
        }
        .transfer(env, files)?;
        ensure!(
            status.success(),
            "{program} failed ({status}); see {errors}",
            errors = errors.display()
        );
        Ok(())
    }

    /// Keep both output streams in one named action log while preserving failure diagnostics.
    pub fn logged(
        &mut self,
        tool: Tool<'_>,
        args: &[OsString],
        log: &Path,
        env: &[(OsString, OsString)],
    ) -> Result<()> {
        let errors = log.with_extension("stderr.log");
        let result = self.transfer(
            tool,
            args,
            Files {
                input: None,
                output: log,
                errors: &errors,
                limit: 16 * 1024 * 1024,
            },
            env,
        );
        if errors.is_file() {
            OpenOptions::new()
                .append(true)
                .open(log)?
                .write_all(&fs::read(&errors)?)?;
        }
        result
    }

    /// Run an existing qrexec service with an optional archive input and fixed dom0 caller identity.
    pub fn rpc(
        &mut self,
        vm: &str,
        service: &str,
        input: Option<&Path>,
        output: &Path,
        errors: &Path,
    ) -> Result<()> {
        self.transfer(
            Tool::Qrexec,
            &[
                "-d".into(),
                vm.into(),
                "-T".into(),
                "-w".into(),
                "120".into(),
                format!("DEFAULT:QUBESRPC {service}+ dom0").into(),
            ],
            Files {
                input,
                output,
                errors,
                limit: ARCHIVE_LIMIT,
            },
            &[],
        )
    }

    /// Enforce the existing offline VM configuration before sending configuration artifacts.
    pub fn offline(&mut self, vm: &str) -> Result<()> {
        let netvm = self.text(Tool::Preferences, &[vm, "netvm"])?;
        ensure!(
            ["", "none", "None"].contains(&netvm.as_str()),
            "config VM is not offline: {vm} netvm={netvm}"
        );
        let provides = self.text(Tool::Preferences, &[vm, "provides_network"])?;
        ensure!(
            !["true", "True"].contains(&provides.as_str()),
            "config VM provides network: {vm}"
        );
        Ok(())
    }

    /// Start an existing configuration VM if it is not already running.
    pub fn start(&mut self, vm: &str) -> Result<()> {
        self.text(Tool::Check, &[vm])?;
        if self.text(Tool::Check, &["--running", vm]).is_err() {
            self.text(Tool::Start, &[vm])?;
        }
        Ok(())
    }

    /// Refuse these local privileged operations outside a healthy Qubes control domain.
    pub fn control_domain(&mut self) -> Result<()> {
        let capabilities =
            fs::read_to_string(path("AIRLOCK_XEN_CAPABILITIES", "/proc/xen/capabilities"))?;
        ensure!(
            capabilities
                .split_whitespace()
                .any(|word| word == "control_d"),
            "host is not a Xen control domain"
        );
        for service in [
            "qubes-db-dom0.service",
            "qubesd.service",
            "qubes-qrexec-policy-daemon.service",
        ] {
            self.text(Tool::Systemd, &["is-active", "--quiet", service])?;
        }
        Ok(())
    }
}

/// Extract the last structured service result from interleaved diagnostic lines.
pub(super) fn result<T: DeserializeOwned>(path: &Path, schema: &str) -> Result<T> {
    #[derive(Deserialize)]
    struct Envelope {
        /// Protocol name used to find the reply among diagnostic lines.
        schema: String,
    }

    let mut bytes = Vec::new();
    File::open(path)?
        .take(16 * 1024 * 1024 + 1)
        .read_to_end(&mut bytes)?;
    ensure!(
        bytes.len() <= 16 * 1024 * 1024,
        "service result exceeds its limit"
    );
    let output = String::from_utf8(bytes)?;
    let line = output
        .lines()
        .rfind(|line| serde_json::from_str::<Envelope>(line).is_ok_and(|v| v.schema == schema))
        .context("service did not emit result JSON")?;
    Ok(airlock_nix_core::state::parse_json(line.as_bytes(), path)?)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Build one archive member using its real type rather than asserting generated script text.
    fn member(archive: &mut tar::Builder<File>, kind: tar::EntryType) -> Result<()> {
        let mut header = tar::Header::new_gnu();
        header.set_entry_type(kind);
        header.set_mode(0o600);
        header.set_size(0);
        if kind.is_symlink() {
            header.set_link_name("/outside")?;
        }
        header.set_cksum();
        archive.append_data(&mut header, "manifest.json", std::io::empty())?;
        Ok(())
    }

    /// Links, duplicate members and missing required payloads cannot reach extraction consumers.
    #[test]
    fn flat_archive_rejects_links_duplicates_and_missing_members() -> Result<()> {
        for case in 0..3 {
            let directory = tempfile::tempdir()?;
            let file = directory.path().join("input.tar");
            let mut archive = tar::Builder::new(File::create(&file)?);
            member(
                &mut archive,
                if case == 0 {
                    tar::EntryType::Symlink
                } else {
                    tar::EntryType::Regular
                },
            )?;
            if case == 1 {
                member(&mut archive, tar::EntryType::Regular)?;
            }
            archive.finish()?;
            drop(archive);
            let output = tempfile::tempdir()?;
            assert!(
                unpack(
                    &file,
                    output.path(),
                    &["manifest.json", "config.bundle"],
                    &["manifest.json", "config.bundle"]
                )
                .is_err()
            );
        }
        Ok(())
    }
}
