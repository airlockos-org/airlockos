//! Keep image builds unprivileged while a separately authenticated USB helper waits on a private pipe.

use crate::support;
use airlock_image::provisioning::{BuildOutcome, BuildRun, CompletedBuild, READY, UsbTarget};
use airlock_nix_core::runtime::progress::{Span, phase};
use airlock_nix_core::store_path::StorePath;
use anyhow::{Context, Result, ensure};
use clap::Args as ClapArgs;
use std::{
    fs,
    io::{self, Write},
    os::unix::fs::PermissionsExt,
    path::{Path, PathBuf},
    process::{Command, ExitStatus, Stdio},
};

mod helper;
mod snapshot;

use helper::Waiting;

use snapshot::Snapshot;

/// Workstation paths are supplied by Make; credentials are collected only by the USB helper.
#[derive(ClapArgs)]
pub(crate) struct Args {
    /// Explicitly prepared provisioning executable; never rebuilt while it is waiting.
    #[arg(long)]
    usb_bin: PathBuf,
    /// Exact hardware identity whose contents this operation will replace.
    #[arg(long)]
    serial: String,
    /// Optional public SSH key; omission installs no SSH credentials.
    #[arg(long)]
    public_key: Option<PathBuf>,
    /// Physical root of the private Nix store, omitted when using the host store explicitly.
    #[arg(long)]
    nix_root: Option<PathBuf>,
    /// Parent for this run's private image result link and GC root.
    #[arg(long)]
    result_link_dir: PathBuf,
    /// Off-USB destination for partition-table recovery records.
    #[arg(long)]
    resize_backup_dir: PathBuf,
    /// Optional machine-local AMD firmware supplied to ordinary personalization.
    #[arg(long)]
    amd_vfct: Option<PathBuf>,
    /// Explicit development convenience, preserving the ordinary provisioning option.
    #[arg(long)]
    insecure_dev_password: bool,
}

/// The private link and isolated source live until the helper has exited.
struct Run {
    // Owns the workspace, including the independent build target.
    run: tempfile::TempDir,
    // Committed machine, applications and copied build inputs.
    source: Snapshot,
    // Identity established before credentials were collected.
    build_run: BuildRun,
    // Private GC root, never the shared retry link.
    result_link: PathBuf,
    // Parent of both the workspace and the ordinary retry link.
    result_directory: PathBuf,
    // Prepared helper and inspection program.
    usb: PathBuf,
    // Selected before changing to the isolated repository.
    public_key: Option<PathBuf>,
}

impl Run {
    fn capture(root: &Path, args: &Args) -> Result<Self> {
        ensure!(
            !rustix::process::geteuid().is_root(),
            "Run the combined image command as your normal user, without sudo."
        );
        ensure!(
            !args.serial.trim().is_empty(),
            "Supply USB_SERIAL before building."
        );
        ensure!(
            args.nix_root.is_some()
                || std::env::var("AIRLOCK_USE_HOST_NIX_STORE").as_deref() == Ok("1"),
            "Supply --nix-root for the private Airlock store."
        );
        let usb =
            fs::canonicalize(&args.usb_bin).context("prepare image tools before provisioning")?;
        let public_key = args
            .public_key
            .as_ref()
            .map(fs::canonicalize)
            .transpose()
            .context("SSH public key is missing")?;
        fs::create_dir_all(&args.result_link_dir)?;
        let result_directory = fs::canonicalize(&args.result_link_dir)?;
        let run = tempfile::Builder::new()
            .prefix("usb-build-provision-")
            .permissions(fs::Permissions::from_mode(0o700))
            .tempdir_in(&result_directory)?;
        let result_link = run.path().join("usb-image");
        let source = phase("source-snapshot", || {
            Snapshot::capture(root, &run.path().join("source"))
        })?;
        eprintln!(
            "USB build source captured: repository {revision}, machine {machine_revision}.",
            revision = source.revision,
            machine_revision = source.machine_revision,
        );
        let build_run = BuildRun::new(
            result_link.clone(),
            source.revision.clone(),
            source.machine_revision.clone(),
        )?;
        Ok(Self {
            run,
            source,
            build_run,
            result_link,
            result_directory,
            usb,
            public_key,
        })
    }

    fn prepare(&self, args: &Args) -> Result<Waiting> {
        let usb = &self.usb;
        let mut command = Command::new("sudo");
        command
            .arg("--")
            .arg(usb)
            .arg("provision-after-build")
            .arg("--serial")
            .arg(&args.serial)
            .arg("--result-link")
            .arg(&self.result_link)
            .arg("--repo")
            .arg(&self.source.root)
            .arg("--application-revision")
            .arg(self.source.revision.as_str())
            .arg("--machine-revision")
            .arg(self.source.machine_revision.as_str())
            .arg("--resize-backup-dir")
            .arg(&args.resize_backup_dir)
            .current_dir(&self.source.root);
        if let Some(public_key) = &self.public_key {
            command.arg("--public-key").arg(public_key);
        }
        if let Some(nix_root) = &args.nix_root {
            command.arg("--nix-root").arg(nix_root);
        }
        if let Some(firmware) = &args.amd_vfct {
            command.arg("--amd-vfct").arg(firmware);
        }
        if args.insecure_dev_password {
            command.arg("--insecure-dev-password");
        }

        let observed = support::output(
            Command::new(usb)
                .arg("inspect-target")
                .arg("--serial")
                .arg(&args.serial),
        )?;
        let target: UsbTarget =
            airlock_nix_core::runtime::decode(&observed).context("USB target preview")?;
        command
            .arg("--expected-target")
            .arg(serde_json::to_string(&target)?);
        // Keep this on stderr with sudo's prompt, after the phase-start event.
        eprintln!("{target}");
        io::stderr().flush()?;
        Waiting::start(&mut command)
    }

    fn build(&self) -> Result<ExitStatus> {
        self.source.check()?;
        Ok(Command::new("make")
            .current_dir(&self.source.root)
            .args(["--no-print-directory", "usb-image"])
            .arg(format!(
                "AIRLOCK_RESULT_LINK_DIR={path}",
                path = self.run.path().display()
            ))
            .stdin(Stdio::null())
            // Native tools must not be replaced by Cargo work in the active checkout.
            .env("CARGO_TARGET_DIR", self.run.path().join("target"))
            .env("AIRLOCK_CARGO_VENDOR", &self.source.vendor)
            .env("AIRLOCK_PACKER_CARGO_VENDOR", &self.source.packer_vendor)
            .env("AIRLOCK_CRATE2NIX", &self.source.generator)
            .env("GIT_TERMINAL_PROMPT", "0")
            // This Rust recipe is not a Make jobserver participant. Caller settings
            // remain in exported variables, but its closed jobserver FDs must not leak.
            .env_remove("MAKEFLAGS")
            .env_remove("MFLAGS")
            .status()?)
    }

    fn complete(&self, args: &Args, status: ExitStatus) -> Result<CompletedBuild> {
        ensure!(status.success(), "image build failed");
        self.source.check()?;
        // Keep the ordinary retry command on the newly built image. The waiting
        // helper continues using its private link even if another build updates this one.
        let image: StorePath = fs::read_link(&self.result_link)
            .context("Build did not publish this run's image; USB was not written.")?
            .to_str()
            .context("non-UTF-8 image result")?
            .parse()?;
        let latest = self.result_directory.join("usb-image");
        support::output(
            Command::new("nix-store")
                .arg("--store")
                .arg(args.nix_root.as_deref().unwrap_or(Path::new("/")))
                .arg("--add-root")
                .arg(&latest)
                .args(["--indirect", "--realise"])
                .arg(image.as_str()),
        )?;
        airlock_fs::sync_published_parent(&latest)?;
        ensure!(
            fs::read_link(&latest)? == Path::new(image.as_str()),
            "Unexpected published image result; USB was not written."
        );

        let (revision, machine_revision) = self.source.check()?;
        ensure!(
            fs::read_link(&self.result_link)? == Path::new(image.as_str()),
            "private image result changed during publication"
        );
        CompletedBuild::check(
            &self.build_run,
            BuildOutcome::Success,
            &revision,
            &machine_revision,
            &self.result_link,
            Some(image),
        )
    }
}

/// A failed build closes the helper pipe through Drop. Only checked completion can authorize writing.
pub(crate) fn run(root: &Path, mut args: Args) -> Result<u8> {
    // Resolve caller paths before sudo changes directory to the disposable checkout.
    args.resize_backup_dir = std::path::absolute(args.resize_backup_dir)?;
    args.amd_vfct = args.amd_vfct.map(std::path::absolute).transpose()?;
    args.nix_root = args.nix_root.map(std::path::absolute).transpose()?;
    let run = Run::capture(root, &args)?;
    eprintln!(
        "Preparing USB provisioning now; sudo and dom0 password prompts precede the image build."
    );
    let helper = phase("credentials", || run.prepare(&args))?;

    eprintln!(
        "Credentials collected. Building the USB image as the current user; provisioning follows automatically on success."
    );
    let image_build = Span::start("image-build");
    let status = run.build()?;
    if !status.success() {
        eprintln!("Image build failed; USB was not written.");
        return Ok(status
            .code()
            .and_then(|code| u8::try_from(code).ok())
            .unwrap_or(1));
    }
    let completed = run.complete(&args, status)?;
    image_build.complete();

    eprintln!("Image build succeeded. Provisioning the USB with the collected credentials.");
    phase("usb-provision", || helper.authorize(&completed))?;
    Ok(0)
}
