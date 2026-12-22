//! Explicit USB inspection, image writing and offline personalization.

pub(crate) mod copy;

pub(crate) mod device;

pub(crate) mod growth;

pub(crate) mod image;

pub(crate) use image::result_image;

mod write;

pub(crate) mod personalize;

pub(crate) mod progress;

use crate::support::{root_only, run};
use airlock_nix_core::identity::GitRevision;
use airlock_nix_core::state::{OperationKind, OperationOwner, StateStore};
use airlock_provisioning_core as verified;
use anyhow::{Context, Result, ensure};
use clap::{Args, Parser, Subcommand};
use std::{
    fs,
    path::{Path, PathBuf},
    process::Command,
};
use write::{Options, ProvisionAuthority};

const MARKER: &str = "airlock-usb-dev-v2\n";

/// Never follow a marker into the host or block on a special file in an offline image.
fn check_marker(root: &Path) -> Result<()> {
    use std::io::Read;
    let path = root.join("airlock-usb-image");
    let file = fs::File::from(rustix::fs::open(
        path,
        rustix::fs::OFlags::RDONLY
            | rustix::fs::OFlags::NONBLOCK
            | rustix::fs::OFlags::CLOEXEC
            | rustix::fs::OFlags::NOFOLLOW,
        rustix::fs::Mode::empty(),
    )?);
    ensure!(file.metadata()?.is_file(), "Invalid USB image marker");
    let mut bytes = Vec::new();
    file.take(MARKER.len() as u64 + 1).read_to_end(&mut bytes)?;
    ensure!(bytes == MARKER.as_bytes(), "Missing USB image marker.");
    Ok(())
}

#[test]
fn marker_requires_exact_regular_file() -> Result<()> {
    let root = tempfile::tempdir()?;
    let path = root.path().join("airlock-usb-image");
    let target = root.path().join("other");
    fs::write(&target, MARKER)?;
    std::os::unix::fs::symlink(&target, &path)?;
    assert!(check_marker(root.path()).is_err());
    fs::remove_file(&path)?;
    fs::write(&path, format!("{MARKER}extra"))?;
    assert!(check_marker(root.path()).is_err());
    fs::write(&path, MARKER)?;
    check_marker(root.path())
}

#[derive(Parser)]
#[command(
    about = "Explicit, guarded USB provisioning. No command runs implicitly at boot.",
    version
)]
struct Cli {
    // User-selected operation; inspection alone never grants write authority.
    #[command(subcommand)]
    action: Action,
}

#[derive(Subcommand)]
enum Action {
    /// Report the current USB disk matching an exact serial as JSON, without changing it.
    InspectTarget {
        // Exact hardware serial used by the later provisioning request.
        #[arg(long)]
        serial: String,
    },
    /// Inspect by default; explicitly opt into erasing a USB.
    Write(Write),
    /// Use a build result link and an exact hardware serial.
    WriteLatest(Latest),
    /// Write the image, expand root and personalize before first boot.
    ProvisionLatest(Provision),
    /// Collect credentials now and provision only after the build owner signals success on stdin.
    ProvisionAfterBuild {
        // Existing USB and personalization settings for this run.
        #[command(flatten)]
        provision: Provision,
        // Application source captured by the build owner before preparation.
        #[arg(long)]
        application_revision: GitRevision,
        // Machine source captured by the build owner before preparation.
        #[arg(long)]
        machine_revision: GitRevision,
        // Read-only observation displayed to the operator immediately before sudo.
        #[arg(long)]
        expected_target: String,
    },
    /// Personalize an already mounted Airlock USB root.
    Personalize {
        // Offline ext4 root of the previously written Airlock image.
        #[arg(long)]
        root: PathBuf,
        // Committed source snapshot and optional authorized SSH key to install offline.
        #[command(flatten)]
        settings: personalize::Settings,
    },
}

#[derive(Args)]
struct Provision {
    // Build result and selected disk; this operation always writes after validation.
    #[command(flatten)]
    source: LatestSource,
    // Committed source snapshot and optional authorized SSH key to install offline.
    #[command(flatten)]
    settings: personalize::Settings,
    // Off-USB location for partition-table backups and receipts.
    #[arg(long, default_value = "/var/log/airlock/usb-root-expansion")]
    resize_backup_dir: PathBuf,
}

#[derive(Args)]
struct Write {
    // Uncompressed GPT image whose bytes will be written.
    #[arg(long)]
    image: PathBuf,
    // Whole-disk USB identity; direct /dev/sdX spellings are refused.
    #[arg(long)]
    device: PathBuf,
    // Inspection remains the default even when a digest and serial are present.
    #[command(flatten)]
    options: Options,
    // Hardware serial repeated independently for a direct write.
    #[arg(long)]
    confirm_serial: Option<String>,
    // SHA-256 expected for the source before destructive access.
    #[arg(long)]
    sha256: Option<String>,
}

#[derive(Args)]
struct LatestSource {
    // Result symlink produced by the most recent explicit image build.
    #[arg(long)]
    result_link: PathBuf,
    // Physical root of the isolated Nix store if not mounted at /nix.
    #[arg(long)]
    nix_root: Option<PathBuf>,
    // Exact hardware serial, never a model or a kernel disk letter.
    #[arg(long)]
    serial: String,
}

#[derive(Args)]
struct Latest {
    // Image and USB selection shared with full provisioning.
    #[command(flatten)]
    source: LatestSource,
    // Explicit write intent and copy strategy.
    #[command(flatten)]
    options: Options,
}

pub(crate) fn main() -> Result<()> {
    let action = Cli::parse().action;
    let reason = match &action {
        Action::Write(args) if args.options.write => {
            Some(format!("write image to {}", args.device.display()))
        }
        Action::WriteLatest(args) if args.options.write => {
            Some(format!("write image to USB serial {}", args.source.serial))
        }
        Action::ProvisionLatest(Provision { source, .. })
        | Action::ProvisionAfterBuild {
            provision: Provision { source, .. },
            ..
        } => Some(format!(
            "write, expand and personalize USB serial {}",
            source.serial
        )),
        Action::Personalize { root, .. } => {
            Some(format!("personalize offline USB root {}", root.display()))
        }
        _ => None,
    };
    let _lock = if let Some(reason) = reason {
        root_only()?;
        let directory = Path::new("/run/airlock/usb");
        fs::create_dir_all(directory)?;
        let state = StateStore::initialize(directory)?;
        Some(state.try_operation(
            &"provision".parse()?,
            OperationOwner::new("airlock-usb".into(), reason, OperationKind::Maintenance)?,
        )?)
    } else {
        None
    };

    match action {
        Action::InspectTarget { serial } => {
            serde_json::to_writer(
                std::io::stdout().lock(),
                &device::UsbTarget::inspect(&serial)?,
            )?;
            println!();
            Ok(())
        }
        Action::Write(args) => write::direct(args),
        Action::WriteLatest(args) => write::latest(&args.source, args.options),
        Action::Personalize { root, settings } => {
            let selected = device::check_mount(&root, None)?;
            settings.prepare()?.install(&root, &selected)
        }
        Action::ProvisionLatest(provision) => {
            let prepared = provision.settings.prepare()?;
            provision.install(prepared, ProvisionAuthority::Published)
        }
        Action::ProvisionAfterBuild {
            provision,
            application_revision,
            machine_revision,
            expected_target,
        } => provision.after_build(application_revision, machine_revision, &expected_target),
    }
}

impl Provision {
    fn after_build(
        self,
        application_revision: GitRevision,
        machine_revision: GitRevision,
        expected_target: &str,
    ) -> Result<()> {
        let mut reply = crate::provisioning::reply_pipe()?;
        ensure!(
            fs::symlink_metadata(&self.source.result_link)
                .is_err_and(|error| error.kind() == std::io::ErrorKind::NotFound),
            "The build result must be a new path unique to this run."
        );
        let (_, selected) = device::selected(&self.source.serial)?;
        let expected: device::UsbTarget = serde_json::from_str(expected_target)?;
        ensure!(
            selected.target()? == expected,
            "USB target changed after the pre-sudo preview; stop and select the device again"
        );
        growth::backup_location(&self.resize_backup_dir, &selected)?;
        growth::backup_location(
            self.source
                .result_link
                .parent()
                .context("image result parent")?,
            &selected,
        )?;
        println!("{expected}");
        let prepared = self.settings.prepare()?;
        ensure!(
            prepared.revision() == &application_revision,
            "personalization source differs from the original build source"
        );
        let run = crate::provisioning::BuildRun::new(
            self.source.result_link.clone(),
            application_revision,
            machine_revision,
        )?;
        let waiting = selected
            .confirm(verified::Intent::Write, &self.source.serial)?
            .wait(run.evidence());
        let completed =
            crate::provisioning::wait_for_build(&run, std::io::stdin().lock(), &mut reply)?;
        let authority = waiting
            .complete(completed.into_evidence())
            .context("build completion belongs to another waiting USB run")?;
        drop(reply);
        self.install(prepared, ProvisionAuthority::Built(authority))
    }

    /// Revalidate the selected image and disk, then reuse the ordinary provisioning sequence.
    fn install(self, prepared: personalize::Prepared, authority: ProvisionAuthority) -> Result<()> {
        let (by_id, selected) = write::provision(&self.source, authority, &self.resize_backup_dir)?;
        run(Command::new("udevadm").arg("settle"))?;
        growth::expand(&by_id, &selected, &self.resize_backup_dir)?;

        let current = device::checked(&by_id)?;
        selected.same_disk(&current)?;
        let partition = current.partition(&by_id)?;
        let mount = growth::Mounted::new(&partition, "nosuid,nodev")?;
        prepared.install(mount.path(), &selected)?;
        progress::waiting("Flushing personalized USB filesystem", Some(&by_id), || {
            run(&mut Command::new("sync"))
        })?;
        progress::waiting("Unmounting personalized USB", Some(&by_id), || {
            mount.unmount()
        })
    }
}
