//! Persistent QEMU lab desktops reuse the nested image builder and QEMU command.
//! Only QEMU lifecycle and observation live here; guest behavior stays in Airlock services.

pub(crate) mod live_store;
mod measure;
mod qmp;

use super::*;
use airlock_nix_core::{
    identity::{GitRevision, LockHash},
    state::read_json,
    store_path::{StoreFile, StorePath},
};
use clap::Args as ClapArgs;
use rustix::fs::{FlockOperation, flock};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::{net::TcpListener, os::unix::fs::FileTypeExt};

/// Workstation operations on one named QEMU lab desktop.
#[derive(ClapArgs)]
pub(crate) struct Args {
    /// Instance identity within this worktree; each instance owns its disk and monitor.
    #[arg(long, default_value = "default", global = true)]
    instance: String,
    /// Requested lifecycle operation; guest deployment uses the normal Airlock workflow.
    #[command(subcommand)]
    command: Action,
}

/// Explicit operations never run as an installation or build side effect.
#[derive(Subcommand)]
enum Action {
    /// Build the selected image, or resume the existing instance without rebuilding it.
    Start {
        /// Reuse the instance's previously selected image without evaluating or building it.
        #[arg(long)]
        reuse: bool,
        /// Keep the display hidden while retaining SSH, monitor and serial observation.
        #[arg(long)]
        headless: bool,
        /// Loopback SSH port; concurrent instances must choose different ports.
        #[arg(long, default_value_t = 2342)]
        ssh_port: u16,
        /// Outer guest memory in MiB, including dom0 and all nested VMs.
        #[arg(long, default_value_t = 32768)]
        memory: u32,
        /// Outer virtual CPU allocation.
        #[arg(long, default_value_t = 8)]
        cpus: u16,
    },
    /// Report QEMU state and the image/source selected for this instance as JSON.
    Status,
    /// Request a guest shutdown and wait for QEMU to exit.
    Stop {
        /// Quit QEMU immediately, discarding any unflushed guest writes.
        #[arg(long)]
        force: bool,
    },
    /// Discard a stopped instance's writable disk and firmware; retain its logs and image.
    Reset,
    /// Observe an existing prepare or apply request and check its effects without submitting changes.
    Measure(measure::Args),
    /// Connect to this instance's recorded loopback SSH endpoint.
    Ssh {
        /// Guest command or SSH arguments forwarded without local shell interpretation.
        #[arg(trailing_var_arg = true, allow_hyphen_values = true)]
        arguments: Vec<OsString>,
    },
}

/// One instance's owned state and logs, isolated from other worktrees and nested tests.
struct Instance {
    /// Existing native helpers bound to the caller's application source.
    context: Context,
    /// Persistent overlay, firmware, monitor and launch receipt directory.
    directory: PathBuf,
    /// QEMU name checked before issuing any monitor command.
    name: String,
}

#[derive(Clone, Copy, Deserialize, Serialize)]
enum InstanceSchema {
    #[serde(rename = "airlock.qemu-lab.v1")]
    V1,
}

/// Durable launch record, shared by image selection, reuse and SSH.
#[derive(Deserialize, Serialize)]
struct InstanceRecord {
    // Version of the saved launch record.
    schema: InstanceSchema,
    // Selected image, checked against the fixed lab image before launch.
    image: String,
    // Nix output retaining the immutable base image.
    image_output: StorePath,
    // Base disk file beneath that exact Nix output.
    backing_image: StoreFile,
    // Airlock revision used when preparing the selected image.
    source_revision: GitRevision,
    // Dependency lock paired with the Airlock revision.
    source_lock_hash: LockHash,
    // Whether the image source contained edits when built.
    source_dirty: bool,
    // Exact machine repository revision included in the source seed.
    machine_revision: GitRevision,
    // VM display, SSH port and resource allocation.
    #[serde(flatten)]
    launch: Launch,
}

#[derive(Deserialize, Serialize)]
struct Launch {
    // QEMU display selected for this invocation.
    display: Display,
    // Locally exposed SSH port for usr-assistant.
    ssh_port: u16,
    // Memory available to the outer VM and all its guests.
    memory_mib: u32,
    // Number of virtual CPUs available to the outer VM.
    cpus: u16,
}

impl Launch {
    fn check(&self) -> Result<()> {
        ensure!(
            self.ssh_port > 0 && self.memory_mib >= 32768 && self.cpus > 0,
            "lab requires a nonzero port/CPU count and at least 32768 MiB"
        );
        Ok(())
    }
}

#[derive(Deserialize, Serialize)]
#[serde(rename_all = "lowercase")]
enum Display {
    None,
    Gtk,
}

impl Display {
    fn as_str(&self) -> &'static str {
        match self {
            Self::None => "none",
            Self::Gtk => "gtk",
        }
    }
}

/// Observations emitted by the status command, including QEMU-owned diagnostics.
#[derive(Serialize)]
struct InstanceStatus {
    // Schema to report when the instance has yet to be launched.
    #[serde(skip_serializing_if = "Option::is_none")]
    schema: Option<InstanceSchema>,
    // Existing launch record includes its own schema.
    #[serde(flatten)]
    record: Option<InstanceRecord>,
    // Local instance state directory.
    directory: PathBuf,
    // Directory where launch and build diagnostics are written.
    logs: PathBuf,
    // QEMU's runtime status or the synthetic status for an absent process.
    qemu: qmp::RunStatus,
    // Advisory observation of the lifecycle lock, provided by explicit status requests.
    #[serde(skip_serializing_if = "Option::is_none")]
    operation_active: Option<bool>,
}

const IMAGE: &str = "airlock-qemu-lab-image";

impl Instance {
    /// Validate a simple identity and derive a stable directory from the canonical worktree path.
    fn new(root: &Path, instance: &str) -> Result<Self> {
        ensure!(
            valid_name(instance),
            "instance must be 1–24 ASCII letters, digits, underscores or hyphens"
        );
        let root = fs::canonicalize(root)?;
        let digest = Sha256::digest(root.as_os_str().as_encoded_bytes());
        let key = format!("{digest:x}");
        let key = &key[..12];
        let data = airlock_dev_paths::root()?;
        let directory = data.join("qemu-lab").join(key).join(instance);
        ensure!(
            directory
                .join("qmp.sock")
                .as_os_str()
                .as_encoded_bytes()
                .len()
                < 108,
            "QEMU lab path is too long for a Unix socket; select a shorter AIRLOCK_DATA_ROOT"
        );
        ensure!(
            !directory.to_string_lossy().contains(','),
            "QEMU lab path cannot contain a comma"
        );
        fs::create_dir_all(&directory)?;
        let logs = airlock_dev_paths::path("AIRLOCK_LOG_DIR", "logs")?
            .join("qemu-lab")
            .join(key)
            .join(instance);
        fs::create_dir_all(&logs)?;
        Ok(Self {
            context: Context { root, logs },
            directory,
            name: format!("airlock-qemu-lab-{key}-{instance}"),
        })
    }

    /// Read the durable launch description without inventing defaults for an existing instance.
    fn record(&self) -> Result<Option<InstanceRecord>> {
        let path = self.directory.join("instance.json");
        let record: InstanceRecord = match read_json(&path, 32 * 1024 * 1024) {
            Ok(record) => record,
            Err(_) if !path.try_exists()? => return Ok(None),
            Err(error) => return Err(error.into()),
        };
        record.launch.check()?;
        ensure!(
            record.image == IMAGE
                && Path::new(record.backing_image.as_str()).parent()
                    == Some(Path::new(record.image_output.as_str())),
            "instance image record selects a different image or backing output"
        );
        Ok(Some(record))
    }

    /// Reuse the existing runner with an explicit image and instance-owned state.
    fn runner(&self, record: &InstanceRecord) -> Result<Command> {
        let mut command = self.context.native(&["nested", "run"])?;
        command.envs([
            ("AIRLOCK_VM_IMAGE_ATTR", IMAGE.to_owned()),
            ("AIRLOCK_VM_DIR", self.directory.display().to_string()),
            (
                "AIRLOCK_RESULT_LINK_DIR",
                self.directory.join("result-links").display().to_string(),
            ),
            ("AIRLOCK_VM_BACKING_IMAGE", record.backing_image.to_string()),
            ("AIRLOCK_VM_SKIP_BASE_BUILD", "1".into()),
            ("AIRLOCK_VM_FRESH", "0".into()),
            ("AIRLOCK_VM_MANAGED", "1".into()),
            ("AIRLOCK_VM_NAME", self.name.clone()),
            ("AIRLOCK_VM_DISPLAY", record.launch.display.as_str().into()),
            ("AIRLOCK_VM_SSH_PORT", record.launch.ssh_port.to_string()),
            ("AIRLOCK_VM_MEMORY", record.launch.memory_mib.to_string()),
            ("AIRLOCK_VM_SMP", record.launch.cpus.to_string()),
            ("AIRLOCK_VM_SYSNET_NIC", "1".into()),
            ("AIRLOCK_VM_IOMMU", "1".into()),
            ("AIRLOCK_LOG_DIR", self.context.logs.display().to_string()),
        ]);
        Ok(command)
    }

    /// Connect only to the expected QEMU process; an absent socket means the instance is stopped.
    fn monitor(&self) -> Result<Option<qmp::Monitor>> {
        qmp::Monitor::connect(&self.directory.join("qmp.sock"), &self.name)
    }

    /// Remove only an abandoned Unix socket after verifying QEMU is unavailable.
    fn clear_monitor(&self) -> Result<()> {
        let socket = self.directory.join("qmp.sock");
        match fs::symlink_metadata(&socket) {
            Ok(metadata) => {
                ensure!(
                    metadata.file_type().is_socket(),
                    "refusing to remove a non-socket QMP path"
                );
                fs::remove_file(socket)?;
            }
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            Err(error) => return Err(error.into()),
        }
        Ok(())
    }

    /// Report QEMU's own execution state alongside the pinned disk source.
    fn status(&self, operation_active: Option<bool>) -> Result<InstanceStatus> {
        let record = self.record()?;
        let qemu = match self.monitor()? {
            Some(mut monitor) => monitor.command("query-status")?,
            None => qmp::RunStatus::stopped(),
        };
        Ok(self.observation(record, qemu, operation_active))
    }

    fn observation(
        &self,
        record: Option<InstanceRecord>,
        qemu: qmp::RunStatus,
        operation_active: Option<bool>,
    ) -> InstanceStatus {
        InstanceStatus {
            schema: record.is_none().then_some(InstanceSchema::V1),
            record,
            directory: self.directory.clone(),
            logs: self.context.logs.clone(),
            qemu,
            operation_active,
        }
    }

    fn build_record(&self, launch: Launch) -> Result<InstanceRecord> {
        let source = airlock_nix_core::runtime::protocol::identity(&self.context.root)?;
        crate::repository::check_image_source(&self.context.root)?;
        let (machine, machine_revision) = crate::repository::local(&self.context.root)?;
        let seed = self.directory.join("machine-source.tar.gz");
        crate::source::seed(&machine, &seed, true)?;
        let archive_log = self.context.logs.join("input-archive.log");
        let archive = self
            .context
            .nix(&[
                "flake",
                "archive",
                "--no-update-lock-file",
                "--json",
                &format!(
                    "path:{root}/airlock-machine",
                    root = self.context.root.display()
                ),
            ])?
            .stderr(File::create(&archive_log)?)
            .output()?;
        ensure!(
            archive.status.success(),
            "input archiving failed ({status}); see {log}",
            status = archive.status,
            log = archive_log.display()
        );
        let offline = self.directory.join("offline-inputs.json");
        crate::source::offline_archive(&machine, &offline, &archive.stdout)?;
        let candidate_root = self.directory.join("result-links/candidate-image");
        fs::create_dir_all(candidate_root.parent().context("image root directory")?)?;
        let mut build = self.context.nix(&[
            "build",
            &format!("{root}#{IMAGE}", root = self.context.root.display()),
            "--impure",
            "--out-link",
            candidate_root.to_str().context("image root path")?,
            "--print-out-paths",
            "--print-build-logs",
        ])?;
        build
            .env("AIRLOCK_MACHINE_SEED_ARCHIVE", seed)
            .env("AIRLOCK_MACHINE_OFFLINE_INPUTS", offline);
        let log = self.context.logs.join("image-build.log");
        let result = build.stderr(File::create(&log)?).output()?;
        ensure!(
            result.status.success(),
            "image build failed ({status}); see {log}",
            status = result.status,
            log = log.display()
        );
        airlock_fs::sync_published_parent(&candidate_root)?;
        ensure!(
            airlock_nix_core::runtime::protocol::identity(&self.context.root)? == source,
            "source changed during image build; retry from a stable commit"
        );
        let output = String::from_utf8(result.stdout)?;
        let image_output: StorePath = single_output(&output)?.parse()?;
        ensure!(
            fs::read_link(&candidate_root)? == Path::new(image_output.as_str()),
            "lab build link differs from output"
        );
        let logical = Path::new(image_output.as_str());
        let selected = super::run::disk(&environment::physical(logical))?;
        let backing = logical.join(selected.file_name().context("image filename")?);
        let backing_image: StoreFile = backing.to_str().context("backing image path")?.parse()?;
        let overlay = self.directory.join(format!("{IMAGE}.qcow2"));
        if overlay.try_exists()? {
            ensure!(
                self.record()?
                    .is_some_and(|old| old.backing_image == backing_image),
                "image changed; stop and reset this instance, or use --reuse to keep its disk"
            );
        }
        Ok(InstanceRecord {
            schema: InstanceSchema::V1,
            image: IMAGE.into(),
            image_output,
            backing_image,
            source_revision: source.revision,
            source_lock_hash: source.lock_hash,
            source_dirty: false,
            machine_revision: machine_revision.parse()?,
            launch,
        })
    }

    /// Freeze a selected source image before launching, preserving an existing disk's backing image.
    fn start(&self, reuse: bool, headless: bool, port: u16, memory: u32, cpus: u16) -> Result<()> {
        ensure!(self.monitor()?.is_none(), "instance is already running");
        let launch = Launch {
            display: if headless {
                Display::None
            } else {
                Display::Gtk
            },
            ssh_port: port,
            memory_mib: memory,
            cpus,
        };
        launch.check()?;
        let listener = TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, port))
            .context("SSH port is already in use; choose --ssh-port")?;
        self.clear_monitor()?;
        let record = if reuse {
            let mut record = self
                .record()?
                .context("no image is recorded; start once without --reuse")?;
            record.launch = launch;
            record
        } else {
            self.build_record(launch)?
        };
        let image_root = self.directory.join(format!("{IMAGE}-result"));
        support::output(&mut self.context.nix(&[
            "build",
            record.image_output.as_str(),
            "--out-link",
            image_root.to_str().context("image root path")?,
        ])?)?;
        airlock_fs::sync_published_parent(&image_root)?;
        ensure!(
            fs::read_link(&image_root)? == Path::new(record.image_output.as_str()),
            "lab image root does not match launch record"
        );
        support::record(&self.directory.join("instance.json"), &record)?;
        let log = File::create(self.context.logs.join("qemu.log"))?;
        let mut command = self.runner(&record)?;
        command
            .stdin(Stdio::null())
            .stdout(log.try_clone()?)
            .stderr(log);
        drop(listener);
        let child = process::ProcessGroup::spawn(&mut command)?;
        let status = self.ready(&child, record)?;
        let report = serde_json::to_string_pretty(&status)?;
        child.detach();
        println!("{report}");
        Ok(())
    }

    /// Retain launch ownership until the named monitor confirms a running guest.
    fn ready(
        &self,
        child: &process::ProcessGroup,
        record: InstanceRecord,
    ) -> Result<InstanceStatus> {
        let started = Instant::now();
        while started.elapsed() < Duration::from_secs(180) {
            ensure!(
                !child.exited()?,
                "QEMU launcher exited; see {}",
                self.context.logs.join("qemu.log").display()
            );
            if let Some(mut monitor) = self.monitor()? {
                let qemu: qmp::RunStatus = monitor.command("query-status")?;
                if qemu.running {
                    ensure!(!child.exited()?, "QEMU exited during startup");
                    return Ok(self.observation(Some(record), qemu, None));
                }
            }
            std::thread::sleep(Duration::from_millis(200));
        }
        anyhow::bail!("QEMU did not confirm startup within 180 seconds; see qemu.log")
    }

    /// Shut down through ACPI, or explicitly quit QEMU when the caller accepts abrupt termination.
    fn stop(&self, force: bool) -> Result<()> {
        let Some(mut monitor) = self.monitor()? else {
            return Ok(());
        };
        monitor.command::<serde::de::IgnoredAny>(if force {
            "quit"
        } else {
            "system_powerdown"
        })?;
        drop(monitor);
        let deadline = Instant::now() + Duration::from_secs(90);
        while self.monitor()?.is_some() {
            ensure!(
                Instant::now() < deadline,
                "guest is still shutting down; inspect status or explicitly use stop --force"
            );
            std::thread::sleep(Duration::from_millis(200));
        }
        self.clear_monitor()
    }

    /// Reset only generated writable state while the owned QEMU monitor is unavailable.
    fn reset(&self) -> Result<()> {
        let _instance =
            crate::vm_lifecycle::Instance::acquire(&airlock_dev_paths::root()?, &self.directory)?;
        ensure!(
            self.monitor()?.is_none(),
            "stop the instance before resetting its disk"
        );
        for suffix in [".qcow2", "-OVMF_VARS.fd"] {
            super::run::remove(&self.directory.join(format!("{IMAGE}{suffix}")))?;
        }
        self.clear_monitor()
    }
}

/// Restrict identities to one short directory component without traversal or QEMU separators.
fn valid_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 24
        && name
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || b"_-".contains(&byte))
}

/// Serialize operations per instance and reuse the existing SSH adapter for guest commands.
pub(crate) fn execute(root: &Path, args: Args) -> Result<u8> {
    let instance = Instance::new(root, &args.instance)?;
    let lock = support::lock_file(&instance.directory.join("operation.lock"))?;
    if matches!(&args.command, Action::Status) {
        let busy = match flock(&lock, FlockOperation::NonBlockingLockShared) {
            Ok(()) => false,
            Err(rustix::io::Errno::WOULDBLOCK) => true,
            Err(error) => return Err(error.into()),
        };
        let status = instance.status(Some(busy))?;
        println!("{status}", status = serde_json::to_string_pretty(&status)?);
        return Ok(0);
    }
    flock(&lock, FlockOperation::NonBlockingLockExclusive)
        .context("another lab operation is running")?;
    match args.command {
        Action::Start {
            reuse,
            headless,
            ssh_port,
            memory,
            cpus,
        } => instance.start(reuse, headless, ssh_port, memory, cpus)?,
        Action::Status => println!(
            "{status}",
            status = serde_json::to_string_pretty(&instance.status(None)?)?
        ),
        Action::Stop { force } => instance.stop(force)?,
        Action::Reset => instance.reset()?,
        Action::Measure(args) => {
            let record = instance
                .record()?
                .context("instance has no launch record")?;
            drop(lock);
            measure::run(&instance, &record, args)?;
        }
        Action::Ssh { arguments } => {
            ensure!(instance.monitor()?.is_some(), "instance is stopped");
            let record = instance
                .record()?
                .context("instance has no launch record")?;
            let mut command = instance.context.native(&["nested", "ssh"])?;
            command
                .env("AIRLOCK_VM_SSH_PORT", record.launch.ssh_port.to_string())
                .args(arguments);
            drop(lock);
            return Ok(command.status()?.code().unwrap_or(1).try_into()?);
        }
    }
    Ok(0)
}

#[cfg(test)]
mod tests {
    use super::valid_name;

    /// Instance names cannot escape their directory or inject QEMU option separators.
    #[test]
    fn instance_names_are_single_components() {
        assert!(valid_name("desktop_2"));
        for invalid in [
            "",
            ".",
            "..",
            "../desktop",
            "desktop/2",
            "desk,top",
            "desktop\n",
            "abcdefghijklmnopqrstuvwxyz",
        ] {
            assert!(!valid_name(invalid), "accepted {invalid:?}");
        }
    }
}
