//! Local Qubes guest setup and probes; upstream agents retain device and protocol ownership.

mod network;
mod workspace;

use airlock_nix_core::{
    configuration::{ConfigurationInputs, INPUT_NAMES},
    runtime::process,
    state,
};
use anyhow::{Context, Result, ensure};
use clap::{Args, Subcommand};
use std::{
    fs,
    os::unix::{
        fs::{FileTypeExt, MetadataExt, PermissionsExt},
        process::CommandExt,
    },
    path::{Path, PathBuf},
    process::Command,
    time::Duration,
};

/// Native guest operations installed through role-specific thin launchers.
#[derive(Args)]
pub(crate) struct Request {
    /// Selected local operation; existing qrexec policy remains the caller admission boundary.
    #[command(subcommand)]
    action: Action,
}

#[derive(Subcommand)]
enum Action {
    /// Check complementary object visibility inside this VM's filtered immutable store.
    StoreVisibility {
        /// Object exclusive to this VM's view.
        own: String,
        /// Object exclusive to its peer's view, which must be absent locally.
        other: String,
        /// Canonical object intentionally shared by both views.
        shared: String,
    },
    /// Preserve existing development checkouts and install absent guidance links.
    Workspace(workspace::Workspace),
    /// Set only missing effective Git identity defaults, refusing malformed configuration.
    GitIdentity(workspace::GitIdentity),
    /// Observe the exact immutable system, store mount and read-only external device.
    StoreCheck,
    /// Mount imported configuration sources into their public read-only-source namespace.
    MountInputs {
        /// Directory containing the persisted input manifest.
        #[arg(long)]
        inputs: PathBuf,
        /// Private Nix root containing the imported source objects.
        #[arg(long)]
        store: PathBuf,
        /// Installed public source mountpoints.
        #[arg(long)]
        public: PathBuf,
    },
    /// Validate the configured Qubes role before running its unprivileged initializer.
    ConfigurationInit {
        /// Installed configuration role, independent of runtime observations.
        #[arg(long)]
        role: String,
        /// Unprivileged repository owner selected by the machine configuration.
        #[arg(long)]
        user: String,
        /// Explicit executable search path for the role's initializer.
        #[arg(long)]
        path: String,
        /// Installed initializer, not supplied by a remote caller.
        #[arg(long)]
        command: PathBuf,
    },
    /// Initialize private Qubes mounts using upstream setup and home helpers.
    PrivateStorage {
        /// Immutable upstream agent package containing its own initialization routines.
        #[arg(long)]
        agent: PathBuf,
        /// Absolute Bash executable selected by the package configuration, independent of PATH.
        #[arg(long)]
        bash: PathBuf,
        /// Configured unprivileged home owner.
        #[arg(long)]
        user: String,
    },
    /// Require the live private-device and home/local mount identities without changing them.
    PrivateStorageCheck,
    /// Move NetworkManager connections into persistent private storage.
    NetworkManagerState,
    /// Select upstream IPv4/IPv6 firewall rules from QubesDB observations.
    Firewall {
        /// Installed upstream rules package.
        #[arg(long)]
        agent: PathBuf,
    },
    /// Run upstream DNS forwarding and refresh the existing updates proxy when needed.
    NetworkHook {
        /// Fixed upstream forwarding helper selected at build time.
        #[arg(long)]
        dnat: PathBuf,
        /// Interface supplied by NetworkManager.
        interface: Option<String>,
        /// NetworkManager event spelling.
        event: Option<String>,
    },
    /// Publish the observed interface address through upstream QubesDB.
    ExternalIp {
        /// Interface supplied by NetworkManager.
        interface: Option<String>,
        /// NetworkManager event spelling.
        event: Option<String>,
    },
    /// Reconcile frontend uplinks discovered before root filesystem udev rules loaded.
    ExistingUplinks,
    /// Enroll the development assistant after bounded network checks.
    TailscaleUp,
    /// Enroll through the assistant user's exact sudo helper, without cross-VM caller authority.
    TailscaleUpLocal,
}

/// Capture one small upstream command without unbounded inherited pipes.
fn text(command: &mut Command) -> Result<String> {
    Ok(String::from_utf8(
        process::run(command, None, Some(Duration::from_secs(120)))?
            .checked("guest runtime helper")?,
    )?
    .trim_end_matches('\n')
    .into())
}

/// Preserve a failing command's status rather than masking it with later setup.
fn run(command: &mut Command) -> Result<()> {
    text(command)?;
    Ok(())
}

/// Check mount membership with the same upstream mountpoint semantics as the services.
fn mounted(path: &Path) -> bool {
    text(Command::new("mountpoint").arg("-q").arg(path)).is_ok()
}

/// Bind one persistent directory only when it is not already mounted.
fn bind(source: &Path, destination: &Path) -> Result<()> {
    if !mounted(destination) {
        run(Command::new("mount")
            .arg("--bind")
            .arg(source)
            .arg(destination))?;
    }
    Ok(())
}

const REFRESH: &str = ".airlock-input-refresh";

/// Pin one completed input view for the lifetime of a configuration consumer.
pub(crate) fn input_view(public: &Path) -> Result<Option<fs::File>> {
    let directory = match fs::File::open(public) {
        Ok(file) => file,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(error.into()),
    };
    directory.lock_shared()?;
    ensure!(
        !public.join(REFRESH).try_exists()?,
        "configuration input refresh incomplete"
    );
    Ok(Some(directory))
}

/// Serialize boot repair and live replacement, leaving interrupted views fenced.
pub(crate) fn refresh_inputs(
    inputs: &Path,
    store: &Path,
    public: &Path,
    replacement: Option<&ConfigurationInputs>,
) -> Result<()> {
    ensure!(
        store.is_absolute() && store != Path::new("/"),
        "private input store must be an absolute non-root path"
    );
    fs::create_dir_all(inputs)?;
    fs::create_dir_all(public)?;
    let guard = fs::File::open(public)?;
    guard.lock()?;
    let path = inputs.join("manifest.json");
    let marker = public.join(REFRESH);
    let stored;
    let manifest = if let Some(value) = replacement {
        value
    } else if path.try_exists()? {
        stored = state::read_json(&path, 16 * 1024 * 1024)?;
        &stored
    } else {
        ensure!(!marker.try_exists()?, "missing interrupted input manifest");
        return Ok(());
    };
    ensure!(
        manifest.inputs.keys().map(String::as_str).eq(INPUT_NAMES),
        "incomplete configuration input manifest"
    );
    // Validate the complete set before making any public mount changes.
    let mut mounts = Vec::new();
    for (name, source) in &manifest.inputs {
        ensure!(
            INPUT_NAMES.contains(&name.as_str()),
            "invalid config input name: {name}"
        );
        let physical = store.join(source.as_str().trim_start_matches('/'));
        ensure!(
            physical.is_dir(),
            "imported config input is missing: {physical}",
            physical = physical.display()
        );
        mounts.push((physical, public.join(name)));
    }
    fs::File::create(&marker)?.sync_all()?;
    guard.sync_all()?;
    if replacement.is_some() {
        crate::configuration::save_inputs(&path, manifest)?;
    }
    for (source, target) in mounts {
        if mounted(&target) {
            run(Command::new("umount").arg(&target))?;
        }
        if let Ok(metadata) = fs::symlink_metadata(&target)
            && !metadata.is_dir()
        {
            fs::remove_file(&target)?;
        }
        fs::create_dir_all(&target)?;
        bind(&source, &target)?;
        let expected = source.metadata()?;
        let actual = target.metadata()?;
        ensure!(
            (expected.dev(), expected.ino()) == (actual.dev(), actual.ino()),
            "input mount identity mismatch"
        );
    }
    fs::remove_file(marker)?;
    guard.sync_all()?;
    Ok(())
}

/// Require the active generation and mount identity, and independently attempt a negative write probe.
fn store_check() -> Result<()> {
    let cmdline = fs::read_to_string("/proc/cmdline")?;
    let option = |name: &str| {
        cmdline.split_whitespace().find_map(|word| {
            word.split_once('=')
                .filter(|(key, _)| *key == name)
                .map(|(_, value)| value)
        })
    };
    let system = option("airlock.system")
        .filter(|value| !value.is_empty())
        .context("missing airlock.system kernel option")?;
    let device = option("airlock.storedev")
        .filter(|value| !value.is_empty())
        .context("missing airlock.storedev kernel option")?;
    let format = option("airlock.storefmt")
        .filter(|value| !value.is_empty())
        .unwrap_or("erofs");
    let blob = option("airlock.storeblobdev").unwrap_or("");
    ensure!(
        fs::metadata(Path::new(system).join("init"))?
            .permissions()
            .mode()
            & 0o111
            != 0,
        "system init is not executable"
    );
    ensure!(
        fs::canonicalize("/run/current-system")? == Path::new(system),
        "current system differs from selected immutable generation"
    );
    let source = text(Command::new("findmnt").args(["-rn", "-T", "/nix/store", "-o", "SOURCE"]))?;
    let options = text(Command::new("findmnt").args(["-rn", "-T", "/nix/store", "-o", "OPTIONS"]))?;
    ensure!(
        source == device,
        "store mount source differs from declared device"
    );
    if format == "erofs" && !blob.is_empty() {
        ensure!(
            fs::metadata(blob)?.file_type().is_block_device(),
            "external store device is missing"
        );
    }
    ensure!(
        options.split(',').any(|option| option == "ro"),
        "store is not mounted read-only"
    );
    let probe = PathBuf::from(format!(
        "/nix/store/.airlock-runtime-write-probe-{pid}",
        pid = std::process::id()
    ));
    if fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&probe)
        .is_ok()
    {
        let _ = fs::remove_file(probe);
        anyhow::bail!("/nix/store accepted a write probe");
    }
    println!(
        "system={system}\nstore_device={device}\nstore_format={format}\nstore_blob_device={blob}\nstore_options={options}"
    );
    Ok(())
}

/// Keep all object names in the store root and distinguish absence from an observation error.
fn visibility(root: &Path, own: &str, other: &str, shared: &str) -> Result<()> {
    for object in [own, other, shared] {
        ensure!(
            !object.is_empty()
                && ![".", ".."].contains(&object)
                && object
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || b"+._?=-".contains(&byte)),
            "invalid store object name"
        );
    }
    ensure!(
        root.join(own).try_exists()? && root.join(shared).try_exists()?,
        "required own/shared store object is missing"
    );
    ensure!(
        !root.join(other).try_exists()?,
        "unexpected peer-only object is visible"
    );
    Ok(())
}

fn configuration_init(role: String, user: String, path: String, command: PathBuf) -> Result<()> {
    let name = text(Command::new("qubesdb-read").arg("/name")).unwrap_or_default();
    let observed =
        text(Command::new("qubesdb-read").arg("/features/airlock-role")).unwrap_or_default();
    ensure!(
        observed.is_empty() || observed == role,
        "QubesDB role mismatch: expected={role} actual={observed} vm={name}"
    );
    ensure!(
        name.is_empty()
            || name == role
            || ![
                "sys-config-vault",
                "sys-config-staging",
                "sys-config-validator"
            ]
            .contains(&name.as_str()),
        "configuration VM name mismatch: expected={role} actual={name}"
    );
    Err(Command::new("runuser")
        .args([
            "-u",
            &user,
            "--",
            "env",
            &format!("HOME=/home/{user}"),
            &format!("USER={user}"),
            &format!("LOGNAME={user}"),
            &format!("XDG_CACHE_HOME=/home/{user}/.cache"),
            &format!("PATH={path}"),
        ])
        .arg(command)
        .exec()
        .into())
}

/// Dispatch local behavior; no command changes Qubes policy or grants VM control authority.
pub(crate) fn execute(request: Request) -> Result<()> {
    match request.action {
        Action::StoreVisibility { own, other, shared } => {
            visibility(Path::new("/nix/store"), &own, &other, &shared)?;
            store_check()?;
            println!("visibility_probe=passed");
            Ok(())
        }
        Action::Workspace(request) => request.run(),
        Action::GitIdentity(request) => request.run(),
        Action::StoreCheck => store_check(),
        Action::MountInputs {
            inputs,
            store,
            public,
        } => refresh_inputs(&inputs, &store, &public, None),
        Action::ConfigurationInit {
            role,
            user,
            path,
            command,
        } => configuration_init(role, user, path, command),
        Action::PrivateStorage { agent, bash, user } => {
            airlock_vm_service::private_storage::initialize(&agent, &bash, &user).map(|_| ())
        }
        Action::PrivateStorageCheck => airlock_vm_service::private_storage::observe().map(|_| ()),
        Action::NetworkManagerState => network::network_state(),
        Action::Firewall { agent } => network::firewall(agent),
        Action::NetworkHook { dnat, event, .. } => network::network_hook(dnat, event),
        Action::ExternalIp { interface, event } => network::external_ip(interface, event),
        Action::ExistingUplinks => network::existing_uplinks(),
        Action::TailscaleUp => network::tailscale(),
        Action::TailscaleUpLocal => network::tailscale_local(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Missing, extra and path-escaping objects cannot produce a passing guest isolation result.
    #[test]
    fn visibility_requires_complete_exact_view() -> Result<()> {
        let directory = tempfile::tempdir()?;
        let root = directory.path();
        fs::create_dir(root.join("own"))?;
        fs::create_dir(root.join("shared"))?;
        visibility(root, "own", "other", "shared")?;
        fs::create_dir(root.join("other"))?;
        assert!(visibility(root, "own", "other", "shared").is_err());
        fs::remove_dir(root.join("other"))?;
        fs::remove_dir(root.join("shared"))?;
        assert!(visibility(root, "own", "other", "shared").is_err());
        assert!(visibility(root, "../own", "other", "shared").is_err());
        Ok(())
    }

    #[test]
    fn incomplete_input_view_blocks_consumers() -> Result<()> {
        let root = tempfile::tempdir()?;
        fs::write(root.path().join(REFRESH), [])?;
        assert!(input_view(root.path()).is_err());
        fs::remove_file(root.path().join(REFRESH))?;
        let _reader = input_view(root.path())?;
        assert!(fs::File::open(root.path())?.try_lock().is_err());
        Ok(())
    }
}
