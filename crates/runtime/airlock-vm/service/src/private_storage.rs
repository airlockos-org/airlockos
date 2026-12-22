//! Establish and observe the persistent filesystem before guest sessions can use it.
//! Upstream Qubes owns filesystem initialization. Airlock checks live mount identities before
//! using its results; success is never reconstructed from a persisted readiness flag.
//! The kernel observation is not atomic with later I/O. Root-driven mount/device changes remain
//! outside this boundary, as do filesystem durability and the behavior of the upstream helpers.

use airlock_machine_planning::private_storage::{
    Device, Location, Mount, PrivateMount, check_mount, may_initialize,
};
use anyhow::{Context, Result, bail, ensure};
use std::path::Path;

mod linux;
mod mounts;
#[cfg(test)]
mod tests;

/// Checked evidence of the private filesystem and its exact home/local bind roots.
pub use airlock_machine_planning::private_storage::ReadyStorage;

/// Fixed adapter actions; no remote caller supplies a target path or command.
#[derive(Clone, Copy)]
enum Effect {
    /// Let upstream Qubes inspect and initialize the unmounted private device.
    InitializeDevice,
    /// Mount the exact private block device at /rw.
    MountPrivate,
    /// Populate Qubes' persistent configuration and local software directories.
    SetupPrivate,
    /// Populate the persistent home using Qubes' ifneeded policy.
    InitializeHome,
    /// Bind the selected persistent directory at its fixed destination.
    Bind(Location),
    /// Explicitly retain private-mount restrictions on that bind mount.
    Restrict(Location),
    /// Create the configured user's directory only after /home passed the live check.
    HomeOwner,
}

/// Isolate kernel and subprocess observations from orchestration, including uncertain failures.
trait Backend {
    /// Read the private block-device identity and one complete current mount table.
    fn sample(&mut self) -> Result<(Device, Vec<Mount>)>;

    /// Perform one fixed adapter operation, propagating unsuccessful or uncertain completion.
    fn apply(&mut self, device: Device, effect: Effect) -> Result<()>;
}

/// Map the supported bind roots; /rw is mounted as a block filesystem, never as a bind.
fn paths(location: Location) -> Result<(&'static str, &'static str)> {
    match location {
        Location::Home => Ok(("/rw/home", "/home")),
        Location::Local => Ok(("/rw/usrlocal", "/usr/local")),
        Location::Private => bail!("private filesystem is not a bind mount"),
    }
}

/// Keep all effects tied to the device selected by the first observation.
struct Initialization<'a, B> {
    // Live observations and effects share the same namespace.
    backend: &'a mut B,
    // Retries within this operation cannot adopt a replacement device.
    device: Device,
}

impl<B: Backend> Initialization<'_, B> {
    fn sample(&mut self) -> Result<Vec<Mount>> {
        let (device, mounts) = self.backend.sample()?;
        ensure!(
            device == self.device,
            "private block device changed during initialization"
        );
        Ok(mounts)
    }

    fn private(&mut self) -> Result<Vec<Mount>> {
        let mounts = self.sample()?;
        ensure!(
            check_mount(self.device, &mounts, Location::Private),
            "incorrect private filesystem at /rw"
        );
        Ok(mounts)
    }

    fn mount(&mut self) -> Result<()> {
        for effect in [Effect::InitializeDevice, Effect::MountPrivate] {
            ensure!(
                may_initialize(self.device, &self.sample()?),
                "private device or destination is already mounted"
            );
            self.backend.apply(self.device, effect)?;
        }
        Ok(())
    }

    fn bind(&mut self, location: Location) -> Result<()> {
        let (source, destination) = paths(location)?;
        let mounts = self.private()?;
        if !mounts.iter().any(|mount| mount.target == destination) {
            self.backend.apply(self.device, Effect::Bind(location))?;

            // The remount establishes the final flags. Check the actual target first.
            let mounts = self.private()?;
            let mut targets = mounts.iter().filter(|mount| mount.target == destination);
            let bound = targets.next().context("missing persistent bind mount")?;
            ensure!(
                targets.next().is_none()
                    && bound.device == self.device
                    && bound.root == source.strip_prefix("/rw").context("private bind source")?
                    && bound.filesystem == "ext4"
                    && bound.writable,
                "unexpected mount before restricting {destination}"
            );
            self.backend
                .apply(self.device, Effect::Restrict(location))?;
        }

        let mounts = self.private()?;
        ensure!(
            check_mount(self.device, &mounts, location),
            "incorrect persistent bind mount at {destination}"
        );
        Ok(())
    }

    fn populate(&mut self) -> Result<()> {
        self.private()?;
        self.backend.apply(self.device, Effect::SetupPrivate)?;
        self.private()?;
        self.backend.apply(self.device, Effect::InitializeHome)?;
        self.bind(Location::Home)?;
        self.backend.apply(self.device, Effect::HomeOwner)?;
        self.bind(Location::Local)
    }
}

/// Publish success only after a fresh complete observation passes the verified checks.
fn initialize_with(backend: &mut impl Backend) -> Result<ReadyStorage> {
    let (device, mounts) = backend.sample()?;
    let mut setup = Initialization { backend, device };
    if !mounts.iter().any(|mount| mount.target == "/rw") {
        setup.mount()?;
    }
    setup.populate()?;
    ready(device, setup.sample()?)
}

fn ready(device: Device, mounts: Vec<Mount>) -> Result<ReadyStorage> {
    PrivateMount::check(device, mounts)
        .context("incorrect private filesystem at /rw")?
        .ready()
        .context("private storage is not ready")
}

/// Establish private mounts using upstream Qubes helpers and verify their exact live identities.
/// Errors never yield readiness; retries reuse correct mounts and never fsck an already mounted device.
pub fn initialize(agent: &Path, bash: &Path, user: &str) -> Result<ReadyStorage> {
    ensure!(
        agent.is_absolute() && bash.is_absolute(),
        "private initialization needs installed absolute package paths"
    );
    ensure!(
        !user.is_empty() && !user.contains('/') && user != "." && user != "..",
        "invalid private home owner"
    );
    linux::initialize(agent, bash, user)
}

/// Reobserve the actual private device and mount roots without starting services or changing mounts.
/// The returned evidence describes this observation only; it cannot promise future persistence.
pub fn observe() -> Result<ReadyStorage> {
    let (device, mounts) = linux::observe()?;
    ready(device, mounts)
}
