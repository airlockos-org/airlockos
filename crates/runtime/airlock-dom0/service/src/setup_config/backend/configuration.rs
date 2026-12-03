//! Decode the native boot identity and resolve its explicit or staged generation.

use super::{Session, boot};
use crate::model::{GenerationId, Source, StoreMode};
use airlock_deployment_core::storage as verified;
use airlock_nix_core::{
    identity::GuestName,
    store_path::{StoreArtifact, StoreFile, StorePath},
};
use anyhow::{Context, Result, ensure};
use serde::Deserialize;
use serde_json::Value;
use std::collections::BTreeMap;

/// Backend-relevant topology fields used by both explicit setup and the reviewed planner.
#[derive(Deserialize)]
pub(super) struct BackendTopology {
    /// All VM declarations in the input boundary.
    pub(super) domains: BTreeMap<GuestName, BackendDomain>,
}

#[derive(Deserialize)]
pub(super) struct BackendDomain {
    /// Backend document decoded after choosing its ABI.
    pub(super) backend: Option<Value>,
    /// Existing Qubes class, or the default for a native backend.
    #[serde(rename = "class")]
    pub(super) class_name: Option<String>,
    /// Kernel command-line override.
    pub(super) prefs: Option<KernelPrefs>,
}

#[derive(Deserialize)]
pub(super) struct KernelPrefs {
    /// Optional upstream kernel argument string.
    pub(super) kernelopts: Option<String>,
}

/// Native backend fields retained from current and older setup documents.
#[derive(Deserialize)]
pub(super) struct NativeDeclaration {
    /// System to start, independent of the guest filesystem.
    system: Source<StorePath>,
    /// Root image supplying the guest filesystem.
    root: Source<StoreFile>,
    /// Immutable shared store and its guest-facing layout.
    store: NativeStore,
    /// Kernel name and optional installation source.
    kernel: Option<KernelSelection>,
    /// Persistent capacity supplied in the topology.
    state: Option<PrivateState>,
}

#[derive(Deserialize)]
struct NativeStore {
    /// Store artifact that describes the shared closure.
    source: StoreArtifact,
    /// Optional legacy override for the sharing mode.
    mode: Option<StoreMode>,
    /// Optional guest shared-store mountpoint.
    mountpoint: Option<String>,
    /// Metadata block device for the shared view.
    device: Option<String>,
    /// Blob device in the setup interface.
    blob_device: Option<String>,
    /// Blob device in the machine topology interface.
    #[serde(rename = "blobDevice")]
    blob_device_topology: Option<String>,
    /// View implementation in the setup interface.
    view_backend: Option<String>,
    /// View implementation in the machine topology interface.
    #[serde(rename = "viewBackend")]
    view_backend_topology: Option<String>,
}

#[derive(Deserialize)]
struct KernelSelection {
    /// Existing Qubes kernel name or the setup default.
    name: Option<String>,
    /// Optional immutable bundle from which to install the kernel.
    source: Option<String>,
}

#[derive(Deserialize)]
struct PrivateState {
    /// Requested minimum private capacity in bytes.
    persistent_size: Option<u64>,
}

/// Read-only configuration shared by the ordered reconciliation phases; it grants no authority.
pub(super) struct NativeConfig<'a> {
    /// VM whose existing Qubes backend is being reconciled.
    pub(super) domain: &'a str,
    /// Whole-system source selected for the next boot.
    pub(super) system: &'a str,
    /// Root image source, kept distinct from its resolved local image.
    pub(super) root: &'a str,
    /// Immutable shared-closure source.
    pub(super) store: &'a str,
    /// Qubes kernel identity selected for this VM.
    pub(super) kernel: &'a str,
    /// Optional source bundle used to install or adopt the kernel.
    pub(super) kernel_source: &'a str,
    /// Validated shared-closure storage protocol.
    pub(super) mode: &'a str,
    /// Validated immutable metadata and external-data layout.
    pub(super) view: &'a str,
    /// Guest mountpoint for the shared software store.
    pub(super) mount: &'a str,
    /// Guest block device carrying the metadata image.
    pub(super) device: &'a str,
    /// Guest block device carrying the filtered object data.
    pub(super) blob_device: &'a str,
    /// Requested minimum persistent volume capacity.
    pub(super) private_size: Option<u64>,
}

impl<'a> NativeConfig<'a> {
    /// Apply established setup defaults and require both declared layout spellings to agree.
    pub(super) fn decode(
        domain: &'a str,
        declaration: &'a NativeDeclaration,
        default_kernel: &'a str,
    ) -> Result<Self> {
        let store = &declaration.store;
        let mode = store.mode.unwrap_or(StoreMode::SharedClosure).as_str();
        let view = layout(
            store.view_backend.as_deref(),
            store.view_backend_topology.as_deref(),
            "erofs-objectmap",
        )?;
        let mount = store.mountpoint.as_deref().unwrap_or("/nix/store");
        let device = store.device.as_deref().unwrap_or("/dev/xvde");
        let blob_device = layout(
            store.blob_device.as_deref(),
            store.blob_device_topology.as_deref(),
            "/dev/xvdf",
        )?;
        ensure!(
            view == "erofs-objectmap"
                && mount == "/nix/store"
                && device == "/dev/xvde"
                && blob_device == "/dev/xvdf",
            "unsupported Nix-native store layout for {domain}"
        );

        let kernel = declaration
            .kernel
            .as_ref()
            .and_then(|kernel| kernel.name.as_deref())
            .filter(|name| !name.is_empty() && *name != "null")
            .unwrap_or(default_kernel);
        ensure!(
            !kernel.is_empty() && kernel != "." && kernel != ".." && !kernel.contains('/'),
            "invalid native kernel name"
        );
        let kernel_source = declaration
            .kernel
            .as_ref()
            .and_then(|kernel| kernel.source.as_deref())
            .unwrap_or("");

        Ok(Self {
            domain,
            system: declaration.system.source.as_str(),
            root: declaration.root.source.as_str(),
            store: store.source.as_str(),
            kernel,
            kernel_source,
            mode,
            view,
            mount,
            device,
            blob_device,
            private_size: declaration
                .state
                .as_ref()
                .and_then(|state| state.persistent_size),
        })
    }

    /// Project the exact retained layout for checked generation matching.
    pub(super) fn selection(&self, generation: u64) -> airlock_deployment_core::boot::Selection {
        airlock_deployment_core::boot::Selection {
            domain: self.domain.into(),
            generation,
            system: self.system.into(),
            root: self.root.into(),
            source: self.store.into(),
            kernel: self.kernel.into(),
            mode: self.mode.into(),
            device: self.device.into(),
            blob_device: self.blob_device.into(),
            mountpoint: self.mount.into(),
            backend: self.view.into(),
        }
    }

    /// Bind arguments identically for reviewed deployment and explicit setup.
    pub(super) fn kernel_options(&self, prefs: Option<&KernelPrefs>) -> Result<String> {
        let mut options = prefs
            .and_then(|prefs| prefs.kernelopts.as_deref())
            .filter(|value| !value.is_empty() && *value != "null")
            .unwrap_or("console=hvc0 init=/sbin/init")
            .to_owned();
        for (key, value) in [
            ("init", "/sbin/init"),
            ("airlock.system", self.system),
            ("airlock.storedev", self.device),
            ("airlock.storefmt", "erofs"),
            ("airlock.storeblobdev", self.blob_device),
        ] {
            boot::option(&mut options, key, value)?;
        }
        Ok(options)
    }
}

/// Normalize the compatible property spellings without hiding contradictory layouts.
fn layout<'a>(
    setup: Option<&'a str>,
    topology: Option<&'a str>,
    default: &'a str,
) -> Result<&'a str> {
    ensure!(
        setup
            .zip(topology)
            .is_none_or(|(left, right)| left == right),
        "conflicting setup and topology store layout"
    );
    Ok(setup.or(topology).unwrap_or(default))
}

#[derive(Deserialize)]
#[serde(untagged)]
enum StagedId {
    /// Native numeric generation identity.
    Positive(GenerationId),
    /// Older setup maps encoded generation numbers as strings.
    Legacy(String),
}

impl StagedId {
    fn generation(self) -> Result<GenerationId> {
        match self {
            Self::Positive(id) => Ok(id),
            Self::Legacy(id) => Ok(id.parse()?),
        }
    }
}

/// Match ambient staging to a checked selection without replacing either identity.
pub(super) fn generation(
    session: &Session,
    domain: &GuestName,
    staged_authority: Option<&verified::staging::StagedBackend<'_>>,
    selected: Option<&airlock_deployment_core::boot::SelectedGeneration>,
) -> Result<Option<GenerationId>> {
    let generation = if let Some(staged) = staged_authority {
        staged
            .selected()
            .map(|selected| selected.selection().generation.try_into())
            .transpose()?
    } else if let Some(path) = &session.staged
        && path.is_file()
    {
        let mut staged: Option<BTreeMap<GuestName, Option<StagedId>>> = crate::state::read(path)?;
        staged
            .as_mut()
            .and_then(|map| map.remove(domain))
            .flatten()
            .map(StagedId::generation)
            .transpose()
            .context("invalid staged generation identity")?
    } else {
        None
    };

    if let Some(selected) = selected {
        let selected = selected.selection().generation;
        ensure!(
            generation.is_none_or(|ambient| ambient.get() == selected),
            "ambient generation conflicts with checked setup"
        );
        return Ok(Some(selected.try_into()?));
    }
    Ok(generation)
}
