//! Decode the native boot identity and resolve its explicit or staged generation.

use super::Session;
use crate::model::{
    GenerationId, PrivateState, Source, StorageIdentity, StoreMode, guest_store_layout,
};
use crate::setup_config::wire::SetupBackend;
use airlock_boot_core::linux::Selection;
use airlock_deployment_core::storage as verified;
use airlock_nix_core::{
    identity::GuestName,
    store_path::{StoreArtifact, StoreFile, StorePath},
};
use anyhow::{Context, Result, ensure};
use serde::Deserialize;
use std::collections::BTreeMap;

/// Backend-relevant topology fields used by both explicit setup and the reviewed planner.
#[derive(Deserialize)]
pub(in crate::setup_config) struct BackendDomain {
    /// Native or externally managed backend chosen by the topology.
    pub(super) backend: Option<SetupBackend<NativeDeclaration>>,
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
    pub(super) mode: StoreMode,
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
        let mode = store.mode.unwrap_or(StoreMode::SharedClosure);
        let view = compatible_setting(
            store.view_backend.as_deref(),
            store.view_backend_topology.as_deref(),
            guest_store_layout::BACKEND,
        )?;
        let mount = store
            .mountpoint
            .as_deref()
            .unwrap_or(guest_store_layout::MOUNTPOINT);
        let device = store
            .device
            .as_deref()
            .unwrap_or(guest_store_layout::DEVICE);
        let blob_device = compatible_setting(
            store.blob_device.as_deref(),
            store.blob_device_topology.as_deref(),
            guest_store_layout::BLOB_DEVICE,
        )?;
        ensure!(
            guest_store_layout::supported(mode.as_str(), device, blob_device, mount, view),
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
                .and_then(PrivateState::minimum_size),
        })
    }

    /// Bind the resolved setup settings to the generation being checked.
    pub(super) fn identity(&self, generation: GenerationId) -> StorageIdentity {
        StorageIdentity {
            generation,
            system: self.system.into(),
            root_source: self.root.into(),
            source: self.store.into(),
            kernel_name: self.kernel.into(),
            mode: self.mode,
            device: self.device.into(),
            blob_device: self.blob_device.into(),
            mountpoint: self.mount.into(),
            view_backend: self.view.into(),
        }
    }

    /// Bind arguments identically for reviewed deployment and explicit setup.
    pub(super) fn kernel_options(&self, prefs: Option<&KernelPrefs>) -> Result<String> {
        let base = prefs
            .and_then(|prefs| prefs.kernelopts.as_deref())
            .filter(|value| !value.is_empty() && *value != "null")
            .unwrap_or("console=hvc0 init=/sbin/init");
        Selection {
            system: self.system,
            device: self.device,
            format: guest_store_layout::FILESYSTEM,
            blob_device: self.blob_device,
        }
        .encode(base)
        .map_err(|field| {
            anyhow::anyhow!(
                "{domain}: invalid or conflicting kernel option {field}",
                domain = self.domain
            )
        })
    }
}

/// Normalize the compatible property spellings without hiding contradictory layouts.
fn compatible_setting<'a>(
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

#[cfg(test)]
mod tests {
    use super::*;
    use airlock_boot_core::linux::GuestBoot;
    use serde_json::json;

    /// Use the command line dom0 actually publishes and the decoder compiled into guest PID 1.
    #[test]
    fn boot_selection_survives_overrides_and_init_arguments() -> Result<()> {
        let store_path = "/nix/store/00000000000000000000000000000000-system";
        let declaration = serde_json::from_value(json!({
            "system":{"source":store_path},
            "root":{"source":format!("{store_path}/root.img")},
            "store":{"source":store_path}
        }))?;
        let config = NativeConfig::decode("test-vm", &declaration, "kernel")?;
        let encode = |options: &str| {
            config.kernel_options(Some(&KernelPrefs {
                kernelopts: Some(options.into()),
            }))
        };
        let options = "quiet\tinit=/sbin/init init=/sbin/init -- forwarded airlock.system=/other";
        let line = encode(options)?;
        assert!(line.ends_with(options));
        assert_eq!(encode(&line)?, line);
        let boot = GuestBoot::parse(&line).map_err(anyhow::Error::msg)?;
        assert_eq!(boot.system, config.system);
        assert_eq!(boot.device.as_deref(), Some(config.device));
        assert_eq!(boot.blob_device, config.blob_device);
        assert_eq!(boot.format, guest_store_layout::FILESYSTEM);

        for conflicting in [
            "quiet\tairlock.storedev=/dev/other",
            "init=/sbin/init init=/wrong",
        ] {
            assert!(encode(conflicting).is_err(), "{conflicting}");
        }
        Ok(())
    }
}
