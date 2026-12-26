//! Airlock's immutable-volume rules behind Qubes' pool and volume callbacks.
//! Device attachment and running references share the storage engine's admission lock.

use super::views::attachment::{self, Owner};
use super::{
    fs::{PoolLock, component, ensure_pool},
    qubes_inspect::{Definition, absolute, verify},
    records,
};
use crate::storage_plugin::{
    GenerationIdentity, LifecycleRequest, Metadata, NormalizationInput, Normalized,
};
use airlock_deployment_core::volume_lifecycle::{
    Action, Effect, ImmutableOptions, LifecyclePlan, admission_lock,
};
use airlock_nix_core::{
    builder_store::{DOMAIN, Role},
    identity::GuestName,
};
use anyhow::{Context, Result, bail, ensure};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::{
    fs,
    num::NonZeroU64,
    path::{Path, PathBuf},
};

#[derive(Deserialize)]
struct QubesVolumeOptions {
    // Explicit request for write access, absent on some upstream constructors.
    #[serde(default)]
    rw: bool,
    // Explicit request to derive a snapshot when the guest starts.
    #[serde(default)]
    snap_on_start: bool,
    // Upstream volume name used when synthesizing a vid.
    name: Option<VolumeName>,
    // Even an explicit null vid is supplied by the caller.
    #[serde(default, deserialize_with = "supplied_vid")]
    vid: bool,
}

#[derive(Deserialize)]
#[serde(untagged)]
enum VolumeName {
    Text(
        // Named Qubes volume.
        String,
    ),
    // Legacy non-string names use the default identity suffix.
    Other(serde::de::IgnoredAny),
}

fn supplied_vid<'de, D: serde::Deserializer<'de>>(decoder: D) -> Result<bool, D::Error> {
    serde::de::IgnoredAny::deserialize(decoder).map(|_| true)
}

/// Checked settings combined with the upstream constructor fields they do not own.
#[derive(Serialize)]
struct ConstructorArguments {
    /// Immutable views are never writable.
    rw: bool,
    /// Immutable views do not derive snapshots.
    snap_on_start: bool,
    /// The retained backing survives a VM stop.
    save_on_stop: bool,
    /// Synthesized identity when the upstream configuration supplied none.
    #[serde(skip_serializing_if = "Option::is_none")]
    vid: Option<String>,
    /// Unrelated upstream constructor fields and any explicitly supplied vid.
    #[serde(flatten)]
    upstream: serde_json::Map<String, Value>,
}

/// Constructor arguments and Airlock metadata returned at the serialized Qubes boundary.
pub(super) struct NormalizedVolume {
    /// Upstream configuration after policy-owned fields have been applied.
    config: ConstructorArguments,
    /// Complete set of normalized Airlock metadata fields.
    fields: Metadata,
}

impl Serialize for NormalizedVolume {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        #[derive(Serialize)]
        struct Reply<'a> {
            /// Upstream constructor arguments after applying storage policy.
            config: &'a ConstructorArguments,
            /// Complete normalized metadata, including absent fields.
            fields: &'a Metadata,
            /// Airlock metadata written into the Qubes volume configuration.
            persisted: PersistedMetadata<'a>,
        }

        Reply {
            config: &self.config,
            fields: &self.fields,
            persisted: PersistedMetadata {
                domain_name: self.fields.domain_name.as_deref(),
                generation: self.fields.generation.map(|number| number.to_string()),
                closure_hash: self.fields.closure_hash.as_deref(),
                view_kind: self.fields.definition.view_kind.name(),
                view_path: self.fields.definition.view_path.as_deref(),
                blob_map_path: self.fields.definition.blob_map_path.as_deref(),
                blob_logical_size: self.fields.definition.blob_logical_size,
                manifest_path: self.fields.definition.manifest_path.as_deref(),
            },
        }
        .serialize(serializer)
    }
}

/// Only populated Airlock metadata fields are added to the persisted Qubes configuration.
#[derive(Serialize)]
struct PersistedMetadata<'a> {
    /// Retained store namespace when known.
    #[serde(skip_serializing_if = "Option::is_none")]
    domain_name: Option<&'a str>,
    /// Retained generation number in Qubes' decimal-string representation.
    #[serde(skip_serializing_if = "Option::is_none")]
    generation: Option<String>,
    /// Closure digest for the immutable view.
    #[serde(skip_serializing_if = "Option::is_none")]
    closure_hash: Option<&'a str>,
    /// Upstream spelling for the normalized view kind.
    view_kind: &'a str,
    /// Path of the permanent view, when it has one.
    #[serde(skip_serializing_if = "Option::is_none")]
    view_path: Option<&'a Path>,
    /// Extent map backing an external-data view.
    #[serde(skip_serializing_if = "Option::is_none")]
    blob_map_path: Option<&'a Path>,
    /// Positive logical size of the external-data view.
    #[serde(skip_serializing_if = "Option::is_none")]
    blob_logical_size: Option<NonZeroU64>,
    /// Retained generation manifest when known.
    #[serde(skip_serializing_if = "Option::is_none")]
    manifest_path: Option<&'a Path>,
}

/// Normalize primitive Qubes configuration before constructing an upstream volume.
pub(super) fn normalize(
    domain: Option<&GuestName>,
    mut config: serde_json::Map<String, Value>,
    has_source: bool,
) -> Result<NormalizedVolume> {
    let options = QubesVolumeOptions::deserialize(serde::de::value::MapDeserializer::new(
        config.iter().map(|(key, value)| (key.as_str(), value)),
    ))
    .context("invalid immutable volume flags or name")?;
    config
        .entry("view_kind")
        .or_insert(Value::from("metadata-image"));
    let metadata = Metadata::deserialize(serde::de::value::MapDeserializer::new(
        config.iter().map(|(key, value)| (key.as_str(), value)),
    ))?;
    let result = normalize_typed(NormalizationInput {
        domain: domain.cloned(),
        name: match options.name {
            Some(VolumeName::Text(name)) => name,
            _ => "store".into(),
        },
        vid_supplied: options.vid,
        writable: options.rw,
        snapshot: options.snap_on_start,
        has_source,
        metadata,
    })?;
    for key in [
        "rw",
        "snap_on_start",
        "save_on_stop",
        "domain_name",
        "generation",
        "closure_hash",
        "view_kind",
        "view_path",
        "blob_map_path",
        "blob_logical_size",
        "manifest_path",
    ] {
        config.remove(key);
    }
    Ok(NormalizedVolume {
        config: ConstructorArguments {
            rw: result.options.writable(),
            snap_on_start: result.options.snapshot(),
            save_on_stop: result.options.persistent(),
            vid: result.generated_vid,
            upstream: config,
        },
        fields: result.metadata,
    })
}

/// Normalize only Airlock-owned fields; upstream kwargs never enter this typed engine interface.
pub(crate) fn normalize_typed(mut input: NormalizationInput) -> Result<Normalized> {
    let options = ImmutableOptions::check(
        input.metadata.definition.view_kind,
        input.writable,
        input.snapshot,
        input.has_source,
    )
    .context("airlock-closure volumes are read-only, without snapshots or source volumes")?;
    if let Some(domain) = &input.metadata.domain_name {
        component(domain)?;
    }
    if matches!(input.name.as_str(), "builder-store" | "builder-data") {
        let guest = input
            .domain
            .as_ref()
            .context("builder volume requires its consuming VM")?;
        let role = Role::parse(guest.as_str()).context("invalid builder consumer")?;
        let namespace = input
            .metadata
            .domain_name
            .get_or_insert_with(|| role.attachment().into());
        ensure!(namespace == role.attachment(), "foreign builder volume");
    }
    let generated_vid = if !input.vid_supplied {
        let domain = input
            .domain
            .context("volume identifier requires its Qubes VM")?;
        let generation = input
            .metadata
            .generation
            .context("airlock-closure volume requires generation")?;
        component(&input.name)?;
        let namespace = input
            .metadata
            .domain_name
            .get_or_insert_with(|| super::runtime_namespace(domain.as_str()));
        Some(format!(
            "domains/{namespace}/generations/{generation}/{name}",
            name = input.name
        ))
    } else {
        None
    };
    for path in [
        &mut input.metadata.definition.view_path,
        &mut input.metadata.definition.blob_map_path,
        &mut input.metadata.definition.manifest_path,
    ] {
        *path = match path.as_ref().filter(|path| !path.as_os_str().is_empty()) {
            Some(value) => {
                let value = std::path::absolute(value)?;
                absolute(&value)?;
                Some(value)
            }
            None => None,
        };
    }
    let path = input
        .metadata
        .definition
        .view_path
        .take()
        .map(|path| {
            path.into_os_string()
                .into_string()
                .map_err(|_| anyhow::anyhow!("non-UTF-8 volume path"))
        })
        .transpose()?;
    input.metadata.definition.view_path = options.persisted_path(path).map(PathBuf::from);
    Ok(Normalized {
        generated_vid,
        metadata: input.metadata,
        options,
    })
}

/// Serialized compatibility lifecycle input; decoded once before invoking the typed engine.
#[derive(Deserialize)]
pub(super) struct Request {
    // Closed action spelling parsed by verified Rust below.
    action: String,
    // Existing pool admission-lock namespace.
    root: PathBuf,
    // Namespace and generation are used together; incomplete legacy metadata has no retained identity.
    domain: Option<String>,
    // Decimal wire generation, converted to a positive numeric identity.
    generation: Option<String>,
    // Independent running-reference key.
    name: String,
    // Existing serialized immutable-view metadata.
    #[serde(flatten)]
    definition: Definition,
}

/// Check the mapper namespace and resolved backing aliases with one filesystem resolver.
pub(crate) fn filtered_device(
    device: &Path,
    backing_paths: &[PathBuf],
    resolve: impl Fn(&Path) -> std::io::Result<PathBuf>,
) -> Result<PathBuf> {
    ensure!(
        device.starts_with("/dev/mapper")
            && device.parent() == Some(std::path::Path::new("/dev/mapper")),
        "blob-map attach returned an unfiltered device"
    );
    let resolved = resolve(device)?;
    for backing in backing_paths {
        ensure!(
            resolved != resolve(backing)?,
            "refusing to expose global Airlock backing storage to a VM"
        );
    }
    Ok(device.to_path_buf())
}

/// Result of an accepted immutable volume lifecycle operation.
#[derive(Serialize)]
pub(super) struct LifecycleReply {
    /// Device path for operations that produce one.
    path: Option<PathBuf>,
    /// Successful validation and completion of the operation.
    valid: bool,
}

/// Preserve the serialized CLI while native callbacks use the typed entry point directly.
pub(super) fn execute(request: Request) -> Result<LifecycleReply> {
    let action = Action::parse(&request.action).context("unsupported volume lifecycle action")?;
    if matches!(action, Action::Immutable) {
        bail!("airlock-closure volumes are immutable");
    }
    let identity = request
        .domain
        .zip(request.generation)
        .map(|(domain, generation)| -> Result<_> {
            Ok(GenerationIdentity {
                domain,
                generation: generation.parse()?,
            })
        })
        .transpose()?;
    Ok(LifecycleReply {
        path: execute_typed(LifecycleRequest {
            action,
            root: request.root,
            identity,
            name: request.name,
            definition: request.definition,
        })?,
        valid: true,
    })
}

/// Qubes names each volume after its consumer. Resolve the backing generation
/// separately and qualify the running pin so stopping one guest never unpins another.
fn resolve_builder(request: &mut LifecycleRequest) -> Result<Owner> {
    let slot = request.name.as_str();
    if !matches!(slot, "builder-store" | "builder-data") {
        ensure!(
            !request
                .identity
                .as_ref()
                .is_some_and(|id| id.domain == DOMAIN || id.domain.ends_with("-build-store")),
            "invalid builder volume slot"
        );
        return Ok(Owner::Guest);
    }
    let identity = request
        .identity
        .as_mut()
        .context("missing builder identity")?;
    let role = Role::ALL
        .into_iter()
        .find(|role| role.attachment() == identity.domain)
        .context("invalid builder attachment namespace")?;
    let generation = identity.generation.get();
    let manifest = records::load_generation(&request.root, DOMAIN, generation)?;
    let descriptor = super::builder::bound_base(&manifest)?;
    ensure!(
        descriptor.consumers.contains(&role)
            && request.definition.manifest_path.as_ref()
                == Some(&records::manifest_path(&request.root, DOMAIN, generation)?),
        "builder volume is not bound to its generation"
    );
    let valid = match (slot, request.definition.view_kind) {
        ("builder-store", super::storage_plugin::ViewKind::MetadataImage) => {
            request.definition.view_path.as_ref() == Some(&descriptor.metadata_image)
        }
        ("builder-data", super::storage_plugin::ViewKind::ErofsBlobMap) => {
            request.definition.blob_map_path.as_ref()
                == Some(&manifest.store.binding.canonical_blob_map)
                && request.definition.blob_logical_size.map(NonZeroU64::get)
                    == manifest.store.blob_logical_size
        }
        _ => false,
    };
    ensure!(valid, "mismatched immutable builder volume");
    identity.domain = DOMAIN.into();
    request.name = format!("{consumer}-{slot}", consumer = role.name());
    Ok(Owner::Builder(role))
}

/// Execute only the verified callback effects while holding their required admission lock.
pub(crate) fn execute_typed(mut request: LifecycleRequest) -> Result<Option<PathBuf>> {
    if matches!(request.action, Action::Immutable) {
        bail!("airlock-closure volumes are immutable");
    }
    absolute(&request.root)?;
    component(&request.name)?;
    if let Some(identity) = &request.identity {
        component(&identity.domain)?;
    }
    let runtime = matches!(
        request.action,
        Action::Start | Action::Stop | Action::Verify | Action::BlockDevice
    ) && request
        .identity
        .as_ref()
        .is_some_and(|id| crate::applications::personal(&id.domain))
        && matches!(request.name.as_str(), "store" | "store-data");
    let guard = if runtime
        || admission_lock(
            request.action,
            request.definition.view_kind,
            request.identity.is_some(),
        ) {
        ensure_pool(&request.root)?;
        Some(PoolLock::acquire(&request.root.join("admission.lock"))?)
    } else {
        None
    };
    if runtime {
        crate::applications::resolve(&mut request)?;
    }
    let owner = resolve_builder(&mut request)?;
    // The cached device path is only a previous result. Reconcile the live
    // mapping under this lock before returning any blob device.
    let plan = LifecyclePlan::select(
        request.action,
        request.definition.view_kind,
        request.identity.is_some(),
    )
    .context("missing domain/generation for blob-map view")?;
    ensure!(
        !plan.requires_lock() || guard.is_some(),
        "lifecycle admission lock is missing"
    );

    for effect in plan.effects() {
        match effect {
            Effect::Verify => verify(&request.definition)?,
            Effect::Attach => {
                let identity = request
                    .identity
                    .as_ref()
                    .context("missing retained mapper identity")?;
                let attached = attachment::attach_for(
                    &request.root,
                    &identity.domain,
                    identity.generation.get(),
                    owner,
                )?;
                request.definition.view_path = Some(filtered_device(
                    attached.device(),
                    &attached.backing_paths,
                    |path| fs::canonicalize(path),
                )?);
            }
            Effect::Detach => {
                let identity = request
                    .identity
                    .as_ref()
                    .context("missing retained mapper identity")?;
                attachment::detach_generation_for(
                    &request.root,
                    &identity.domain,
                    identity.generation.get(),
                    owner,
                )?;
                request.definition.view_path = None;
            }
            Effect::Pin | Effect::Unpin => {
                let identity = request
                    .identity
                    .as_ref()
                    .context("missing retained running identity")?;
                records::running(
                    &request.root,
                    &identity.domain,
                    identity.generation.get(),
                    &request.name,
                    matches!(effect, Effect::Pin),
                )?;
            }
        }
    }
    if runtime
        && matches!(request.action, Action::Stop)
        && let Some(identity) = &request.identity
    {
        crate::applications::stopped(&request.root, &identity.domain)?;
    }
    Ok(request.definition.view_path)
}

#[cfg(test)]
mod tests;
