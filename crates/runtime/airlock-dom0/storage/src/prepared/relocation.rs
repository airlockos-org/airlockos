//! Only pool-owned filesystem coordinates move between a private image build
//! and its installed location. Nix sources, diagnostics and extensions retain
//! their original identities even when they contain the same text.

use super::*;
use crate::{HostReceipt, views};
use airlock_nix_core::build_cache::BuilderDescriptor;
use serde::de::{DeserializeOwned, IgnoredAny};
use serde_json::Value;
use std::path::Component;

/// The fragment and its package mirror share the same placement history.
/// Other metadata, including future extensions, is passed through unchanged.
#[derive(Deserialize, Serialize)]
struct Placement {
    // Both current and historical entries must address the installed pool.
    locations: Vec<Location>,
    // Owner, checksums and non-coordinate metadata.
    #[serde(flatten)]
    other: BTreeMap<String, Value>,
}

#[derive(Deserialize, Serialize)]
struct Location {
    // Explicit backing when the segment id alone is insufficient.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    segment_blob: Option<PathBuf>,
    // Preserve offsets, owner information and diagnostics.
    #[serde(flatten)]
    other: BTreeMap<String, Value>,
}

#[derive(Deserialize, Serialize)]
struct Mirror {
    // Exact placement recorded alongside the logical package identity.
    tar_fragment: Placement,
    // Stable logical package fields.
    #[serde(flatten)]
    other: BTreeMap<String, Value>,
}

struct Relocation<'a> {
    // Original root of physical pool coordinates.
    old: &'a Path,
    // Root those coordinates will have after installation.
    new: &'a Path,
    // Avoid replacing unchanged files, including their original permissions.
    changed: bool,
}

impl Relocation<'_> {
    fn path(&mut self, path: &mut PathBuf) -> Result<()> {
        ensure!(
            !path.components().any(|part| part == Component::ParentDir),
            "pool coordinate contains parent traversal"
        );
        if let Ok(suffix) = path.strip_prefix(self.old) {
            if self.old != self.new {
                *path = if suffix.as_os_str().is_empty() {
                    self.new.to_owned()
                } else {
                    self.new.join(suffix)
                };
                self.changed = true;
            }
        } else {
            ensure!(
                path.starts_with(self.new),
                "coordinate is outside the image pool: {path}",
                path = path.display()
            );
        }
        Ok(())
    }

    fn optional(&mut self, path: &mut Option<PathBuf>) -> Result<()> {
        if let Some(path) = path {
            self.path(path)?;
        }
        Ok(())
    }

    fn placement(&mut self, value: &mut Placement) -> Result<()> {
        for entry in &mut value.locations {
            self.optional(&mut entry.segment_blob)?;
        }
        Ok(())
    }

    fn generation(&mut self, value: &mut GenerationManifest) -> Result<()> {
        let view = &mut value.store;
        self.path(&mut view.binding.canonical_blob_map)?;
        self.optional(&mut view.binding.canonical_metadata_image)?;
        self.optional(&mut view.metadata_image)?;
        self.optional(&mut view.canonical_image)?;
        self.optional(&mut view.canonical_object_refs)?;
        self.optional(&mut view.blob_map)?;
        if let Some(image) = &mut view.image {
            let mut path = PathBuf::from(&*image);
            self.path(&mut path)?;
            *image = path
                .into_os_string()
                .into_string()
                .map_err(|_| anyhow::anyhow!("invalid image path"))?;
        }
        for path in [
            &mut view.observations.view_dir,
            &mut view.observations.object_refs,
        ]
        .into_iter()
        .flatten()
        {
            self.optional(path)?;
        }
        if let Some(Some(segments)) = &mut view.observations.segments {
            for segment in segments {
                self.path(&mut segment.blob)?;
            }
        }
        if let Some(builder) = &mut value.details.builder {
            self.path(&mut builder.metadata_image)?;
        }
        Ok(())
    }

    fn record<T: DeserializeOwned + Serialize>(
        &mut self,
        path: &Path,
        update: impl FnOnce(&mut Self, &mut T) -> Result<()>,
    ) -> Result<()> {
        let mut value: T = read(path)?;
        self.changed = false;
        update(self, &mut value)?;
        if self.changed {
            write(path, &value, 0o644)?;
        }
        Ok(())
    }

    fn apply(&mut self, root: &Path, path: &Path) -> Result<()> {
        let relative = path
            .strip_prefix(root)?
            .to_str()
            .context("non-UTF-8 image record")?;
        let fields: Vec<_> = relative.split('/').collect();
        match fields.as_slice() {
            ["domains", _, "generations", _, "manifest.json"] => {
                self.record(path, Self::generation)
            }
            ["domains", _, "retired-generations", _] => {
                self.record(path, |this, r: &mut records::RetirementReceipt| {
                    for field in [&mut r.evidence.pool_root, &mut r.evidence.manifest]
                        .into_iter()
                        .flatten()
                    {
                        this.optional(field)?;
                    }
                    Ok(())
                })
            }
            ["transactions", _] => self.record(
                path,
                |this, r: &mut records::transaction::PoolTransaction| {
                    this.optional(&mut r.manifest)
                },
            ),
            ["running", _, _, _] => {
                self.record(path, |this, r: &mut records::running::RunningRef| {
                    this.optional(&mut r.manifest)?;
                    this.optional(&mut r.blob_map)
                })
            }
            ["builders", _] => self.record(path, |this, b: &mut BuilderDescriptor| {
                this.path(&mut b.metadata_image)
            }),
            ["host", "boots", _] | ["host", "running.json" | "selected.json"] => {
                self.record(path, |this, h: &mut HostReceipt| {
                    this.path(&mut h.registration)?;
                    this.path(&mut h.manifest)?;
                    this.path(&mut h.metadata_image)?;
                    this.path(&mut h.blob_map)
                })
            }
            ["objects", "segments", _] => self
                .record(path, |this, s: &mut segments::SegmentRecord| {
                    this.path(&mut s.header.blob)
                }),
            ["objects", "blob-metadata", _] => self.record(path, Self::placement),
            ["objects", "metadata", _] => self.record(path, |this, m: &mut Mirror| {
                this.placement(&mut m.tar_fragment)
            }),
            ["views", "by-closure", _, "manifest.json"] => {
                self.record(path, |this, v: &mut views::CanonicalView| {
                    this.path(&mut v.metadata_image)?;
                    this.path(&mut v.blob_map)?;
                    this.path(&mut v.object_refs)
                })
            }
            ["views", "by-closure", _, "store.blob-map.json"] => {
                self.record(path, |this, m: &mut views::BlobMap| {
                    if let Some(path) = m.metadata_path_mut() {
                        this.path(path)?;
                    }
                    for extent in &mut m.extents {
                        this.path(&mut extent.segment_blob)?;
                    }
                    if let Some(segments) = &mut m.segments {
                        for segment in segments {
                            this.path(&mut segment.blob)?;
                        }
                    }
                    Ok(())
                })
            }
            // Path-free indexes and unrecognized metadata still require valid JSON.
            _ => read::<IgnoredAny>(path).map(|_| ()),
        }
    }
}

/// Relocate an unpublished pool without rewriting symlinks or unrelated text.
pub(crate) fn relocate_pool(root: &Path, old: &Path, new: &Path) -> Result<()> {
    ensure!(
        [old, new].iter().all(|path| path.is_absolute()
            && !path.components().any(|part| part == Component::ParentDir)),
        "invalid pool relocation roots"
    );
    let mut relocation = Relocation {
        old,
        new,
        changed: false,
    };
    for path in descendants(root)? {
        if path.extension().is_some_and(|s| s == "json") && !path.is_symlink() {
            relocation
                .apply(root, &path)
                .with_context(|| format!("relocating {path}", path = path.display()))?;
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_foreign_coordinates_and_malformed_opaque_indexes() -> Result<()> {
        let pool = tempfile::tempdir()?;
        let root = pool.path();
        let old = Path::new("/pool");
        let new = Path::new("/installed");
        let fragment = root.join("objects/blob-metadata/member.json");
        for name in ["/pool-other/objects", "/pool/../other", "relative"] {
            write(
                &fragment,
                &serde_json::json!({"locations":[{"segment_blob":name}]}),
                0o644,
            )?;
            let before = fs::read(&fragment)?;
            assert!(relocate_pool(root, old, new).is_err());
            assert_eq!(fs::read(&fragment)?, before);
        }
        fs::remove_file(fragment)?;
        fs::write(root.join("unknown.json"), b"{")?;
        assert!(relocate_pool(root, old, new).is_err());
        Ok(())
    }
}
