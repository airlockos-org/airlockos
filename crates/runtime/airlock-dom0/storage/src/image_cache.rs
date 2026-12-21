//! Admit Nix-produced build artifacts only inside explicit image preparation commands.
//! Normal deployment and artifact transfer keep their source-tree and channel verification paths.

mod plan;

pub(super) use plan::plan;

use super::{fs::*, segments};
use airlock_nix_core::artifact::cache::{self, Fragment, Index};
use anyhow::{Context, Result, ensure};
use serde::Deserialize;
use std::{
    collections::{BTreeMap, BTreeSet},
    path::{Path, PathBuf},
};

#[derive(Deserialize)]
struct Manifest {
    // Explicit build-time format, separate from runtime admission protocols.
    schema: String,
    // Independently built Nix outputs keyed by the package they represent.
    fragments: BTreeMap<String, PathBuf>,
    // Common indexes have no VM identity and may be reused by multiple views.
    indexes: Vec<PathBuf>,
    // Only initial guest pools can import complete physical segments.
    segments: Option<Vec<Segment>>,
}

#[derive(Deserialize)]
struct Segment {
    // Immutable aligned tar data, with no pool-specific names or timestamps.
    blob: PathBuf,
    // Logical roots in physical order. Sizes and digests come from independent fragments.
    members: Vec<String>,
}

#[derive(Clone)]
pub(super) struct CachedFragment {
    /// Trusted Nix build output; its bytes are checked as they enter the pool.
    pub(super) path: PathBuf,
    /// Logical source and canonical content identity produced by the packing implementation.
    pub(super) identity: Fragment,
    /// Present only after the corresponding segment was installed in this fresh guest pool.
    pub(super) placement: Option<segments::Extent>,
}

struct CachedIndex {
    // Immutable file whose hash must match before and after copying it into a view.
    path: PathBuf,
    // Content and logical layout identity checked against the newly assembled pool map.
    identity: Index,
}

struct Cache {
    // Complete package union for this preparation operation; missing entries are errors.
    fragments: BTreeMap<String, CachedFragment>,
    // Logical layout identity deduplicates equal closures from different VM configurations.
    indexes: BTreeMap<String, CachedIndex>,
    // Complete placement plan consumed once before the first guest admission.
    segments: Option<Vec<Segment>>,
}

thread_local! {
    static CACHE: std::cell::RefCell<Option<Cache>> = const { std::cell::RefCell::new(None) };
}

/// Keep the explicit cache scoped to one image command, including error and unwind paths.
pub(super) fn with<T>(path: Option<&Path>, operation: impl FnOnce() -> Result<T>) -> Result<T> {
    let cache = if let Some(path) = path {
        let manifest: Manifest = read(path)?;
        ensure!(
            matches!(
                (manifest.schema.as_str(), &manifest.segments),
                ("airlock.image-cache.v1", None) | ("airlock.image-cache.v2", Some(_))
            ),
            "unsupported image cache manifest"
        );
        let mut fragments = BTreeMap::new();
        for (logical, directory) in manifest.fragments {
            let identity = cache::fragment(&directory, &logical)?;
            fragments.insert(
                logical,
                CachedFragment {
                    path: directory.join("object.tar"),
                    identity,
                    placement: None,
                },
            );
        }
        let mut indexes = BTreeMap::new();
        for directory in manifest.indexes {
            let identity = cache::index(&directory)?;
            let key = identity.layout_sha256.clone();
            let item = CachedIndex {
                path: directory.join("store.erofs"),
                identity,
            };
            if let Some(old) = indexes.insert(key, item) {
                ensure!(
                    old.identity.sha256 == cache::index(&directory)?.sha256,
                    "conflicting cached indexes"
                );
            }
        }
        Some(Cache {
            fragments,
            indexes,
            segments: manifest.segments,
        })
    } else {
        None
    };
    struct Reset(
        // Restore an outer preparation context instead of leaking cached trust to another command.
        Option<Cache>,
    );

    impl Drop for Reset {
        fn drop(&mut self) {
            CACHE.set(self.0.take());
        }
    }

    let _reset = Reset(CACHE.replace(cache));
    operation()
}

/// Install a complete partition of exactly the requested packages before the first admission.
pub(super) fn install_segments(
    root: &Path,
    requested: impl FnOnce() -> Result<BTreeSet<String>>,
) -> Result<()> {
    CACHE.with_borrow_mut(|cache| {
        let Some(cache) = cache else { return Ok(()) };
        let Some(plan) = cache.segments.take() else {
            return Ok(());
        };
        let mut remaining = requested()?;
        ensure!(
            !plan.is_empty() && remaining.iter().eq(cache.fragments.keys()),
            "image cache differs from requested guest packages"
        );
        for segment in &plan {
            for path in &segment.members {
                ensure!(
                    remaining.remove(path),
                    "duplicate or unknown image segment member {path}"
                );
            }
        }
        ensure!(remaining.is_empty(), "incomplete image segment plan");

        for segment in plan {
            segments::install_image(root, &segment.blob, &segment.members, &mut cache.fragments)?;
        }
        Ok(())
    })
}

/// Return a declared immutable fragment; a configured cache never silently repacks missing packages.
pub(super) fn fragment(logical: &str) -> Result<Option<CachedFragment>> {
    CACHE.with_borrow(|cache| {
        cache
            .as_ref()
            .map(|cache| {
                cache
                    .fragments
                    .get(logical)
                    .cloned()
                    .with_context(|| format!("image cache lacks package {logical}"))
            })
            .transpose()
    })
}

/// Match the actual pool layout and verify metadata bytes before publishing a cached common index.
pub(super) fn index(key: &str, destination: &Path) -> Result<bool> {
    CACHE.with_borrow(|cache| {
        let Some(cache) = cache else {
            return Ok(false);
        };
        let item = cache
            .indexes
            .get(key)
            .context("image cache lacks logical index")?;
        ensure!(
            hash(&item.path)? == item.identity.sha256,
            "cached image index checksum mismatch"
        );
        std::fs::copy(&item.path, destination)?;
        ensure!(
            hash(destination)? == item.identity.sha256,
            "cached image index changed during reuse"
        );
        Ok(true)
    })
}
