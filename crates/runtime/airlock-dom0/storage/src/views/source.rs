//! Read-only inventories for comparing retained application generations.

use super::{MapExtent, VerifiedMap, verified_attachment};
use crate::{fs::entry, records::manifest::GenerationManifest};
use anyhow::{Context, Result, ensure};
use std::{collections::BTreeSet, path::Path};

/// One admitted, pinned runtime view. Neither the namespace nor the paths are guest input.
pub(crate) struct Source {
    // Authenticated coordinates for the filtered mapper.
    pub(super) map: VerifiedMap,
    // Committed system and guest boot requirements.
    pub(crate) manifest: GenerationManifest,
}

impl Source {
    /// Cross-check the exact retained inventory with the authenticated mapper.
    pub(crate) fn checked(root: &Path, manifest: GenerationManifest) -> Result<Self> {
        let map = verified_attachment(root, &manifest.store.binding)?;
        let source = Self { map, manifest };
        let paths = source
            .manifest
            .store
            .paths
            .as_ref()
            .context("missing inventory")?;
        let expected = paths
            .iter()
            .map(|path| entry(path.as_str()))
            .collect::<Result<BTreeSet<_>>>()?;
        ensure!(
            paths.contains(&source.manifest.system)
                && paths.len() == expected.len()
                && expected == source.objects().map(|row| row.object.as_str()).collect(),
            "manifest and mapper inventories differ"
        );
        Ok(source)
    }

    pub(crate) fn objects(&self) -> impl Iterator<Item = &MapExtent> {
        self.map
            .geometry
            .rows
            .extents
            .iter()
            .filter(|row| row.object != ".tar-eof")
    }
}
