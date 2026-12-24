//! Lab-only index for a single retained guest transition. The caller owns the
//! normal target-generation attachment and must keep it pinned until unplug.
//! This does not approve a deployment or mutate any generation selection.

use super::{MapExtent, VerifiedMap, construction, verified_attachment};
use crate::{
    account,
    fs::{PoolLock, entry},
    generations, handoff,
    records::{self, manifest::GenerationManifest},
    runtime_namespace,
};
use airlock_deployment_core::boot::SelectedGeneration;
use airlock_dom0_state::{self as state, Journal, Release, lock::MachineLock};
use airlock_machine_core::model::{MachineOperation, Phase};
use airlock_nix_core::identity::GuestName;
use anyhow::{Context, Result, ensure};
use std::{
    collections::{BTreeMap, BTreeSet},
    path::Path,
};

/// A temporary EROFS index addressing the existing target mapper at its original offsets.
pub struct Increment {
    /// Guest runtime generation addressed by the index. Keep this mapper pinned.
    pub generation: u64,
    /// Dropping this file removes the unpublished index.
    pub metadata: tempfile::TempPath,
    /// Exact store basenames on the boot mount.
    pub before: BTreeSet<String>,
    /// Basenames in the new index, excluding all shared objects.
    pub added: BTreeSet<String>,
    /// System that must still be running in the guest.
    pub boot: String,
    /// System to test using the combined view.
    pub target: String,
}

/// One admitted, pinned runtime view. Neither the namespace nor the paths are guest input.
struct Source {
    // Authenticated coordinates for the filtered mapper.
    map: VerifiedMap,
    // Committed system and guest boot requirements.
    manifest: GenerationManifest,
}

impl Source {
    fn load(root: &Path, guest: &GuestName, release: &Release) -> Result<Self> {
        let namespace = runtime_namespace(guest.as_str());
        let id = *release
            .manifest
            .staged_generations
            .get(guest)
            .context("missing guest generation")?;
        let domain = release
            .topology
            .domains
            .get(guest)
            .context("missing guest")?;
        let wanted = handoff::expected(guest, &domain.backend, id)?;
        let manifest = records::load_generation(root, &namespace, id.get())?;
        let actual = generations::storage_identity(&manifest)?.into_selection(guest);
        ensure!(
            SelectedGeneration::check(wanted, &actual).is_some(),
            "release and committed guest differ"
        );
        ensure!(
            manifest.retained_transfer("sys-ctrl"),
            "expected a retained, verified controller admission"
        );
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

    fn objects(&self) -> impl Iterator<Item = &MapExtent> {
        self.map
            .geometry
            .rows
            .extents
            .iter()
            .filter(|row| row.object != ".tar-eof")
    }
}

/// Compare fragment identity, independent of compaction or logical order. Preserve
/// target order and offsets so the index can use the unmodified target mapper.
fn additions<'a>(
    before: &BTreeMap<&str, &MapExtent>,
    target: impl Iterator<Item = &'a MapExtent>,
) -> Result<Vec<&'a MapExtent>> {
    let mut added = Vec::new();
    for row in target {
        if let Some(old) = before.get(row.object.as_str()) {
            ensure!(
                old.length == row.length && old.object_sha256 == row.object_sha256,
                "conflicting bytes for existing object {}",
                row.object
            );
        } else {
            added.push(row);
        }
    }
    ensure!(!added.is_empty(), "no new store objects");
    Ok(added)
}

/// Restrict the rehearsal to the recorded rollback pair on a verified lab
/// machine. Generation numbers and source paths never come from CLI options.
fn releases(machine: &Path, guest: &GuestName) -> Result<(Release, Release)> {
    let journal = Journal::new(machine);
    let selected = journal.selection()?.context("no selected machine")?;
    let current = journal.current()?.context("no deployment journal")?;
    let intent = current.intent;
    ensure!(
        current.progress.phase == Phase::Complete
            && selected.transaction == intent.id
            && selected.release == intent.release
            && selected.previous == intent.previous,
        "machine selection is not the completed deployment"
    );
    let boot = Release::load(intent.release.as_path())?;
    let target = Release::load(intent.previous.as_path())?;
    boot.trust()?;
    target.trust()?;
    ensure!(
        boot.fingerprint() == &intent.release_fingerprint
            && target.fingerprint() == &intent.previous_fingerprint
            && selected.profile.as_str() == "qemu-lab"
            && boot.manifest.profile == selected.profile
            && target.manifest.profile == selected.profile,
        "unexpected machine releases"
    );
    let domain = boot
        .topology
        .domains
        .get(guest)
        .context("missing boot guest")?;
    let previous = target
        .topology
        .domains
        .get(guest)
        .context("missing rollback guest")?;
    ensure!(
        domain.linux_system_change_only(previous)?,
        "expected a guest system change only"
    );
    Ok((boot, target))
}

/// Prepare only the metadata for a user VM on the selected lab release.
/// Boot-only objects remain readable until reboot. This is not a deployment
/// authorization and does not attach devices or change machine configuration.
pub fn prepare(guest: &GuestName) -> Result<Increment> {
    ensure!(
        state::profile()?.as_str() == "qemu-lab" && guest.as_str().starts_with("usr-"),
        "requires a qemu-lab user VM"
    );
    let machine = Path::new("/var/lib/airlock/machine");
    let _machine = MachineLock::acquire(
        machine,
        "Store rehearsal",
        "Inspect retained lab releases",
        MachineOperation::Candidate,
    )?;
    let (boot, target) = releases(machine, guest)?;
    let root = Path::new("/var/lib/airlock/closure-store");
    let _pool = PoolLock::acquire(&root.join("admission.lock"))?;
    let base = Source::load(root, guest, &boot)?;
    let next = Source::load(root, guest, &target)?;
    ensure!(
        records::current(root, &base.manifest.domain)? == Some(base.manifest.generation.get()),
        "stale boot selection"
    );
    ensure!(
        account::read(root, &base.map, &base.manifest.system)?
            == account::read(root, &next.map, &next.manifest.system)?,
        "guest account changed"
    );
    let before = base
        .objects()
        .map(|row| (row.object.as_str(), row))
        .collect();
    let added = additions(&before, next.objects())?;
    super::verify_fragments(root, added.iter().copied())?;
    let metadata = tempfile::NamedTempFile::new_in(root.join("tmp"))?.into_temp_path();
    construction::build_live_index(root, added.iter().copied(), added.len(), &metadata)?;
    Ok(Increment {
        generation: next.manifest.generation.get(),
        metadata,
        before: before.into_keys().map(str::to_owned).collect(),
        added: added.into_iter().map(|row| row.object.clone()).collect(),
        boot: base.manifest.system.to_string(),
        target: next.manifest.system.to_string(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn fragment(name: &str, offset: u64) -> MapExtent {
        MapExtent {
            object: name.into(),
            logical_offset: offset,
            object_sha256: "a".repeat(64),
            length: 4096,
            segment_id: "segment".into(),
            segment_blob: "segment.blob".into(),
            segment_offset: offset,
        }
    }

    #[test]
    fn index_reuses_target_addresses_and_omits_shared_and_boot_only_objects() {
        let shared = fragment("shared", 0);
        let retired = fragment("old", 4096);
        let before = BTreeMap::from([("shared", &shared), ("old", &retired)]);
        let target = [
            fragment("z", 0),
            fragment("shared", 4096),
            fragment("a", 8192),
        ];
        let rows = additions(&before, target.iter()).unwrap();
        let offsets: Vec<_> = rows
            .iter()
            .map(|r| (r.object.as_str(), r.logical_offset))
            .collect();
        assert_eq!(offsets, [("z", 0), ("a", 8192)]);
    }

    #[test]
    fn no_empty_update_or_shadowing_even_if_new_objects_exist() {
        let old = fragment("shared", 0);
        let before = BTreeMap::from([("shared", &old)]);
        assert!(additions(&before, [&old].into_iter()).is_err());
        let added = fragment("new", 0);
        let mut changed = fragment("shared", 4096);
        changed.length *= 2;
        assert!(additions(&before, [&added, &changed].into_iter()).is_err());
        changed.length = old.length;
        changed.object_sha256 = "b".repeat(64);
        assert!(additions(&before, [&added, &changed].into_iter()).is_err());
    }
}
