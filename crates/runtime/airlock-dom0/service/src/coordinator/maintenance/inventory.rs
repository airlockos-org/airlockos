//! Collect live release ownership, recovery pins and host references under machine exclusion.

use super::*;

// A single locked inventory for read-only previews. Never reused after mutation.
pub(super) struct PreviewInventory {
    // All recorded releases, including entries with a pruning journal.
    pub(super) roots: BTreeMap<String, Vec<String>>,
    // Only unpruned releases have loadable, validated contents.
    pub(super) live: BTreeMap<String, Release>,
    // Number of unpruned owners of each host.
    pub(super) owners: BTreeMap<StorePath, usize>,
}

impl Coordinator {
    pub(super) fn preview_inventory(&self) -> Result<PreviewInventory> {
        let roots = self.release_inventory()?;
        let mut live = BTreeMap::new();
        let mut owners = BTreeMap::new();
        for path in roots.keys() {
            if self.prune_path(path)?.try_exists()? {
                continue;
            }
            let release = Release::load(Path::new(path))?;
            *owners.entry(release.manifest.host.clone()).or_default() += 1;
            live.insert(path.clone(), release);
        }
        Ok(PreviewInventory {
            roots,
            live,
            owners,
        })
    }

    /// Treat only completed pruning as permission to omit a release's references.
    pub(super) fn protection_state(&self, release: &str) -> Result<ReleaseState> {
        let path = self.prune_path(release)?;
        Ok(
            if path.try_exists()? && self.pruning_record(&path)?.complete() {
                ReleaseState::Pruned
            } else {
                ReleaseState::Present
            },
        )
    }

    /// Decode complete source groups; verified interpretation chooses every protection.
    pub(super) fn protected_generations(&self) -> Result<ProtectionInventory> {
        let mut releases = Vec::new();
        let mut journals = Vec::new();
        for release in self.release_inventory()?.keys() {
            let state = self.protection_state(release)?;
            let (systems, pins) = if matches!(state, ReleaseState::Pruned) {
                (Vec::new(), Vec::new())
            } else {
                let r = Release::load(Path::new(release))?;
                (
                    r.topology
                        .domains
                        .iter()
                        .map(|(name, domain)| EffectiveSystem {
                            domain: name.to_string(),
                            system: domain.backend.system.source.to_string(),
                        })
                        .collect(),
                    r.manifest
                        .staged_generations
                        .iter()
                        .map(|(name, generation)| GuestPin {
                            guest: name.to_string(),
                            number: generation.get(),
                        })
                        .collect(),
                )
            };
            releases.push(ReleaseSource {
                state,
                systems,
                pins,
            });
        }

        for record in self.journal().records()? {
            for saved in staging::retained_snapshots(&record.intent)? {
                let state = self.protection_state(saved.release.as_str())?;
                if matches!(state, ReleaseState::Present) {
                    let release = Release::load(saved.release.as_path())?;
                    ensure!(
                        &saved.fingerprint == release.fingerprint(),
                        "protected journal release changed"
                    );
                    let mut names = BTreeSet::new();
                    for entry in &saved.entries {
                        let domain = match entry {
                            GuestGenerationEntry::Retained { domain, .. }
                            | GuestGenerationEntry::Existing { domain }
                            | GuestGenerationEntry::NonNative { domain } => domain,
                        };
                        ensure!(
                            names.insert(domain.clone())
                                && release.topology.domains.contains_key(domain),
                            "invalid protected journal coordinates"
                        );
                    }
                    ensure!(
                        names == release.topology.domains.keys().cloned().collect(),
                        "incomplete protected journal coordinates"
                    );
                }
                journals.push(JournalSource {
                    state,
                    entries: staging::snapshot(saved)?.entries,
                });
            }
        }

        ProtectionInventory::machine(&releases, &journals)
            .context("invalid machine generation protections")?
            .with_references(self.build_cache_protections()?)
            .context("invalid build preparation protections")
    }

    pub(in crate::coordinator) fn release_inventory(
        &self,
    ) -> Result<BTreeMap<String, Vec<String>>> {
        let mut releases: BTreeMap<String, Vec<String>> = BTreeMap::new();
        for record in self.journal().records()? {
            releases
                .entry(record.intent.release.to_string())
                .or_default();
            releases
                .entry(record.intent.previous.to_string())
                .or_default();
            if let OperationAuthority::Reviewed { release, .. } = &record.intent.operation.authority
            {
                releases.entry(release.to_string()).or_default();
            }
        }
        for record in self.trash()? {
            releases
                .entry(record.source_release.to_string())
                .or_default();
        }
        if self.state.join("baseline/release.json").try_exists()? {
            releases
                .entry(path_text(&self.state.join("baseline"))?)
                .or_default();
        }
        for root in state::trusted_entries(&self.state.join("roots"))? {
            let name = root
                .file_name()
                .and_then(|s| s.to_str())
                .context("invalid root name")?;
            ensure!(
                fs::symlink_metadata(&root)?.file_type().is_symlink(),
                "machine retention root is not a symlink"
            );
            use crate::retention::Pin;
            match Pin::parse(name) {
                Some((Pin::Candidate, id)) => {
                    let candidate = self.state.join("candidates").join(id);
                    if candidate.join("release.json").is_file() {
                        releases
                            .entry(path_text(&candidate)?)
                            .or_default()
                            .push(name.into());
                    }
                }
                Some((Pin::Host | Pin::Transport, id)) => {
                    let status = self.state.join("transactions").join(id).join("status.json");
                    if let Some(record) = state::optional::<Record>(&status)? {
                        releases
                            .entry(record.intent.release.to_string())
                            .or_default()
                            .push(name.into());
                    }
                }
                None => {
                    let target = fs::canonicalize(&root)?;
                    if target.join("release.json").is_file() {
                        releases
                            .entry(path_text(&target)?)
                            .or_default()
                            .push(name.into());
                    }
                }
            }
        }
        Ok(releases)
    }

    pub(in crate::coordinator) fn host_profiles(&self) -> Result<BTreeMap<String, String>> {
        fn collect(path: &Path, result: &mut BTreeMap<String, String>) -> Result<()> {
            if !path.try_exists()? {
                return Ok(());
            }
            for entry in fs::read_dir(path)? {
                let entry = entry?;
                let p = entry.path();
                if entry.file_type()?.is_symlink() {
                    result.insert(path_text(&p)?, resolved(&p)?);
                } else if entry.file_type()?.is_dir() {
                    collect(&p, result)?;
                }
            }
            Ok(())
        }
        let root = Path::new("/nix/var/nix/profiles");
        let mut result = BTreeMap::new();
        for p in state::trusted_entries(root)? {
            let name = p
                .file_name()
                .and_then(|s| s.to_str())
                .context("invalid profile name")?;
            let generation = name
                .strip_prefix("system-")
                .and_then(|s| s.strip_suffix("-link"))
                .is_some_and(|s| !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit()));
            if (name == "system" || generation)
                && fs::symlink_metadata(&p)?.file_type().is_symlink()
            {
                result.insert(path_text(&p)?, resolved(&p)?);
            }
        }
        collect(&root.join("system-profiles"), &mut result)?;
        Ok(result)
    }

    pub(in crate::coordinator) fn running_hosts(&self) -> Result<BTreeSet<String>> {
        ["/run/current-system", "/run/booted-system"]
            .into_iter()
            .map(|p| resolved(Path::new(p)))
            .collect()
    }
}
