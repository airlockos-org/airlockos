//! Calculate deletion blockers and exact targets without granting permission to remove them.

use super::*;

use inventory::PreviewInventory;

impl Coordinator {
    pub(super) fn prune_preview(
        &self,
        release: &str,
        saved: Option<&Pruning>,
        overrides: &[String],
    ) -> Result<PrunePreview> {
        self.preview_from(&self.preview_inventory()?, release, saved, overrides)
    }

    pub(super) fn preview_from(
        &self,
        inventory: &PreviewInventory,
        release: &str,
        saved: Option<&Pruning>,
        overrides: &[String],
    ) -> Result<PrunePreview> {
        absolute(release)?;
        let loaded = inventory.live.get(release);
        ensure!(
            loaded.is_some() || saved.is_some(),
            "release is not a recorded machine deployment"
        );
        let manifest = saved
            .map(|r| &r.preview.manifest)
            .or(loaded.map(|r| &r.manifest))
            .context("missing prune manifest")?;
        let mut blockers = BTreeSet::new();
        let mut waived = BTreeSet::new();
        let trash: BTreeMap<_, _> = self
            .active_trash()?
            .into_values()
            .filter(|r| r.source_release.as_str() == release)
            .map(|r| (r.id.clone(), r))
            .collect();
        ensure!(
            overrides.iter().all(|id| trash.contains_key(id)),
            "early purge override does not match active trash from release"
        );
        if saved.is_none()
            && state::optional_configuration::<RetentionPolicy>(Path::new(
                "/etc/airlock/generation-retention.json",
            ))?
            .is_some_and(|p| p.enabled)
        {
            let retained = crate::retention::plan(&self.state)?;
            let r = loaded.context("missing release")?;
            let key = state::release_key(r)?;
            if retained.keep_generations.iter().any(|v| v.key == key) {
                blockers.insert(
                    "machine generation retention: newest two, weekly anchor or aging successor"
                        .into(),
                );
            }
        }
        if let Some(selection) = self.journal().selection()? {
            for (label, path) in [
                ("release", selection.release),
                ("previous", selection.previous),
            ] {
                if path.as_str() == release {
                    blockers.insert(format!("selected {label}"));
                }
            }
        }
        if self.running_hosts()?.contains(manifest.host.as_str()) {
            blockers.insert("running or booted host".into());
        }
        let profiles = self.host_profiles()?;
        let mut generations = Vec::new();
        for (path, target) in &profiles {
            if target != manifest.host.as_str() {
                continue;
            }
            let path = Path::new(path);
            if path.parent() == Some(Path::new("/nix/var/nix/profiles")) {
                let name = path
                    .file_name()
                    .and_then(|s| s.to_str())
                    .context("invalid profile")?;
                if name == "system" {
                    blockers.insert("selected Nix system profile".into());
                } else {
                    generations.push(
                        name.strip_prefix("system-")
                            .and_then(|s| s.strip_suffix("-link"))
                            .context("invalid system generation")?
                            .parse::<u64>()?,
                    );
                }
            } else {
                blockers.insert(format!("recovery profile {}", path.display()));
            }
        }
        if state::optional::<BTreeSet<ReleasePath>>(&self.state.join("retained-releases.json"))?
            .unwrap_or_default()
            .iter()
            .any(|p| p.as_str() == release)
        {
            blockers.insert("explicitly retained rollback choice".into());
        }
        for record in self.journal().records()? {
            let reviewed = matches!(&record.intent.operation.authority, OperationAuthority::Reviewed { release: approved, .. } if approved.as_str() == release);
            if !record.progress.phase.verified()
                && record.progress.details.recovered_by.is_none()
                && (record.intent.release.as_str() == release
                    || record.intent.previous.as_str() == release
                    || reviewed)
            {
                blockers.insert(format!(
                    "unfinished transaction {}",
                    record.intent.id.as_str()
                ));
            }
        }
        for record in trash.values() {
            if record.purge_after > state::now() {
                let reason = format!("unexpired trash {}", record.id);
                if overrides.contains(&record.id) {
                    waived.insert(reason);
                } else {
                    blockers.insert(reason);
                }
            }
            if record.status == TrashStatus::Purging {
                blockers.insert(format!("unfinished purge {}", record.id));
            }
        }
        // A saved pruning record is already excluded from live ownership.
        let owners = inventory
            .owners
            .get(&manifest.host)
            .copied()
            .unwrap_or_default();
        if owners > usize::from(loaded.is_some()) {
            generations.clear();
        }
        let mut roots = BTreeMap::new();
        for name in inventory.roots.get(release).into_iter().flatten() {
            roots.insert(
                name.clone(),
                resolved(&self.state.join("roots").join(name))?,
            );
        }
        if release == path_text(&self.state.join("baseline"))?
            && self.state.join("roots/baseline-host").is_symlink()
        {
            roots.insert(
                "baseline-host".into(),
                resolved(&self.state.join("roots/baseline-host"))?,
            );
        }
        Ok(PrunePreview {
            schema: "airlock.machine-release-prune.v1".into(),
            release: release.parse()?,
            host: manifest.host.clone(),
            manifest: manifest.clone(),
            roots,
            profile_generations: generations,
            blockers: blockers.into_iter().collect(),
            waived_blockers: waived.into_iter().collect(),
        })
    }
}
