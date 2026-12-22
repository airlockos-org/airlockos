//! Interpret one guest using the selected backend and observe its required files.

use super::*;
use airlock_deployment_core::boot::{
    artifacts::Guest,
    cache::{self as rules, Feature},
};
use inventory::{Domain, Pools};

impl Node {
    fn matches_scratch(&self, name: &GuestName, bytes: u64, pools: &Pools) -> bool {
        let mut attrs = self.attrs.clone();
        let pool = attrs.remove("pool").and_then(|key| pools.get(&key));
        self.tag == "volume"
            && self.children.is_empty()
            && attrs.remove("name").as_deref() == Some("volatile")
            && attrs.remove("vid") == Some(format!("appvms/{name}/volatile"))
            && pool
                .and_then(|p| p.get("driver"))
                .is_some_and(|v| v == "file")
            && attrs.remove("size").and_then(|v| v.parse::<u64>().ok()) == Some(bytes)
            && attrs.remove("rw").as_deref() == Some("True")
            && attrs.remove("ephemeral").as_deref() == Some("True")
            && attrs.remove("revisions_to_keep").as_deref() == Some("0")
            && ["save_on_stop", "snap_on_start"]
                .iter()
                .all(|key| attrs.remove(*key).is_none_or(|v| v == "False"))
            && ["source", "domain"]
                .iter()
                .all(|key| attrs.remove(*key).is_none_or(|v| v.is_empty()))
            && attrs.is_empty()
    }

    /// Drop only session layout and empty device collections, preserving assignments.
    pub(super) fn normalize(&mut self, owns_layout: bool) {
        self.children.retain(|node| {
            node.tag != "devices"
                || rules::devices(
                    node.attrs.len(),
                    node.attrs.contains_key("class"),
                    node.children.len(),
                    !node.text.trim().is_empty(),
                )
        });
        if let Some(properties) = self.children.iter_mut().find(|n| n.tag == "properties") {
            properties.children.retain(|p| {
                p.attrs
                    .get("name")
                    .is_none_or(|key| rules::property(key, owns_layout))
            });
        }
    }
}

impl Domain<'_> {
    pub(super) fn configuration(
        &self,
        name: &GuestName,
        owns_layout: bool,
        declared: impl Fn(&str) -> bool,
    ) -> Result<Option<Node>> {
        if let Some(tags) = self.xml.optional("tags")? {
            ensure!(
                !tags.children.iter().any(|tag| tag
                    .attrs
                    .get("name")
                    .is_some_and(|s| s == "airlock-retired")),
                "startup VM is retired: {name}"
            );
        }
        if let Some(features) = self.xml.optional("features")? {
            features.unique_names()?;
        }
        let mut node = self.xml.clone();
        node.children.retain(|n| n.tag != "tags");
        node.normalize(owns_layout);
        if let Some(features) = node.children.iter_mut().find(|n| n.tag == "features") {
            let mut included = Vec::new();
            for feature in features.children.drain(..) {
                let key = feature.attr("name")?;
                match rules::feature(key, &feature.text, declared(key)) {
                    Feature::PendingRoot => return Ok(None),
                    Feature::Include => included.push(feature),
                    Feature::Ignore => {}
                }
            }
            features.children = included;
        }
        if let Some(volumes) = node.children.iter_mut().find(|n| n.tag == "volume-config") {
            volumes
                .children
                .retain(|v| v.attrs.get("name").is_none_or(|key| key != "volatile"));
        }
        Ok(Some(node))
    }

    /// Validate scratch against the original XML even though it is absent from the digest.
    pub(super) fn observe(
        &self,
        name: &GuestName,
        requirements: &BootRequirements<'_>,
        pools: &Pools,
    ) -> Result<Option<Observation>> {
        let guest = requirements
            .inputs()
            .topology()
            .domains
            .get(name)
            .context("undeclared startup VM")?;
        let Some(configuration) =
            self.configuration(name, guest.prefs.owns_keyboard_layout(), |key| {
                guest.features.contains_key(key)
            })?
        else {
            return Ok(None);
        };
        let contract = requirements.guest(name)?;
        if matches!(contract, Guest::Hermit { .. }) {
            ensure!(
                self.xml.attr("class")? == "HermitVM",
                "{name}: Hermit backend requires HermitVM class"
            );
        }
        let volumes = self
            .volumes
            .as_deref()
            .context("missing persistent volumes; use recovery")?;
        let scratch = match (guest.backend.hermit_scratch(), volumes) {
            (Some(disk), [volume]) => volume.xml.matches_scratch(name, disk.bytes, pools),
            _ => false,
        };
        let kinds = volumes
            .iter()
            .map(|v| v.kind.to_owned())
            .collect::<Vec<_>>();
        let mut observation = Observation {
            configuration,
            artifacts: BTreeMap::new(),
            disks: BTreeMap::new(),
        };
        let valid = rules::volumes(contract, &kinds, scratch);
        match contract {
            Guest::Hermit { executable, .. } => {
                ensure!(
                    valid,
                    "{name}: Hermit volumes must be empty or match the declared encrypted scratch contract"
                );
                observation.artifact(PathBuf::from(executable))?;
            }
            Guest::Nixos { .. } => {
                ensure!(valid, "{name}: persistent or closure volumes missing");
                for volume in volumes.iter().filter(|v| v.kind != "volatile") {
                    observation.volume(name, volume, pools)?;
                }
            }
        }
        Ok(Some(observation))
    }
}

/// All inputs for a completed guest fingerprint.
pub(super) struct Observation {
    /// Normalized saved guest configuration.
    pub(super) configuration: Node,
    /// Checked metadata keyed by immutable artifact path.
    pub(super) artifacts: BTreeMap<PathBuf, ArtifactMetadata>,
    /// Checked capacity of each persistent disk.
    pub(super) disks: BTreeMap<PathBuf, u64>,
}

impl Observation {
    fn artifact(&mut self, path: PathBuf) -> Result<()> {
        if let std::collections::btree_map::Entry::Vacant(entry) = self.artifacts.entry(path) {
            let observed = metadata(entry.key())?;
            entry.insert(observed);
        }
        Ok(())
    }

    fn volume(
        &mut self,
        name: &GuestName,
        saved: &inventory::Volume<'_>,
        pools: &Pools,
    ) -> Result<()> {
        let volume = saved.xml;
        let pool = pools
            .get(saved.pool.context("missing pool")?)
            .context("missing pool")?;
        let kind = saved.kind;
        if saved.persistent() && pool.get("driver").is_some_and(|s| s == "file") {
            let path = Path::new(pool.get("dir_path").context("missing pool directory")?)
                .join(format!("{}.img", volume.attr("vid")?));
            let m = fs::metadata(&path)?;
            ensure!(
                m.is_file() && m.len() >= volume.attr("size")?.parse::<u64>()?,
                "{name}: {kind} disk missing or truncated; use recovery"
            );
            self.disks.insert(path, m.len());
        }
        for field in ["view_path", "blob_map_path", "manifest_path"] {
            if let Some(path) = volume.attrs.get(field).filter(|s| !s.is_empty()) {
                let path = PathBuf::from(path);
                self.artifact(path.clone())?;
                if field == "manifest_path" {
                    for p in crate::store::retained_root_files(
                        &path,
                        pool.get("root_dir").map(String::as_str),
                    )? {
                        self.artifact(p)?;
                    }
                }
            }
        }
        if kind == "kernel"
            && let Some(id) = volume.attrs.get("vid").filter(|s| !s.is_empty())
        {
            let directory = Path::new(
                pool.get("dir_path")
                    .map_or("/var/lib/qubes/vm-kernels", String::as_str),
            )
            .join(id);
            airlock_nix_core::runtime::kernel_bundle::check_required(&directory)
                .with_context(|| format!("{name}: incomplete VM kernel; use recovery"))?;
            for entry in fs::read_dir(directory)? {
                let p = entry?.path();
                if p.is_file() {
                    self.artifact(p)?;
                }
            }
        }
        Ok(())
    }
}

fn metadata(path: &Path) -> Result<ArtifactMetadata> {
    let m = fs::metadata(path)
        .with_context(|| format!("read required boot artifact {path}", path = path.display()))?;
    ensure!(
        m.is_file(),
        "artifact is not a regular file: {}",
        path.display()
    );
    Ok(ArtifactMetadata(
        m.dev(),
        m.ino(),
        m.size(),
        m.mtime() as i128 * 1000000000 + m.mtime_nsec() as i128,
        m.ctime() as i128 * 1000000000 + m.ctime_nsec() as i128,
        m.mode(),
    ))
}
