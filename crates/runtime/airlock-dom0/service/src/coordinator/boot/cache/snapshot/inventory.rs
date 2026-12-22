//! Index Qubes identities once and check disk isolation across the whole machine.

use super::*;

/// Saved pool attributes indexed by their unique Qubes name.
pub(super) type Pools = BTreeMap<String, BTreeMap<String, String>>;

/// Persistent disks are identified by both the pool and its volume ID.
type Owners<'a> = BTreeMap<(&'a str, &'a str), &'a str>;

/// A saved volume may reference another disk through either its ID or its source.
pub(super) struct Volume<'a> {
    /// Qubes role within the VM.
    pub(super) kind: &'a str,
    /// Storage namespace, absent on some transient volumes.
    pub(super) pool: Option<&'a str>,
    /// Backing volume identity.
    pub(super) id: Option<&'a str>,
    // Optional upstream volume identity.
    source: Option<&'a str>,
    /// Driver-specific attributes needed for file and scratch validation.
    pub(super) xml: &'a Node,
}

impl<'a> Volume<'a> {
    fn read(xml: &'a Node) -> Result<Self> {
        let attr = |key: &str| xml.attrs.get(key).map(String::as_str);
        Ok(Self {
            kind: xml.attr("name")?,
            pool: attr("pool"),
            id: attr("vid"),
            source: attr("source"),
            xml,
        })
    }

    pub(super) fn persistent(&self) -> bool {
        matches!(self.kind, "root" | "private")
    }
}

/// Preserve the full XML for hashing alongside checked, unambiguous volume observations.
pub(super) struct Domain<'a> {
    /// Original guest record.
    pub(super) xml: &'a Node,
    /// AdminVM and incomplete imports can lack a volume section.
    pub(super) volumes: Option<Vec<Volume<'a>>>,
}

impl<'a> Domain<'a> {
    fn read(xml: &'a Node) -> Result<Self> {
        let volumes = xml
            .optional("volume-config")?
            .map(|section| {
                section.unique_names()?;
                section
                    .children
                    .iter()
                    .map(Volume::read)
                    .collect::<Result<Vec<_>>>()
            })
            .transpose()?;
        Ok(Self { xml, volumes })
    }
}

pub(super) fn domains(root: &Node) -> Result<BTreeMap<&str, Domain<'_>>> {
    let mut domains = BTreeMap::new();
    for domain in &root.child("domains")?.children {
        ensure!(
            domains
                .insert(domain.domain_name()?, Domain::read(domain)?)
                .is_none(),
            "duplicate VM name"
        );
    }
    Ok(domains)
}

/// Include unmanaged guests in both passes so aliases cannot depend on XML order.
fn ownership<'a>(
    domains: &BTreeMap<&'a str, Domain<'a>>,
    managed: &BTreeSet<&str>,
) -> Result<Owners<'a>> {
    let volumes = || {
        domains.iter().flat_map(|(&name, domain)| {
            domain
                .volumes
                .iter()
                .flatten()
                .map(move |volume| (name, volume))
        })
    };
    let mut owners = BTreeMap::new();
    for (name, volume) in volumes().filter(|(_, volume)| volume.persistent()) {
        ensure!(
            !managed.contains(name) || volume.source.is_none_or(str::is_empty),
            "{name}: persistent volume has a foreign source"
        );
        let key = (
            volume.pool.context("missing persistent pool")?,
            volume.id.context("missing persistent volume ID")?,
        );
        if let Some(previous) = owners.insert(key, name) {
            ensure!(
                !managed.contains(name) && !managed.contains(previous),
                "{name}: persistent disk shared with {previous}"
            );
        }
    }
    for (name, volume) in volumes() {
        for id in [volume.id, volume.source].into_iter().flatten() {
            if let Some(pool) = volume.pool
                && let Some(&owner) = owners.get(&(pool, id))
            {
                ensure!(
                    !managed.contains(owner) || owner == name,
                    "{name}: volume references {owner}'s persistent disk"
                );
            }
        }
    }
    Ok(owners)
}

/// A single parsed machine observation shared by every guest in the comparison.
pub(super) struct Inventory<'a> {
    /// Unique storage configuration by pool.
    pub(super) pools: Pools,
    /// All saved guest identities, including dom0.
    pub(super) domains: BTreeMap<&'a str, Domain<'a>>,
    /// Checked pool and volume ownership across all guests.
    pub(super) owners: Owners<'a>,
    /// Machine-wide Qubes labels.
    pub(super) labels: &'a Node,
    /// Machine-wide Qubes properties.
    pub(super) prefs: &'a Node,
}

impl<'a> Inventory<'a> {
    pub(super) fn read(root: &'a Node, names: &[GuestName]) -> Result<Self> {
        let pools = root.child("pools")?;
        pools.unique_names()?;
        let pools = pools
            .children
            .iter()
            .map(|p| Ok((p.attr("name")?.to_owned(), p.attrs.clone())))
            .collect::<Result<_>>()?;
        let domains = domains(root)?;
        let managed = names.iter().map(GuestName::as_str).collect();
        let owners = ownership(&domains, &managed)?;
        let prefs = root.child("properties")?;
        prefs.unique_names()?;
        Ok(Self {
            pools,
            domains,
            owners,
            labels: root.child("labels")?,
            prefs,
        })
    }
}
