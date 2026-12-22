//! Compare saved Qubes XML and disk metadata before reusing an applied boot receipt.

use super::*;
use airlock_machine_core::boot::artifacts::BootRequirements;
use domain::Observation;
use inventory::Inventory;
use std::io::Read;
use xml::{CanonicalNode, Node, xml};

mod domain;
mod inventory;
mod xml;

/// Existing six-element metadata sequence used in the boot fingerprint.
#[derive(serde::Serialize)]
struct ArtifactMetadata(
    // Filesystem device identifier.
    u64,
    // Inode identity.
    u64,
    // File size in bytes.
    u64,
    // Modification timestamp in nanoseconds since the epoch.
    i128,
    // Inode-change timestamp in nanoseconds since the epoch.
    i128,
    // Mode bits, including the file type.
    u32,
);

/// Global inputs bound by the boot snapshot.
#[derive(serde::Serialize)]
struct SharedFingerprint<'a> {
    // Original Qubes pool attributes keyed by pool name.
    pools: &'a BTreeMap<String, BTreeMap<String, String>>,
    // Canonical Qubes XML projection of labels.
    labels: CanonicalNode<'a>,
    // Canonical Qubes XML projection of global properties.
    prefs: CanonicalNode<'a>,
    // Pool, volume identity and owner in the original order.
    owners: Vec<(&'a str, &'a str, &'a str)>,
    // Digest of the managed qrexec policy bytes.
    policy: String,
}

/// Per-domain inputs bound by the boot snapshot.
#[derive(serde::Serialize)]
struct DomainFingerprint<'a> {
    // Canonical Qubes XML projection after normalization.
    xml: &'a CanonicalNode<'a>,
    // Identity and metadata of required immutable artifacts.
    artifacts: &'a BTreeMap<PathBuf, ArtifactMetadata>,
    // Capacity of the checked persistent disk files.
    disks: &'a BTreeMap<PathBuf, u64>,
}

/// Diagnostic names retained in the existing snapshot record.
#[derive(serde::Serialize)]
struct DomainCategories<'a> {
    // The same normalized XML used in the aggregate digest.
    configuration: &'a CanonicalNode<'a>,
    // The same required artifact observations.
    #[serde(rename = "artifact metadata")]
    artifacts: &'a BTreeMap<PathBuf, ArtifactMetadata>,
    // The same persistent disk capacities.
    #[serde(rename = "persistent disks")]
    disks: &'a BTreeMap<PathBuf, u64>,
}

/// Category hashes explain a rejection; the complete hashes still decide reuse.
#[derive(Serialize, Deserialize)]
pub(super) struct Details {
    // Pools, global settings, persistent ownership and managed policy fingerprints.
    shared: BTreeMap<String, LockHash>,
    // Configuration, immutable artifact metadata and persistent disk sizes per VM.
    domains: BTreeMap<GuestName, BTreeMap<String, LockHash>>,
}

impl Details {
    /// Retain diagnostics for disjoint scopes only when their aggregate receipt is retained too.
    pub(super) fn inherit(&mut self, previous: Self) {
        for (name, categories) in previous.domains {
            self.domains.entry(name).or_insert(categories);
        }
    }
}

/// Fresh aggregate fingerprints accompanied by bounded diagnostic categories.
pub(super) struct Snapshot {
    /// Guests omitted from the digest while root installation is outstanding.
    pub(super) pending: BTreeSet<GuestName>,
    /// Declared guests with no Qubes record at the time of observation.
    pub(super) absent: BTreeSet<GuestName>,
    /// Shared inputs excluding only disks created for previously absent background guests.
    pub(super) protected_shared: LockHash,
    /// Complete global Qubes configuration and managed policy fingerprint.
    pub(super) shared: LockHash,
    /// Complete checked state of each requested VM.
    pub(super) domains: BTreeMap<GuestName, LockHash>,
    /// Additional fingerprints used only to explain aggregate mismatches.
    pub(super) details: Details,
}

/// Hash object members independently without retaining configuration contents.
fn categories(record: &impl serde::Serialize) -> Result<BTreeMap<String, LockHash>> {
    serde_json::to_value(record)?
        .as_object()
        .context("snapshot categories must be an object")?
        .iter()
        .map(|(name, value)| Ok((name.clone(), state::digest(value)?.parse()?)))
        .collect()
}

/// Describe changed categories, including receipts written before details existed.
fn changed(
    current: &BTreeMap<String, LockHash>,
    saved: Option<&BTreeMap<String, LockHash>>,
) -> String {
    let Some(saved) = saved else {
        return "comparison details unavailable in saved receipt".into();
    };

    let names = current.keys().chain(saved.keys()).collect::<BTreeSet<_>>();
    let changes = names
        .into_iter()
        .filter(|name| current.get(*name) != saved.get(*name))
        .map(String::as_str)
        .collect::<Vec<_>>();
    if changes.is_empty() {
        "aggregate fingerprint".into()
    } else {
        changes.join(", ")
    }
}

impl Snapshot {
    /// Identify every rejected scope without exposing XML or artifact paths.
    pub(super) fn mismatch(&self, saved: &BootReceipt, names: &[GuestName]) -> String {
        let mut changes = Vec::new();
        if self.shared != saved.shared {
            changes.push(format!(
                "shared Qubes state: {categories}",
                categories = changed(
                    &self.details.shared,
                    saved.details.as_ref().map(|d| &d.shared)
                )
            ));
        }
        for name in names {
            if self.pending.contains(name) {
                changes.push(format!("{name} requires root disk recovery"));
            } else if !saved.domains.contains_key(name) {
                changes.push(format!("{name} missing from applied receipt"));
            } else if !self.domains.contains_key(name) {
                changes.push(format!("{name} missing from fresh snapshot"));
            } else if self.domains.get(name) != saved.domains.get(name) {
                changes.push(format!(
                    "{name}: {categories}",
                    categories = changed(
                        &self.details.domains[name],
                        saved.details.as_ref().and_then(|d| d.domains.get(name))
                    )
                ));
            }
        }
        changes.join("; ")
    }
}

impl Coordinator {
    pub(super) fn boot_snapshot(
        &self,
        requirements: &BootRequirements<'_>,
        names: &[GuestName],
        newly_created: &[GuestName],
    ) -> Result<Snapshot> {
        let root = xml(&configured_path(
            "AIRLOCK_QUBES_XML",
            "/var/lib/qubes/qubes.xml",
        )?)?;
        let inventory = Inventory::read(&root, names)?;
        let absent = requirements
            .inputs()
            .topology()
            .domains
            .keys()
            .filter(|name| !inventory.domains.contains_key(name.as_str()))
            .cloned()
            .collect();
        let policy = crate::config::managed_policy()?;
        let mut policy_bytes = Vec::new();
        fs::File::open(policy)?
            .take(state::LIMIT + 1)
            .read_to_end(&mut policy_bytes)?;
        ensure!(
            policy_bytes.len() as u64 <= state::LIMIT,
            "policy exceeds size limit"
        );
        let mut shared_fields = SharedFingerprint {
            pools: &inventory.pools,
            labels: inventory.labels.canonical(),
            prefs: inventory.prefs.canonical(),
            owners: inventory
                .owners
                .iter()
                .map(|(&(pool, volume), &guest)| (pool, volume, guest))
                .collect(),
            policy: format!("{:x}", Sha256::digest(policy_bytes)),
        };
        let shared: LockHash = state::digest_record(&shared_fields)?.parse()?;
        let mut details = Details {
            shared: categories(&shared_fields)?,
            domains: BTreeMap::new(),
        };
        // A first background setup may legitimately create new disks. Keep every other
        // owner's binding, the global settings and policy in the before/after comparison.
        let protected_shared = if newly_created.is_empty() {
            shared.clone()
        } else {
            let writable = newly_created
                .iter()
                .map(GuestName::as_str)
                .collect::<BTreeSet<_>>();
            shared_fields
                .owners
                .retain(|(_, _, owner)| !writable.contains(owner));
            state::digest_record(&shared_fields)?.parse()?
        };
        let mut pending = BTreeSet::new();
        let mut snapshots = BTreeMap::new();
        for name in names {
            let domain = inventory
                .domains
                .get(name.as_str())
                .context("startup VM missing; use recovery")?;
            let Some(Observation {
                configuration: node,
                artifacts,
                disks,
            }) = domain.observe(name, requirements, &inventory.pools)?
            else {
                pending.insert(name.clone());
                continue;
            };
            let configuration = node.canonical();
            let diagnostics = DomainCategories {
                configuration: &configuration,
                artifacts: &artifacts,
                disks: &disks,
            };
            details
                .domains
                .insert(name.clone(), categories(&diagnostics)?);

            let domain = DomainFingerprint {
                xml: &configuration,
                artifacts: &artifacts,
                disks: &disks,
            };
            snapshots.insert(name.clone(), state::digest_record(&domain)?.parse()?);
        }
        Ok(Snapshot {
            absent,
            pending,
            protected_shared,
            shared,
            domains: snapshots,
            details,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use inventory::domains;

    /// Parse domain fragments through the same bounded XML reader used at boot.
    fn configuration(domains: &str) -> Result<Node> {
        let file = tempfile::NamedTempFile::new()?;
        fs::write(
            file.path(),
            format!("<qubes><domains>{domains}</domains></qubes>"),
        )?;
        xml(file.path())
    }

    /// Boot cache receipts written before the typed projection must retain their exact digest inputs.
    #[test]
    fn typed_boot_fingerprints_preserve_canonical_documents() -> Result<()> {
        let pools = BTreeMap::from([(
            "default".into(),
            BTreeMap::from([("driver".into(), "file".into())]),
        )]);
        let pool = String::from("default");
        let volume = String::from("home/private");
        let owner = String::from("usr-home");
        let xml = CanonicalNode("domain", Vec::new(), "", Vec::new());
        let original_xml = json!(["domain", [], "", []]);
        let shared = serde_json::to_value(SharedFingerprint {
            pools: &pools,
            labels: xml.clone(),
            prefs: xml.clone(),
            owners: vec![(&pool, &volume, &owner)],
            policy: "policy-digest".into(),
        })?;
        assert_eq!(
            serde_json::to_vec(&shared)?,
            serde_json::to_vec(&json!({
                "pools": pools, "labels": original_xml, "prefs": original_xml,
                "owners": [[pool, volume, owner]], "policy": "policy-digest",
            }))?,
        );

        let path = PathBuf::from("/boot/kernel");
        let artifacts =
            BTreeMap::from([(path.clone(), ArtifactMetadata(1, 2, 3, -4, 5, 0o100644))]);
        let disks = BTreeMap::from([(PathBuf::from("/var/private.img"), 4096)]);
        let prior_artifacts = json!({path.to_str().unwrap(): [1, 2, 3, -4, 5, 0o100644]});
        let domain = serde_json::to_value(DomainFingerprint {
            xml: &xml,
            artifacts: &artifacts,
            disks: &disks,
        })?;
        assert_eq!(
            serde_json::to_vec(&domain)?,
            serde_json::to_vec(
                &json!({"xml":original_xml,"artifacts":prior_artifacts,"disks":disks})
            )?,
        );
        let diagnostic = serde_json::to_value(DomainCategories {
            configuration: &xml,
            artifacts: &artifacts,
            disks: &disks,
        })?;
        assert_eq!(
            categories(&diagnostic)?,
            categories(&json!({
                "configuration": original_xml, "artifact metadata": prior_artifacts, "persistent disks": disks,
            }))?,
        );
        Ok(())
    }

    /// Runtime layout and empty collections are equivalent; declared layouts and assignments remain checked.
    #[test]
    fn normalization_preserves_owned_settings_and_device_assignments() -> Result<()> {
        let before = configuration(
            r#"
            <domain><properties/><devices class="pci"/></domain>
        "#,
        )?;
        let after = configuration(
            r#"
            <domain><properties><property name="keyboard_layout">us++</property></properties>
                <devices class="pci"/><devices class="block"/><devices class="usb"/>
            </domain>
        "#,
        )?;
        let normalized = |root: &Node, prefs: &BTreeMap<String, Value>| -> Result<Value> {
            let mut node = root.child("domains")?.child("domain")?.clone();
            node.normalize(prefs.contains_key("keyboard_layout"));
            Ok(serde_json::to_value(node.canonical())?)
        };
        let empty = BTreeMap::new();
        assert_eq!(normalized(&before, &empty)?, normalized(&after, &empty)?);

        // An explicit reset is owned just like a concrete layout selection.
        for setting in [json!("us++"), Value::Null] {
            let prefs = BTreeMap::from([("keyboard_layout".into(), setting)]);
            assert_ne!(normalized(&before, &prefs)?, normalized(&after, &prefs)?);
        }

        let assigned = configuration(
            r#"
            <domain><properties/><devices class="usb">
                <device backend-domain="sys-usb" id="1-1"/>
            </devices></domain>
        "#,
        )?;
        assert_ne!(normalized(&before, &empty)?, normalized(&assigned, &empty)?);
        Ok(())
    }

    /// Sorting and filtering must never select one of two competing configuration records.
    #[test]
    fn duplicate_sections_and_keyed_entries_block_observation() -> Result<()> {
        let name: GuestName = "sys-gui".parse()?;
        for extra in [
            r#"<properties/>"#,
            r#"<volume-config/><volume-config/>"#,
            r#"<volume-config><volume name="root"/><volume name="root"/></volume-config>"#,
            r#"<features/><features><feature name="prohibit-start">pending</feature></features>"#,
            r#"<features><feature name="service.test">1</feature><feature name="service.test">0</feature></features>"#,
            r#"<tags/><tags><tag name="airlock-retired"/></tags>"#,
        ] {
            let root = configuration(&format!(
                r#"<domain><properties><property name="name">sys-gui</property></properties>{extra}</domain>"#
            ))?;
            let observed = domains(&root)
                .and_then(|index| index["sys-gui"].configuration(&name, false, |_| false));
            assert!(observed.is_err(), "{extra}");
        }
        Ok(())
    }

    /// Both upstream's default representation and an explicit fixed name identify dom0.
    #[test]
    fn adminvm_default_name_coexists_with_explicit_guest_names() -> Result<()> {
        let root = configuration(
            r#"
            <domain id="domain-0" class="AdminVM">
                <properties><property name="label">black</property></properties>
            </domain>
            <domain class="StandaloneVM">
                <properties><property name="name">sys-gui</property></properties>
            </domain>
        "#,
        )?;
        let indexed = domains(&root)?;
        assert_eq!(
            indexed.keys().copied().collect::<Vec<_>>(),
            ["dom0", "sys-gui"]
        );
        assert_eq!(indexed["dom0"].xml.attr("class")?, "AdminVM");

        let explicit = configuration(
            r#"
            <domain class="AdminVM">
                <properties><property name="name">dom0</property></properties>
            </domain>
        "#,
        )?;
        assert!(domains(&explicit)?.contains_key("dom0"));
        Ok(())
    }

    /// Defaulting dom0 cannot excuse an unnamed guest, an alias or duplicate domain records.
    #[test]
    fn invalid_guest_and_adminvm_identities_remain_rejected() -> Result<()> {
        for (input, expected) in [
            (
                r#"<domain class="StandaloneVM"><properties/></domain>"#,
                "missing VM name",
            ),
            (
                r#"<domain class="AdminVM"><properties><property name="name">sys-gui</property></properties></domain>"#,
                "AdminVM must be named dom0",
            ),
            (
                r#"<domain class="AdminVM"><properties/></domain><domain class="AdminVM"><properties/></domain>"#,
                "duplicate VM name",
            ),
            (
                r#"<domain class="AdminVM"><properties/></domain><domain><properties><property name="name">dom0</property></properties></domain>"#,
                "duplicate VM name",
            ),
        ] {
            let root = configuration(input)?;
            let error = domains(&root)
                .err()
                .context("invalid identities were accepted")?;
            assert!(error.to_string().contains(expected), "{error}");
        }
        Ok(())
    }
}
