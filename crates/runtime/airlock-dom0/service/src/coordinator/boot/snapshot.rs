//! Compare saved Qubes XML and disk metadata before reusing an applied boot receipt.

use super::*;
use quick_xml::{Reader, events::Event};
use std::io::Read;

#[derive(Clone)]
struct Node {
    // XML element name from Qubes' saved configuration.
    tag: String,
    // Unescaped attribute values, sorted independently of XML formatting.
    attrs: BTreeMap<String, String>,
    // Trimmed element text; formatting whitespace carries no configuration meaning.
    text: String,
    // Ordered XML children before canonicalization and runtime-field filtering.
    children: Vec<Node>,
}

/// Canonical XML tuple used by saved boot fingerprints.
#[derive(Clone, serde::Serialize)]
struct CanonicalNode<'a>(
    /// Element name from the saved Qubes configuration.
    &'a str,
    /// Unescaped attributes in lexical key order.
    Vec<(&'a String, &'a String)>,
    /// Text with formatting whitespace removed.
    &'a str,
    /// Children sorted by their encoded representation.
    Vec<CanonicalNode<'a>>,
);

impl Node {
    /// Exclude representational noise and keyboard state not owned by the declaration.
    fn normalize(&mut self, owns_keyboard_layout: bool) {
        // Qubes creates device collections lazily. An empty collection grants no
        // assignments, regardless of when a loaded extension first serializes it.
        self.children.retain(|node| {
            !(node.tag == "devices"
                && node.attrs.len() == 1
                && node.attrs.contains_key("class")
                && node.text.trim().is_empty()
                && node.children.is_empty())
        });

        // The GUI reports the session's layout after login. Explicit settings,
        // including an explicit reset, remain part of the startup comparison.
        if !owns_keyboard_layout
            && let Some(properties) = self.children.iter_mut().find(|n| n.tag == "properties")
        {
            properties.children.retain(|property| {
                property
                    .attrs
                    .get("name")
                    .is_none_or(|name| name != "keyboard_layout")
            });
        }
    }

    fn child(&self, tag: &str) -> Result<&Node> {
        self.children
            .iter()
            .find(|n| n.tag == tag)
            .context("incomplete Qubes configuration; use recovery")
    }

    fn attr(&self, key: &str) -> Result<&str> {
        self.attrs
            .get(key)
            .map(String::as_str)
            .context("missing Qubes XML attribute")
    }

    /// Resolve Qubes' fixed dom0 identity without inventing names for guest records.
    fn domain_name(&self) -> Result<&str> {
        let name = self
            .child("properties")?
            .children
            .iter()
            .find(|property| property.attrs.get("name").is_some_and(|key| key == "name"))
            .map(|property| property.text.as_str());

        // Upstream AdminVM defaults to dom0 and does not serialize that fixed name.
        // A conflicting explicit property must not become an alias for a guest.
        if self
            .attrs
            .get("class")
            .is_some_and(|class| class == "AdminVM")
        {
            ensure!(
                name.is_none_or(|name| name == "dom0"),
                "AdminVM must be named dom0"
            );
            return Ok("dom0");
        }

        name.context("missing VM name")
    }

    /// Project the XML into the stable sequence hashed by boot receipts.
    fn canonical(&self) -> CanonicalNode<'_> {
        let mut children: Vec<_> = self.children.iter().map(Node::canonical).collect();
        children.sort_by_cached_key(|child| {
            serde_json::to_string(child).expect("XML snapshot consists of strings and arrays")
        });
        CanonicalNode(
            &self.tag,
            self.attrs.iter().collect(),
            self.text.trim(),
            children,
        )
    }
}

fn xml(path: &Path) -> Result<Node> {
    let mut bytes = Vec::new();
    fs::File::open(path)?
        .take(state::LIMIT + 1)
        .read_to_end(&mut bytes)?;
    ensure!(
        bytes.len() as u64 <= state::LIMIT,
        "Qubes XML exceeds size limit"
    );
    let mut reader = Reader::from_reader(bytes.as_slice());
    let mut stack: Vec<Node> = Vec::new();
    let mut root = None;
    let mut count = 0;
    loop {
        let event = reader.read_event()?;
        let empty = matches!(event, Event::Empty(_));
        match event {
            Event::Start(e) | Event::Empty(e) => {
                count += 1;
                ensure!(
                    count <= 100000 && stack.len() < 128,
                    "Qubes XML complexity exceeds limit"
                );
                let mut attrs = BTreeMap::new();
                for attr in e.attributes() {
                    let attr = attr?;
                    ensure!(
                        attrs
                            .insert(
                                String::from_utf8(attr.key.as_ref().to_vec())?,
                                attr.decoded_and_normalized_value(
                                    quick_xml::XmlVersion::Implicit1_0,
                                    reader.decoder()
                                )?
                                .into_owned()
                            )
                            .is_none(),
                        "duplicate XML attribute"
                    );
                }
                let node = Node {
                    tag: String::from_utf8(e.name().as_ref().to_vec())?,
                    attrs,
                    text: String::new(),
                    children: Vec::new(),
                };
                if empty {
                    if let Some(parent) = stack.last_mut() {
                        parent.children.push(node);
                    } else {
                        ensure!(root.replace(node).is_none(), "multiple XML roots");
                    }
                } else {
                    stack.push(node);
                }
            }
            Event::Text(e) => {
                if let Some(node) = stack.last_mut() {
                    node.text
                        .push_str(&quick_xml::escape::unescape(&e.decode()?)?);
                } else {
                    ensure!(e.decode()?.trim().is_empty(), "unexpected XML text");
                }
            }
            Event::GeneralRef(e) => {
                let node = stack.last_mut().context("unexpected XML entity")?;
                if let Some(c) = e.resolve_char_ref()? {
                    node.text.push(c);
                } else {
                    let name = e.decode()?;
                    node.text.push_str(
                        quick_xml::escape::resolve_predefined_entity(&name)
                            .context("unsupported XML entity")?,
                    );
                }
            }
            Event::CData(e) => {
                stack
                    .last_mut()
                    .context("unexpected XML data")?
                    .text
                    .push_str(&e.decode()?);
            }
            Event::End(_) => {
                let node = stack.pop().context("unbalanced Qubes XML")?;
                if let Some(parent) = stack.last_mut() {
                    parent.children.push(node);
                } else {
                    ensure!(root.replace(node).is_none(), "multiple XML roots");
                }
            }
            Event::Decl(_) | Event::Comment(_) | Event::PI(_) => {}
            Event::Eof => break,
            _ => bail!("unsupported Qubes XML content"),
        }
    }
    ensure!(stack.is_empty(), "truncated Qubes XML");
    root.context("missing Qubes XML root")
}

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
    owners: Vec<(&'a String, &'a String, &'a String)>,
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

/// Index all saved domains while retaining duplicate checks across explicit and implicit names.
fn domains(root: &Node) -> Result<BTreeMap<&str, &Node>> {
    let mut domains = BTreeMap::new();
    for domain in &root.child("domains")?.children {
        ensure!(
            domains.insert(domain.domain_name()?, domain).is_none(),
            "duplicate VM name"
        );
    }
    Ok(domains)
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
    /// First VM still requiring root installation, irrespective of any saved fingerprint.
    pub(super) pending_root: Option<GuestName>,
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
    pub(super) fn mismatch(&self, saved: &BootReceipt) -> String {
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
        for (name, fingerprint) in &self.domains {
            if saved.domains.get(name) != Some(fingerprint) {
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
        requirements: &airlock_machine_core::boot::artifacts::BootRequirements<'_>,
        names: &[GuestName],
    ) -> Result<Snapshot> {
        let topology = requirements.inputs().topology();
        let root = xml(&configured_path(
            "AIRLOCK_QUBES_XML",
            "/var/lib/qubes/qubes.xml",
        )?)?;
        let pools: BTreeMap<_, _> = root
            .child("pools")?
            .children
            .iter()
            .map(|p| Ok((p.attr("name")?.to_owned(), p.attrs.clone())))
            .collect::<Result<_>>()?;
        let domains = domains(&root)?;
        let managed: BTreeSet<_> = names.iter().map(GuestName::as_str).collect();
        let mut owners = BTreeMap::new();
        for (name, d) in &domains {
            if let Ok(volumes) = d.child("volume-config") {
                for v in &volumes.children {
                    if !["root", "private"].contains(&v.attr("name")?) {
                        continue;
                    }
                    ensure!(
                        !managed.contains(name)
                            || v.attrs.get("source").is_none_or(String::is_empty),
                        "{name}: persistent volume has a foreign source"
                    );
                    let key = (v.attr("pool")?.to_owned(), v.attr("vid")?.to_owned());
                    if let Some(previous) = owners.insert(key, name.to_string()) {
                        ensure!(
                            !managed.contains(name) && !managed.contains(previous.as_str()),
                            "{name}: persistent disk shared with {previous}"
                        );
                    }
                }
            }
        }
        for (name, d) in &domains {
            if let Ok(volumes) = d.child("volume-config") {
                for v in &volumes.children {
                    for field in ["vid", "source"] {
                        if let (Some(pool), Some(id)) = (v.attrs.get("pool"), v.attrs.get(field))
                            && let Some(owner) = owners.get(&(pool.clone(), id.clone()))
                        {
                            ensure!(
                                !managed.contains(owner.as_str()) || owner == name,
                                "{name}: volume references {owner}'s persistent disk"
                            );
                        }
                    }
                }
            }
        }
        let policy = configured_path(
            "AIRLOCK_QUBES_POLICY_DIR",
            airlock_machine_core::services::policy_directory(),
        )?
        .join(
            std::env::var("AIRLOCK_QUBES_MANAGED_POLICY_FILE")
                .unwrap_or_else(|_| airlock_machine_core::services::policy_filename().into()),
        );
        let mut policy_bytes = Vec::new();
        fs::File::open(policy)?
            .take(state::LIMIT + 1)
            .read_to_end(&mut policy_bytes)?;
        ensure!(
            policy_bytes.len() as u64 <= state::LIMIT,
            "policy exceeds size limit"
        );
        let shared_fields = SharedFingerprint {
            pools: &pools,
            labels: root.child("labels")?.canonical(),
            prefs: root.child("properties")?.canonical(),
            owners: owners
                .iter()
                .map(|((pool, volume), guest)| (pool, volume, guest))
                .collect(),
            policy: format!("{:x}", Sha256::digest(policy_bytes)),
        };
        let shared = state::digest_record(&shared_fields)?.parse()?;
        let mut details = Details {
            shared: categories(&shared_fields)?,
            domains: BTreeMap::new(),
        };
        let mut pending_root = None;
        let mut snapshots = BTreeMap::new();
        for name in names {
            let mut node = (*domains
                .get(name.as_str())
                .context("startup VM missing; use recovery")?)
            .clone();
            if let Ok(tags) = node.child("tags") {
                ensure!(
                    !tags
                        .children
                        .iter()
                        .any(|n| n.attrs.get("name").is_some_and(|s| s == "airlock-retired")),
                    "startup VM is retired: {name}"
                );
            }
            node.children.retain(|n| n.tag != "tags");
            node.normalize(topology.domains[name].prefs.owns_keyboard_layout());
            if let Some(features) = node.children.iter_mut().find(|n| n.tag == "features") {
                if features.children.iter().any(|f| {
                    f.attrs.get("name").is_some_and(|key| {
                        key == airlock_deployment_core::storage::root_import::FEATURE
                    }) && f.text == airlock_deployment_core::storage::root_import::PENDING
                }) {
                    // The import can have changed the disk size or its backing file. Neither
                    // reuse nor receipt publication may consume this partial snapshot.
                    pending_root.get_or_insert_with(|| name.clone());
                    continue;
                }
                features.children.retain(|n| {
                    n.attrs.get("name").is_some_and(|key| {
                        topology.domains[name].features.contains_key(key)
                            || key.starts_with("airlock-")
                            || key.starts_with("service.")
                    })
                });
            }
            let contract = requirements.guest(name)?;
            if let airlock_deployment_core::boot::artifacts::Guest::Hermit { .. } = contract {
                ensure!(
                    node.attr("class")? == "HermitVM",
                    "{name}: Hermit backend requires HermitVM class"
                );
            }

            let volumes = node
                .children
                .iter_mut()
                .find(|n| n.tag == "volume-config")
                .context("missing persistent volumes; use recovery")?;
            let mut artifacts = BTreeMap::new();
            match contract {
                airlock_deployment_core::boot::artifacts::Guest::Hermit { executable, .. } => {
                    // Qubes may add the declared encrypted scratch volume only when a native
                    // guest starts. Validate its serialized metadata before excluding volatile
                    // state below, so that this lifecycle change does not invalidate the cache.
                    let scratch = topology.domains[name].backend.hermit_scratch();
                    let admitted_scratch = match (scratch, volumes.children.as_slice()) {
                        (Some(disk), [volume]) => {
                            let attrs = &volume.attrs;
                            let pool = attrs.get("pool").and_then(|name| pools.get(name));
                            volume.tag == "volume"
                                && volume.children.is_empty()
                                && attrs.get("name").is_some_and(|v| v == "volatile")
                                && attrs.get("vid") == Some(&format!("appvms/{name}/volatile"))
                                && pool
                                    .is_some_and(|p| p.get("driver").is_some_and(|v| v == "file"))
                                && attrs.get("size").and_then(|v| v.parse::<u64>().ok())
                                    == Some(disk.bytes)
                                && attrs.get("rw").is_some_and(|v| v == "True")
                                && attrs.get("ephemeral").is_some_and(|v| v == "True")
                                && attrs.get("revisions_to_keep").is_some_and(|v| v == "0")
                                && ["save_on_stop", "snap_on_start"]
                                    .iter()
                                    .all(|key| attrs.get(*key).is_none_or(|v| v == "False"))
                                && ["source", "domain"]
                                    .iter()
                                    .all(|key| attrs.get(*key).is_none_or(String::is_empty))
                                && attrs.keys().all(|key| {
                                    matches!(
                                        key.as_str(),
                                        "name"
                                            | "pool"
                                            | "vid"
                                            | "size"
                                            | "rw"
                                            | "ephemeral"
                                            | "revisions_to_keep"
                                            | "save_on_stop"
                                            | "snap_on_start"
                                            | "source"
                                            | "domain"
                                    )
                                })
                        }
                        _ => false,
                    };
                    ensure!(
                        volumes.children.is_empty() || admitted_scratch,
                        "{name}: Hermit volumes must be empty or match the declared encrypted scratch contract"
                    );
                    // Persistent requirements still consist only of the authenticated executable.
                    let path = PathBuf::from(executable);
                    artifacts.insert(path.clone(), metadata(&path)?);
                }
                airlock_deployment_core::boot::artifacts::Guest::Nixos { .. } => {
                    let kinds: BTreeSet<_> = volumes
                        .children
                        .iter()
                        .map(|v| v.attr("name"))
                        .collect::<Result<_>>()?;
                    ensure!(
                        contract
                            .volumes()
                            .iter()
                            .all(|volume| kinds.contains(volume.name())),
                        "{name}: persistent or closure volumes missing"
                    );
                }
            }

            let mut disks = BTreeMap::new();
            volumes
                .children
                .retain(|v| v.attrs.get("name").is_none_or(|n| n != "volatile"));
            for volume in &volumes.children {
                let pool = pools.get(volume.attr("pool")?).context("missing pool")?;
                let kind = volume.attr("name")?;
                if ["root", "private"].contains(&kind)
                    && pool.get("driver").is_some_and(|s| s == "file")
                {
                    let path = Path::new(pool.get("dir_path").context("missing pool directory")?)
                        .join(format!("{}.img", volume.attr("vid")?));
                    let m = fs::metadata(&path)?;
                    ensure!(
                        m.is_file() && m.len() >= volume.attr("size")?.parse::<u64>()?,
                        "{name}: {kind} disk missing or truncated; use recovery"
                    );
                    disks.insert(path, m.len());
                }
                for field in ["view_path", "blob_map_path", "manifest_path"] {
                    if let Some(path) = volume.attrs.get(field).filter(|s| !s.is_empty()) {
                        let path = PathBuf::from(path);
                        artifacts.insert(path.clone(), metadata(&path)?);
                        if field == "manifest_path" {
                            for p in self.store().retained_root_files(
                                &path,
                                pool.get("root_dir").map(String::as_str),
                            )? {
                                artifacts.insert(p.clone(), metadata(&p)?);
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
                            artifacts.insert(p.clone(), metadata(&p)?);
                        }
                    }
                }
            }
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
            pending_root,
            shared,
            domains: snapshots,
            details,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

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
        assert_eq!(indexed["dom0"].attr("class")?, "AdminVM");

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
