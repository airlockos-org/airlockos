//! Derive pool protections and a logical trace from authenticated manifest and transaction identities.
use crate::{
    fs::*,
    records::{
        self,
        manifest::GenerationManifest,
        transaction::{PoolTransaction, Status as TransactionStatus},
    },
    segments, tracing,
};
use airlock_deployment_core::retention::{
    Candidate, Generation, Protection, ReclaimRequest,
    inventory::{self as protection_inventory, PoolSources, ProtectionInventory, StoredGeneration},
    tracing::{Sources, Trace},
};
use airlock_nix_core::identity::GenerationId;
use anyhow::{Context, Result, ensure};
use serde::{Deserialize, Serialize};
use serde_json::value::RawValue;
use std::{
    collections::{BTreeMap, BTreeSet},
    path::{Path, PathBuf},
};

/// Objects and generations protected by selection, retention, running guests or unfinished work.
pub(super) struct Inventory {
    // Complete decoded sources; one verified constructor accounts for every source.
    sources: Sources,
    // Committed domain/generation pairs which must survive maintenance.
    pub(super) generations: BTreeSet<(String, u64)>,
    // Unfinished transactions whose newly appended objects remain protected.
    pub(super) transactions: BTreeSet<String>,
    // Committed manifests indexed by their domain and generation.
    pub(super) manifests: BTreeMap<(String, u64), (PathBuf, GenerationManifest)>,
    // Incomplete generation records retained for recovery rather than activation.
    pub(super) incomplete: Vec<IncompleteGeneration>,
    // Running references lacking a committed generation, reported without discarding pins.
    pub(super) stale_running: Vec<PathBuf>,
}

/// Manifest coordinates held for recovery while admission is unfinished.
#[derive(Deserialize, Serialize)]
pub(super) struct IncompleteGeneration {
    /// Pool namespace that owns the generation.
    domain: String,
    /// Generation protected by the unfinished transaction.
    generation: GenerationId,
    /// Transaction retaining the generation's objects.
    transaction: String,
    /// Path to the uncommitted manifest.
    manifest: PathBuf,
}

/// Authenticate each manifest's namespace and generation before it enters the inventory.
fn inventory_manifest(root: &Path, path: &Path) -> Result<GenerationManifest> {
    let manifest: GenerationManifest = read(path)?;
    ensure!(
        path == records::manifest_path(root, &manifest.domain, manifest.generation.get())?,
        "generation record path identity mismatch"
    );
    Ok(manifest)
}

/// Stream validated transactions so ordinary scans retain only pending identities.
pub(super) fn transactions(
    root: &Path,
) -> Result<impl Iterator<Item = Result<(PathBuf, PoolTransaction)>>> {
    Ok(children(&root.join("transactions"))?
        .into_iter()
        .filter(|path| {
            path.extension()
                .is_some_and(|extension| extension == "json")
        })
        .map(|path| {
            let transaction = PoolTransaction::read(root, &path)?;
            Ok((path, transaction))
        }))
}

impl Inventory {
    pub(super) fn observe(root: &Path, keep: usize) -> Result<Self> {
        Self::scan(root, keep).map(|(inventory, _)| inventory)
    }

    pub(super) fn trace(&self) -> Result<Trace> {
        Trace::from_sources(&self.sources).context("invalid retained resource references")
    }

    fn scan(root: &Path, keep: usize) -> Result<(Self, ProtectionInventory)> {
        let mut live = Self {
            sources: Sources {
                manifests: Vec::new(),
                pending_objects: Vec::new(),
            },
            generations: BTreeSet::new(),
            transactions: BTreeSet::new(),
            manifests: BTreeMap::new(),
            incomplete: Vec::new(),
            stale_running: Vec::new(),
        };
        for item in transactions(root)? {
            let (_, transaction) = item?;
            if transaction.status == TransactionStatus::Preparing {
                live.transactions.insert(transaction.id);
            }
        }

        let sources = live.pool_sources(root, keep)?;
        let protected = ProtectionInventory::pool(&sources)
            .context("invalid or missing selected pool generation")?;

        for reference in protected.references() {
            match reference {
                Protection::Exact(g) => {
                    live.generations.insert((g.domain.clone(), g.number));
                }
                Protection::System { .. } => {
                    anyhow::bail!("unexpected system reference in pool inventory")
                }
            }
        }

        for key in &live.generations {
            let (_, manifest) = live
                .manifests
                .get(key)
                .context("current or running generation missing")?;
            live.sources
                .manifests
                .push(tracing::manifest(root, manifest)?);
        }

        live.include_pending_objects(root)?;
        Ok((live, protected))
    }

    /// Check committed generation identities and preserve unfinished admissions separately.
    fn pool_sources(&mut self, root: &Path, keep: usize) -> Result<PoolSources> {
        let mut committed = Vec::new();
        let mut running = Vec::new();
        let mut by_domain: BTreeMap<String, Vec<u64>> = BTreeMap::new();
        for path in records::manifests(root)? {
            let manifest = inventory_manifest(root, &path)?;
            let domain = manifest.domain.clone();
            let generation = manifest.generation.get();
            if records::checked_commit(root, &manifest)? {
                by_domain
                    .entry(domain.clone())
                    .or_default()
                    .push(generation);
                let identity = || Generation {
                    domain: domain.clone(),
                    number: generation,
                };
                if crate::views::has_receipt(root, &manifest)? {
                    running.push(identity());
                }
                committed.push(StoredGeneration {
                    generation: identity(),
                    retained: manifest
                        .retention
                        .as_ref()
                        .context("invalid generation retention pin")?
                        .retain,
                });
                ensure!(
                    self.manifests
                        .insert((domain, generation), (path, manifest))
                        .is_none(),
                    "duplicate committed generation identity"
                );
            } else {
                let id = manifest.transaction.as_str();
                let tx_path = root
                    .join("transactions")
                    .join(format!("{}.json", component(id)?));
                if tx_path.try_exists()? {
                    let tx = PoolTransaction::read(root, &tx_path)?;
                    tx.check_generation(id, &domain, generation)?;
                    if tx.status == TransactionStatus::Aborted {
                        continue;
                    }
                    self.transactions.insert(id.to_owned());
                    self.sources
                        .manifests
                        .push(tracing::manifest(root, &manifest)?);
                    self.incomplete.push(IncompleteGeneration {
                        domain,
                        generation: manifest.generation,
                        transaction: id.to_owned(),
                        manifest: path,
                    });
                }
            }
        }

        let mut recent = Vec::new();
        for (domain, mut generations) in by_domain {
            generations.sort_unstable_by(|a, b| b.cmp(a));
            recent.extend(generations.into_iter().take(keep).map(|number| Generation {
                domain: domain.clone(),
                number,
            }));
        }

        let mut selected = Vec::new();
        for directory in children(&root.join("domains"))? {
            let domain = directory
                .file_name()
                .and_then(|s| s.to_str())
                .context("invalid domain namespace")?;
            if let Some(number) = records::current(root, domain)? {
                selected.push(Generation {
                    domain: domain.to_owned(),
                    number,
                });
            }
        }

        for (path, value) in records::running_refs(root)? {
            let g = Generation {
                domain: value.domain,
                number: value.generation.get(),
            };
            if !protection_inventory::committed(&committed, &g) {
                self.stale_running.push(path);
            }
            running.push(g);
        }

        Ok(PoolSources {
            committed,
            selected,
            running,
            recent,
        })
    }

    fn include_pending_objects(&mut self, root: &Path) -> Result<()> {
        #[derive(Deserialize)]
        struct FragmentTransaction {
            // Admission transaction claiming this fragment. Only a pending one adds a pin.
            transaction: String,
        }

        for path in children(&root.join("objects/blob-metadata"))? {
            if path.extension().is_none_or(|s| s != "json") {
                continue;
            }
            let document: Box<RawValue> = read(&path)?;
            let fragment: FragmentTransaction = serde_json::from_str(document.get())?;
            if self.transactions.contains(&fragment.transaction) {
                let owner = serde_json::from_str::<segments::FragmentOwner>(document.get())?;
                let name = owner.name()?;
                ensure!(
                    path.file_stem().and_then(|s| s.to_str()) == Some(name),
                    "pending object path identity mismatch"
                );
                self.sources.pending_objects.push(name.to_owned());
            }
        }
        Ok(())
    }

    /// Fold additional machine pins into both generation selection and the object trace.
    pub(super) fn collection(
        root: &Path,
        keep: usize,
        references: Vec<Protection>,
    ) -> Result<Collection> {
        let (mut live, pool_inventory) = Self::scan(root, keep)?;
        // A missing journal pin is uncertain authority, not an empty protection set.
        for reference in &references {
            if let Protection::Exact(g) = reference {
                ensure!(
                    live.manifests.contains_key(&(g.domain.clone(), g.number)),
                    "protected generation missing: {domain}:{number}",
                    domain = g.domain,
                    number = g.number
                );
            }
        }
        let protected = pool_inventory
            .with_references(references)
            .context("invalid collection protections")?;
        let mut requests = Vec::new();
        for ((domain, number), (_, manifest)) in &live.manifests {
            let candidate = Candidate {
                generation: Generation {
                    domain: domain.clone(),
                    number: *number,
                },
                system: manifest.system.to_string(),
            };
            if let Some(request) = protected.reclaim(candidate) {
                requests.push(request);
            } else if live.generations.insert((domain.clone(), *number)) {
                // An additional machine pin also retains the objects and views.
                live.sources
                    .manifests
                    .push(tracing::manifest(root, manifest)?);
            }
        }
        // Decode every surviving root before any deletion, including inactive manifests
        // retained for recovery. Invalid roots must not be discovered after object removal.
        let mut trace = live.trace()?;
        let retiring: BTreeSet<_> = requests
            .iter()
            .map(|r| (r.domain().to_owned(), r.generation()))
            .collect();
        for path in records::manifests(root)? {
            let manifest = inventory_manifest(root, &path)?;
            let digest = tracing::root_digest(&manifest)?;
            let key = (manifest.domain, manifest.generation.get());
            if !retiring.contains(&key)
                && let Some(digest) = digest
            {
                ensure!(trace.include_root(digest), "invalid root reference");
            }
        }

        Ok(Collection {
            live,
            trace,
            requests,
        })
    }
}

pub(super) struct Collection {
    // Complete report inputs, including protections added by the machine journal.
    pub(super) live: Inventory,
    // The retained objects and roots that logical and physical retirement share.
    pub(super) trace: Trace,
    // Verified permissions for just the unprotected generation manifests.
    pub(super) requests: Vec<ReclaimRequest>,
}
