//! Verify and persist advisory configuration receipts for a locked selection.

use super::*;

mod snapshot;

/// Format of the persisted evidence considered for reuse during startup.
#[derive(Serialize, Deserialize)]
enum BootReceiptSchema {
    /// Applied configuration bound to the setup program and verified guest snapshots.
    #[serde(rename = "airlock.applied-boot-configuration.v1")]
    V1,
}

#[derive(Serialize, Deserialize)]
struct BootReceipt {
    // Version of the saved configuration optimization receipt.
    schema: BootReceiptSchema,
    // Hash of setup program, intended topology and selected storage generations.
    identity: LockHash,
    // Hash of shared Qubes configuration and policy.
    shared: LockHash,
    // Per-guest applied configuration and immutable artifact identities.
    domains: BTreeMap<GuestName, LockHash>,
    // Optional diagnostics for older receipts; these never authorize reuse.
    #[serde(default)]
    details: Option<snapshot::Details>,
}

impl Coordinator {
    fn boot_receipt_path(&self) -> PathBuf {
        self.state.join("boot-configuration.json")
    }

    pub(in crate::coordinator) fn invalidate_boot_cache(&self) -> Result<()> {
        let receipt = self.boot_receipt_path();
        if receipt.try_exists()? {
            state::trusted(&receipt)?;
            fs::remove_file(receipt)?;
            fs::File::open(&self.state)?.sync_all()?;
        }

        Ok(())
    }

    fn boot_receipt(&self) -> Result<Option<BootReceipt>> {
        state::optional(&self.boot_receipt_path())
            .context("cannot read applied boot configuration; use recovery")
    }
}
impl Session<'_> {
    /// Reopen the saved receipt and compare the current machine with the selected inputs.
    pub(super) fn cache_mismatch(&self, names: &[GuestName]) -> Result<Option<String>> {
        let selection = &self.selected;
        let Some(receipt) = self.coordinator.boot_receipt()? else {
            return Ok(Some("no applied boot configuration receipt".into()));
        };
        let known: Vec<_> = names
            .iter()
            .filter(|n| receipt.domains.contains_key(*n))
            .cloned()
            .collect();
        if known.len() != names.len() || receipt.identity != selection.identity {
            if !known.is_empty() {
                self.coordinator
                    .boot_snapshot(&selection.inputs.requirements()?, &known)?;
            }
            let missing = names
                .iter()
                .filter(|n| !receipt.domains.contains_key(*n))
                .map(ToString::to_string)
                .collect::<Vec<_>>();
            return Ok(Some(if receipt.identity != selection.identity {
                "selected startup configuration differs from saved receipt".into()
            } else {
                format!(
                    "VMs missing from applied receipt: {names}",
                    names = missing.join(", ")
                )
            }));
        }
        let snapshot = self
            .coordinator
            .boot_snapshot(&selection.inputs.requirements()?, names)?;
        if let Some(name) = &snapshot.pending_root {
            return Ok(Some(format!("{name} requires root disk recovery")));
        }
        let snapshots = &snapshot.domains;
        let fresh = snapshots
            .iter()
            .map(|(name, fingerprint)| DomainState {
                domain: name.to_string(),
                fingerprint: fingerprint.to_string(),
            })
            .collect::<Vec<_>>();
        let saved = snapshots
            .keys()
            .map(|name| DomainState {
                domain: name.to_string(),
                fingerprint: receipt
                    .domains
                    .get(name)
                    .map(ToString::to_string)
                    .unwrap_or_default(),
            })
            .collect::<Vec<_>>();
        let reusable = Reuse::check(
            selection.identity.to_string(),
            receipt.identity.as_str(),
            snapshot.shared.as_str(),
            receipt.shared.as_str(),
            &fresh,
            &saved,
        )
        .is_some();
        Ok((!reusable).then(|| snapshot.mismatch(&receipt)))
    }

    pub(super) fn record(&self, names: &[GuestName]) -> Result<()> {
        let selection = &self.selected;
        let snapshot::Snapshot {
            pending_root,
            shared,
            mut domains,
            mut details,
        } = self
            .coordinator
            .boot_snapshot(&selection.inputs.requirements()?, names)?;
        ensure!(
            pending_root.is_none(),
            "cannot record boot readiness during root replacement"
        );
        if let Some(previous) = self.coordinator.boot_receipt()?
            && previous.identity == selection.identity
            && previous.shared == shared
        {
            for (n, v) in previous.domains {
                domains.entry(n).or_insert(v);
            }
            if let Some(previous) = previous.details {
                details.inherit(previous);
            }
        }
        state::save(
            &self.coordinator.boot_receipt_path(),
            &BootReceipt {
                schema: BootReceiptSchema::V1,
                identity: selection.identity.clone(),
                shared,
                domains,
                details: Some(details),
            },
        )
    }
}
