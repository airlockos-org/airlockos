//! Verify and persist advisory configuration receipts for a locked selection.

use super::*;

use airlock_deployment_core::boot::{
    DomainState,
    cache::{Decision, Evidence, Scope, complete, decide},
};
use snapshot::Snapshot;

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

/// Proposed work for the current scope. Recovery is returned as a hard error.
pub(super) enum Action<'a> {
    /// Nothing to publish when all requested configuration was reused.
    Reuse,
    /// Apply setup before consuming the original comparison at publication.
    Apply(Publication<'a>),
}

/// A foreground handoff keeps the pre-setup baseline through the entire background apply.
struct Guard<'a> {
    // Guests outside the helper's authority.
    names: &'a [GuestName],
    // Only guests that did not yet exist may introduce persistent disk bindings.
    new_guests: Vec<GuestName>,
}

/// Publication is available only to a caller that took the apply path.
pub(super) struct Publication<'a> {
    // Exact scope that setup may change.
    names: &'a [GuestName],
    // Saved receipt read before invoking setup, never reopened as a new baseline.
    previous: Option<BootReceipt>,
    // Mandatory for background work.
    guard: Option<Guard<'a>>,
}

/// Missing and pending guests supply no evidence. The requested list stays independent.
fn states(names: &[GuestName], domains: &BTreeMap<GuestName, LockHash>) -> Vec<DomainState> {
    names
        .iter()
        .filter_map(|name| {
            domains.get(name).map(|hash| DomainState {
                domain: name.to_string(),
                fingerprint: hash.to_string(),
            })
        })
        .collect()
}

fn requested(names: &[GuestName]) -> Vec<String> {
    names.iter().map(ToString::to_string).collect()
}

impl Snapshot {
    fn decision(
        &self,
        scope: Scope,
        names: &[GuestName],
        selected: &LockHash,
        saved: &BootReceipt,
    ) -> Decision {
        let fresh_shared = match scope {
            Scope::Protected => &self.protected_shared,
            Scope::Configurable => &self.shared,
        };
        decide(
            scope,
            &requested(names),
            Evidence {
                identity: selected.as_str(),
                shared: fresh_shared.as_str(),
                domains: &states(names, &self.domains),
            },
            Evidence {
                identity: saved.identity.as_str(),
                shared: saved.shared.as_str(),
                domains: &states(names, &saved.domains),
            },
        )
    }

    fn require_unchanged(
        &self,
        names: &[GuestName],
        selected: &LockHash,
        saved: &BootReceipt,
    ) -> Result<()> {
        if !matches!(
            self.decision(Scope::Protected, names, selected, saved),
            Decision::Reuse(_)
        ) {
            ensure!(
                saved.identity == *selected,
                "selected startup configuration differs from saved receipt"
            );
            bail!("{reason}", reason = self.mismatch(saved, names));
        }
        Ok(())
    }
}

impl Session<'_> {
    /// Observe known guests even when the selected inputs changed. Invalid storage
    /// must still stop setup, while a newly selected VM might not exist yet.
    fn observe_known(
        &self,
        saved: &BootReceipt,
        names: &[GuestName],
        background: &[GuestName],
    ) -> Result<Snapshot> {
        let known = names
            .iter()
            .chain(background)
            .filter(|n| saved.domains.contains_key(*n))
            .cloned()
            .collect::<Vec<_>>();
        self.coordinator
            .boot_snapshot(&self.selected.inputs.requirements()?, &known, &[])
    }

    pub(super) fn check_foreground(&self, names: &[GuestName]) -> Result<()> {
        let saved = self
            .coordinator
            .boot_receipt()?
            .context("no applied boot configuration receipt")?;
        self.observe_known(&saved, names, &[])?.require_unchanged(
            names,
            &self.selected.identity,
            &saved,
        )
    }

    /// Use one observation for both scopes. Only a completed apply warrants a second read.
    pub(super) fn cache_action<'a>(
        &self,
        names: &'a [GuestName],
        protected: Option<&'a [GuestName]>,
    ) -> Result<Action<'a>> {
        let previous = self.coordinator.boot_receipt()?;
        let Some(saved) = &previous else {
            ensure!(
                protected.is_none(),
                "GUI configuration changed after startup: no applied boot configuration receipt; repair in recovery"
            );
            return Ok(Action::Apply(Publication {
                names,
                previous,
                guard: None,
            }));
        };
        let selected = &self.selected.identity;
        let (first, background) = match protected {
            Some(gui) => (gui, names),
            None => (names, &[][..]),
        };
        let observed = self.observe_known(saved, first, background)?;
        if let Some(gui) = protected {
            observed
                .require_unchanged(gui, selected, saved)
                .map_err(|e| {
                    anyhow::anyhow!(
                        "GUI configuration changed after startup: {e}; repair in recovery"
                    )
                })?;
        }
        match observed.decision(Scope::Configurable, names, selected, saved) {
            Decision::Reuse(_) => Ok(Action::Reuse),
            Decision::Configure => Ok(Action::Apply(Publication {
                names,
                previous,
                guard: protected.map(|gui| Guard {
                    names: gui,
                    new_guests: names
                        .iter()
                        .filter(|name| observed.absent.contains(*name))
                        .cloned()
                        .collect(),
                }),
            })),
            Decision::Recover => bail!("boot configuration requires recovery"),
        }
    }
}

impl Publication<'_> {
    /// A successful helper alone cannot authorize a new receipt.
    pub(super) fn record(self, session: &Session<'_>) -> Result<()> {
        let selection = &session.selected;
        let all;
        let (names, newly_created) = if let Some(guard) = &self.guard {
            all = selection
                .inputs
                .topology()
                .domains
                .keys()
                .cloned()
                .collect::<Vec<_>>();
            (all.as_slice(), guard.new_guests.as_slice())
        } else {
            (self.names, &[][..])
        };
        let observed = session.coordinator.boot_snapshot(
            &selection.inputs.requirements()?,
            names,
            newly_created,
        )?;
        ensure!(
            observed.pending.is_empty(),
            "cannot record boot readiness during root replacement"
        );
        ensure!(
            complete(&requested(names), &states(names, &observed.domains)),
            "cannot record incomplete boot configuration; use recovery"
        );
        if let Some(guard) = &self.guard {
            let saved = self
                .previous
                .as_ref()
                .context("missing foreground receipt")?;
            observed
                .require_unchanged(guard.names, &selection.identity, saved)
                .map_err(|e| {
                    anyhow::anyhow!(
                        "GUI configuration changed during background setup: {e}; repair in recovery"
                    )
                })?;
        }
        let Snapshot {
            shared,
            mut domains,
            mut details,
            ..
        } = observed;
        if self.guard.is_none()
            && let Some(previous) = self.previous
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
            &session.coordinator.boot_receipt_path(),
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
