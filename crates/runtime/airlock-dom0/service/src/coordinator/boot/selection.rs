//! Resolve one boot selection while machine mutation is excluded.

use super::*;

use airlock_machine_core::boot::PreparedRuntime;

const IMAGE_TOPOLOGY: &str = "/etc/airlock/qubes-topology.json";

pub(super) enum Operation<'a> {
    Setup(StoreFile),
    Foreground(&'a Path),
    Autostart(&'a Path),
    Acceptance,
}

fn image_setup() -> Result<StoreFile> {
    fs::canonicalize("/run/current-system/sw/bin/airlock-setup-config")?
        .to_str()
        .context("invalid setup path")?
        .parse()
        .context("invalid setup program")
}

/// Retain exclusive machine access from selection through the last publication.
pub(super) struct Session<'a> {
    // Services used for this operation.
    pub(super) coordinator: &'a Coordinator,
    // Immutable inputs chosen under the lock.
    pub(super) selected: BootSelection,
    // Held for the entire operation, including any final deployment verification.
    lock: MachineLock,
}

impl<'a> Session<'a> {
    pub(super) fn open(coordinator: &'a Coordinator, operation: Operation<'_>) -> Result<Self> {
        let (title, reason) = match operation {
            Operation::Setup(_) => (
                "Machine startup",
                "Configure VMs from the selected boot generation",
            ),
            Operation::Foreground(_) => (
                "Machine startup",
                "Start foreground services after the guarded GUI",
            ),
            Operation::Autostart(_) => ("Machine startup", "Start the declared autostart VMs"),
            Operation::Acceptance => (
                "Boot acceptance",
                "Observe required guests before publishing startup success",
            ),
        };
        let lock = MachineLock::acquire(&coordinator.state, title, reason, MachineOperation::Boot)?;
        if matches!(operation, Operation::Setup(_) | Operation::Foreground(_)) {
            coordinator.ensure_no_pruning()?;
        }
        let selected = match operation {
            Operation::Setup(setup) => {
                coordinator.boot_selection(setup, Path::new(IMAGE_TOPOLOGY))?
            }
            Operation::Foreground(path) | Operation::Autostart(path) => {
                coordinator.boot_selection(image_setup()?, path)?
            }
            Operation::Acceptance => {
                let setup = match std::env::var("AIRLOCK_BOOT_SETUP") {
                    Ok(path) => path.parse()?,
                    Err(std::env::VarError::NotPresent) => image_setup()?,
                    Err(error) => return Err(error).context("setup path is not UTF-8"),
                };
                let path = configured_path("AIRLOCK_BOOT_TOPOLOGY", IMAGE_TOPOLOGY)?;
                coordinator.boot_selection(setup, &path)?
            }
        };
        Ok(Self {
            coordinator,
            selected,
            lock,
        })
    }

    pub(super) fn verify_deployment(&mut self) -> Result<()> {
        if self.coordinator.journal().selection()?.is_some() {
            self.coordinator.verify_locked(&mut self.lock)?;
        }
        Ok(())
    }
}

type Generations = BTreeMap<GuestName, GenerationId>;

impl Coordinator {
    pub(in crate::coordinator) fn image_generations(
        &self,
        topology: &Topology,
    ) -> Result<Option<Generations>> {
        let staged = self
            .store()
            .image_staged()?
            .as_deref()
            .map(state::read::<Generations>)
            .transpose()?;
        let receipt_path = configured_path(
            "AIRLOCK_PREPARED_RUNTIME",
            "/var/lib/airlock/prepared-runtime.json",
        )?;
        let receipt = state::optional::<PreparedRuntime>(&receipt_path)?;
        ensure!(
            receipt.is_some() || !Path::new("/etc/airlock/usb-dev").exists(),
            "prepared USB runtime receipt is missing; use recovery"
        );
        let Some(PreparedRuntime::Checked { boot_handoff, .. }) = receipt else {
            return Ok(staged);
        };
        let prepared = boot_handoff.generations;
        if let Some(mapping) = staged {
            ensure!(
                prepared == mapping,
                "prepared runtime and boot generation map disagree"
            );
        }
        ensure!(
            prepared.keys().collect::<BTreeSet<_>>()
                == topology
                    .domains
                    .iter()
                    .filter(|(_, domain)| domain.backend.hermit().is_none())
                    .map(|(name, _)| name)
                    .collect(),
            "prepared image boot generation map is incomplete or contains extra VMs"
        );
        Ok(Some(prepared))
    }

    fn boot_selection(&self, setup: StoreFile, topology: &Path) -> Result<BootSelection> {
        let boot: Option<Record> = state::optional(&self.journal().latest_path())?;
        if let Some(record) = &boot {
            ensure!(
                record.progress.phase.verified(),
                "interrupted deployment; resume or rollback in recovery"
            );
        }
        let selected = self.journal().selection()?;

        let (setup, inputs, generations) = if let Some(selected) = selected {
            let record = boot.context("selected deployment has no boot journal")?;
            let release = self.selected_release(&selected, &record)?;
            let generations = if release.manifest.staged_generations.is_empty() {
                None
            } else {
                let mapping = state::read::<Generations>(&release.path.join("staged.json"))?;
                ensure!(
                    mapping == release.manifest.staged_generations,
                    "selected staged map missing or inconsistent"
                );
                Some(mapping)
            };
            let (setup, inputs) = release.into_boot()?;
            (setup, inputs, generations)
        } else {
            ensure!(
                !Path::new("/etc/airlock/release-required").try_exists()?,
                "deployed host requires a verified machine selection"
            );
            let inputs = BootInputs::new(state::configuration(topology)?)?;
            let generations = self.image_generations(inputs.topology())?;
            (setup, inputs, generations)
        };
        let handoff = generations
            .as_ref()
            .map(|mapping| {
                crate::store::handoff::selected(inputs.topology(), mapping, |name, generation| {
                    self.store().describe(name, generation)
                })
            })
            .transpose()?;
        #[derive(Serialize)]
        struct SelectionIdentity<'a> {
            /// Complete declaration, including absent and explicitly reset settings.
            topology: &'a Value,
            /// Exact setup program selected for boot.
            setup: &'a StoreFile,
            /// Exact guest generations selected for boot, if available.
            generations: Option<&'a BTreeMap<GuestName, GenerationId>>,
        }

        let identity = state::digest_record(&SelectionIdentity {
            topology: inputs.raw(),
            setup: &setup,
            generations: generations.as_ref(),
        })?
        .parse()?;
        Ok(BootSelection {
            setup,
            inputs,
            handoff,
            identity,
        })
    }
}
