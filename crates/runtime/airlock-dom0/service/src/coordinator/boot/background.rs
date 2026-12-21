//! A running provider still occupies its dependency slot. Only a successful
//! readiness probe or a completed start helper can release the next batch.

use super::*;

/// Bound simultaneous guest boots to avoid exhausting memory during startup.
const BOOT_START_CONCURRENCY: usize = 2;

/// Warm the default controller after its assistant without inventing a provider relationship.
/// Real provider dependencies take precedence: an assistant that depends on the
/// controller must be allowed to start it first. Only VMs already selected for
/// startup participate; this scheduling preference never adds a VM to `starts`.
pub(super) fn order_background_workers(
    starts: &[GuestName],
    dependencies: &mut BTreeMap<GuestName, BTreeSet<GuestName>>,
) -> Result<()> {
    let assistant: GuestName = "usr-assistant".parse()?;
    let controller: GuestName = "sys-ctrl".parse()?;
    if !starts.contains(&assistant) || !starts.contains(&controller) {
        return Ok(());
    }
    let mut pending = vec![assistant.clone()];
    let mut visited = BTreeSet::new();
    while let Some(name) = pending.pop() {
        if name == controller {
            return Ok(());
        }
        if visited.insert(name.clone()) {
            pending.extend(dependencies.get(&name).into_iter().flatten().cloned());
        }
    }
    dependencies
        .entry(controller)
        .or_default()
        .insert(assistant);
    Ok(())
}

/// An observation scoped to this startup operation. A running name alone
/// cannot be inserted into the set that admits dependent guests.
#[derive(PartialEq, Eq, PartialOrd, Ord)]
struct ReadyGuest(
    // Guest verified against this operation's selected topology.
    GuestName,
);

impl std::borrow::Borrow<GuestName> for ReadyGuest {
    fn borrow(&self) -> &GuestName {
        &self.0
    }
}

impl ReadyGuest {
    /// Reuse a running provider only after the normal generation and health probes.
    fn observe(coordinator: &Coordinator, topology: &Topology, name: GuestName) -> Result<Self> {
        coordinator.wait_guest(&name, &topology.domains[&name])?;
        Ok(Self(name))
    }
}

/// A batch of stopped guests whose providers have passed readiness in this run.
pub(crate) struct ReadyBatch {
    // The only guests admitted for parallel dispatch at this step.
    guests: Vec<GuestName>,
}

/// Plan the provider closure of guests still to start. Already running leaves
/// need only final verification, while running providers must be probed in order.
pub(super) fn start_batches(
    starts: &[GuestName],
    running: &BTreeSet<GuestName>,
    dependencies: &BTreeMap<GuestName, BTreeSet<GuestName>>,
) -> Result<Vec<Vec<GuestName>>> {
    let mut stack = starts
        .iter()
        .filter(|name| !running.contains(*name))
        .collect::<Vec<_>>();
    let mut pending = BTreeSet::new();
    while let Some(name) = stack.pop() {
        if pending.insert(name.clone())
            && let Some(parents) = dependencies.get(name)
        {
            stack.extend(parents.iter().filter(|parent| starts.contains(parent)));
        }
    }

    let mut batches = Vec::new();
    while !pending.is_empty() {
        let batch = starts
            .iter()
            .filter(|name| {
                pending.contains(*name)
                    && dependencies
                        .get(*name)
                        .is_none_or(|parents| parents.is_disjoint(&pending))
            })
            .take(BOOT_START_CONCURRENCY)
            .cloned()
            .collect::<Vec<_>>();
        ensure!(!batch.is_empty(), "autostart VM dependency cycle");
        for name in &batch {
            pending.remove(name);
        }
        batches.push(batch);
    }
    Ok(batches)
}

/// Keep the checked graph, selected configuration and completed providers
/// together until all workers have finished. No other caller can issue a batch.
fn start(
    coordinator: &Coordinator,
    inputs: &BootInputs,
    starts: &[GuestName],
    running: &BTreeSet<GuestName>,
) -> Result<Vec<GuestName>> {
    let topology = inputs.topology();
    let providers = verification::Providers::new(topology, false)?;
    let mut dependencies = planning::dependencies(topology, false)?;
    order_background_workers(starts, &mut dependencies)?;
    let batches = start_batches(starts, running, &dependencies)?;
    let topology_path = runtime()?.join("autostart-topology.json");
    public_save(&topology_path, inputs.raw())?;
    let mut started = Vec::new();
    let mut ready = BTreeSet::<ReadyGuest>::new();

    for batch in batches {
        let mut guests = Vec::new();
        for name in batch {
            for provider in &dependencies[&name] {
                // External references have no local declaration to probe.
                if topology.domains.contains_key(provider) {
                    ensure!(
                        ready.contains(provider),
                        "{name}: provider {provider} has not passed readiness"
                    );
                }
            }
            if running.contains(&name) {
                ready.insert(ReadyGuest::observe(coordinator, topology, name)?);
            } else {
                guests.push(name);
            }
        }

        if !guests.is_empty() {
            let completed = ReadyBatch { guests }.run(coordinator, &providers, &topology_path)?;
            started.extend(completed.iter().map(|guest| guest.0.clone()));
            ready.extend(completed);
        }
    }
    Ok(started)
}

impl ReadyBatch {
    pub(crate) fn guests(&self) -> &[GuestName] {
        &self.guests
    }

    /// Consume this admission and return names only after every helper succeeds.
    fn run(
        self,
        coordinator: &Coordinator,
        providers: &verification::Providers<'_>,
        topology_path: &Path,
    ) -> Result<Vec<ReadyGuest>> {
        // Completion of an earlier batch establishes order, not continued liveness.
        for guest in &self.guests {
            providers.require(coordinator, guest)?;
        }
        let outputs = coordinator.runner.ready_guests(&self, topology_path)?;
        ensure!(
            outputs.len() == self.guests.len(),
            "missing guest readiness result"
        );
        for (name, output) in self.guests.iter().zip(outputs) {
            ensure!(
                output.status.success() && !output.limited,
                "{name} failed to become ready: {status}; {error}",
                status = output.status,
                error = String::from_utf8_lossy(&output.stderr),
            );
        }
        Ok(self.guests.into_iter().map(ReadyGuest).collect())
    }
}

impl Session<'_> {
    pub(super) fn autostart(mut self, required: &[GuestName]) -> Result<BootStart> {
        let coordinator = self.coordinator;
        let selected = &self.selected;
        coordinator.enforce_trash(selected.inputs.topology())?;
        if selected
            .inputs
            .topology()
            .domains
            .keys()
            .any(|name| name.as_str() == "sys-gui")
            && let Some(pair) = selected.inputs.foreground_plan()?.parallel_start()
        {
            self.join_boot_guest(pair.assistant())?;
        }
        let running = coordinator.running()?;
        ensure!(
            required
                .iter()
                .all(|n| selected.inputs.topology().domains.contains_key(n) && running.contains(n)),
            "guarded VMs are not declared and running"
        );
        let starts = planning::plan(
            selected.inputs.topology(),
            selected.inputs.topology(),
            &BTreeSet::new(),
            &[],
            false,
        )?
        .start;
        let started = start(coordinator, &selected.inputs, &starts, &running)?;
        let baseline = coordinator.baseline()?;
        let observed = coordinator
            .verify_topology(&baseline, &starts.iter().chain(required).cloned().collect())?;

        self.verify_deployment()?;
        Ok(BootStart {
            autostart: starts,
            started,
            observed,
            trash_active: coordinator
                .trash()?
                .into_iter()
                .filter(|r| r.status.is_active())
                .map(|r| r.id)
                .collect(),
        })
    }
}
