//! Build one checked foreground plan from the complete selected topology.
//! Display attachment can reconnect; explicit service authorities remain hard prerequisites.

use super::{BootInputs, foreground_guests};
use crate::planning;
use airlock_deployment_core::boot::startup::{Phase, Plan};
use airlock_nix_core::identity::GuestName;
use anyhow::{Context, Result, ensure};
use std::collections::{BTreeMap, BTreeSet};

/// A home and assistant pair whose hard providers precede the home slot.
/// Only the foreground planner can authorize an overlap. Live readiness is still
/// checked by the coordinator as it executes the phase in order.
pub struct ParallelStart {
    // Foreground guest whose readiness gates progress to the next slot.
    home: GuestName,
    // Optional guest whose readiness is joined later by background startup.
    assistant: GuestName,
}

impl ParallelStart {
    /// Admit the optional assistant only when all its hard providers run before home.
    fn check(
        inputs: &BootInputs,
        indices: &BTreeMap<GuestName, usize>,
        schedule: &Plan,
        dependencies: &BTreeMap<GuestName, BTreeSet<GuestName>>,
    ) -> Result<Option<Self>> {
        let home: GuestName = "usr-home".parse()?;
        let assistant: GuestName = "usr-assistant".parse()?;
        let Some(&slot) = indices.get(&home) else {
            return Ok(None);
        };
        let Some(domain) = inputs.topology().domains.get(&assistant) else {
            return Ok(None);
        };
        if indices.contains_key(&assistant)
            || domain.prefs.autostart() != Some(true)
            || domain.features.role() != Some(assistant.as_str())
        {
            return Ok(None);
        }

        // A guest in an earlier phase runs first regardless of its canonical index.
        let phase = schedule.phase(slot).context("missing home startup phase")?;
        let precedes_home = |provider: &GuestName| {
            indices
                .get(provider)
                .is_some_and(|&index| match schedule.phase(index) {
                    Some(stage) if stage == phase => index < slot,
                    Some(Phase::BeforeGui | Phase::Gui) => phase == Phase::AfterGui,
                    _ => false,
                })
        };
        Ok(dependencies
            .get(&assistant)
            .is_some_and(|providers| providers.iter().all(precedes_home))
            .then_some(Self { home, assistant }))
    }

    /// Return the foreground guest that must finish before the phase continues.
    pub fn home(&self) -> &GuestName {
        &self.home
    }

    /// Return the guest that background startup must join.
    pub fn assistant(&self) -> &GuestName {
        &self.assistant
    }
}

/// One canonical foreground set with checked phases and all resolved hard provider edges.
/// The original boot inputs remain borrowed so neither phase can substitute another topology.
///
/// ```compile_fail
/// use airlock_deployment_core::boot::startup::Plan;
/// use airlock_machine_core::boot::{BootInputs, startup::ForegroundPlan};
/// /// A checked schedule cannot be rebound to a smaller guest table.
/// fn bypass(inputs: &BootInputs, schedule: Plan) -> ForegroundPlan<'_> {
///     ForegroundPlan { inputs, guests: vec![], schedule, parallel: None }
/// }
/// ```
pub struct ForegroundPlan<'a> {
    // Complete immutable topology used to resolve foreground membership and dependencies.
    inputs: &'a BootInputs,
    // Dependency-first identities; each guest has one stable index in the verified plan.
    guests: Vec<GuestName>,
    // Verified partition and hard-edge ordering for the entire canonical guest set.
    schedule: Plan,
    // The only permitted overlap, derived from this schedule and its hard edges.
    parallel: Option<ParallelStart>,
}

impl BootInputs {
    /// Derive both execution phases together, rejecting unresolved hard foreground providers.
    pub fn foreground_plan(&self) -> Result<ForegroundPlan<'_>> {
        let guests = foreground_guests(self.topology())?;
        let indices = guests
            .iter()
            .enumerate()
            .map(|(i, name)| (name.clone(), i))
            .collect::<BTreeMap<_, _>>();
        let gui = *indices.get(&"sys-gui".parse()?).context("missing GUI")?;
        let dependencies = planning::dependencies(self.topology(), true)?;
        let mut parents = Vec::new();
        let mut stages = Vec::new();
        for (i, name) in guests.iter().enumerate() {
            let providers = dependencies[name]
                .iter()
                .map(|provider| {
                    indices.get(provider).copied().with_context(|| {
                        format!("{name}: hard startup provider {provider} is outside the foreground plan")
                    })
                })
                .collect::<Result<Vec<_>>>()?;
            ensure!(
                providers.iter().all(|p| *p < i),
                "invalid foreground dependency order"
            );
            let phase = if i == gui {
                Phase::Gui
            } else if providers.iter().any(|p| stages[*p] != Phase::BeforeGui) {
                Phase::AfterGui
            } else {
                Phase::BeforeGui
            };
            parents.push(providers);
            stages.push(phase);
        }
        let schedule = Plan::check(&parents, gui, stages)
            .context("foreground schedule violates its hard dependency graph")?;
        let parallel = ParallelStart::check(self, &indices, &schedule, &dependencies)?;
        Ok(ForegroundPlan {
            inputs: self,
            guests,
            schedule,
            parallel,
        })
    }
}

impl<'a> ForegroundPlan<'a> {
    /// Borrow the complete selected topology retained by this plan.
    pub fn inputs(&self) -> &'a BootInputs {
        self.inputs
    }

    /// Borrow the canonical complete foreground set, including the guarded GUI itself.
    pub fn guests(&self) -> &[GuestName] {
        &self.guests
    }

    /// Inspect one checked phase in dependency order; inspecting a plan grants no runtime readiness.
    pub fn phase(&self, phase: Phase) -> Vec<GuestName> {
        self.guests
            .iter()
            .enumerate()
            .filter(|(i, _)| self.schedule.phase(*i) == Some(phase))
            .map(|(_, name)| name.clone())
            .collect()
    }

    /// Borrow the pair approved for the home slot, if the assistant can start early.
    pub fn parallel_start(&self) -> Option<&ParallelStart> {
        self.parallel.as_ref()
    }

    /// Include any early assistant in both setup and cache validation.
    pub fn configured_guests(&self) -> Vec<GuestName> {
        let mut names = self.guests.clone();
        if let Some(pair) = &self.parallel {
            names.push(pair.assistant.clone());
        }
        names
    }
}
