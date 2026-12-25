//! Specialize only a pure personal application deployment. The ordinary
//! preparation, review, journal, staged generation and completion gates remain.

use super::*;
use crate::store::{applications, handoff};
use airlock_deployment_core::{
    boot::SelectedGeneration,
    storage::{
        ReceiptField,
        staging::{StagedGenerations, applications::Update},
    },
};

impl Coordinator {
    /// Any mixed change or exhausted disk reservation retains the original restart plan.
    pub(super) fn application_plan(
        &self,
        before: &Release,
        after: &Release,
        running: &BTreeSet<GuestName>,
    ) -> Result<Option<Plan>> {
        let Some(plan) = planning::applications(&before.topology, &after.topology, running) else {
            return Ok(None);
        };
        let a = &before.manifest;
        let b = &after.manifest;
        if a.host != b.host
            || b.host != state::host()?
            || a.coordinator != b.coordinator
            || a.guest_root_artifacts != b.guest_root_artifacts
            || !b.private_volume_copies.is_empty()
            || !b.retire_domains.is_empty()
            || b.host_repair.is_some()
            || a.staged_generations.keys().ne(b.staged_generations.keys())
            || a.staged_generations.iter().any(|(name, id)| {
                !plan.stage.contains(name) && b.staged_generations.get(name) != Some(id)
            })
        {
            return Ok(None);
        }
        for name in &plan.stage {
            let (Some(old), Some(new)) = (
                a.staged_generations.get(name),
                b.staged_generations.get(name),
            ) else {
                return Ok(None);
            };
            let previous = handoff::expected(name, &before.topology.domains[name].backend, *old)?;
            let target = handoff::expected(name, &after.topology.domains[name].backend, *new)?;
            match applications::available(&previous, &target)? {
                None => return Ok(None),
                Some(applications::Slots::New(slots))
                    if !self.runner.application_slots_free(name, slots)? =>
                {
                    return Ok(None);
                }
                Some(_) => {}
            }
        }
        Ok(Some(plan))
    }

    /// Resolve staged capabilities in the configuration phase, including recovery.
    pub(super) fn activate_applications(
        &self,
        authority: &approval::Configuring<'_>,
        before: &Release,
        after: &Release,
        staged: &StagedGenerations,
    ) -> Result<()> {
        let plan = &authority.intent().plan;
        if !plan.live_applications {
            return Ok(());
        }
        let observed = self.deployment_running()?;
        let expected = self
            .application_plan(before, after, &observed)?
            .context("live application preflight changed")?;
        ensure!(
            plan.stage == expected.stage && plan.configure == expected.configure,
            "application targets changed after approval"
        );
        for name in &plan.stage {
            let index = plan
                .configure
                .iter()
                .position(|target| target == name)
                .context("missing configured application VM")?;
            let backend = authority
                .staged_storage(index, staged)?
                .context("missing application storage")?;
            let id = before.manifest.staged_generations[name];
            let prior = self.checked_generation(before, name, id, false)?;
            let previous = SelectedGeneration::check(
                handoff::expected(name, &before.topology.domains[name].backend, id)?,
                &handoff::described(&prior)?,
            )
            .context("application baseline changed")?;
            let update = Update::check(&backend, &previous)
                .context("incompatible staged application generation")?;
            ensure!(
                update.pair().1.domain == name.as_str(),
                "application VM changed"
            );
            let receipt = self.runner.activate_applications(&update)?;
            let request = backend.store().context("missing staged store request")?;
            let evidence = crate::setup_config::backend::evidence(&receipt);
            let outcome = request
                .outcome(&evidence)
                .context("wrong live selection receipt")?;
            // Publish the source last. Normal setup independently checks features,
            // the selected generation and the unchanged physical Qubes declaration.
            for field in [
                Some(ReceiptField::ClosureHash),
                Some(ReceiptField::ViewImage),
                Some(ReceiptField::BlobMap),
                Some(ReceiptField::BlobVolume),
                Some(ReceiptField::Generation),
                None,
            ] {
                let setting = outcome
                    .application_setting(&update, field)
                    .context("live setting rejected")?;
                self.runner.application_feature(setting)?;
            }
        }
        Ok(())
    }
}
