//! Specialize only a pure personal application deployment. The ordinary
//! preparation, review, journal, staged generation and completion gates remain.

use super::*;
use crate::store::{HostReceiptExt, applications, handoff};
use airlock_deployment_core::{
    boot::SelectedGeneration,
    storage::staging::{StagedGenerations, applications::Update},
};

/// Exhaustively classify the manifest independently of the topology check.
/// New typed fields need an explicit decision. Opaque metadata must stay equal.
fn compatible_manifest(before: &Manifest, after: &Manifest, stage: &[GuestName]) -> Result<bool> {
    let Manifest {
        schema,
        profile,
        host,
        setup,
        coordinator,
        host_pool,
        guest_transport,
        guest_root_artifacts,
        staged_generations,
        trash_retention_days,
        extra,
        private_volume_copies,
        retire_domains,
        host_repair,
        // The reviewed source and admission records can change. Their binding
        // to these exact guests and artifacts is checked separately at admission.
        revision: _,
        lock_hash: _,
        timestamp: _,
        guest_provenance: _,
        base_release: _,
        source_release: _,
        guest_admission: _,
    } = after;

    Ok(schema == &before.schema
        && profile == &before.profile
        && host == &before.host
        && setup == &before.setup
        && coordinator == &before.coordinator
        && host_pool
            .as_ref()
            .map(HostReceiptExt::binding)
            .transpose()?
            == before
                .host_pool
                .as_ref()
                .map(HostReceiptExt::binding)
                .transpose()?
        && guest_transport == &before.guest_transport
        && guest_root_artifacts == &before.guest_root_artifacts
        && trash_retention_days == &before.trash_retention_days
        && extra == &before.extra
        && private_volume_copies.is_empty()
        && retire_domains.is_empty()
        && host_repair.is_none()
        && staged_generations
            .keys()
            .eq(before.staged_generations.keys())
        && staged_generations.iter().all(|(name, id)| {
            stage.contains(name) || before.staged_generations.get(name) == Some(id)
        }))
}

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
        if !compatible_manifest(a, b, &plan.stage)? || b.host != state::host()? {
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
            for setting in outcome
                .application_settings(&update)
                .context("live settings rejected")?
            {
                self.runner.application_feature(setting)?;
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A profile update may change provenance and its generation, while every
    /// privileged program and the other VM's storage remain fixed in both directions.
    #[test]
    fn live_updates_preserve_privileged_programs_and_unrelated_resources() -> Result<()> {
        let host = "/nix/store/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa-host";
        let before: Manifest = serde_json::from_value(json!({
            "schema":"airlock.machine-release.v1", "profile":"test", "host":host,
            "setup":format!("{host}/bin/airlock-setup-config"),
            "coordinator":format!("{host}/bin/airlock-dom0-service"),
            "revision":"a".repeat(40), "lockHash":"b".repeat(64),
            "stagedGenerations":{"usr-home":1,"usr-work":2}, "trashRetentionDays":30
        }))?;
        let stage = ["usr-home".parse::<GuestName>()?];
        let mut after = before.clone();
        after.revision = "c".repeat(40).parse()?;
        after
            .staged_generations
            .insert(stage[0].clone(), 3_u64.try_into()?);
        assert!(compatible_manifest(&before, &after, &stage)?);
        assert!(compatible_manifest(&after, &before, &stage)?);
        for (field, value) in [
            ("setup", json!(format!("{host}/bin/other-setup"))),
            ("coordinator", Value::Null),
            ("stagedGenerations", json!({"usr-home":3,"usr-work":4})),
            ("trashRetentionDays", json!(7)),
            ("futureEffect", json!(true)),
        ] {
            let mut changed = serde_json::to_value(&after)?;
            changed[field] = value;
            let candidate = serde_json::from_value(changed)?;
            assert!(
                !compatible_manifest(&before, &candidate, &stage)?,
                "{field}"
            );
        }
        Ok(())
    }
}
