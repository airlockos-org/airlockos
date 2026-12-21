//! Bind every resource to the approved effects, including administrative and review-exempt plans.

use super::*;

pub(super) struct EffectPlans {
    // Exact VM definitions captured before publication and retained through recovery.
    pub(super) configuration: airlock_deployment_core::configuration::ConfigurationPlan,
    // Exact copy pairs and resource definitions from the same approved preflight plan.
    pub(super) copies: airlock_deployment_core::copy::CopyPlan,
    // Exact declared PCI assignments and automatic-network rules from the approved topology.
    pub(super) devices: airlock_deployment_core::devices::DevicePlan,
    // Native storage sources and capacity captured from the same checked configuration.
    pub(super) storage: airlock_deployment_core::storage::StoragePlan,
    // Specific PCI endpoints retained from the complete checked effect plan.
    pub(super) pci: airlock_deployment_core::pci::HandoffPlan,
    // Admitted host, controller and storage adapter captured before intent publication.
    pub(super) host: airlock_deployment_core::host::HostPlan,
    // Exact baseline retirement namespace and resource definitions.
    pub(super) retirements: airlock_deployment_core::retirement::RetirementPlan,
    // Exact candidate restoration namespace and private-storage compatibility.
    pub(super) restorations: airlock_deployment_core::retirement::RetirementPlan,
}

impl Coordinator {
    pub(super) fn capture_resources(
        &self,
        checked_plan: &AuthorizedPlan,
        release: &Release,
        baseline: &Release,
        plan: &Plan,
        recovering: bool,
    ) -> Result<EffectPlans> {
        let host_definition = crate::coordinator::host::definition(release, recovering)?;
        let service = host_definition.service.clone();

        let definitions = crate::setup_config::definitions::deployment_definitions(
            &self.runner,
            &self.state,
            release,
            plan,
        )?;

        Ok(EffectPlans {
            retirements: checked_plan
                .retirement(
                    crate::coordinator::retirement::definitions(
                        plan,
                        release,
                        baseline,
                        airlock_deployment_core::retirement::Kind::Retire,
                        &service,
                    )?,
                    airlock_deployment_core::retirement::Kind::Retire,
                )
                .context("retirement definitions differ from checked plan")?,
            restorations: checked_plan
                .retirement(
                    crate::coordinator::retirement::definitions(
                        plan,
                        release,
                        baseline,
                        airlock_deployment_core::retirement::Kind::Restore,
                        &service,
                    )?,
                    airlock_deployment_core::retirement::Kind::Restore,
                )
                .context("restoration definitions differ from checked plan")?,
            devices: checked_plan
                .devices(crate::setup_config::devices::definitions(
                    release.setup_topology(),
                )?)
                .context("device definitions differ from checked configuration scope")?,
            storage: checked_plan
                .storage(crate::setup_config::backend::definitions(
                    release.setup_topology(),
                    &service,
                    &release.manifest.staged_generations,
                )?)
                .context("storage definitions differ from checked configuration scope")?,
            pci: checked_plan.pci_handoff(),
            host: checked_plan.host(host_definition),
            copies: checked_plan
                .copies(crate::coordinator::migration::copy_definitions(plan)?)
                .context("private copy definitions differ from checked plan")?,
            configuration: checked_plan
                .configuration(
                    definitions,
                    airlock_deployment_core::configuration::Helper {
                        program: release.manifest.setup.as_str().into(),
                        topology: release
                            .path
                            .join("topology.json")
                            .to_str()
                            .context("invalid topology path")?
                            .into(),
                    },
                )
                .context("configuration definitions differ from checked plan")?,
        })
    }
}
