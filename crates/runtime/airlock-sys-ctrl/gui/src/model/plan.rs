//! Preserve the supplied evidence while deriving a typed preview for display.

use super::Review;
use airlock_machine_core::model::Plan as DeploymentPlan;
use anyhow::{Context, Result, ensure};
use serde::{Deserialize, Deserializer, Serialize};
use serde_json::{Value, value::RawValue};
use std::path::Path;

const MAX_PLAN: u64 = 16 * 1024 * 1024;

/// Supplied plan and its checked display fields. Serialization retains the exact
/// original content used for the review fingerprint and decision receipt.
#[derive(Clone, Serialize)]
#[serde(transparent)]
pub struct PlanDocument {
    /// Complete input, including diagnostic and release-specific extensions.
    original: Box<RawValue>,
    /// Fields interpreted by the GUI after validating the applicable source binding.
    #[serde(skip)]
    preview: PlanPreview,
}

/// Display fields derived from the shared deployment plan.
#[derive(Clone)]
pub struct PlanPreview {
    /// Existing application processes can continue to use the prior profile.
    pub live_applications: bool,
    /// Guests whose configured state differs from the baseline.
    pub changed: Vec<String>,
    /// Guests stopped in the supplied order.
    pub stop: Vec<String>,
    /// Guests started in the supplied order.
    pub start: Vec<String>,
    /// Retired guests, with omission distinct from an explicitly empty list.
    pub retire: Option<Vec<String>>,
    /// Restored guests, with omission distinct from an explicitly empty list.
    pub restore: Option<Vec<String>>,
    /// Reboot requirement, absent when the plan cannot establish it.
    pub host_reboot_required: Option<bool>,
}

fn present<'de, D: Deserializer<'de>, T: Deserialize<'de>>(
    decoder: D,
) -> std::result::Result<Option<T>, D::Error> {
    T::deserialize(decoder).map(Some)
}

impl PlanDocument {
    /// Decode the shared plan and check both envelope and inner candidate claims.
    pub(super) fn load(path: &Path, candidate: &str, lock_hash: Option<&str>) -> Result<Self> {
        let original =
            airlock_nix_core::state::read_json(path, MAX_PLAN).context("reading plan JSON")?;
        Self::decode(original, candidate, lock_hash)
    }

    pub(super) fn decode(
        original: Box<RawValue>,
        candidate: &str,
        lock_hash: Option<&str>,
    ) -> Result<Self> {
        #[derive(Deserialize)]
        struct Envelope<'a> {
            /// Wrapped plan when the supplied file uses an envelope.
            #[serde(borrow, default, deserialize_with = "present")]
            plan: Option<&'a RawValue>,
            /// Revision reported alongside the plan or in a bare document.
            #[serde(default, deserialize_with = "present")]
            revision: Option<String>,
            /// Dependency selection, including explicit absence when supplied.
            #[serde(default, deserialize_with = "present")]
            lock_hash: Option<Option<String>>,
        }

        #[derive(Deserialize)]
        struct Presence {
            /// Whether the producer reported retirements, including an empty list.
            retire: Option<serde::de::IgnoredAny>,
            /// Whether the producer reported restorations, including an empty list.
            restore: Option<serde::de::IgnoredAny>,
        }

        ensure!(
            original.get().trim_start().starts_with('{'),
            "deployment plan must be a JSON object"
        );
        let envelope: Envelope<'_> =
            serde_json::from_str(original.get()).context("invalid deployment plan envelope")?;
        let body = envelope.plan.unwrap_or(&original).get();
        ensure!(
            body.trim_start().starts_with('{'),
            "deployment plan must be a JSON object"
        );
        let plan: DeploymentPlan = serde_json::from_str(body).context("invalid deployment plan")?;
        let presence: Presence = serde_json::from_str(body)?;
        ensure!(
            [
                envelope.revision.as_deref(),
                plan.revision.as_ref().map(|revision| revision.as_str())
            ]
            .into_iter()
            .flatten()
            .all(|revision| revision == candidate),
            "plan revision differs from candidate commit"
        );
        ensure!(
            envelope
                .lock_hash
                .as_ref()
                .is_none_or(|hash| hash.as_deref() == lock_hash)
                && plan
                    .lock_hash
                    .as_ref()
                    .is_none_or(|hash| Some(hash.as_str()) == lock_hash),
            "plan lock hash differs from candidate flake.lock"
        );

        let names = |names: Vec<airlock_nix_core::identity::GuestName>| {
            names.into_iter().map(|name| name.to_string()).collect()
        };
        let preview = PlanPreview {
            live_applications: plan.live_applications,
            changed: names(plan.changed().to_vec()),
            stop: names(plan.stop),
            start: names(plan.start),
            retire: presence.retire.map(|_| names(plan.retire)),
            restore: presence.restore.map(|_| names(plan.restore)),
            host_reboot_required: plan.host_reboot_required,
        };

        Ok(Self { original, preview })
    }

    /// Present the original evidence with the established JSON field ordering.
    pub fn pretty(&self) -> Result<String> {
        let value: Value = serde_json::from_str(self.original.get())?;
        Ok(serde_json::to_string_pretty(&value)?)
    }
}

impl Review {
    /// Borrow the supplied plan from either a plan envelope or bare deployment record.
    pub fn plan(&self) -> Option<&PlanPreview> {
        self.deployment.as_ref().map(|plan| &plan.preview)
    }
}

#[cfg(test)]
mod plan_tests {
    use super::*;

    /// The typed preview leaves the complete canonical fingerprint input intact.
    #[test]
    fn plan_preview_retains_the_original_fingerprint_input() -> Result<()> {
        let source = r#"{
            "extension": {"report": null},
            "plan": {
                "stop": ["usr-home"],
                "retire": [],
                "start": [],
                "changed": ["usr-home"],
                "host_reboot_required": null
            },
            "lock_hash": null
        }"#;
        let baseline: Value = serde_json::from_str(source)?;
        let original = RawValue::from_string(source.to_owned())?;
        let plan = PlanDocument::decode(original, "example-candidate", None)?;
        assert_eq!(plan.preview.stop, ["usr-home"]);
        assert_eq!(plan.preview.retire, Some(Vec::new()));
        assert_eq!(plan.preview.restore, None);
        assert_eq!(
            serde_json::to_vec(&serde_json::to_value(&plan)?)?,
            serde_json::to_vec(&baseline)?
        );
        Ok(())
    }
}
