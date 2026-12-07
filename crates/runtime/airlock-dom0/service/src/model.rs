//! Reuse the common machine wire records at the dom0 runtime boundary.

pub use airlock_machine_core::model::*;

/// Fingerprint and path together identify the target independently of a rebuilt plan.
pub(crate) fn deployment_target(
    release: &ReleasePath,
    fingerprint: &ReleaseFingerprint,
) -> anyhow::Result<String> {
    Ok(serde_json::to_string(&(release, fingerprint))?)
}
