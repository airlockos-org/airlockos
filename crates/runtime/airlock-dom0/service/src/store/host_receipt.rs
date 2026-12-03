//! Project wire receipts into the host operation's independently checked identity.

use airlock_deployment_core::host::Observation;
use airlock_machine_core::host_store::HostReceipt;
use airlock_nix_core::identity::LockHash;
use anyhow::{Result, ensure};

/// Validate host metadata against the existing protected storage binding protocol.
pub(crate) trait HostReceiptExt {
    /// Project an active claim for comparison with the authorised operation.
    fn observation(&self) -> Result<Observation>;

    /// Hash the persistent record using the existing on-disk encoding.
    fn binding(&self) -> Result<LockHash>;
}

impl HostReceiptExt for HostReceipt {
    /// Reduce nominal Rust identities only after checking active status and path shape.
    fn observation(&self) -> Result<Observation> {
        ensure!(self.retired != Some(true), "host generation is retired");
        for path in [
            &self.manifest,
            &self.registration,
            &self.metadata_image,
            &self.blob_map,
        ] {
            ensure!(
                path.is_absolute()
                    && !path
                        .components()
                        .any(|part| part == std::path::Component::ParentDir),
                "invalid host generation metadata path"
            );
        }

        Ok(Observation {
            system: self.system.as_str().into(),
            generation: self.generation.to_string(),
            record: self.binding()?.to_string(),
        })
    }

    /// Bind all recorded identities and checksums; timing observations do not change a generation.
    fn binding(&self) -> Result<LockHash> {
        let mut record = serde_json::to_value(self)?;
        record
            .as_object_mut()
            .expect("host receipt object")
            .remove("timings");

        Ok(crate::state::digest(&record)?.parse()?)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::{Value, json};

    /// A complete retained record uses the same mandatory identity fields as publication.
    fn record() -> Value {
        json!({"schema":"airlock.host-store.v1", "system":"/nix/store/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa-host",
            "generation":1, "manifest":"/pool/manifest.json", "closure_hash":"a".repeat(64),
            "registration":"/pool/registration", "registration_sha256":"b".repeat(64),
            "metadata_image":"/pool/metadata.erofs", "metadata_image_sha256":"c".repeat(64),
            "blob_map":"/pool/map.json", "blob_map_sha256":"d".repeat(64)})
    }

    /// Missing, malformed, retired and structurally invalid results cannot become observations.
    #[test]
    fn host_receipt_shape_and_active_identity_are_mandatory() -> Result<()> {
        let valid = record();
        serde_json::from_value::<HostReceipt>(valid.clone())?.observation()?;
        for (field, value) in [
            ("schema", json!("guest-receipt")),
            ("generation", json!(0)),
            ("generation", json!("1")),
            ("retired", Value::Null),
            ("metadata_image_sha256", json!("bad")),
        ] {
            let mut invalid = valid.clone();
            invalid[field] = value;
            assert!(
                serde_json::from_value::<HostReceipt>(invalid).is_err(),
                "accepted {field}"
            );
        }
        for field in ["system", "generation", "manifest", "blob_map_sha256"] {
            let mut invalid = valid.clone();
            invalid.as_object_mut().unwrap().remove(field);
            assert!(serde_json::from_value::<HostReceipt>(invalid).is_err());
        }
        for (field, value) in [
            ("retired", json!(true)),
            ("manifest", json!("relative")),
            ("blob_map", json!("/pool/../outside")),
        ] {
            let mut invalid = valid.clone();
            invalid[field] = value;
            assert!(
                serde_json::from_value::<HostReceipt>(invalid)?
                    .observation()
                    .is_err()
            );
        }
        Ok(())
    }

    /// Diagnostic timing can vary; storage identities, checksums and preserved extensions cannot.
    #[test]
    fn host_record_binding_covers_all_non_timing_metadata() -> Result<()> {
        let valid = record();
        let identity = serde_json::from_value::<HostReceipt>(valid.clone())?.binding()?;
        let mut timed = valid.clone();
        timed["timings"] = json!({"elapsed":20});
        assert_eq!(
            serde_json::from_value::<HostReceipt>(timed)?.binding()?,
            identity
        );
        for (field, value) in [
            ("generation", json!(2)),
            ("manifest", json!("/pool/other.json")),
            ("metadata_image_sha256", json!("e".repeat(64))),
            ("extra_storage_identity", json!("new")),
        ] {
            let mut changed = valid.clone();
            changed[field] = value;
            assert_ne!(
                serde_json::from_value::<HostReceipt>(changed)?.binding()?,
                identity
            );
        }
        Ok(())
    }
}
