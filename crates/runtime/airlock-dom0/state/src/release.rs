//! Load release metadata once and preserve complete documents for identity checks.

use crate::{digest, digest_record, immutable_configuration, read, trusted};
use airlock_machine_core::model::{
    Manifest, ReleaseFingerprint, ReleasePath, StoreFile, StorePath, Topology,
};
use anyhow::{Context, Result, ensure};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::{
    fs,
    path::{Path, PathBuf},
};

/// Fingerprint and path together identify the target independently of a rebuilt plan.
pub fn deployment_target(
    release: &ReleasePath,
    fingerprint: &ReleaseFingerprint,
) -> anyhow::Result<String> {
    Ok(serde_json::to_string(&(release, fingerprint))?)
}

/// Single trusted manifest/topology snapshot and its canonical content fingerprint.
///
/// Recheck this snapshot before effects to reject release files changed since planning.
pub struct Release {
    /// Validated absolute location from which this release snapshot was read.
    pub path: PathBuf,
    /// Parsed build identities and system artifacts for this release.
    pub manifest: Manifest,
    /// Parsed intended Qubes configuration used for planning and activation.
    pub topology: Topology,
    /// Complete wire document retained for exact identity and lossless publication.
    topology_document: Value,
    /// Digest of the same manifest/topology snapshot used for planning.
    fingerprint: ReleaseFingerprint,
}

impl Release {
    /// Read and validate one release snapshot and fingerprint the same decoded source values.
    pub fn load(path: &Path) -> Result<Self> {
        let path = fs::canonicalize(path)
            .with_context(|| format!("resolve release {}", path.display()))?;
        let raw_manifest: Value = read(&path.join("release.json"))?;
        let raw_topology: Value = read(&path.join("topology.json"))?;

        #[derive(Serialize)]
        struct Snapshot<'a> {
            /// Complete manifest document, including extension fields and omissions.
            manifest: &'a Value,
            /// Complete topology document used to plan this release.
            topology: &'a Value,
        }

        let fingerprint = digest_record(&Snapshot {
            manifest: &raw_manifest,
            topology: &raw_topology,
        })?
        .parse()?;

        let manifest: Manifest = serde_json::from_value(raw_manifest)?;
        let topology = Topology::deserialize(&raw_topology)?;
        topology.validate()?;
        manifest.validate(&topology)?;

        Ok(Self {
            path,
            manifest,
            topology,
            topology_document: raw_topology,
            fingerprint,
        })
    }

    /// Borrow the canonical manifest/topology digest captured when this release was loaded.
    pub fn fingerprint(&self) -> &ReleaseFingerprint {
        &self.fingerprint
    }

    /// Borrow the complete topology when publishing, editing or fingerprinting it.
    pub fn topology_document(&self) -> &Value {
        &self.topology_document
    }

    /// Decode adapter-specific setup declarations without exposing the retained document to planning.
    pub fn setup_topology(&self) -> impl serde::Deserializer<'_, Error = serde_json::Error> {
        &self.topology_document
    }

    /// Compare a saved effective topology with the original release declaration.
    pub fn matches_topology(&self, document: &Value) -> bool {
        self.topology_document == *document
    }

    /// Require complete topology equality even for members the planner does not interpret.
    pub fn same_topology(&self, other: &Self) -> bool {
        self.matches_topology(&other.topology_document)
    }

    /// Return the canonical topology digest used by host repair.
    pub fn topology_digest(&self) -> Result<String> {
        digest(&self.topology_document)
    }

    /// Keep the complete declaration at the boot fingerprinting and scoped-edit boundary.
    pub fn into_boot(self) -> Result<(StoreFile, airlock_machine_core::boot::BootInputs)> {
        Ok((
            self.manifest.setup,
            airlock_machine_core::boot::BootInputs::new(self.topology_document)?,
        ))
    }

    /// Reload trusted release metadata and reject any change from the captured fingerprint.
    pub fn recheck(&self) -> Result<()> {
        let observed = Self::load(&self.path)?;
        observed.trust()?;

        ensure!(
            observed.fingerprint == self.fingerprint,
            "release metadata changed during operation"
        );
        Ok(())
    }

    /// Require the release directory and both metadata files to satisfy dom0 ownership constraints.
    pub fn trust(&self) -> Result<()> {
        // Nix's store directory permits builders to create objects. Admission
        // requires the release objects themselves to be root-owned and immutable,
        // using the same boundary as other store-backed configuration inputs.
        if self.path.starts_with("/nix/store") {
            for name in ["release.json", "topology.json"] {
                immutable_configuration::<serde::de::IgnoredAny>(&self.path.join(name))?;
            }
            return Ok(());
        }

        trusted(&self.path)?;
        trusted(&self.path.join("release.json"))?;
        trusted(&self.path.join("topology.json"))
    }
}

/// Hash the host system, setup program and topology to identify a retention-equivalent release.
pub fn release_key(r: &Release) -> Result<String> {
    #[derive(Serialize)]
    struct RetainedRelease<'a> {
        /// Host closure needed to boot the retained release.
        host: &'a StorePath,
        /// Setup program used to reconstruct the retained topology.
        setup: &'a StoreFile,
        /// Complete topology, including settings outside the typed projection.
        topology: &'a Value,
    }

    digest_record(&RetainedRelease {
        host: &r.manifest.host,
        setup: &r.manifest.setup,
        topology: &r.topology_document,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use airlock_machine_core::model::MANIFEST_SCHEMA;
    use serde_json::json;

    /// Preserve canonical release and retention fingerprints, including opaque fields and nulls.
    #[test]
    fn release_fingerprints_preserve_complete_documents() -> Result<()> {
        let directory = tempfile::tempdir()?;
        let path = directory.path();
        let host = "/nix/store/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa-host";
        let setup = format!("{host}/bin/setup");
        let mut manifest = json!({
            "schema": MANIFEST_SCHEMA,
            "profile": "test",
            "host": host,
            "setup": setup,
            "revision": "a".repeat(40),
            "lockHash": "b".repeat(64),
            "extension": {"label": "café", "other": null},
        });
        let mut topology = json!({
            "schema": "airlock.qubes-topology.v1",
            "domains": {},
            "extension": [{"optional":null}, "雪"],
        });
        fs::write(path.join("release.json"), serde_json::to_vec(&manifest)?)?;
        fs::write(path.join("topology.json"), serde_json::to_vec(&topology)?)?;
        let release = Release::load(path)?;
        let original = digest(&json!({"manifest": manifest, "topology": topology}))?;
        assert_eq!(release.fingerprint().as_str(), original);
        assert_eq!(
            release_key(&release)?,
            digest(&json!({"host": host, "setup": setup, "topology": topology}))?
        );

        manifest["extension"]["other"] = json!(false);
        fs::write(path.join("release.json"), serde_json::to_vec(&manifest)?)?;
        let changed_manifest = Release::load(path)?;
        assert_ne!(changed_manifest.fingerprint(), release.fingerprint());
        assert_eq!(release_key(&changed_manifest)?, release_key(&release)?);

        topology["extension"][0] = json!({});
        fs::write(path.join("topology.json"), serde_json::to_vec(&topology)?)?;
        let changed_topology = Release::load(path)?;
        assert!(!release.same_topology(&changed_topology));
        assert_ne!(release_key(&changed_topology)?, release_key(&release)?);
        Ok(())
    }
}
