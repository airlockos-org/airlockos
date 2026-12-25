//! A Qubes snapshot preserves volume order as well as persisted configuration.
//! Order determines Xen frontend names, while independent writable identities
//! prevent one VM's private state from becoming another VM's backing storage.

use super::super::domain_cli::Target;
use airlock_deployment_core::{attachment, inventory::PowerState};
use airlock_machine_core::model::{ImmutableViewFormat, ImmutableVolumeDeclaration};
use airlock_nix_core::identity::GuestName;
use anyhow::{Context, Result, ensure};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::path::PathBuf;

pub(super) use airlock_machine_core::qubes_snapshot::Volume;
use airlock_machine_core::qubes_snapshot::{Snapshot as Observation, VolumeIdentity};

/// Storage policy methods over a shared Qubes observation.
#[derive(Debug, PartialEq, Eq, Deserialize, Serialize)]
#[serde(transparent)]
pub(crate) struct Snapshot(pub(super) Observation);

impl std::ops::Deref for Snapshot {
    type Target = Observation;

    fn deref(&self) -> &Self::Target {
        &self.0
    }
}

impl Snapshot {
    /// Require exact freshness across qubesd shutdown. Report only the class
    /// of evidence that changed, never private backing paths or feature values.
    pub(super) fn require_unchanged(&self, inspected: &Self) -> Result<()> {
        if self == inspected {
            return Ok(());
        }
        let field =
            if self.running != inspected.running || self.power_state != inspected.power_state {
                "power state"
            } else if self.features != inspected.features {
                "features"
            } else if self.volumes != inspected.volumes {
                "volume declarations"
            } else if self.references != inspected.references {
                "backing references"
            } else if self.pools != inspected.pools {
                "pool configuration"
            } else {
                "domain identity"
            };
        anyhow::bail!(
            "{}: Qubes storage changed before installation ({field})",
            inspected.domain
        )
    }

    pub(super) fn validate(&self, domain: &GuestName) -> Result<()> {
        ensure!(self.domain == *domain, "Qubes snapshot domain mismatch");
        ensure!(
            self.klass == "StandaloneVM",
            "domain is not a StandaloneVM: {domain}"
        );
        let mut names = std::collections::BTreeSet::new();
        ensure!(
            self.volumes.iter().all(|v| names.insert(&v.name)),
            "duplicate Qubes volume"
        );
        Ok(())
    }

    pub(super) fn feature(&self, name: &str) -> &str {
        self.features.get(name).map(String::as_str).unwrap_or("")
    }

    pub(super) fn volume(&self, name: &str) -> Option<&Volume> {
        self.volumes.iter().find(|v| v.name == name)
    }

    pub(super) fn power(&self) -> PowerState {
        PowerState::classify(self.power_state.as_deref().unwrap_or(""))
    }

    /// Retain all aliases, including sibling volumes and other VMs' source volumes.
    pub(super) fn writable(
        &self,
    ) -> Result<(
        attachment::WritableVolume,
        attachment::WritableVolume,
        Vec<attachment::Backing>,
    )> {
        let root = super::attachment::writable(
            self.volume("root")
                .context("missing writable root volume")?,
        )?;
        let private = super::attachment::writable(
            self.volume("private")
                .context("missing writable private volume")?,
        )?;
        let mut references = Vec::new();
        let mut retain = |identity: &VolumeIdentity| {
            references.push(attachment::Backing {
                pool: identity.pool.clone(),
                vid: identity.vid.clone(),
            });
        };
        for volume in &self.volumes {
            if volume.name != "root" && volume.name != "private" {
                retain(&volume.identity);
                if let Some(source) = &volume.source {
                    retain(source);
                }
            }
        }
        for reference in &self.references {
            retain(&reference.identity);
            if let Some(source) = &reference.source {
                retain(source);
            }
        }
        Ok((root, private, references))
    }

    pub(super) fn verify_isolation(&self) -> Result<()> {
        self.validate(&self.domain)?;
        let (root, private, references) = self.writable()?;
        ensure!(
            attachment::isolation(&root, &private, &references),
            "writable root/private storage must be independent, persistent and unshared"
        );
        Ok(())
    }

    pub(super) fn verify_pool(&self, target: &Target) -> Result<()> {
        let root = target
            .pool_root
            .to_str()
            .context("non-UTF-8 attachment pool")?;
        self.verify_pool_identity(&target.pool_name, root)
    }

    /// Compare only the upstream fields that identify an existing immutable pool.
    pub(super) fn verify_pool_identity(&self, name: &str, root: &str) -> Result<()> {
        if let Some(pool) = self.pools.get(name) {
            ensure!(
                pool.identity_matches("airlock-closure", root),
                "existing Qubes pool differs from the requested driver or root"
            );
        }
        Ok(())
    }

    pub(super) fn matches(&self, desired: &[ImmutableVolumeDeclaration]) -> bool {
        desired.iter().all(|config| {
            let Some(volume) = self.volume(&config.name) else {
                return false;
            };
            // Qubes versions spell primitive fields differently, and driver-owned
            // extensions stay in the original config for exact observation comparison.
            matches_persisted_fields(&volume.config, config)
                && !volume.rw
                && !volume.snap_on_start
                && volume.save_on_stop
                && volume.source.is_none()
                && config.pool == volume.identity.pool
                && config.vid == volume.identity.vid
                && Some(config.generation.as_str()) == volume.generation.as_deref()
                && Some(config.closure_hash.as_str()) == volume.closure_hash.as_deref()
                && config.size == volume.size
                && match config.view_kind {
                    ImmutableViewFormat::MetadataImage => {
                        config.view_path.as_deref().map(PathBuf::from) == volume.path
                    }
                    ImmutableViewFormat::ErofsBlobMap => {
                        config.blob_map_path.as_deref().map(PathBuf::from) == volume.blob_map_path
                    }
                }
        })
    }

    pub(super) fn frontends<'a>(
        &'a self,
        desired: impl IntoIterator<Item = &'a str>,
        expected: &[(&str, &str)],
    ) -> Result<()> {
        let mut names = self
            .volumes
            .iter()
            .map(|v| v.name.as_str())
            .collect::<Vec<_>>();
        for name in desired {
            if !names.contains(&name) {
                names.push(name);
            }
        }

        ensure!(
            expected.iter().all(|(name, _)| names.contains(name)),
            "missing Qubes boot volume"
        );

        let mut extra = b'e';
        for name in names {
            let device = match name {
                "root" => "xvda".to_owned(),
                "private" => "xvdb".to_owned(),
                "volatile" => "xvdc".to_owned(),
                "kernel" => "xvdd".to_owned(),
                _ => {
                    ensure!(extra <= b'y', "too many non-standard Qubes boot volumes");
                    let device = format!("xvd{}", extra as char);
                    extra += 1;
                    device
                }
            };
            if let Some((_, expected)) = expected.iter().find(|(key, _)| *key == name) {
                ensure!(
                    device == expected.trim_start_matches("/dev/"),
                    "Qubes boot frontend assignment mismatch for {}:{name}: expected {expected}, got {device}",
                    self.domain
                );
            }
        }
        Ok(())
    }
}

/// Primitive fields accepted by the immutable-volume declaration.
#[derive(Deserialize, PartialEq)]
#[serde(untagged)]
enum ConfigScalar {
    /// Qubes can persist a flag as either a bool or text.
    Flag(bool),
    /// Qubes can persist a numeric argument as either a number or decimal text.
    Number(u64),
    /// Literal path, name, identity or XML attribute spelling.
    Text(String),
    /// Explicitly unset or missing upstream value.
    Null,
}

impl ConfigScalar {
    fn matches(&self, actual: &Self) -> bool {
        if self == actual {
            return true;
        }
        match (self, actual) {
            (Self::Flag(false), Self::Null) => true,
            (Self::Flag(expected), Self::Text(actual)) => match expected {
                false => matches!(actual.as_str(), "False" | "false"),
                true => matches!(actual.as_str(), "True" | "true"),
            },
            (Self::Number(expected), Self::Text(actual)) => *actual == expected.to_string(),
            _ => false,
        }
    }
}

/// Compare only the fields owned by the immutable declaration, with Qubes XML spellings.
fn matches_persisted_fields(actual: &Value, desired: &ImmutableVolumeDeclaration) -> bool {
    let desired = serde_json::to_value(desired)
        .and_then(serde_json::from_value::<std::collections::BTreeMap<String, ConfigScalar>>);
    desired.is_ok_and(|fields| {
        fields.iter().all(|(name, expected)| {
            if name == "size" {
                return true;
            }
            ConfigScalar::deserialize(&actual[name]).is_ok_and(|actual| expected.matches(&actual))
        })
    })
}

#[cfg(test)]
mod tests;
