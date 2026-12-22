//! Permit materialization only at declared coordinates. All other fields, including
//! fields unknown to the current reader, participate in the final comparison.

use super::{invalid, system::SourceDescriptor};
use crate::{Error, Result};
use serde::de::DeserializeOwned;
use serde_json::Value;
use std::path::{Path, PathBuf};

/// Location supplied by the typed source inventories in topology and system documents.
pub enum SourceLocation {
    /// Template key in the topology.
    Template(String),
    /// Linux domain and its declared source-bearing backend component.
    Linux {
        /// Evaluated domain identity.
        domain: String,
        /// Component named by the Linux source inventory.
        component: &'static str,
    },
    /// Host descriptor path supplied by the dom0 source inventory.
    Host(&'static str),
}

impl SourceLocation {
    fn path(&self) -> Vec<&str> {
        match self {
            Self::Template(name) => vec!["templates", name],
            Self::Linux { domain, component } => vec!["domains", domain, "backend", component],
            Self::Host(location) => location.split('.').collect(),
        }
    }

    /// Locate the original descriptor without creating missing fields.
    pub fn descriptor<'a>(&self, document: &'a Value) -> Option<&'a Value> {
        self.path()
            .into_iter()
            .try_fold(document, |value, key| value.get(key))
    }

    /// Locate only the source descriptor selected by the declaration inventory.
    fn descriptor_mut<'a>(&self, document: &'a mut Value) -> Option<&'a mut Value> {
        self.path()
            .into_iter()
            .try_fold(document, |value, key| value.get_mut(key))
    }
}

/// Replacement for the source fields of one declared artifact.
pub struct SourceUpdate {
    /// Coordinate of the source-bearing descriptor.
    pub location: SourceLocation,
    /// Resolved local path to publish in place of the source reference.
    pub source: PathBuf,
}

impl SourceUpdate {
    /// Apply source updates without changing any other fields or creating missing descriptors.
    pub fn apply_all(updates: &[Self], topology: &mut Value, system: &mut Value) -> Result<()> {
        for update in updates {
            let document = match update.location {
                SourceLocation::Host(_) => &mut *system,
                _ => &mut *topology,
            };
            let descriptor = update
                .location
                .descriptor_mut(document)
                .and_then(Value::as_object_mut)
                .ok_or_else(|| invalid("source update names a missing descriptor"))?;
            let source = update
                .source
                .to_str()
                .ok_or_else(|| invalid("resolved source path is not UTF-8"))?;
            descriptor.insert("source".into(), Value::String(source.into()));
            descriptor.insert("source_ref".into(), Value::Null);
        }
        Ok(())
    }
}

/// Keep each document's authenticated bytes, lossless JSON and typed declarations together.
pub(super) struct Document<T> {
    // Origin for diagnostics when checking both initial and resolved documents.
    origin: &'static str,
    // Original bytes retained for audit.
    pub(super) bytes: Vec<u8>,
    // Full content, including extensions outside the typed projection.
    pub(super) value: Value,
    // Supported declarations that determine the legal source coordinates.
    pub(super) shape: T,
}

impl<T: DeserializeOwned> Document<T> {
    pub(super) fn new(bytes: Vec<u8>, origin: &'static str) -> Result<Self> {
        let (value, shape) = Self::decode(&bytes, origin)?;
        Ok(Self {
            bytes,
            value,
            shape,
            origin,
        })
    }

    fn decode(bytes: &[u8], origin: &str) -> Result<(Value, T)> {
        let value: Value = crate::state::parse_json(bytes, Path::new(origin))?;
        let shape = T::deserialize(&value).map_err(|source| Error::Json {
            path: origin.into(),
            source,
        })?;
        Ok((value, shape))
    }

    /// Restore only materialized coordinates before comparing the complete documents.
    pub(super) fn check_resolution<'a>(
        &self,
        output: &[u8],
        sources: impl Iterator<Item = (SourceLocation, &'a SourceDescriptor)>,
    ) -> Result<()> {
        let (mut resolved, _) = Self::decode(output, self.origin)?;
        for (location, declaration) in sources {
            if declaration.source_ref.is_none()
                && (declaration.source.is_none() || matches!(location, SourceLocation::Template(_)))
            {
                // Direct templates and empty descriptors must remain unchanged.
                continue;
            }
            location.restore_fields(&self.value, &mut resolved)?;
        }
        if resolved != self.value {
            return Err(invalid(
                "source resolution must preserve all non-source configuration fields",
            ));
        }
        Ok(())
    }
}

impl SourceLocation {
    fn restore_fields(&self, original: &Value, resolved: &mut Value) -> Result<()> {
        let before = self
            .descriptor(original)
            .ok_or_else(|| invalid("original declared source descriptor"))?;
        let after = self
            .descriptor_mut(resolved)
            .and_then(Value::as_object_mut)
            .ok_or_else(|| invalid("resolved declared source descriptor"))?;
        if after
            .get("source")
            .and_then(Value::as_str)
            .is_none_or(str::is_empty)
            || after.get("source_ref") != Some(&Value::Null)
        {
            return Err(invalid("concrete source and cleared source reference"));
        }
        for key in ["source", "source_ref"] {
            if let Some(value) = before.get(key) {
                after.insert(key.into(), value.clone());
            } else {
                after.remove(key);
            }
        }
        Ok(())
    }
}
