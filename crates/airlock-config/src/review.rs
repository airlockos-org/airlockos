//! Compares evaluated VM configuration without predicting live deployment actions.
//! The normalizer owns the topology format; the existing runtime owns activation planning.

// Reuse the runtime identity that excludes dom0 from VM targets.
use airlock_nix_core::identity::GuestName as VmName;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::{collections::BTreeMap, path::Path};

/// Review operations can fail on filesystem access, JSON decoding or invalid identities.
type Result<T> = std::result::Result<T, Box<dyn std::error::Error>>;

#[derive(Deserialize)]
struct ReviewInput {
    // The evaluated topology selected for comparison, even in a topology-only snapshot.
    topology: ReviewTopology,
}

#[derive(Deserialize)]
struct ReviewTopology {
    // Preserve upstream properties for an exact, recursive comparison of each VM.
    domains: BTreeMap<VmName, Value>,
}

/// Differences between two evaluated VM topologies, with open upstream VM properties.
#[derive(Serialize)]
pub struct TopologyDiff {
    /// Complete evaluated properties of newly introduced VMs.
    #[serde(rename = "addedVMs")]
    added: BTreeMap<VmName, Value>,
    /// Identities absent from the newer topology.
    #[serde(rename = "removedVMs")]
    removed: Vec<VmName>,
    /// Individual changes for VMs present in both topologies.
    #[serde(rename = "changedVMs")]
    changed: BTreeMap<VmName, Vec<FieldChange>>,
}

/// A difference at one escaped JSON Pointer in an evaluated VM.
#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct FieldChange {
    /// Escaped path relative to the VM root.
    path: String,
    /// Original property, including a possible explicit null.
    before: Option<Value>,
    /// Updated property, including a possible explicit null.
    after: Option<Value>,
    /// Whether the original document contained the property.
    before_present: bool,
    /// Whether the updated document contains the property.
    after_present: bool,
}

impl FieldChange {
    fn new(path: String, before: Option<&Value>, after: Option<&Value>) -> Self {
        Self {
            path,
            before: before.cloned(),
            after: after.cloned(),
            before_present: before.is_some(),
            after_present: after.is_some(),
        }
    }
}

/// Appends field differences using escaped JSON Pointer paths.
/// Objects are compared recursively; arrays and other values are compared whole.
/// Presence flags distinguish an omitted field from one explicitly set to null.
fn changes(path: &str, before: &Value, after: &Value, output: &mut Vec<FieldChange>) {
    if before == after {
        return;
    }

    if let (Some(left), Some(right)) = (before.as_object(), after.as_object()) {
        let keys: std::collections::BTreeSet<_> = left.keys().chain(right.keys()).collect();
        for key in keys {
            let escaped = key.replace('~', "~0").replace('/', "~1");
            let path = format!("{path}/{escaped}");
            match (left.get(key), right.get(key)) {
                (Some(before), Some(after)) => changes(&path, before, after, output),
                (before, after) => output.push(FieldChange::new(path, before, after)),
            }
        }
    } else {
        output.push(FieldChange::new(path.into(), Some(before), Some(after)));
    }
}

/// Reads two evaluated topologies and reports added, removed and changed VMs.
/// The result describes configuration differences only; the existing service
/// separately determines staging and lifecycle actions. Input errors are propagated.
pub fn compare_files(before: &Path, after: &Path) -> Result<TopologyDiff> {
    let before: ReviewInput = serde_json::from_slice(&std::fs::read(before)?)?;
    let after: ReviewInput = serde_json::from_slice(&std::fs::read(after)?)?;
    let left = before.topology.domains;
    let right = after.topology.domains;

    let mut changed = BTreeMap::new();
    for (name, previous) in &left {
        if let Some(next) = right.get(name) {
            let mut fields = Vec::new();
            changes("", previous, next, &mut fields);
            if !fields.is_empty() {
                changed.insert(name.clone(), fields);
            }
        }
    }

    let removed = left
        .keys()
        .filter(|name| !right.contains_key(*name))
        .cloned()
        .collect();
    let added = right
        .into_iter()
        .filter(|(name, _)| !left.contains_key(name))
        .collect();
    Ok(TopologyDiff {
        added,
        removed,
        changed,
    })
}
