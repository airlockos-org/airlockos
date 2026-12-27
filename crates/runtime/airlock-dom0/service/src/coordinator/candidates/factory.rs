//! Resolve the unseeded component build against an immutable factory reference.
//! Factory checkout services and boot descriptors belong to the carrier. Only
//! an exact match can retain these local artifacts instead of installing the
//! newly admitted ones. Compare the lossless topology, including unknown fields.

use super::*;

#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct Reference {
    // Host computed by the ordinary deployment assembler at image creation.
    host: StorePath,
    // Physical and nested machines cannot share a reference.
    profile: MachineProfile,
    // Unseeded machine graph, before any guest has been customized.
    topology: Value,
}

fn store(name: &str) -> String {
    format!("/domains/{name}/backend/store/source")
}

/// Ignore only the personal store coordinates that are independently applied
/// below. Replacing existing strings cannot hide a missing or malformed field.
fn same_configuration(reference: &Value, candidate: &Value) -> bool {
    let mut projected = candidate.clone();
    for name in airlock_machine_core::model::APPLICATION_GUESTS {
        let path = store(name);
        if let (Some(original), Some(actual)) =
            (reference.pointer(&path), projected.pointer_mut(&path))
            && original.is_string()
            && actual.is_string()
        {
            *actual = original.clone();
        }
    }
    &projected == reference
}

impl Coordinator {
    /// Keep the carrier only while it is the running, selected factory host
    /// and no other configuration has diverged on either side.
    pub(super) fn factory_topology(
        &self,
        candidate: &mut Release,
        bindings: &mut BTreeMap<GuestName, GenerationBinding>,
    ) -> Result<Value> {
        let raw = candidate.topology_document();
        let path = Path::new("/run/current-system/etc/airlock/deployment-reference.json");
        if !path.try_exists()? {
            return Ok(raw.clone());
        }
        let reference: Reference = state::immutable_configuration(path)?;
        let offered = &candidate.manifest;
        if reference.host != offered.host
            || reference.profile != offered.profile
            || !same_configuration(&reference.topology, raw)
        {
            return Ok(raw.clone());
        }

        let image = Release::load(&self.state.join("baseline"))?;
        image.trust()?;
        let baseline = self.baseline()?;
        baseline.trust()?;
        let original = &image.manifest;
        if original.host != baseline.manifest.host
            || original.host != state::host()?
            || original.profile != offered.profile
            || original.setup != offered.setup
            || original.coordinator != offered.coordinator
            || original.lock_hash != offered.lock_hash
            || original.guest_root_artifacts != offered.guest_root_artifacts
            || !original
                .staged_generations
                .keys()
                .eq(offered.staged_generations.keys())
            || !same_configuration(image.topology_document(), baseline.topology_document())
        {
            return Ok(raw.clone());
        }

        let mut topology = image.topology_document().clone();
        for name in airlock_machine_core::model::APPLICATION_GUESTS {
            let path = store(name);
            let Some(source) = raw.pointer(&path) else {
                continue;
            };
            if reference.topology.pointer(&path) != Some(source)
                || baseline.topology_document().pointer(&path) != topology.pointer(&path)
            {
                *topology
                    .pointer_mut(&path)
                    .context("missing factory personal store")? = source.clone();
            }
        }
        candidate.topology = serde_json::from_value(topology.clone())?;
        candidate.topology.validate()?;
        candidate.manifest.host = original.host.clone();
        // Only the two checkout services have different deployed systems.
        // Every other retained backend must still pass the ordinary closure
        // hash comparison in retain_unchanged_storage.
        for role in ["usr-assistant", "sys-ctrl"] {
            let name: GuestName = role.parse()?;
            let Some(id) = original.staged_generations.get(&name) else {
                continue;
            };
            ensure!(
                baseline.manifest.staged_generations.get(&name) == Some(id),
                "factory worker generation changed"
            );
            let info = self.checked_generation(&image, &name, *id, false)?;
            ensure!(info.selected, "factory worker is no longer selected");
            candidate
                .manifest
                .staged_generations
                .insert(name.clone(), *id);
            candidate.manifest.guest_provenance.insert(
                name.clone(),
                original
                    .guest_provenance
                    .get(&name)
                    .context("missing image provenance")?
                    .clone(),
            );
            bindings.insert(name, GenerationBinding::image(info));
        }
        image.recheck()?;
        baseline.recheck()?;
        Ok(topology)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_declared_personal_store_coordinates_can_vary() {
        let original = json!({"domains":{
            "usr-home":{"backend":{"store":{"source":"old","readOnly":true}}},
            "sys-ctrl":{"backend":{"store":{"source":"pinned"}}}
        }});
        let mut apps = original.clone();
        apps["domains"]["usr-home"]["backend"]["store"]["source"] = json!("new");
        assert!(same_configuration(&original, &apps));
        for path in [
            "/domains/sys-ctrl/backend/store/source",
            "/domains/usr-home/backend/store/readOnly",
            "/domains/usr-home/backend/store/source",
        ] {
            let mut invalid = apps.clone();
            *invalid.pointer_mut(path).unwrap() = Value::Null;
            assert!(!same_configuration(&original, &invalid));
        }
        apps["futurePolicy"] = json!(true);
        assert!(!same_configuration(&original, &apps));
    }
}
