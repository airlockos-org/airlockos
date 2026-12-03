//! Validate boot configuration once while retaining the original declaration.
//! Raw JSON preserves omitted settings; the typed projection supplies identities
//! and dependency semantics. Neither representation grants deployment approval.

use crate::{model::Topology, planning};
use airlock_nix_core::identity::{GenerationId, GuestName};
use anyhow::{Context, Result, ensure};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::{BTreeMap, BTreeSet};

pub mod artifacts;

pub mod startup;

pub mod status;

/// Image verifier's selected generations for boot. Dom0 rechecks these on the live machine.
#[derive(Debug, Deserialize, Serialize)]
pub struct BootHandoff {
    /// Recognized verifier reply.
    schema: HandoffSchema,
    /// Successful completion of the image-time check.
    status: HandoffStatus,
    /// Exact store generation selected for each software-backed guest.
    pub generations: BTreeMap<GuestName, GenerationId>,
}

#[derive(Debug, Deserialize, Serialize)]
enum HandoffSchema {
    /// Original checked boot handoff format.
    #[serde(rename = "airlock.boot-handoff.v1")]
    V1,
}

#[derive(Debug, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
enum HandoffStatus {
    /// Completed verification at image preparation.
    Passed,
}

impl BootHandoff {
    /// Report the complete mapping accepted during image-time verification.
    pub fn passed(generations: BTreeMap<GuestName, GenerationId>) -> Self {
        Self {
            schema: HandoffSchema::V1,
            status: HandoffStatus::Passed,
            generations,
        }
    }
}

/// Image boot receipt with explicit handling for the original descriptor-based format.
#[derive(Debug, Deserialize, Serialize)]
#[serde(tag = "schema")]
pub enum PreparedRuntime {
    /// Older images select generations from the per-domain prepared descriptors.
    #[serde(rename = "airlock.prepared-runtime.v1")]
    Legacy,
    /// Runtime image can carry the verifier's full generation mapping.
    #[serde(rename = "airlock.prepared-runtime.v2")]
    Checked {
        /// All declared guests, including guests without a volume-backed generation.
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        domains: Vec<GuestName>,
        /// Generation mapping checked in the immutable image pool.
        boot_handoff: BootHandoff,
        /// The image defers per-machine hardware assignment to boot.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        hardware_assignments: Option<String>,
    },
}

/// Header shared by prepared image descriptors and generation discovery.
#[derive(Debug, Deserialize, Serialize)]
pub struct PreparedIdentity {
    /// Recognized descriptor protocol.
    schema: PreparedSchema,
    /// Exact domain namespace within the closure pool.
    pub domain: String,
    /// Immutable generation to independently inspect on boot.
    pub generation: GenerationId,
}

impl PreparedIdentity {
    /// Record the generation selected by the image preparation adapter.
    pub fn new(domain: String, generation: GenerationId) -> Self {
        Self {
            schema: PreparedSchema::V1,
            domain,
            generation,
        }
    }
}

#[derive(Debug, Deserialize, Serialize)]
enum PreparedSchema {
    /// Prepared descriptor written by the image storage adapter.
    #[serde(rename = "airlock.closure-store.prepared.v1")]
    V1,
}

/// Default budget for Qubes to start one guest, before readiness polling begins.
pub const GUEST_START_SECONDS: u64 = 240;

/// Default budget for one running guest's generation and service-health probes.
pub const GUEST_READY_SECONDS: u64 = 180;

/// Outer helper budget, including both supervisor calls, bounded probe overrun and cleanup.
pub const GUEST_HELPER_SECONDS: u64 = GUEST_START_SECONDS + GUEST_READY_SECONDS + 240;

/// Additional time for systemd pre/post commands surrounding the native helper.
pub const BOOT_UNIT_OVERHEAD_SECONDS: u64 = 120;

/// Maximum duration of one fixed Qubes query used to bind GUI readiness.
pub const GUI_PROBE_SECONDS: u64 = 15;

/// Two power checks, two Xen-identity queries and one generation query per observation.
pub const GUI_OBSERVATION_SECONDS: u64 = 5 * GUI_PROBE_SECONDS;

/// Select the GUI, explicitly foreground guests and their local dependency closure.
/// These VMs must be configured and usable before desktop readiness completes startup.
pub fn foreground_guests(topology: &Topology) -> Result<Vec<GuestName>> {
    let gui: GuestName = "sys-gui".parse()?;
    ensure!(
        topology.domains.contains_key(&gui),
        "physical GUI startup requires a declared sys-gui"
    );
    let mut names = BTreeSet::from([gui]);
    for (name, domain) in &topology.domains {
        match domain.features.get("airlock-boot-foreground") {
            None => {}
            Some(Value::String(value)) if value == "0" => {}
            Some(Value::String(value)) if value == "1" => {
                names.insert(name.clone());
            }
            Some(_) => anyhow::bail!("{name}: invalid foreground boot preference"),
        }
    }
    let dependencies = planning::dependencies(topology, false)?;
    loop {
        let before = names.len();
        let parents = names
            .iter()
            .flat_map(|name| dependencies.get(name).into_iter().flatten())
            .filter(|name| topology.domains.contains_key(*name))
            .cloned()
            .collect::<Vec<_>>();
        names.extend(parents);
        if before == names.len() {
            break;
        }
    }
    Ok(planning::ordered(topology)?
        .into_iter()
        .filter(|name| names.contains(name))
        .collect())
}

/// One immutable boot input accepted by the runtime topology and graph decoders.
/// Keep this value across planning so later code cannot replace the declaration
/// while retaining an earlier successful validation.
#[derive(Clone)]
pub struct BootInputs {
    // Original settings, including omitted, null and explicit overrides.
    raw: Value,
    // Runtime identities decoded from these exact settings.
    topology: Topology,
}

impl BootInputs {
    /// Decode identities and reject invalid dependency graphs before setup effects.
    pub fn new(raw: Value) -> Result<Self> {
        let topology: Topology =
            serde_json::from_value(raw.clone()).context("decode boot topology")?;
        topology.validate().context("validate boot topology")?;
        planning::ordered(&topology).context("validate boot dependency graph")?;
        Ok(Self { raw, topology })
    }

    /// Borrow the unchanged declaration for adapters which must preserve defaults.
    pub fn raw(&self) -> &Value {
        &self.raw
    }

    /// Borrow the typed projection used by dependency and boot planning.
    pub fn topology(&self) -> &Topology {
        &self.topology
    }
}
