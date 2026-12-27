//! Build immutable guest artifacts, then assemble a release in a separate evaluator.
//! Private records describe successful Nix realizations. They cannot authorize a build
//! or apply. The controller still checks source approval before invoking this worker.

mod evaluator;

mod incremental;

use super::components::{self, MAX_GUESTS, Root, Scope};
use airlock_machine_planning::component_build::replay;
use airlock_nix_core::{
    identity::{GuestName, LockHash, SourceIdentity},
    runtime::progress,
    state::{
        OperationKind, OperationOwner, RecordPermissions, RecordSnapshot, RecordWriter, StateStore,
        read_json,
    },
    store_path::StorePath,
};
use anyhow::{Context, Result, anyhow, ensure};
use evaluator::{Nix, command, expression};
use rusix::{
    interop::{NixExpression, raw::NixValue},
    nix_record,
};
use serde::{Deserialize, Serialize};
#[cfg(test)]
use serde_json::json;
use sha2::{Digest, Sha256};
use std::{
    collections::{BTreeMap, BTreeSet},
    fs, io,
    path::{Path, PathBuf},
};

const MAX_SLOTS: usize = MAX_GUESTS * 2 + 1;
const RECORD_LIMIT: u64 = 256 * 1024;

/// Local build inputs supplied by the already authorized worker, never by an RPC payload.
pub struct Request<'a> {
    /// Published source artifact from the existing compiler and prepared-source cache.
    pub source: &'a Path,
    /// Private worker state for component records and Nix roots.
    pub state: &'a Path,
    /// Installed machine family, either `usb-lab` or `qemu-lab`.
    pub profile: &'a str,
    /// Absolute executable selecting the existing private Nix store.
    pub nix: &'a Path,
    /// Filesystem root under which the selected store exposes its logical `/nix/store`.
    pub store: &'a Path,
    /// Exact reviewed clean source in production. Local authoring may inspect dirty input.
    pub expected: Option<&'a SourceIdentity>,
}

/// A single realized `out` and its exact original recipe, using Nix's logical paths.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
struct Recipe {
    /// Nix derivation which produced the immutable artifact.
    derivation: StorePath,
    /// Named `out` of this derivation, confirmed by Nix's realization response.
    output: StorePath,
}

/// A stage chooses its own Nix entry point and arguments. Native packages take no argument.
#[derive(Serialize)]
#[serde(untagged)]
enum Stage<'a> {
    #[serde(skip)]
    Native {
        /// Guest whose independently projected package is being compiled.
        name: &'a GuestName,
    },
    Guest {
        /// Installed profile whose component graph selects this guest.
        profile: &'a str,
        /// Guest whose descriptor Nix must construct.
        name: &'a GuestName,
        /// Hermit executable and kernel recipe when built independently.
        native: Option<Recipe>,
    },
    Release {
        /// Installed profile whose host and guests form the release.
        profile: &'a str,
        /// Successfully realized descriptor for each configured guest.
        guests: BTreeMap<GuestName, incremental::Descriptor>,
        /// Complete immutable host and topology for independent profile changes.
        #[serde(skip_serializing_if = "Option::is_none")]
        baseline: Option<Box<incremental::Baseline>>,
        /// Provenance and recipe observations carried in the release.
        evidence: ComponentEvidence,
    },
}

#[derive(Serialize)]
struct ComponentEvidence {
    /// Version of the recorded build evidence.
    schema: &'static str,
    /// Reviewed source from which the component graph was prepared.
    source: SourceIdentity,
    /// Realized stages indexed by their cache identity.
    components: BTreeMap<String, Saved>,
    /// Installed runtime results used in addition to newly evaluated recipes.
    #[serde(skip_serializing_if = "Option::is_none")]
    reuse: Option<incremental::Observation>,
}

/// Last completed build for one component stage. Only the writer publishes this evidence.
#[derive(Clone, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
struct Saved {
    /// Stable stage identity, independent of its assigned retention slot.
    name: String,
    /// Full evaluation context digest, including already-realized dependency identities.
    input: LockHash,
    /// Immutable prepared source used by that evaluation.
    source: StorePath,
    /// Exact observed recipe and output, rechecked before reuse.
    recipe: Recipe,
}

type Slots = Vec<Option<Saved>>;

/// The locked profile record owns fixed retention slots; replacing a stage never
/// creates an unbounded history. A crash may leave a slot's roots newer than its
/// record. They are only retention hints: reuse rechecks the registered recipe
/// and realizes its exact output before passing it downstream.
struct Cache<'a> {
    /// Serializes writes and publishes each completed stage atomically.
    writer: RecordWriter<'a, Slots>,
    /// Opaque version bound to the record observed under that lock.
    snapshot: RecordSnapshot<Slots>,
    /// Active completion records and vacant slots, bounded by the machine size limit.
    slots: Slots,
    /// Nix's indirect roots for this profile, named only by slot number.
    links: PathBuf,
}

impl Cache<'_> {
    /// Drop obsolete retention slots and reject ambiguous persisted stage identities.
    fn open<'a>(
        store: &'a StateStore,
        profile: &str,
        links: PathBuf,
        wanted: &BTreeSet<String>,
    ) -> Result<Cache<'a>> {
        fs::create_dir_all(&links)?;
        let writer = store
            .record::<Slots>(profile.parse()?, RECORD_LIMIT)?
            .try_write(owner()?)?;
        let snapshot = writer.read()?;
        let mut slots = snapshot.value().cloned().unwrap_or_default();
        ensure!(
            slots.len() <= MAX_SLOTS,
            "component record exceeds its retention budget"
        );
        let mut names = BTreeSet::new();
        for saved in slots.iter().flatten() {
            ensure!(
                names.insert(&saved.name),
                "duplicate stage in component record"
            );
        }

        let mut changed = false;
        for (index, slot) in slots.iter_mut().enumerate() {
            if slot
                .as_ref()
                .is_some_and(|saved| !wanted.contains(&saved.name))
            {
                for kind in ["drv", "out"] {
                    match fs::remove_file(link(&links, index, kind)) {
                        Ok(()) => (),
                        Err(error) if error.kind() == io::ErrorKind::NotFound => (),
                        Err(error) => return Err(error.into()),
                    }
                }
                *slot = None;
                changed = true;
            }
        }
        slots.resize_with(MAX_SLOTS, || None);
        let mut cache = Cache {
            writer,
            snapshot,
            slots,
            links,
        };
        if changed {
            cache.publish()?;
        }
        Ok(cache)
    }

    /// Find the existing stage slot or the first free slot without changing durable state.
    fn slot(&self, name: &str) -> Result<usize> {
        self.slots
            .iter()
            .position(|saved| saved.as_ref().is_some_and(|saved| saved.name == name))
            .or_else(|| self.slots.iter().position(Option::is_none))
            .context("component retention slots exhausted")
    }

    /// Acknowledge completion only after the existing record writer's durable commit.
    fn publish(&mut self) -> Result<()> {
        self.writer
            .commit(&self.snapshot, &self.slots, RecordPermissions::Private)?;
        self.snapshot = self.writer.read()?;
        Ok(())
    }
}

/// Fixed roots prevent arbitrary cached paths from naming filesystem effects.
fn link(directory: &Path, slot: usize, kind: &str) -> PathBuf {
    directory.join(format!("component-{slot}-{kind}"))
}

/// Diagnostic lock owner for the existing operation and record lock mechanisms.
fn owner() -> airlock_nix_core::Result<OperationOwner> {
    OperationOwner::new(
        "machine worker".into(),
        "evaluate machine components serially".into(),
        OperationKind::Build,
    )
}

/// Derive a content identity using serde's deterministic encoding of the declared inputs.
fn digest(value: &impl Serialize) -> Result<LockHash> {
    Ok(format!(
        "{digest:x}",
        digest = Sha256::digest(serde_json::to_vec(value)?)
    )
    .parse()?)
}

impl Stage<'_> {
    /// Derive the slot identity and the function to call from the same request.
    fn target(&self) -> (String, &'static str) {
        match self {
            Self::Native { name } => (native_key(name), "packages.x86_64-linux.default"),
            Self::Guest { name, .. } => (descriptor_key(name), "airlock.buildGuestComponent"),
            Self::Release { .. } => ("dom0".into(), "airlock.assembleComponentRelease"),
        }
    }

    /// Keep the full dynamic request in the identity, including completed dependency pairs.
    fn selector(&self) -> Result<NixValue> {
        // Keep the original sorted object encoding in the generated recipe identity.
        let arguments = match self {
            Self::Native { .. } => None,
            Self::Guest { .. } | Self::Release { .. } => {
                Some(serde_json::to_string(&serde_json::to_value(self)?)?)
            }
        };

        Ok(NixValue::function(|value| {
            let selected = match &arguments {
                Some(arguments) => {
                    value.call(NixValue::builtin("fromJSON").call(arguments.clone()))
                }
                None => value,
            };
            selected.bind(|recipe| {
                nix_record! {
                    "derivation": recipe.clone().select("drvPath"),
                    "output": recipe.select("outPath"),
                }
            })
        }))
    }
}

/// A checked cache decision for one independent recipe. A retention slot is
/// assigned only at publication, so cold stages never reserve the same slot.
struct Pending {
    /// Stable component key used for lookup and response correlation.
    name: String,
    /// Flake entry point shared by all members of a group.
    attribute: &'static str,
    /// Replay identity derived from this component alone.
    input: LockHash,
    /// Pure function selecting this recipe from the flake entry point.
    selector: NixValue,
    /// Previous recipe only if its inputs and registration still match.
    retained: Option<Recipe>,
    /// Cache decision for progress reporting.
    reason: &'static str,
}

fn prepare(nix: &Nix<'_>, cache: &Cache<'_>, root: &Root, request: Stage<'_>) -> Result<Pending> {
    let (name, attribute) = request.target();
    let selector = request.selector()?;
    let apply = expression(selector.clone())?;
    let input = digest(&(
        "airlock.component-recipe.v1",
        &root.source,
        &root.platform,
        &root.profile,
        &root.evaluator,
        &nix.configuration,
        nix.store,
        attribute,
        &apply,
    ))?;
    let slot = cache.slot(&name)?;
    let previous = cache.slots[slot].as_ref();
    let (retained, reason) = match previous {
        None => (None, "no retained recipe"),
        Some(saved) if saved.source != root.source => (None, "captured source changed"),
        Some(saved) if saved.input != input => (None, "evaluation inputs changed"),
        Some(saved) => {
            let registered = nix.registered(&saved.recipe.derivation)?;
            if replay(input.as_str(), saved.input.as_str(), registered) {
                (Some(saved.recipe.clone()), "retained recipe is registered")
            } else {
                (None, "retained recipe is unavailable")
            }
        }
    };

    Ok(Pending {
        name,
        attribute,
        input,
        selector,
        retained,
        reason,
    })
}

/// Only independent requests for the same pure flake function may share an
/// evaluator. Keep group membership out of every component's replay key.
fn evaluate(nix: &Nix<'_>, root: &Root, stages: &[Pending]) -> Result<BTreeMap<String, Recipe>> {
    let mut missing = BTreeMap::new();
    for stage in stages.iter().filter(|s| s.retained.is_none()) {
        ensure!(
            stage.attribute == stages[0].attribute,
            "mixed component entry points"
        );
        ensure!(
            missing
                .insert(stage.name.clone(), stage.selector.clone())
                .is_none(),
            "duplicate component"
        );
    }
    if missing.is_empty() {
        return Ok(BTreeMap::new());
    }
    progress::phase("evaluating_component", || {
        nix.evaluate(root, stages[0].attribute, &missing)
    })
    .with_context(|| format!("evaluate components {:?}", missing.keys()))
}

fn stage(nix: &Nix<'_>, cache: &mut Cache<'_>, root: &Root, request: Stage<'_>) -> Result<Saved> {
    let pending = prepare(nix, cache, root, request)?;
    let mut evaluated = evaluate(nix, root, std::slice::from_ref(&pending))?;
    realize(nix, cache, root, pending, &mut evaluated)
}

/// Complete and durably publish each realization independently.
fn realize(
    nix: &Nix<'_>,
    cache: &mut Cache<'_>,
    root: &Root,
    pending: Pending,
    evaluated: &mut BTreeMap<String, Recipe>,
) -> Result<Saved> {
    let Pending {
        name,
        input,
        retained,
        reason,
        ..
    } = pending;
    let slot = cache.slot(&name)?;
    let previous = cache.slots[slot].as_ref();
    let mut span = progress::Span::start(&format!("component_{name}"));
    let mut metrics = progress::Metrics::default();
    metrics.evaluation = Some(progress::ComponentProgress {
        component: name.clone(),
        reused_evaluation: retained.is_some(),
        scope: root.scope.clone(),
        reuse_reason: reason.into(),
        capture_reason: root.reason.clone(),
    });
    span.update(metrics);
    let recipe = retained
        .or_else(|| evaluated.remove(&name))
        .context("missing evaluated recipe")?;
    progress::phase("realizing_component", || {
        nix.realize(&recipe, &cache.links, slot)
    })
    .with_context(|| format!("realize {name}"))?;

    let saved = Saved {
        name,
        input,
        source: root.source.clone(),
        recipe,
    };
    if previous != Some(&saved) {
        cache.slots[slot] = Some(saved.clone());
        cache.publish()?;
    }
    span.complete();
    Ok(saved)
}

/// Bind the immutable machine snapshot to the controller's original clean source identity.
fn provenance(source: &Path, expected: Option<&SourceIdentity>) -> Result<SourceIdentity> {
    let identity: airlock_nix_core::configuration::CapturedSource =
        read_json(&source.join("airlock-source.json"), 4096)?;
    let lock_hash = format!(
        "{digest:x}",
        digest = Sha256::digest(fs::read(source.join("flake.lock"))?)
    )
    .parse()?;
    let observed = SourceIdentity {
        revision: identity.revision,
        lock_hash,
    };
    if let Some(expected) = expected {
        ensure!(
            &observed == expected && identity.dirty == Some(false),
            "component source differs from the reviewed clean machine"
        );
    }
    Ok(observed)
}

/// One descriptor, with an optional independent native compilation stage.
struct GuestBuild<'a> {
    /// Validated guest identity in host assembly order.
    name: &'a GuestName,
    /// Projected source only when the verified lock projection succeeded.
    native: Option<&'a Root>,
}

fn native_key(name: &GuestName) -> String {
    format!("native-{name}")
}

fn descriptor_key(name: &GuestName) -> String {
    format!("guest-{name}")
}

impl GuestBuild<'_> {
    fn prepare(
        &self,
        nix: &Nix<'_>,
        cache: &mut Cache<'_>,
        host: &Root,
        evidence: &mut BTreeMap<String, Saved>,
    ) -> Result<Pending> {
        let native = if let Some(root) = self.native {
            let result = stage(nix, cache, root, Stage::Native { name: self.name })?;
            let recipe = result.recipe.clone();
            evidence.insert(result.name.clone(), result);
            Some(recipe)
        } else {
            None
        };
        // Native compilation is independent; topology and release provenance are
        // still derived from the current full reviewed source by its constructor.
        let request = Stage::Guest {
            profile: &host.profile,
            name: self.name,
            native,
        };
        prepare(nix, cache, host, request)
    }
}

/// Build a machine from the prepared roots, retaining completed stages through interruption.
/// One operation lock admits one evaluator at a time. A release is returned only
/// after every declared guest and the final host recipe have realized successfully.
/// Cache records are local observations; neither this function nor its output can apply a release.
pub fn build(request: Request<'_>) -> Result<StorePath> {
    ensure!(
        matches!(request.profile, "usb-lab" | "qemu-lab"),
        "unsupported component build profile"
    );
    let state = request.state.join("component-builds");
    fs::create_dir_all(&state)?;
    let store = StateStore::initialize(&state)?;
    let operation = store.try_operation(&"machine-evaluation".parse()?, owner()?)?;
    let nix = Nix::open(request.nix, request.store)?;
    let inputs = progress::phase("preparing_component_inputs", || {
        components::prepare(request.source, &state, request.profile, &|| {
            command(nix.program)
        })
    })
    .map_err(|error| anyhow!("{error}"))?;
    let roots = inputs.roots();
    let host = roots
        .get("dom0")
        .context("prepared source has no host component")?;
    let identity = provenance(&nix.physical(&host.source), request.expected)?;
    let guests = host
        .dependencies
        .iter()
        .map(|name| {
            let root = roots.get(name.as_str()).context("missing prepared guest")?;
            Ok(GuestBuild {
                name,
                native: matches!(root.scope, Scope::Hermit { .. }).then_some(root),
            })
        })
        .collect::<Result<Vec<_>>>()?;
    let mut wanted = BTreeSet::from(["dom0".to_owned()]);
    for guest in &guests {
        wanted.insert(descriptor_key(guest.name));
        if guest.native.is_some() {
            wanted.insert(native_key(guest.name));
        }
    }
    let mut cache = Cache::open(
        &store,
        request.profile,
        state.join("roots").join(request.profile),
        &wanted,
    )?;
    let mut evidence = BTreeMap::new();
    let reuse = if request.expected.is_some() && nix.has_pinned_inputs() {
        incremental::select(&nix, host, &identity)
    } else {
        incremental::Reuse::default()
    };
    let mut descriptors = reuse.descriptors;
    let guests: Vec<_> = guests
        .into_iter()
        .filter(|guest| reuse.baseline.is_none() && !descriptors.contains_key(guest.name))
        .collect();
    // Bound the live NixOS module graphs independently of the machine size.
    for group in guests.chunks(3) {
        let mut pending = Vec::with_capacity(group.len());
        for guest in group {
            operation.check_path()?;
            pending.push(guest.prepare(&nix, &mut cache, host, &mut evidence)?);
        }
        operation.check_path()?;
        let mut evaluated = evaluate(&nix, host, &pending)?;
        for (guest, stage) in group.iter().zip(pending) {
            operation.check_path()?;
            let result = realize(&nix, &mut cache, host, stage, &mut evaluated)?;
            descriptors.insert(
                guest.name.clone(),
                incremental::Descriptor::Built(result.recipe.clone()),
            );
            evidence.insert(result.name.clone(), result);
        }
    }

    operation.check_path()?;
    let request = Stage::Release {
        profile: request.profile,
        guests: descriptors,
        baseline: reuse.baseline,
        evidence: ComponentEvidence {
            schema: "airlock.component-builds.v1",
            source: identity,
            components: evidence,
            reuse: reuse.evidence,
        },
    };
    let release = stage(&nix, &mut cache, host, request)?;
    operation.check_path()?;
    Ok(release.recipe.output)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Changing Rust types must preserve the JSON embedded in cached Nix recipes.
    #[test]
    fn component_arguments_preserve_recipe_inputs() -> Result<()> {
        let name: GuestName = "usr-home".parse()?;
        let guest = Stage::Guest {
            profile: "usb-lab",
            name: &name,
            native: None,
        };
        let native = Stage::Native { name: &name };
        assert_eq!(
            native.target(),
            ("native-usr-home".into(), "packages.x86_64-linux.default")
        );
        assert_eq!(
            guest.target(),
            ("guest-usr-home".into(), "airlock.buildGuestComponent")
        );
        assert_ne!(
            expression(native.selector()?)?,
            expression(guest.selector()?)?
        );
        let original = json!({"profile":"usb-lab", "name":name, "native":null});
        assert_eq!(
            serde_json::to_string(&serde_json::to_value(guest)?)?,
            original.to_string()
        );

        let source = SourceIdentity {
            revision: "a".repeat(40).parse()?,
            lock_hash: "b".repeat(64).parse()?,
        };
        let original = json!({"profile":"usb-lab", "guests":{}, "evidence":{
            "schema":"airlock.component-builds.v1", "source":source, "components":{},
        }});
        let release = Stage::Release {
            profile: "usb-lab",
            guests: BTreeMap::new(),
            baseline: None,
            evidence: ComponentEvidence {
                schema: "airlock.component-builds.v1",
                source,
                components: BTreeMap::new(),
                reuse: None,
            },
        };
        assert_eq!(
            serde_json::to_string(&serde_json::to_value(release)?)?,
            original.to_string()
        );
        Ok(())
    }

    /// A partial previous build keeps its usable stages and releases retired slots.
    #[test]
    fn partial_build_preserves_matching_stage_slots() -> Result<()> {
        let directory = tempfile::tempdir()?;
        let store = StateStore::initialize(directory.path())?;
        let links = directory.path().join("roots");
        let mut cache = Cache::open(
            &store,
            "usb-lab",
            links.clone(),
            &BTreeSet::from([
                "guest-usr-home".into(),
                "guest-usr-retired".into(),
                "dom0".into(),
            ]),
        )?;
        let evidence = |name: &str| -> Result<Saved> {
            Ok(Saved {
                name: name.into(),
                input: digest(&name)?,
                source: "/nix/store/00000000000000000000000000000000-input".parse()?,
                recipe: Recipe {
                    derivation: "/nix/store/00000000000000000000000000000000-component.drv"
                        .parse()?,
                    output: "/nix/store/00000000000000000000000000000000-component".parse()?,
                },
            })
        };
        cache.slots[0] = Some(evidence("guest-usr-home")?);
        cache.slots[1] = Some(evidence("guest-usr-retired")?);
        std::os::unix::fs::symlink("retired-recipe", link(&links, 1, "drv"))?;
        cache.publish()?;
        drop(cache);

        let resumed = Cache::open(
            &store,
            "usb-lab",
            links.clone(),
            &BTreeSet::from(["guest-usr-home".into(), "dom0".into()]),
        )?;
        assert_eq!(
            resumed.slots[resumed.slot("guest-usr-home")?]
                .as_ref()
                .map(|saved| &saved.input),
            Some(&digest(&"guest-usr-home")?)
        );
        assert!(resumed.slots[resumed.slot("dom0")?].is_none());
        assert_eq!(
            fs::symlink_metadata(link(&links, 1, "drv"))
                .unwrap_err()
                .kind(),
            io::ErrorKind::NotFound
        );
        Ok(())
    }
}
