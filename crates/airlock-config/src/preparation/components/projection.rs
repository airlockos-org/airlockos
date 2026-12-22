//! Construct native input projections and check Nix retained the reviewed dependency graph.
use super::*;

/// Nix fetcher values the native source projection can render without evaluating source.
#[derive(Deserialize)]
#[serde(untagged)]
enum FetcherLiteral {
    /// A textual fetcher argument.
    Text(String),
    /// A boolean fetcher option.
    Flag(bool),
    /// A signed Nix integer.
    Integer(i64),
}

/// Render the selected input as literal Rusix attributes.
fn declaration(fields: BTreeMap<String, FetcherLiteral>) -> NixValue {
    NixValue::record(fields.into_iter().map(|(key, value)| {
        let literal = match value {
            FetcherLiteral::Text(value) => NixValue::from(value),
            FetcherLiteral::Flag(value) => NixValue::from(value),
            FetcherLiteral::Integer(value) => NixValue::from(value),
        };
        (key, literal)
    }))
}

const NATIVE_INPUTS: [&str; 3] = ["nixpkgs", "nixpkgs-libvirt_10_5", "hermit-xen"];

#[derive(Deserialize)]
struct ProjectionNode {
    // Nix's dependency edges keyed by input name.
    #[serde(default)]
    inputs: BTreeMap<String, LockInput>,
    // Literal fetcher settings used to regenerate a native flake input declaration.
    original: Option<BTreeMap<String, FetcherLiteral>>,
}

/// Describe only native compilation; no synthetic release revision or boot descriptor is created.
fn native_flake(
    lock: &FlakeLock<Value>,
    application: &str,
) -> Result<(String, BTreeMap<String, String>)> {
    let root = ProjectionNode::deserialize(
        lock.nodes
            .get(&lock.root)
            .ok_or("dependency lock lacks root")?,
    )?;
    let mut inputs = Vec::new();
    let mut bindings = BTreeMap::new();
    for name in NATIVE_INPUTS {
        let Some(LockInput::Direct(id)) = root.inputs.get(name) else {
            return Err("native inputs require a broader follows context".into());
        };
        let node = ProjectionNode::deserialize(lock.nodes.get(id).ok_or("missing lock node")?)?;
        inputs.push((
            name,
            declaration(
                node.original
                    .ok_or("missing original flake input declaration")?,
            ),
        ));
        bindings.insert(name.into(), id.clone());
    }
    let outputs = NixValue::function_attrs(
        ["self", "nixpkgs", "nixpkgs-libvirt_10_5", "hermit-xen"],
        |args| {
            let source = args.clone().select("self");
            let builders = NixValue::builtin("import").call(
                nix_text!("{source}/builders.nix", source = source.clone()),
            ).select("builders").call(nix_record! {
                "nixpkgs": args.clone().select("nixpkgs"),
                "nixpkgsLibvirt105Source": args.clone().select("nixpkgs-libvirt_10_5").to_text(),
                "nixosQubesSource": nix_text!("{source}/apps/vendor/nixos-qubes", source = source.clone()),
                "airlockSupport": source.clone(),
                "airlockAppsSource": nix_text!("{source}/apps", source = source),
                "hermitXen": args.select("hermit-xen"),
            });
            (
                Vec::<(&str, NixValue)>::new(),
                nix_record! {
                    "packages": nix_record! { "x86_64-linux": nix_record! {
                        "default": builders.select("mkHermitApplication").call(application),
                    } },
                },
            )
        },
    );
    let source = crate::compile(
        Config::new()
            .set_dynamic("inputs", NixValue::record(inputs))
            .set_dynamic("outputs", outputs),
    )
    .map_err(|error| error.render(Path::new(".")))?
    .source;
    Ok((source, bindings))
}

/// Copy the explicitly bounded native source projection from the verified private capture.
pub(super) fn native_source(machine: &Path, destination: &Path, members: &[String]) -> Result<()> {
    if members.is_empty() {
        return Err("candidate lacks an explicit native source boundary".into());
    }
    fs::create_dir_all(destination)?;
    fs::copy(
        captured_path(machine, Path::new("generated/component-builders.nix"))?,
        destination.join("builders.nix"),
    )?;
    // These package overlays form the same Nixpkgs fixed point as production.
    // Unused application recipes remain lazy; do not substitute a different package set.
    for member in members {
        let from = captured_path(machine, &Path::new("generated/crate2nix").join(member))?;
        mirror(&from, &destination.join("apps").join(member))?;
    }
    Ok(())
}

/// Re-lock the native subset offline and reject changes to retained nodes.
pub(super) fn project(
    machine: &Path,
    native: &Path,
    members: &[String],
    application: &str,
    lock_path: &Path,
    lock_bytes: &[u8],
    nix: &impl Fn() -> Command,
) -> Result<()> {
    native_source(machine, native, members)?;
    let lock: FlakeLock<Value> = serde_json::from_slice(lock_bytes)?;
    let (flake, bindings) = native_flake(&lock, application)?;
    fs::write(native.join("flake.nix"), flake)?;
    // Nix retains matching locked entries and prunes unused inputs itself.
    output(
        nix()
            .args(["flake", "lock", "--offline", "--reference-lock-file"])
            .arg(lock_path)
            .arg("--output-lock-file")
            .arg(native.join("flake.lock"))
            .arg(format!("path:{path}", path = native.display())),
    )?;
    let projected: FlakeLock<Value> =
        serde_json::from_slice(&fs::read(native.join("flake.lock"))?)?;

    check_lock(&lock, &projected, bindings)
}

fn check_lock(
    lock: &FlakeLock<Value>,
    projected: &FlakeLock<Value>,
    bindings: BTreeMap<String, String>,
) -> Result<()> {
    let root = lock.root.as_str();
    let observed_root = projected.root.as_str();
    let mut expected_root_node = lock.nodes.get(root).ok_or("missing root node")?.clone();
    expected_root_node["inputs"] = serde_json::to_value(bindings)?;
    // Compare complete retained nodes, including their dependency edges and
    // follows paths. A mere set of allowed source hashes would miss rewiring.
    let observed = &projected.nodes;
    let observed_root_node = observed
        .get(observed_root)
        .ok_or("projected root node missing")?;
    let encode = |nodes: &BTreeMap<String, Value>, root: &str| -> Result<Vec<String>> {
        nodes
            .iter()
            .filter(|(name, _)| name.as_str() != root)
            .map(|entry| Ok(serde_json::to_string(&entry)?))
            .collect()
    };
    let expected_nodes = encode(&lock.nodes, root)?;
    let observed_nodes = encode(observed, observed_root)?;
    if !airlock_machine_planning::lock_projection::matches(
        &serde_json::to_string(&(root, expected_root_node))?,
        &serde_json::to_string(&(observed_root, observed_root_node))?,
        &expected_nodes
            .iter()
            .map(String::as_str)
            .collect::<Vec<_>>(),
        &observed_nodes
            .iter()
            .map(String::as_str)
            .collect::<Vec<_>>(),
    ) {
        return Err("Nix changed reviewed lock bindings or dependency nodes".into());
    }
    Ok(())
}
