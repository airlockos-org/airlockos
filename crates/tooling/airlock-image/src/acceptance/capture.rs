//! Root a single offline input set and bind each subsequent use to that set.
use super::*;

pub(super) struct Capture {
    /// Store roots stay live until the caller has published the final result.
    pub(super) inputs: Inputs,
    /// Exact document accepted by the cache and the USB manifest.
    pub(super) identity: AcceptanceIdentity,
    /// Content address for the cache record and per-input lock.
    pub(super) fingerprint: String,
}

impl Capture {
    pub(super) fn open(args: &Args) -> Result<Self> {
        let inputs = inputs(args)?;
        let identity = identity(args, &inputs)?;
        let fingerprint = identity.fingerprint()?;
        Ok(Self {
            inputs,
            identity,
            fingerprint,
        })
    }

    pub(super) fn recheck(&self, args: &Args, phase: &str) -> Result<()> {
        source_unchanged(args, &self.inputs)?;
        ensure!(
            identity(args, &self.inputs)? == self.identity,
            "builder inputs changed {phase}"
        );
        Ok(())
    }
}

pub(crate) fn physical(root: &Path, logical: &str) -> Result<PathBuf> {
    store_root(logical)?;
    ensure!(
        Path::new(logical)
            .components()
            .skip(1)
            .all(|c| matches!(c, std::path::Component::Normal(_))),
        "invalid logical store path"
    );
    Ok(root.join(logical.trim_start_matches('/')))
}

pub(crate) fn store_root(path: &str) -> Result<String> {
    Ok(path.parse::<StoreArtifact>()?.object().to_string())
}

/// Select the source directory and preserve any verified Git revision for Nix evaluation.
/// A `dir` query changes flake lookup but leaves a raw input's source at the repository root.
pub(crate) fn input_reference(path: &str, revision: Option<&GitRevision>) -> Result<String> {
    store_root(path)?;
    let mut encoded = String::new();
    for byte in path.bytes() {
        if byte.is_ascii_alphanumeric() || b"/-._~".contains(&byte) {
            encoded.push(char::from(byte));
        } else {
            encoded.push_str(&format!("%{byte:02X}"));
        }
    }

    if let Some(revision) = revision {
        encoded.push_str("?rev=");
        encoded.push_str(revision.as_str());
    }
    Ok(format!("path:{encoded}"))
}

pub(crate) fn store_file(root: &Path, logical: &str) -> Result<PathBuf> {
    store_root(logical)?;
    let mut resolved = PathBuf::from("nix/store");
    let mut pending = std::collections::VecDeque::from(
        Path::new(logical)
            .strip_prefix("/nix/store")?
            .components()
            .map(|part| part.as_os_str().to_owned())
            .collect::<Vec<_>>(),
    );
    let mut links = 0;
    while let Some(part) = pending.pop_front() {
        if part == "." {
            continue;
        }
        if part == ".." {
            ensure!(
                resolved.pop() && resolved.starts_with("nix/store"),
                "Nix tool link escapes its store"
            );
            continue;
        }
        let candidate = root.join(&resolved).join(&part);
        let info = fs::symlink_metadata(&candidate)?;
        if info.is_symlink() {
            links += 1;
            ensure!(
                links <= 40,
                "Nix tool has too many symbolic links: {logical}"
            );
            let target = fs::read_link(&candidate)?;
            let target = if target.is_absolute() {
                store_root(target.to_str().context("non-UTF-8 tool link")?)?;
                resolved = PathBuf::from("nix/store");
                target.strip_prefix("/nix/store")?.to_owned()
            } else {
                target
            };
            for component in target.components().rev() {
                pending.push_front(component.as_os_str().to_owned());
            }
        } else {
            resolved.push(part);
        }
    }
    ensure!(
        resolved != Path::new("nix/store"),
        "Nix tool is not a store object"
    );
    Ok(root.join(resolved))
}

fn git(args: &Args, arguments: &[&str]) -> Result<String> {
    output(
        Command::new("git")
            .arg("-C")
            .arg(&args.machine)
            .args(arguments),
    )
}

/// Bind offline trials to a clean source revision and every byte in its prepared machine tree.
fn prepared_identity(args: &Args, inputs: &Inputs) -> Result<String> {
    let source: airlock_nix_core::configuration::CapturedSource = serde_json::from_reader(
        fs::File::open(args.prepared_machine.join("airlock-source.json"))?,
    )?;
    ensure!(
        source.revision.as_str() == inputs.revision && source.dirty == Some(false),
        "prepared machine does not match the committed source"
    );
    ensure!(
        file_digest(&args.prepared_machine.join("flake.lock"))? == inputs.lock_hash,
        "prepared machine lock differs from committed source"
    );
    let mut files = BTreeMap::new();
    prepared_files(&args.prepared_machine, &args.prepared_machine, &mut files)?;

    Ok(digest(&serde_json::to_vec(&files)?))
}

/// Inventory prepared files without following links or capturing workstation build output.
fn prepared_files(
    root: &Path,
    directory: &Path,
    files: &mut BTreeMap<String, String>,
) -> Result<()> {
    ensure!(
        !directory.join(".git").exists(),
        "offline trials require prepared source without Git metadata"
    );
    for entry in fs::read_dir(directory)? {
        let path = entry?.path();
        let metadata = fs::symlink_metadata(&path)?;
        if metadata.is_dir() {
            prepared_files(root, &path, files)?;
        } else {
            let content = if metadata.file_type().is_symlink() {
                digest(fs::read_link(&path)?.as_os_str().as_encoded_bytes())
            } else {
                file_digest(&path)?
            };
            files.insert(
                path.strip_prefix(root)?.to_string_lossy().into_owned(),
                format!("{mode:o}:{content}", mode = metadata.mode()),
            );
        }
    }

    Ok(())
}

fn source_unchanged(args: &Args, inputs: &Inputs) -> Result<()> {
    ensure!(
        git(args, &["status", "--porcelain"])?.is_empty()
            && git(args, &["rev-parse", "HEAD"])? == inputs.revision
            && file_digest(&args.machine.join("flake.lock"))? == inputs.lock_hash,
        "machine source changed during offline acceptance"
    );
    Ok(())
}

fn trial_sources(
    args: &Args,
    lock: &FlakeLock,
    archived: BTreeMap<String, StoreArtifact>,
) -> Result<BTreeMap<String, TrialSource>> {
    let mut sources = BTreeMap::new();
    let mut git_hashes = BTreeMap::new();
    let root_node = lock
        .nodes
        .get(&lock.root)
        .context("missing flake lock root")?;
    for (name, path) in archived {
        let mut node_id = lock.root.as_str();
        let mut node = root_node;
        for input in name.split('/') {
            (node_id, node) = lock.direct_input(node_id, input)?;
        }
        let locked = node.locked.as_ref().context("unlocked trial input")?;
        let revision = if locked.kind.as_deref() == Some("git") {
            let root = path.object();
            let directory = Path::new(path.as_str()).strip_prefix(root.as_str())?;
            ensure!(
                directory == Path::new(locked.dir.as_deref().unwrap_or_default()),
                "archived source directory differs from the locked input: {name}"
            );
            let hash = locked
                .nar_hash
                .clone()
                .context("Git input lacks a NAR hash")?;
            if let Some(previous) = git_hashes.insert(root, hash.clone()) {
                ensure!(previous == hash, "conflicting Git source hashes: {name}");
            }
            Some(locked.git_revision()?)
        } else {
            None
        };
        sources.insert(name, TrialSource { path, revision });
    }
    if !git_hashes.is_empty() {
        let listing = output(
            Command::new("nix")
                .args(["--extra-experimental-features", "nix-command", "path-info"])
                .arg("--store")
                .arg(&args.source_store_root)
                .args(["--offline", "--json"])
                .args(git_hashes.keys().map(StorePath::as_str)),
        )?;
        let paths = serde_json::from_str::<PathInfo<NarMetadata>>(&listing)?.into_paths()?;
        for (root, expected) in git_hashes {
            ensure!(
                paths
                    .get(&root)
                    .is_some_and(|info| info.nar_hash == expected),
                "archived Git source hash differs from the machine lock: {root}"
            );
        }
    }
    Ok(sources)
}

fn inputs(args: &Args) -> Result<Inputs> {
    ensure!(
        git(args, &["status", "--porcelain"])?.is_empty(),
        "machine source must be committed before the offline gate"
    );
    let revision = git(args, &["rev-parse", "HEAD"])?;
    let lock_path = args.machine.join("flake.lock");
    let lock_bytes = read(&lock_path, 32 * 1024 * 1024)?;
    let lock_hash = digest(&lock_bytes);
    let lock: FlakeLock = airlock_nix_core::state::parse_json(&lock_bytes, &lock_path)?;
    let manifest_bytes = read(&args.manifest, 32 * 1024 * 1024)?;
    let manifest: OfflineInputs =
        airlock_nix_core::state::parse_json(&manifest_bytes, &args.manifest)?;
    ensure!(
        manifest
            .revision
            .as_ref()
            .is_some_and(|source| source.as_str() == revision),
        "offline input manifest differs from machine revision"
    );
    ensure!(
        manifest.lock_hash.as_str() == lock_hash,
        "offline input manifest differs from machine lock"
    );
    ensure!(
        !manifest.inputs.is_empty(),
        "offline input manifest has no inputs"
    );

    let closure = physical(
        &args.source_store_root,
        args.closure.to_str().context("closure path is not UTF-8")?,
    )?;
    let path_bytes = read(&closure.join("store-paths"), 32 * 1024 * 1024)?;
    let paths: BTreeSet<_> = std::str::from_utf8(&path_bytes)?
        .lines()
        .map(str::to_owned)
        .collect();
    ensure!(!paths.is_empty(), "invalid builder input closure");
    for path in &paths {
        let _: StorePath = path.parse()?;
    }

    let roots = tempfile::Builder::new()
        .prefix("airlock-builder-roots-")
        .tempdir_in(&args.temporary_root)?;
    output(
        Command::new("nix-store")
            .arg("--store")
            .arg(&args.source_store_root)
            .arg("--add-root")
            .arg(roots.path().join("input"))
            .arg("--indirect")
            .arg("--realise")
            .arg(&args.closure)
            .args(&paths),
    )?;
    for path in &paths {
        ensure!(
            physical(&args.source_store_root, path)?.exists(),
            "builder input closure is incomplete after realization"
        );
    }
    for path in manifest.inputs.values() {
        ensure!(
            paths.contains(path.object().as_str()),
            "flake source is absent from builder input closure"
        );
    }
    let nix_path = args.nix_bin.to_str().context("Nix path is not UTF-8")?;
    ensure!(
        paths.contains(&store_root(nix_path)?) && nix_path.ends_with("/bin/nix"),
        "builder Nix is absent from builder input closure"
    );

    let registration = String::from_utf8(read(&closure.join("registration"), 32 * 1024 * 1024)?)?;
    Ok(Inputs {
        _roots: roots,
        revision,
        lock_hash,
        paths,
        registration,
        sources: trial_sources(args, &lock, manifest.inputs)?,
        manifest_hash: digest(&manifest_bytes),
        paths_hash: digest(&path_bytes),
    })
}

fn executable(name: &str) -> Result<PathBuf> {
    let paths = std::env::var_os("PATH").context("PATH unavailable")?;
    std::env::split_paths(&paths)
        .map(|directory| directory.join(name))
        .find(|p| p.is_file())
        .with_context(|| format!("{name} is unavailable"))
}

fn identity(args: &Args, inputs: &Inputs) -> Result<AcceptanceIdentity> {
    let closure = physical(
        &args.source_store_root,
        args.closure.to_str().context("closure UTF-8")?,
    )?;
    ensure!(
        file_digest(&closure.join("registration"))? == digest(inputs.registration.as_bytes()),
        "builder registration changed during offline acceptance"
    );

    ensure!(
        file_digest(&args.manifest)? == inputs.manifest_hash,
        "builder manifest changed during offline acceptance"
    );
    ensure!(
        file_digest(&closure.join("store-paths"))? == inputs.paths_hash,
        "builder path list changed during offline acceptance"
    );

    let prepared = prepared_identity(args, inputs)?;
    let hashes = AcceptanceHashes {
        prepared_machine: prepared,
        seed_archive: file_digest(&args.seed_archive)?,
        manifest: inputs.manifest_hash.clone(),
        closure_paths: inputs.paths_hash.clone(),
        registration: digest(inputs.registration.as_bytes()),
        runner: file_digest(&std::env::current_exe()?)?,
        nix_binary: file_digest(&store_file(
            &args.source_store_root,
            args.nix_bin.to_str().context("Nix UTF-8")?,
        )?)?,
        bwrap_binary: file_digest(&executable("bwrap")?)?,
        image_authoring: file_digest(Path::new("crates/airlock-config/src/flakes/development.rs"))?,
        prepared_store: file_digest(Path::new("crates/airlock-config/src/image/store.rs"))?,
    };
    Ok(AcceptanceIdentity {
        schema: RECEIPT_SCHEMA.into(),
        revision: inputs.revision.parse()?,
        lock_hash: inputs.lock_hash.parse()?,
        closure: args.closure.clone(),
        nix_bin: args.nix_bin.clone(),
        host_nix_version: output(Command::new("nix").arg("--version"))?,
        target_system: "x86_64-linux".into(),
        trial_timeout_seconds: args.timeout,
        source_store_root: fs::canonicalize(&args.source_store_root)?,
        isolation: "bwrap-unshare-net-empty-store-no-substitutes-sandbox-v2".into(),
        paths: inputs.paths.len(),
        hashes,
    })
}
