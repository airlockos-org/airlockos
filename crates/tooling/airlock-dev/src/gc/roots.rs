//! Discover live roots and retain the previous set when image ancestry is incomplete.

use super::*;

/// Add only known path-valued fields from decoded objects, never arbitrary log strings.
pub(super) fn json_paths(value: &Value, output: &mut Vec<String>) {
    match value {
        Value::Object(values) => {
            for (key, value) in values {
                if [
                    "source",
                    "source_path",
                    "output_path",
                    "host_system_source",
                    "profile_source",
                ]
                .contains(&key.as_str())
                    && let Some(path) = value
                        .as_str()
                        .filter(|path| path.starts_with("/nix/store/"))
                {
                    output.push(path.into());
                }
                json_paths(value, output);
            }
        }
        Value::Array(values) => {
            for value in values {
                json_paths(value, output);
            }
        }
        _ => {}
    }
}

/// Normalize only existing objects in the selected physical store to their logical Nix identity.
pub(super) fn logical(path: &Path, store: &Path) -> Option<PathBuf> {
    let relative = path
        .strip_prefix("/nix/store")
        .or_else(|_| path.strip_prefix(store))
        .ok()?;
    let Component::Normal(name) = relative.components().next()? else {
        return None;
    };
    fs::symlink_metadata(store.join(name))
        .is_ok()
        .then(|| PathBuf::from("/nix/store").join(name))
}

/// File entries in a possibly absent generated directory, ordered for stable root manifests.
pub(super) fn entries(path: &Path) -> Result<Vec<fs::DirEntry>> {
    match fs::read_dir(path) {
        Ok(entries) => {
            let mut entries = entries.collect::<std::io::Result<Vec<_>>>()?;
            entries.sort_by_key(fs::DirEntry::file_name);
            Ok(entries)
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(Vec::new()),
        Err(error) => Err(error.into()),
    }
}

/// A referenced store object that was already absent before collection began.
#[derive(Serialize)]
pub(super) struct MissingBacking {
    /// VM disk or retained backup whose chain cannot reach its base.
    pub(super) image: PathBuf,
    /// Header's backing path, including any symlink alias used to reach the absent object.
    backing: PathBuf,
    /// Logical Nix object whose directory is absent from the selected physical store.
    pub(super) missing_store_object: PathBuf,
}

/// Distinguish an absent store object from an unreadable or damaged existing image.
enum ImageLocation {
    /// A resolved path that can be inspected without host/private-store namespace ambiguity.
    File {
        /// Physical file or directory reached after resolving image symlinks.
        path: PathBuf,
    },
    /// An entire valid store object is already missing; this is not an inspection error.
    AbsentObject {
        /// Logical identity retained in the diagnostic even though no object remains to root.
        object: PathBuf,
    },
}

/// Resolve image symlinks in the selected store, retaining both aliases and their targets.
fn image_file(
    path: &Path,
    store: &Path,
    paths: &mut Vec<PathBuf>,
    links: &mut usize,
) -> Result<ImageLocation> {
    paths.push(path.to_owned());
    let mapped = match path.strip_prefix("/nix/store") {
        Ok(relative) => store.join(relative),
        Err(_) => path.to_owned(),
    };
    paths.push(mapped.clone());
    let mut output = PathBuf::from("/");
    for component in mapped.components() {
        match component {
            Component::RootDir | Component::CurDir => {}
            Component::ParentDir => {
                output.pop();
            }
            Component::Normal(name) => {
                output.push(name);
                let metadata = match fs::symlink_metadata(&output) {
                    Ok(metadata) => metadata,
                    Err(error)
                        if error.kind() == std::io::ErrorKind::NotFound
                            && output.parent() == Some(store) =>
                    {
                        let object = Path::new("/nix/store").join(name);
                        let _: StorePath = object
                            .to_str()
                            .context("non-UTF-8 backing store object")?
                            .parse()?;
                        return Ok(ImageLocation::AbsentObject { object });
                    }
                    Err(error) => return Err(error.into()),
                };
                if metadata.file_type().is_symlink() {
                    *links += 1;
                    ensure!(*links <= 40, "too many symlinks in backing image path");
                    paths.push(output.clone());
                    let target = fs::read_link(&output)?;
                    output.pop();
                    match image_file(&output.join(target), store, paths, links)? {
                        ImageLocation::File { path } => output = path,
                        absent @ ImageLocation::AbsentObject { .. } => return Ok(absent),
                    }
                }
            }
            _ => anyhow::bail!("unsupported backing image path"),
        }
    }
    paths.push(output.clone());
    Ok(ImageLocation::File { path: output })
}

/// Inspect each layer without asking host QEMU to open private-store backing paths itself.
fn backing_paths(
    qemu: &std::ffi::OsStr,
    image: &Path,
    store: &Path,
    missing: &mut Vec<MissingBacking>,
) -> Result<Vec<PathBuf>> {
    let mut named = image.to_owned();
    let mut paths = Vec::new();
    let mut seen = BTreeSet::new();
    for layer in 0..64 {
        let location = image_file(&named, store, &mut paths, &mut 0).with_context(|| {
            format!(
                "cannot resolve backing image {image}",
                image = named.display()
            )
        })?;
        let physical = match location {
            ImageLocation::File { path } => path,
            ImageLocation::AbsentObject { object } => {
                ensure!(layer > 0, "VM image disappeared before backing inspection");
                missing.push(MissingBacking {
                    image: image.to_owned(),
                    backing: named,
                    missing_store_object: object,
                });
                return Ok(paths);
            }
        };
        ensure!(physical.is_file(), "backing image is not a regular file");
        ensure!(seen.insert(physical.clone()), "cyclic QEMU backing chain");
        let information = support::text(
            Command::new(qemu)
                .args(["info", "--output=json"])
                .arg(&physical),
        )
        .with_context(|| {
            format!(
                "cannot inspect backing image {image}",
                image = named.display()
            )
        })?;
        let image: support::QemuImageInfo =
            serde_json::from_str(&information).context("invalid QEMU backing-chain evidence")?;
        ensure!(
            !image.filename.is_empty(),
            "QEMU reported an empty image filename"
        );
        let Some(backing) = image.backing.or(image.full_backing) else {
            return Ok(paths);
        };
        ensure!(
            !backing.is_empty(),
            "QEMU reported an empty backing filename"
        );
        // Relative headers use the named layer's directory, even when it is a symlink.
        named = named
            .parent()
            .context("image has no parent directory")?
            .join(backing);
    }
    anyhow::bail!("QEMU backing chain exceeds 64 layers")
}

/// Collect all current root evidence before replacing the previous managed root set.
pub(super) fn roots(
    root: &Path,
    vm: &Path,
    links: &Path,
    logs: &Path,
    store: &Path,
    missing: &mut Vec<MissingBacking>,
) -> Result<BTreeMap<PathBuf, (String, String)>> {
    let mut roots = BTreeMap::new();
    let mut add = |name: String, path: &Path, reason: String| {
        if let Some(logical) = logical(path, store) {
            roots.entry(logical).or_insert((name, reason));
        }
    };
    for (directory, kind) in [(root, 0), (vm, 1), (links, 2)] {
        for entry in entries(directory)? {
            let name = entry.file_name().to_string_lossy().into_owned();
            if (kind == 0 && name != "result" && !name.starts_with("result-"))
                || (kind == 1 && !name.ends_with("-result"))
                || !entry.file_type()?.is_symlink()
            {
                continue;
            }
            let target = fs::read_link(entry.path())?;
            let target = if target.is_absolute() {
                target
            } else {
                directory.join(target)
            };
            add(
                format!("outlink-{name}"),
                &target,
                format!("out-link:{path}", path = entry.path().display()),
            );
        }
    }
    let qemu = std::env::var_os("AIRLOCK_QEMU_IMG_BIN").unwrap_or_else(|| "qemu-img".into());
    for entry in entries(vm)? {
        let name = entry.file_name().to_string_lossy().into_owned();
        if !entry.file_type()?.is_file()
            || !(name.ends_with(".qcow2") || (name.contains(".qcow2.") && name.ends_with(".bak")))
        {
            continue;
        }
        // Retain reachable layers even when a later store object was already removed.
        for path in backing_paths(&qemu, &entry.path(), store, missing)
            .context("cannot inspect qcow2 backing roots")?
        {
            add(
                format!(
                    "qcow-backing-{name}-{backing}",
                    name = entry.file_name().to_string_lossy(),
                    backing = path.file_name().unwrap_or_default().to_string_lossy()
                ),
                &path,
                format!("qcow2-backing:{image}", image = entry.path().display()),
            );
        }
    }
    for entry in entries(logs)? {
        let name = entry.file_name().to_string_lossy().into_owned();
        if !entry.file_type()?.is_file()
            || !name.ends_with(".json")
            || !(name.contains("config")
                || name.contains("deployment")
                || name.ends_with("builds.json"))
        {
            continue;
        }
        let value = support::json(&entry.path())
            .with_context(|| format!("cannot inspect GC receipt roots: {name}"))?;
        let mut paths = Vec::new();
        json_paths(&value, &mut paths);
        for path in paths {
            add(
                format!(
                    "json-{name}-{base}",
                    base = Path::new(&path)
                        .file_name()
                        .unwrap_or_default()
                        .to_string_lossy()
                ),
                Path::new(&path),
                format!("json-artifact:{file}", file = entry.path().display()),
            );
        }
    }
    Ok(roots)
}

/// Keep complete, recent fragment outputs during routine GC; explicit full GC may reclaim them.
pub(super) fn retain_recent_fragments(
    store: &Path,
    roots: &mut BTreeMap<PathBuf, (String, String)>,
    now: SystemTime,
) -> Result<usize> {
    let now = now.duration_since(UNIX_EPOCH)?.as_secs();
    let mut retained = 0;
    for entry in entries(store)? {
        let name = entry.file_name();
        let Some(name) = name.to_str() else {
            continue;
        };
        let Ok(path) = format!("/nix/store/{name}").parse::<StorePath>() else {
            continue;
        };
        if !name
            .get(33..)
            .is_some_and(|suffix| suffix.starts_with("airlock-store-fragment-"))
            || !entry.file_type()?.is_dir()
            || !entry.path().join("metadata.json").is_file()
            || !entry.path().join("object.tar").is_file()
        {
            continue;
        }
        // Nix normalizes output mtimes to 1970. Filesystem change time records when
        // this private store received the completed output, including substitutes.
        let changed = entry.metadata()?.ctime();
        let Ok(changed) = u64::try_from(changed) else {
            continue;
        };
        if now.saturating_sub(changed) > FRAGMENT_CACHE_MAX_AGE.as_secs() {
            continue;
        }
        roots
            .entry(PathBuf::from(path.as_str()))
            .or_insert_with(|| {
                (
                    format!("fragment-cache-{name}"),
                    "recent-image-fragment-cache".into(),
                )
            });
        retained += 1;
    }
    Ok(retained)
}

/// Incomplete chains may add protection, but cannot revoke any previously known existing root.
pub(super) fn retain_previous(
    directory: &Path,
    store: &Path,
    roots: &mut BTreeMap<PathBuf, (String, String)>,
) -> Result<()> {
    for entry in entries(directory)? {
        if !entry.file_type()?.is_symlink() {
            continue;
        }
        // Cache roots are expendable even when a VM backing chain is incomplete.
        // Carrying them forward would defeat explicit full GC and cache expiry.
        if entry
            .file_name()
            .to_string_lossy()
            .starts_with("fragment-cache-")
        {
            continue;
        }
        let target = fs::read_link(entry.path())?;
        let _: StorePath = target
            .to_str()
            .context("non-UTF-8 previous GC root")?
            .parse()
            .context("invalid previous GC root")?;
        if let Some(path) = logical(&target, store) {
            roots.entry(path.clone()).or_insert_with(|| {
                (
                    format!(
                        "retained-{object}",
                        object = path.file_name().unwrap().to_string_lossy()
                    ),
                    "previous-root:incomplete-backing-chain".into(),
                )
            });
        }
    }
    Ok(())
}

/// Publish distinct roots before deleting stale links, so filename collisions cannot drop retention.
pub(super) fn publish(directory: &Path, roots: &BTreeMap<PathBuf, (String, String)>) -> Result<()> {
    let mut names = BTreeSet::new();
    let mut manifest = Vec::new();
    for (logical, (name, reason)) in roots {
        let name = name
            .chars()
            .map(|ch| {
                if ch.is_ascii_alphanumeric() || "_.-".contains(ch) {
                    ch
                } else {
                    '_'
                }
            })
            .collect::<String>();
        let digest = support::digest(logical.as_os_str().as_encoded_bytes());
        let name = format!("{name}-{hash}", hash = &digest[..16]);
        airlock_fs::replace_symlink(
            &directory.join(&name),
            logical,
            airlock_fs::ParentSymlinks::Follow,
        )?;
        names.insert(name.clone());
        writeln!(
            manifest,
            "{name}\t{logical}\t{reason}",
            logical = logical.display()
        )?;
    }
    for entry in entries(directory)? {
        if !names.contains(&entry.file_name().to_string_lossy().into_owned())
            && (entry.file_type()?.is_file() || entry.file_type()?.is_symlink())
        {
            fs::remove_file(entry.path())?;
        }
    }
    support::atomic(&directory.join("manifest.tsv"), &manifest)
}
