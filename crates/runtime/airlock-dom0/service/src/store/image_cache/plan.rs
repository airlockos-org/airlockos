//! Physical placement for the initial guest pool. Only exact ordered fragment inputs determine
//! reuse in Nix. Package names and references are hints for keeping unrelated edits local.

use super::super::{builder, fs::*};
use airlock_nix_core::artifact::cache;
use anyhow::{Context, Result, ensure};
use std::{
    collections::{BTreeMap, BTreeSet},
    fs,
    path::{Path, PathBuf},
};

type Edges<'a> = BTreeMap<&'a str, Vec<&'a str>>;

// Registration graphs can contain cycles, including self references.
fn reachable<'a>(edges: &Edges<'a>, mut pending: Vec<&'a str>) -> BTreeSet<&'a str> {
    let mut seen = BTreeSet::new();
    while let Some(path) = pending.pop() {
        if seen.insert(path)
            && let Some(neighbours) = edges.get(path)
        {
            pending.extend(neighbours);
        }
    }
    seen
}

/// The final closure is the builder union. Visit runtime closures first, in VM order, to keep
/// packages used together close together without letting source edits shift large dependencies.
pub(in super::super) fn plan(
    fragments: &Path,
    closures: &Path,
    registration: &Path,
) -> Result<Vec<Vec<String>>> {
    const LARGE: u64 = 128 * 1024 * 1024;
    let directories: BTreeMap<String, PathBuf> = read(fragments)?;
    let mut closures: Vec<BTreeSet<String>> = read(closures)?;
    let union = closures.pop().context("missing builder closure")?;
    let records = builder::registration(&fs::read_to_string(registration)?)?;
    ensure!(
        directories.keys().eq(records.keys()) && union.iter().eq(records.keys()),
        "segment inputs differ from builder registration"
    );

    let mut dependencies = Edges::new();
    let mut dependents = Edges::new();
    let mut volatile = Vec::new();
    let mut sources = BTreeSet::new();
    let mut versioned = BTreeSet::new();
    for (path, record) in &records {
        let path = path.as_str();
        let (_, name) = entry(path)?
            .split_once('-')
            .context("missing package name")?;
        if name == "source" {
            sources.insert(path);
        }
        if name.contains("airlock") || name == "source" {
            volatile.push(path);
        }
        if name
            .as_bytes()
            .windows(2)
            .any(|pair| pair[0] == b'-' && pair[1].is_ascii_digit())
        {
            versioned.insert(path);
        }
        for reference in &record.references {
            dependencies.entry(path).or_default().push(reference);
            dependents.entry(reference).or_default().push(path);
        }
    }

    // Keep large packages and their dependencies together even for unversioned toolchains.
    let affected = reachable(&dependents, volatile);
    let mut roots = Vec::new();
    let mut sizes = BTreeMap::new();
    for (path, directory) in &directories {
        let path = path.as_str();
        let size = cache::fragment(directory, path)?.size;
        sizes.insert(path, size);
        if size >= LARGE || (versioned.contains(path) && !affected.contains(path)) {
            roots.push(path);
        }
    }
    let stable = reachable(&dependencies, roots);

    let mut packages = Vec::new();
    let mut applications = Vec::new();
    let mut build_sources = Vec::new();
    let mut seen = BTreeSet::new();
    let runtime_count = closures.len();
    closures.push(union);
    for (i, closure) in closures.iter().enumerate() {
        for path in closure {
            let path = path.as_str();
            ensure!(
                sizes.contains_key(path),
                "guest package missing from builder union"
            );
            if !seen.insert(path) {
                continue;
            }
            if stable.contains(path) {
                packages.push(path);
            } else if i == runtime_count && sources.contains(path) {
                build_sources.push(path);
            } else {
                applications.push(path);
            }
        }
    }

    let mut segments = Vec::new();
    for group in [packages, applications, build_sources] {
        let mut members = Vec::new();
        let mut end = 0u64;
        for path in group {
            let size = sizes[path];
            let mut offset = end
                .checked_next_multiple_of(ALIGNMENT)
                .context("segment offset overflow")?;
            if !members.is_empty() && size > SEGMENT_TARGET.saturating_sub(offset) {
                segments.push(std::mem::take(&mut members));
                offset = 0;
            }
            members.push(path.to_owned());
            end = offset.checked_add(size).context("segment size overflow")?;
        }
        if !members.is_empty() {
            segments.push(members);
        }
    }
    Ok(segments)
}
