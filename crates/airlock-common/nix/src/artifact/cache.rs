//! Nix caches each package's canonical tar bytes separately from VM identities and pool placement.
//! Index identities describe the concatenated fragments, so changing physical segments cannot invalidate them.

use super::util::*;
use crate::{identity::FileHash, runtime::process::OwnedChild};
use anyhow::{Context, Result, ensure};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::{
    collections::BTreeMap,
    ffi::OsStr,
    fs::{self, File},
    io::{self, Read, Seek, Write},
    path::{Path, PathBuf},
    process::{Command, Stdio},
};

pub use airlock_store_packer::{Fragment, fragment, pack};

/// Common EROFS metadata before injecting a VM's private builder identity.
#[derive(Clone, Deserialize, Serialize)]
pub struct Index {
    /// Version of the build-time index representation.
    pub schema: String,
    /// Identity of all logical fragment offsets, lengths and digests.
    pub layout_sha256: String,
    /// SHA-256 of the EROFS metadata image.
    pub sha256: String,
}

// Preserve the original pool layout digest's sorted JSON and Python-compatible separators.
fn canonical_json(value: &Value) -> Result<String> {
    Ok(match value {
        Value::Array(items) => format!(
            "[{items}]",
            items = items
                .iter()
                .map(canonical_json)
                .collect::<Result<Vec<_>>>()?
                .join(", ")
        ),
        Value::Object(items) => format!(
            "{{{items}}}",
            items = items
                .iter()
                .map(|(key, value)| Ok(format!(
                    "{key}: {value}",
                    key = serde_json::to_string(key)?,
                    value = canonical_json(value)?
                )))
                .collect::<Result<Vec<_>>>()?
                .join(", ")
        ),
        _ => serde_json::to_string(value)?,
    })
}

/// Mount-independent fields committed by a view's cache identity.
#[derive(Deserialize, Serialize)]
pub struct LogicalLayout {
    /// Size of the complete logical tar stream.
    pub logical_size: u64,
    /// Ordered byte ranges with their object identities and digests.
    pub extents: Vec<LogicalExtent>,
}

/// Identity and virtual range of a tar fragment, independent of its backing segment.
#[derive(Deserialize, Serialize)]
pub struct LogicalExtent {
    /// Store object name or the shared tar terminator.
    pub object: String,
    /// Checksum of the fragment that occupies this range.
    pub object_sha256: FileHash,
    /// Starting byte address in the concatenated logical stream.
    pub logical_offset: u64,
    /// Length of the tar fragment, including its headers and padding.
    pub length: u64,
}

/// Hash logical tar layout using the original sorted JSON encoding.
pub fn layout_hash(layout: &LogicalLayout) -> Result<String> {
    Ok(hex(&Sha256::digest(canonical_json(
        &serde_json::to_value(layout)?,
    )?)))
}

/// Read the identity of a separately cached index; consumers must also check its file checksum.
pub fn index(directory: &Path) -> Result<Index> {
    let value: Index = serde_json::from_reader(File::open(directory.join("metadata.json"))?)?;
    ensure!(
        value.schema == "airlock.store-index.v1",
        "unsupported cached index"
    );
    airlock_store_packer::validate_digest(&value.layout_sha256)?;
    airlock_store_packer::validate_digest(&value.sha256)?;
    ensure!(
        fs::symlink_metadata(directory.join("store.erofs"))?.is_file(),
        "cached index is not a regular file"
    );
    Ok(value)
}

/// Two end-of-archive blocks are part of both the logical identity and the index input.
const TAR_END: [u8; 1024] = [0; 1024];

/// Verify each immutable store fragment before exposing it to mkfs. Rewind the
/// same open handle so the second pass cannot follow a replaced path.
fn send_fragment(path: &Path, size: u64, checksum: &str, output: &mut impl Write) -> Result<()> {
    let mut input = File::open(path)?;
    let mut digest = Sha256::new();
    let count = io::copy(&mut input, &mut digest)?;
    ensure!(
        count == size && hex(&digest.finalize()) == checksum,
        "cached fragment checksum mismatch"
    );

    input.rewind()?;
    ensure!(
        io::copy(&mut input.take(size), output)? == size,
        "short cached fragment"
    );
    Ok(())
}

/// Feed the verified fragments directly to mkfs instead of materializing
/// a second full VM closure for every concurrent index builder.
fn make_index(
    mkfs: &OsStr,
    uuid: &str,
    destination: &Path,
    objects: &[(PathBuf, Fragment)],
) -> Result<()> {
    let mut child = OwnedChild(
        Command::new(mkfs)
            .args(["--quiet", "--tar=i", "-T", "1", "-U", uuid])
            .arg(destination)
            .stdin(Stdio::piped())
            .stdout(Stdio::null())
            .spawn()
            .context("start cached EROFS index builder")?,
    );

    let mut stdin = child
        .0
        .stdin
        .take()
        .context("missing index builder input")?;
    for (path, value) in objects {
        send_fragment(path, value.size, &value.sha256, &mut stdin)
            .with_context(|| format!("indexing {path}", path = path.display()))?;
    }
    stdin.write_all(&TAR_END)?;
    drop(stdin);

    let status = child.0.wait()?;
    ensure!(
        status.success(),
        "cached EROFS index builder exited with {status}"
    );
    Ok(())
}

/// Build one reproducible EROFS index from an exact, sorted closure and its cached package fragments.
/// The manifest maps logical store roots to fragment directories.
/// Physical pool placement and builder registrations never enter this derivation.
pub fn build_index(manifest: &Path, output: &Path, mkfs: &OsStr) -> Result<Index> {
    let fragments: BTreeMap<String, PathBuf> = serde_json::from_reader(File::open(manifest)?)?;
    ensure!(!fragments.is_empty(), "cannot index an empty closure");

    fs::create_dir(output)?;
    let mut objects = Vec::with_capacity(fragments.len());
    let mut extents = Vec::new();
    let mut offset = 0u64;

    for (logical, directory) in fragments {
        let value = fragment(&directory, &logical)?;
        extents.push(LogicalExtent {
            object: entry(&logical)?.into(),
            object_sha256: value.sha256.parse()?,
            logical_offset: offset,
            length: value.size,
        });
        offset = offset
            .checked_add(value.size)
            .context("cached layout overflow")?;
        objects.push((directory.join("object.tar"), value));
    }

    extents.push(LogicalExtent {
        object: ".tar-eof".into(),
        object_sha256: hex(&Sha256::digest(TAR_END)).parse()?,
        logical_offset: offset,
        length: TAR_END.len() as u64,
    });
    let key = layout_hash(&LogicalLayout {
        logical_size: offset
            .checked_add(TAR_END.len() as u64)
            .context("cached layout overflow")?,
        extents,
    })?;
    let uuid = format!(
        "{a}-{b}-{c}-{d}-{e}",
        a = &key[..8],
        b = &key[8..12],
        c = &key[12..16],
        d = &key[16..20],
        e = &key[20..32]
    );

    make_index(mkfs, &uuid, &output.join("store.erofs"), &objects)?;

    let value = Index {
        schema: "airlock.store-index.v1".into(),
        layout_sha256: key,
        sha256: hash(&output.join("store.erofs"))?,
    };
    fs::write(output.join("metadata.json"), serde_json::to_vec(&value)?)?;
    Ok(value)
}

#[test]
fn index_rejects_invalid_fragments_before_forwarding_any_of_their_bytes() -> Result<()> {
    let directory = tempfile::tempdir()?;
    let path = directory.path().join("object.tar");
    fs::write(&path, b"first")?;
    let checksum = hash(&path)?;
    let mut bytes = Vec::new();

    send_fragment(&path, 5, &checksum, &mut bytes)?;
    assert!(send_fragment(&path, 6, &checksum, &mut bytes).is_err());
    fs::write(&path, b"other")?;
    assert!(send_fragment(&path, 5, &checksum, &mut bytes).is_err());
    assert_eq!(bytes, b"first");
    Ok(())
}
