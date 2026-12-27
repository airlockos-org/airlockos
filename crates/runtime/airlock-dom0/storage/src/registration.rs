//! Exact Nix dump records shared by image creation, host boot and builder admission.
//! Merging equivalent objects preserves the first record's original bytes.
use crate::fs::{entry, hex};
use airlock_nix_core::artifact::protocol::Object;
use anyhow::{Context, Result, ensure};
use std::collections::{BTreeMap, BTreeSet};

/// Parsed registration record preserving Nix's exact dump/load representation.
#[derive(Clone)]
pub(super) struct Registration {
    // Exact record text, including informational deriver and hash encoding.
    pub(super) text: String,
    // Canonical hexadecimal NAR hash used to compare registrations.
    digest: String,
    // Uncompressed NAR size supplied to Nix's validity database.
    size: u64,
    // Complete set of referenced store roots, including self references.
    pub(super) references: BTreeSet<String>,
}

impl Registration {
    /// Read Nix's registered uncompressed size for observation without changing registration.
    pub(super) fn nar_size(&self) -> u64 {
        self.size
    }
}

pub(super) fn parse(source: &str) -> Result<BTreeMap<String, Registration>> {
    let lines: Vec<_> = source.lines().collect();
    let mut offset = 0;
    let mut output = BTreeMap::new();
    while offset < lines.len() {
        ensure!(lines.len() - offset >= 5, "truncated Nix registration");
        let path = lines[offset];
        entry(path)?;
        let raw_hash = lines[offset + 1];
        let digest = if let Some(encoded) = raw_hash.strip_prefix("sha256:") {
            ensure!(encoded.len() == 52, "invalid Nix hash length");
            let alphabet = b"0123456789abcdfghijklmnpqrsvwxyz";
            let mut bytes = [0u8; 32];
            for character in encoded.bytes() {
                let mut carry = alphabet
                    .iter()
                    .position(|b| *b == character)
                    .context("invalid Nix base32 hash")? as u16;
                for byte in &mut bytes {
                    carry += *byte as u16 * 32;
                    *byte = carry as u8;
                    carry >>= 8;
                }
                ensure!(carry == 0, "Nix hash exceeds SHA256 width");
            }
            hex(&bytes)
        } else {
            ensure!(
                raw_hash.len() == 64
                    && raw_hash
                        .bytes()
                        .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)),
                "invalid registration hash"
            );
            raw_hash.to_owned()
        };
        let size = lines[offset + 2].parse()?;
        let count: usize = lines[offset + 4].parse()?;
        let end = offset
            .checked_add(5)
            .and_then(|n| n.checked_add(count))
            .context("registration count overflow")?;
        ensure!(end <= lines.len(), "truncated registration references");
        let references = lines[offset + 5..end]
            .iter()
            .map(|path| {
                entry(path)?;
                Ok((*path).to_owned())
            })
            .collect::<Result<BTreeSet<_>>>()?;
        let record = Registration {
            text: format!("{}\n", lines[offset..end].join("\n")),
            digest,
            size,
            references,
        };
        ensure!(
            output.insert(path.to_owned(), record).is_none(),
            "duplicate registration path"
        );
        offset = end;
    }
    ensure!(!output.is_empty(), "empty Nix registration");
    ensure!(
        output
            .values()
            .all(|r| r.references.iter().all(|path| output.contains_key(path))),
        "registration is not reference-complete"
    );
    Ok(output)
}

/// Cross-check the unchanged Nix dump/load bytes against the negotiated object inventory.
/// Nix owns hash-format conversion; this does not implement another Nix hash codec.
pub(super) fn verify_inventory(source: &str, objects: &BTreeMap<String, &Object>) -> Result<()> {
    let records = parse(source)?;
    ensure!(
        records.keys().eq(objects.keys()),
        "build registration paths differ from inventory"
    );
    let ordered: Vec<_> = objects.iter().collect();
    for chunk in ordered.chunks(128) {
        let converted = super::exec::image::hashes(
            chunk.iter().map(|(_, obj)| obj.identity.nar_hash.as_str()),
        )?;
        let hashes: Vec<_> = converted.lines().collect();
        ensure!(
            hashes.len() == chunk.len(),
            "incomplete Nix hash conversion"
        );
        for ((path, object), hash) in chunk.iter().zip(hashes) {
            let registered = records.get(*path).context("missing registration path")?;
            let references: BTreeSet<_> = object
                .identity
                .references
                .iter()
                .map(|path| path.as_str())
                .collect();
            ensure!(
                registered.digest == hash
                    && registered.size == object.identity.nar_size
                    && registered
                        .references
                        .iter()
                        .map(String::as_str)
                        .eq(references),
                "build registration differs from Nix object metadata"
            );
        }
    }
    Ok(())
}

pub(super) fn merge(inputs: &[&str]) -> Result<String> {
    let mut output: BTreeMap<String, Registration> = BTreeMap::new();
    for input in inputs {
        for (path, record) in parse(input)? {
            if let Some(old) = output.get(&path) {
                ensure!(
                    old.digest == record.digest
                        && old.size == record.size
                        && old.references == record.references,
                    "conflicting Nix registration: {path}"
                );
            } else {
                output.insert(path, record);
            }
        }
    }
    Ok(output.values().map(|r| r.text.as_str()).collect())
}

pub(super) fn reference_closure(
    records: &BTreeMap<String, Registration>,
    roots: &BTreeSet<String>,
) -> Result<BTreeSet<String>> {
    let mut needed = BTreeSet::new();
    let mut pending: Vec<_> = roots.iter().cloned().collect();
    while let Some(path) = pending.pop() {
        if needed.insert(path.clone()) {
            pending.extend(
                records
                    .get(&path)
                    .with_context(|| format!("unregistered upper reference: {path}"))?
                    .references
                    .iter()
                    .cloned(),
            );
        }
    }
    Ok(needed)
}

/// A successor must keep the exact existing records, including the informational
/// deriver. Comparing the parsed records avoids reserializing two full closures.
pub(super) fn require_extension(
    previous: &str,
    next: &BTreeMap<String, Registration>,
) -> Result<()> {
    for (path, old) in parse(previous)? {
        ensure!(
            next.get(&path)
                .is_some_and(|record| record.text == old.text),
            "builder successor drops previous registrations"
        );
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn additive_registration_preserves_original_bytes_and_ignores_order() -> Result<()> {
        let record = |name, deriver| {
            format!(
                "/nix/store/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa-{name}\n{hash}\n42\n{deriver}\n0\n",
                hash = "0".repeat(64)
            )
        };
        let original = record("source", "");
        let equivalent = record("source", "another-deriver");
        let addition = record("added", "");
        let merged = merge(&[&original, &equivalent, &addition])?;
        require_extension(&original, &parse(&merged)?)?;
        assert!(require_extension(&original, &parse(&equivalent)?).is_err());
        assert!(require_extension(&original, &parse(&addition)?).is_err());
        Ok(())
    }
}
