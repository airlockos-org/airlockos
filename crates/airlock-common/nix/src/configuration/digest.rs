//! Hash exact source bytes or the established sorted JSON representation of an evaluated record.
use crate::{Error, Result, identity::ConfigurationHash};
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::{
    collections::BTreeMap,
    io::{Read, Write},
    path::Path,
};

/// Fingerprint an evaluated record with the established sorted, ASCII JSON encoding.
/// Stream the record into the digest, avoiding an intermediate string for each subtree.
pub fn record_digest(value: &Value) -> Result<ConfigurationHash> {
    let mut hash = Sha256::new();
    write_record(&mut hash, value).map_err(|source| Error::Json {
        path: "canonical configuration".into(),
        source,
    })?;
    format!("{digest:x}", digest = hash.finalize()).parse()
}

// Protected review records use Python-style spacing and UTF-16 escapes.
// Serde owns quoting, control characters and number formatting.
fn write_string(hash: &mut Sha256, text: &str) -> serde_json::Result<()> {
    if text.is_ascii() {
        return serde_json::to_writer(hash, text);
    }

    for unit in serde_json::to_string(text)?.encode_utf16() {
        if unit < 128 {
            hash.update([unit as u8]);
        } else {
            write!(hash, "\\u{unit:04x}").expect("digest writes are infallible");
        }
    }
    Ok(())
}

fn write_record(hash: &mut Sha256, value: &Value) -> serde_json::Result<()> {
    match value {
        Value::String(text) => write_string(hash, text)?,
        Value::Array(values) => {
            hash.update(b"[");
            for (index, item) in values.iter().enumerate() {
                if index > 0 {
                    hash.update(b", ");
                }
                write_record(hash, item)?;
            }
            hash.update(b"]");
        }
        Value::Object(fields) => {
            hash.update(b"{");
            // Keep ordering independent of serde_json's preserve_order feature.
            let sorted: BTreeMap<_, _> = fields.iter().collect();
            for (index, (key, item)) in sorted.into_iter().enumerate() {
                if index > 0 {
                    hash.update(b", ");
                }
                write_string(hash, key)?;
                hash.update(b": ");
                write_record(hash, item)?;
            }
            hash.update(b"}");
        }
        _ => serde_json::to_writer(hash, value)?,
    }
    Ok(())
}

/// Hash exactly the supplied bytes, without changing whitespace or JSON ordering.
pub fn content_hash(bytes: &[u8]) -> ConfigurationHash {
    format!("{hash:x}", hash = Sha256::digest(bytes))
        .parse()
        .expect("SHA-256 produces lowercase hexadecimal")
}

/// Stream an artifact digest; the caller must supply a stable, authenticated file snapshot.
pub fn file_hash(path: &Path) -> Result<ConfigurationHash> {
    let mut input = std::fs::File::open(path)
        .map_err(|e| crate::error::io_error("open configuration artifact", path, e))?;
    let mut hash = Sha256::new();
    let mut buffer = [0; 65536];
    loop {
        let count = input
            .read(&mut buffer)
            .map_err(|e| crate::error::io_error("hash configuration artifact", path, e))?;
        if count == 0 {
            break;
        }
        hash.update(&buffer[..count]);
    }
    format!("{hash:x}", hash = hash.finalize()).parse()
}
