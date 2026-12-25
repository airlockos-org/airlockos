//! Opaque lab messages exchanged between the controller and disposable.
//! These records confer no admission authority.
use crate::{
    identity::{BootId, GuestName, SourceIdentity},
    runtime::{Result, decode, process::LIMIT, require},
    store_path::StorePath,
};
use serde::{Deserialize, Serialize, de::DeserializeOwned};

/// One offline application build, followed by its committed source archive.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Job {
    /// Fresh controller-generated UUID unique to this request.
    pub nonce: BootId,
    /// Independently selected checkout and lock digest.
    pub source: SourceIdentity,
    /// Personal guest receiving the application selection.
    pub target: GuestName,
}

/// Observed profile followed by opaque archive bytes. All fields are untrusted.
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Candidate {
    /// Registration supplied by dom0, checked against the controller channel.
    pub instance: BootId,
    /// Original request for exact comparison at the controller.
    pub job: Job,
    /// Guest-reported kernel boot identifier.
    pub boot: BootId,
    /// Reported application root, excluding its dependencies.
    pub applications: StorePath,
}

/// Keep raw byte streams separate from the small, strictly decoded record.
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Header<T> {
    /// Type selected by the receiver, never a command line.
    record: T,
    /// Reject truncated or concatenated payloads.
    length: usize,
}

const HEADER_LIMIT: usize = 4096;

/// Leave room for the JSON record, newline and dom0's registration prefix.
pub const BODY_LIMIT: usize = LIMIT - HEADER_LIMIT - 1 - 37;

/// Frame a single nonempty payload within the bounded qrexec transport.
pub fn encode(record: &impl Serialize, body: &[u8]) -> Result<Vec<u8>> {
    let mut bytes = serde_json::to_vec(&Header {
        record,
        length: body.len(),
    })?;
    require(
        bytes.len() <= HEADER_LIMIT && (1..=BODY_LIMIT).contains(&body.len()),
        "invalid worker message size",
    )?;
    bytes.push(b'\n');
    bytes.extend_from_slice(body);
    Ok(bytes)
}

/// Require a complete record and exactly the declared body, without unpacking it.
pub fn split<T: DeserializeOwned>(bytes: &[u8]) -> Result<(T, &[u8])> {
    require(bytes.len() <= LIMIT, "oversized worker message")?;
    let mut parts = bytes.splitn(2, |byte| *byte == b'\n');
    let line = parts.next().unwrap_or_default();
    require(line.len() <= HEADER_LIMIT, "oversized worker header")?;
    let header: Header<T> = decode(line)?;
    let body = parts.next().unwrap_or_default();
    require(
        (1..=BODY_LIMIT).contains(&body.len()) && header.length == body.len(),
        "invalid worker payload",
    )?;
    Ok((header.record, body))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn require_one_bounded_payload_and_a_unique_length() -> Result<()> {
        let mut message = encode(&true, b"a\n\0b")?;
        assert_eq!(split::<bool>(&message)?, (true, &b"a\n\0b"[..]));
        assert!(split::<bool>(&message[..message.len() - 1]).is_err());
        message.push(0);
        assert!(split::<bool>(&message).is_err());
        assert!(split::<bool>(b"{\"record\":true,\"length\":1,\"length\":1}\na").is_err());
        assert!(encode(&true, &[]).is_err());
        Ok(())
    }
}
