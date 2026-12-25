//! Inspect libvirt's live Xen inventory. Accept replay only for the expected
//! domain instance, exact frontend, read-only flag and backing device.

use anyhow::{Context, Result, ensure};
use quick_xml::{
    Reader,
    events::{BytesStart, Event},
};
use std::{
    collections::BTreeMap,
    num::NonZeroU32,
    path::{Path, PathBuf},
};

/// Mirror the upstream Qubes block script for a dom0-owned immutable disk.
pub fn attachment(slot: &str, path: &Path) -> Result<String> {
    ensure!(
        slot.len() == 4 && slot.starts_with("xvd") && slot.as_bytes()[3].is_ascii_lowercase(),
        "invalid Xen frontend"
    );
    let source = quick_xml::escape::escape(path.to_str().context("invalid block path")?);
    Ok(format!(
        r#"<disk type="block" device="disk">
      <driver name="phy" type="raw"/>
      <source dev="{source}"/>
      <script path="/etc/xen/scripts/qubes-block"/>
      <target dev="{slot}" bus="xen"/>
      <readonly/>
    </disk>"#
    ))
}

/// Preserve unknown disks as occupied slots. Never replace or unplug one.
#[derive(Default)]
struct Disk {
    // Frontend in the guest.
    slot: Option<String>,
    // Dom0 source, absent for unsupported kinds.
    source: Option<PathBuf>,
    // Explicit read-only marker required even when the mapper is immutable.
    readonly: bool,
    // Foreign backend domains cannot identify a dom0 disk by path.
    foreign: bool,
}

/// One complete libvirt snapshot, indexed by unique Xen frontend.
pub struct Inventory(BTreeMap<String, Disk>);

/// Extract a single attribute, unescaping XML entities before comparison.
fn attribute(tag: &BytesStart<'_>, name: &[u8]) -> Result<Option<String>> {
    Ok(tag
        .try_get_attribute(name)?
        .map(|attr| {
            attr.decoded_and_normalized_value(quick_xml::XmlVersion::Implicit1_0, tag.decoder())
                .map(|s| s.into_owned())
        })
        .transpose()?)
}

impl Inventory {
    /// Check the Xen ID against Qubes and reject duplicate destinations.
    pub fn read(xml: &str, guest: &str, expected: NonZeroU32) -> Result<Self> {
        let mut reader = Reader::from_str(xml);
        reader.config_mut().expand_empty_elements = true;
        let mut stack = Vec::<Vec<u8>>::new();
        let mut disks = BTreeMap::new();
        let mut disk = None::<Disk>;
        let mut name = String::new();
        let mut id = None;
        loop {
            match reader.read_event()? {
                Event::Start(tag) => {
                    stack.push(tag.name().as_ref().to_vec());
                    let path = stack.iter().map(Vec::as_slice).collect::<Vec<_>>();
                    match path.as_slice() {
                        [b"domain"] => {
                            ensure!(id.is_none(), "duplicate domain");
                            id = Some(
                                attribute(&tag, b"id")?
                                    .context("inactive Xen VM")?
                                    .parse::<NonZeroU32>()?,
                            );
                        }
                        [b"domain", b"devices", b"disk"] => disk = Some(Disk::default()),
                        [b"domain", b"devices", b"disk", field] => {
                            let d = disk.as_mut().context("missing Xen disk")?;
                            match *field {
                                b"target" => d.slot = attribute(&tag, b"dev")?,
                                b"source" => d.source = attribute(&tag, b"dev")?.map(PathBuf::from),
                                b"readonly" => d.readonly = true,
                                b"backenddomain" => d.foreign = true,
                                _ => {}
                            }
                        }
                        _ => {}
                    }
                }
                Event::Text(text) if stack.len() == 2 && stack[1] == b"name" => {
                    name.push_str(&text.decode()?)
                }
                Event::End(_) => {
                    if stack.len() == 3
                        && stack[2] == b"disk"
                        && let Some(mut item) = disk.take()
                    {
                        let slot = item.slot.take().context("unnamed Xen disk")?;
                        ensure!(disks.insert(slot, item).is_none(), "duplicate Xen disk");
                    }
                    stack.pop().context("unexpected Xen closing tag")?;
                }
                Event::Eof => break,
                _ => {}
            }
        }
        ensure!(
            stack.is_empty() && name == guest && id == Some(expected),
            "Xen guest instance changed"
        );
        Ok(Self(disks))
    }

    /// The whole pair must be free. Unknown disk kinds still occupy their slots.
    pub fn vacant(&self, (index, data): (&str, &str)) -> bool {
        !self.0.contains_key(index) && !self.0.contains_key(data)
    }

    /// Return only dom0-backed, read-only sources. An incompatible disk is never vacant.
    pub fn readonly_source(&self, slot: &str) -> Result<Option<&Path>> {
        let Some(actual) = self.0.get(slot) else {
            return Ok(None);
        };
        ensure!(
            actual.readonly && !actual.foreign,
            "Xen device conflict at {slot}"
        );
        Ok(Some(
            actual
                .source
                .as_deref()
                .with_context(|| format!("missing source at {slot}"))?,
        ))
    }

    /// False means vacant. A conflict always aborts the operation.
    pub fn attached(&self, slot: &str, path: &Path) -> Result<bool> {
        let Some(actual) = self.readonly_source(slot)? else {
            return Ok(false);
        };
        ensure!(actual == path, "Xen device conflict at {slot}");
        Ok(true)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A different VM instance, writable attachment or backend cannot count as a replay.
    #[test]
    fn replay_requires_exact_read_only_disk() -> Result<()> {
        let path = Path::new("/dev/mapper/airlock");
        let disk = attachment("xvdg", path)?;
        let xml = format!("<domain id='8'><name>usr-home</name><devices>{disk}</devices></domain>");
        let read = |s: &str| Inventory::read(s, "usr-home", NonZeroU32::new(8).unwrap());
        assert!(read(&xml)?.attached("xvdg", path)?);
        assert!(!read(&xml)?.vacant(("xvdg", "xvdh")));
        assert!(!read(&xml)?.vacant(("xvdi", "xvdg")));
        assert!(read(&xml)?.vacant(("xvdi", "xvdj")));
        assert!(!read(&xml)?.attached("xvdh", path)?);
        assert!(read(&xml.replace("id='8'", "id='9'")).is_err());
        assert!(
            read(&xml.replace("<readonly/>", ""))?
                .attached("xvdg", path)
                .is_err()
        );
        assert!(
            read(&xml.replace("airlock", "foreign"))?
                .attached("xvdg", path)
                .is_err()
        );
        Ok(())
    }
}
