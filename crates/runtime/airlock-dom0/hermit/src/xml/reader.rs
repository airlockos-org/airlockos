//! Check complete XML structure before inserting a command into the original bytes.

use super::*;
use quick_xml::{
    Reader,
    events::{BytesStart, Event},
};
use std::collections::BTreeMap;

pub(super) type Attributes = BTreeMap<String, String>;

/// The insertion point is private and comes only from a fully checked OS section.
pub(super) struct Checked<'a> {
    // Immutable original bytes before the OS closing tag.
    before: &'a str,
    // Remainder of the upstream domain, including that closing tag.
    after: &'a str,
}

impl Checked<'_> {
    pub(super) fn bind(self, command: &str) -> String {
        let Self { before, after } = self;
        let escaped = quick_xml::escape::escape(command);
        format!("{before}<cmdline>{escaped}</cmdline>{after}")
    }
}

fn attributes(tag: &BytesStart<'_>, reader: &Reader<&[u8]>) -> Result<Attributes> {
    let mut attributes = Attributes::new();
    for attr in tag.attributes() {
        let attr = attr?;
        let key = std::str::from_utf8(attr.key.as_ref())?.to_owned();
        let value = attr
            .decoded_and_normalized_value(quick_xml::XmlVersion::Implicit1_0, reader.decoder())?;
        ensure!(
            attributes.insert(key, value.into_owned()).is_none(),
            "duplicate Hermit XML attribute"
        );
    }
    Ok(attributes)
}

/// Scalar settings require exactly one text event and a matching closing tag.
/// An empty duplicate, nested child or split value cannot count as a valid setting.
fn scalar(reader: &mut Reader<&[u8]>, name: &str, empty: bool) -> Result<String> {
    ensure!(!empty, "empty Hermit XML setting");
    let Event::Text(text) = reader.read_event()? else {
        anyhow::bail!("missing Hermit XML value")
    };
    ensure!(
        matches!(reader.read_event()?, Event::End(end) if end.name().as_ref() == name.as_bytes()),
        "ambiguous Hermit XML value"
    );
    Ok(text.decode()?.into_owned())
}

#[derive(Default)]
struct Document {
    // Open containers only. Scalars are consumed in full at their opening tag.
    path: Vec<String>,
    // Checked settings and device fields, including duplicates.
    counts: Elements,
    // Byte offset immediately before the OS closing tag.
    insertion: Option<usize>,
    // At most one Qubes device list can supply attachment evidence.
    devices: bool,
}

impl Document {
    fn element(
        &mut self,
        reader: &mut Reader<&[u8]>,
        tag: &BytesStart<'_>,
        empty: bool,
        contract: &Contract<'_>,
    ) -> Result<()> {
        let name = String::from_utf8(tag.name().as_ref().to_vec())?;
        let attrs = attributes(tag, reader)?;
        let path = self.path.as_slice();
        ensure!(
            !path.is_empty() || (self.counts.domain == 0 && name == "domain"),
            "unexpected Hermit XML root"
        );
        ensure!(
            !matches!(
                name.as_str(),
                "initrd"
                    | "hostdev"
                    | "cmdline"
                    | "loader"
                    | "maxMemory"
                    | "emulator"
                    | "graphics"
                    | "video"
                    | "sound"
                    | "filesystem"
                    | "redirdev"
            ),
            "unsupported Hermit XML device or boot option"
        );
        if path == ["domain", "devices", "disk"] {
            ensure!(empty, "nested Hermit disk option");
            return contract.device.disk(&name, &attrs, &mut self.counts);
        }
        if path == ["domain", "devices", "interface"] {
            ensure!(empty, "nested Hermit network option");
            return contract.device.interface(&name, &attrs, &mut self.counts);
        }
        match name.as_str() {
            "kernel" | "memory" | "currentMemory" | "vcpu" => {
                return self.setting(&name, &attrs, &scalar(reader, &name, empty)?, contract);
            }
            "type" if path == ["domain", "os"] => {
                let get = |key: &str| attrs.get(key).map(String::as_str);
                ensure!(
                    attrs.len() == 2
                        && get("arch") == Some("x86_64")
                        && get("machine") == Some("xenpvh")
                        && scalar(reader, &name, empty)? == "xenpvh",
                    "Hermit requires x86_64 PVH"
                );
                self.counts.pvh += 1;
                return Ok(());
            }
            _ => self.container(&name, &attrs, empty, contract)?,
        }
        if !empty {
            self.path.push(name);
        }
        Ok(())
    }

    /// Preserve unrelated upstream containers without letting them supply boot fields.
    fn container(
        &mut self,
        name: &str,
        attrs: &Attributes,
        empty: bool,
        contract: &Contract<'_>,
    ) -> Result<()> {
        let path = self.path.as_slice();
        ensure!(path.len() < 128, "Hermit XML nesting exceeds limit");
        let get = |key: &str| attrs.get(key).map(String::as_str);
        match name {
            "domain" => {
                ensure!(
                    !empty && path.is_empty() && get("type") == Some("xen"),
                    "Hermit requires a Xen domain"
                );
                self.counts.domain += 1;
            }
            "os" => {
                ensure!(!empty && path == ["domain"], "unexpected Hermit OS node");
                self.counts.os += 1;
            }
            "devices" => {
                ensure!(
                    !self.devices && path == ["domain"],
                    "unexpected Hermit devices section"
                );
                self.devices = true;
            }
            "interface" => {
                ensure!(
                    !empty
                        && matches!(contract.device, Device::Network(_))
                        && path == ["domain", "devices"]
                        && attrs.len() == 1
                        && get("type") == Some("ethernet"),
                    "undeclared Hermit interface"
                );
                self.counts.interface += 1;
            }
            "disk" => {
                ensure!(
                    !empty
                        && matches!(contract.device, Device::Scratch(_))
                        && path == ["domain", "devices"]
                        && attrs.len() == 2
                        && get("type") == Some("block")
                        && get("device") == Some("disk"),
                    "undeclared or incompatible Hermit scratch disk"
                );
                self.counts.disk += 1;
            }
            _ => {}
        }
        Ok(())
    }

    fn setting(
        &mut self,
        name: &str,
        attrs: &Attributes,
        value: &str,
        contract: &Contract<'_>,
    ) -> Result<()> {
        match name {
            "kernel" => {
                ensure!(
                    self.path == ["domain", "os"]
                        && attrs.is_empty()
                        && value == contract.artifact.executable.as_str(),
                    "Hermit kernel substitution"
                );
                self.counts.kernel += 1;
            }
            "memory" | "currentMemory" => {
                ensure!(
                    self.path == ["domain"]
                        && attrs.len() == 1
                        && attrs.get("unit").map(String::as_str) == Some("MiB"),
                    "Hermit memory must use MiB"
                );
                ensure!(
                    value.parse::<u64>()? == contract.memory,
                    "Hermit XML memory differs"
                );
                if name == "memory" {
                    self.counts.memory += 1;
                } else {
                    self.counts.current += 1;
                }
            }
            "vcpu" => {
                ensure!(
                    self.path == ["domain"]
                        && attrs
                            .iter()
                            .all(|(key, value)| key == "placement" && value == "static")
                        && value == "1",
                    "unsupported Hermit CPU configuration"
                );
                self.counts.cpu += 1;
            }
            _ => anyhow::bail!("unsupported Hermit setting"),
        }
        Ok(())
    }
}

pub(super) fn validate<'a>(xml: &'a str, contract: &Contract<'_>) -> Result<Checked<'a>> {
    ensure!(xml.len() <= 1024 * 1024, "invalid Hermit boot inputs");
    let mut reader = Reader::from_str(xml);
    let mut doc = Document::default();
    loop {
        let offset = reader.buffer_position();
        match reader.read_event()? {
            Event::Start(tag) => doc.element(&mut reader, &tag, false, contract)?,
            Event::Empty(tag) => doc.element(&mut reader, &tag, true, contract)?,
            Event::Text(text) => {
                if doc.path.is_empty()
                    || matches!(
                        doc.path.last().map(String::as_str),
                        Some("interface" | "disk")
                    )
                {
                    ensure!(
                        text.decode()?.trim().is_empty(),
                        "unexpected Hermit XML text"
                    );
                }
            }
            Event::End(tag) => {
                if tag.name().as_ref() == b"os" {
                    doc.insertion = Some(usize::try_from(offset)?);
                }
                doc.path.pop().context("unbalanced Hermit XML")?;
            }
            Event::DocType(_) | Event::GeneralRef(_) | Event::CData(_) => {
                anyhow::bail!("unsupported Hermit XML encoding")
            }
            Event::Eof => break,
            _ => {}
        }
    }
    ensure!(
        doc.path.is_empty() && contract.device.complete(contract.artifact, &doc.counts),
        "incomplete Hermit XML"
    );
    let (before, after) = xml
        .split_at_checked(doc.insertion.context("missing Hermit OS node")?)
        .context("invalid Hermit OS position")?;
    Ok(Checked { before, after })
}
