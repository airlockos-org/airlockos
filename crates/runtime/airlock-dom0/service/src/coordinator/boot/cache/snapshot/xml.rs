//! Bounded Qubes XML decoding and deterministic serialization.

use super::*;
use quick_xml::{Reader, events::Event};
use std::io::Read;

#[derive(Clone)]
pub(super) struct Node {
    /// XML element name from Qubes' saved configuration.
    pub(super) tag: String,
    /// Unescaped attribute values, sorted independently of XML formatting.
    pub(super) attrs: BTreeMap<String, String>,
    /// Trimmed element text; formatting whitespace carries no configuration meaning.
    pub(super) text: String,
    /// Ordered XML children before canonicalization and runtime-field filtering.
    pub(super) children: Vec<Node>,
}

/// Canonical XML tuple used by saved boot fingerprints.
#[derive(Clone, serde::Serialize)]
pub(super) struct CanonicalNode<'a>(
    /// Element name from the saved Qubes configuration.
    pub(super) &'a str,
    /// Unescaped attributes in lexical key order.
    pub(super) Vec<(&'a String, &'a String)>,
    /// Text with formatting whitespace removed.
    pub(super) &'a str,
    /// Children sorted by their encoded representation.
    pub(super) Vec<CanonicalNode<'a>>,
);

impl Node {
    pub(super) fn optional(&self, tag: &str) -> Result<Option<&Node>> {
        let mut nodes = self.children.iter().filter(|node| node.tag == tag);
        let first = nodes.next();
        ensure!(nodes.next().is_none(), "duplicate Qubes section {tag}");
        Ok(first)
    }

    /// Reject ambiguous keyed sections before filtering or sorting their entries.
    pub(super) fn unique_names(&self) -> Result<()> {
        let mut seen = BTreeSet::new();
        for child in &self.children {
            let key = child.attr("name")?;
            ensure!(
                !key.is_empty() && seen.insert(key),
                "empty or duplicate {tag} entry: {key}",
                tag = self.tag
            );
        }
        Ok(())
    }

    pub(super) fn child(&self, tag: &str) -> Result<&Node> {
        self.optional(tag)?
            .context("incomplete Qubes configuration; use recovery")
    }

    pub(super) fn attr(&self, key: &str) -> Result<&str> {
        self.attrs
            .get(key)
            .map(String::as_str)
            .context("missing Qubes XML attribute")
    }

    /// Resolve Qubes' fixed dom0 identity without inventing names for guest records.
    pub(super) fn domain_name(&self) -> Result<&str> {
        let properties = self.child("properties")?;
        properties.unique_names()?;
        let name = properties
            .children
            .iter()
            .find(|property| property.attrs.get("name").is_some_and(|key| key == "name"))
            .map(|property| property.text.as_str());

        // Upstream AdminVM defaults to dom0 and does not serialize that fixed name.
        // A conflicting explicit property must not become an alias for a guest.
        if self
            .attrs
            .get("class")
            .is_some_and(|class| class == "AdminVM")
        {
            ensure!(
                name.is_none_or(|name| name == "dom0"),
                "AdminVM must be named dom0"
            );
            return Ok("dom0");
        }

        name.context("missing VM name")
    }

    /// Project the XML into the stable sequence hashed by boot receipts.
    pub(super) fn canonical(&self) -> CanonicalNode<'_> {
        let mut children: Vec<_> = self.children.iter().map(Node::canonical).collect();
        children.sort_by_cached_key(|child| {
            serde_json::to_string(child).expect("XML snapshot consists of strings and arrays")
        });
        CanonicalNode(
            &self.tag,
            self.attrs.iter().collect(),
            self.text.trim(),
            children,
        )
    }
}

pub(super) fn xml(path: &Path) -> Result<Node> {
    let mut bytes = Vec::new();
    fs::File::open(path)?
        .take(state::LIMIT + 1)
        .read_to_end(&mut bytes)?;
    ensure!(
        bytes.len() as u64 <= state::LIMIT,
        "Qubes XML exceeds size limit"
    );
    let mut reader = Reader::from_reader(bytes.as_slice());
    let mut stack: Vec<Node> = Vec::new();
    let mut root = None;
    let mut count = 0;
    loop {
        let event = reader.read_event()?;
        let empty = matches!(event, Event::Empty(_));
        match event {
            Event::Start(e) | Event::Empty(e) => {
                count += 1;
                ensure!(
                    count <= 100000 && stack.len() < 128,
                    "Qubes XML complexity exceeds limit"
                );
                let mut attrs = BTreeMap::new();
                for attr in e.attributes() {
                    let attr = attr?;
                    ensure!(
                        attrs
                            .insert(
                                String::from_utf8(attr.key.as_ref().to_vec())?,
                                attr.decoded_and_normalized_value(
                                    quick_xml::XmlVersion::Implicit1_0,
                                    reader.decoder()
                                )?
                                .into_owned()
                            )
                            .is_none(),
                        "duplicate XML attribute"
                    );
                }
                let node = Node {
                    tag: String::from_utf8(e.name().as_ref().to_vec())?,
                    attrs,
                    text: String::new(),
                    children: Vec::new(),
                };
                if empty {
                    if let Some(parent) = stack.last_mut() {
                        parent.children.push(node);
                    } else {
                        ensure!(root.replace(node).is_none(), "multiple XML roots");
                    }
                } else {
                    stack.push(node);
                }
            }
            Event::Text(e) => {
                if let Some(node) = stack.last_mut() {
                    node.text
                        .push_str(&quick_xml::escape::unescape(&e.decode()?)?);
                } else {
                    ensure!(e.decode()?.trim().is_empty(), "unexpected XML text");
                }
            }
            Event::GeneralRef(e) => {
                let node = stack.last_mut().context("unexpected XML entity")?;
                if let Some(c) = e.resolve_char_ref()? {
                    node.text.push(c);
                } else {
                    let name = e.decode()?;
                    node.text.push_str(
                        quick_xml::escape::resolve_predefined_entity(&name)
                            .context("unsupported XML entity")?,
                    );
                }
            }
            Event::CData(e) => {
                stack
                    .last_mut()
                    .context("unexpected XML data")?
                    .text
                    .push_str(&e.decode()?);
            }
            Event::End(_) => {
                let node = stack.pop().context("unbalanced Qubes XML")?;
                if let Some(parent) = stack.last_mut() {
                    parent.children.push(node);
                } else {
                    ensure!(root.replace(node).is_none(), "multiple XML roots");
                }
            }
            Event::Decl(_) | Event::Comment(_) | Event::PI(_) => {}
            Event::Eof => break,
            _ => bail!("unsupported Qubes XML content"),
        }
    }
    ensure!(stack.is_empty(), "truncated Qubes XML");
    root.context("missing Qubes XML root")
}
