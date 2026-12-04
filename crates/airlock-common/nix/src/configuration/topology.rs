//! Candidate topology evidence before build references are resolved into immutable objects.

use super::system::SourceDescriptor;
use crate::wire::string_enum;
use serde::{Deserialize, Serialize, de::IgnoredAny};
use serde_json::Value;
use std::collections::BTreeMap;

string_enum! {
    enum Schema ("evaluated topology schema") {
        /// Evaluated configuration selected by the candidate's topology output.
        V1 => "airlock.qubes-topology.v1",
    }
}

/// Source declarations interpreted during candidate validation. Other configuration
/// fields remain in the original document so the resolver can preserve them exactly.
#[derive(Deserialize)]
pub struct EvaluatedTopology {
    /// Supported version of the topology emitted by the candidate evaluator.
    #[serde(rename = "schema")]
    _schema: Schema,
    /// Kernel resources whose interpretation is owned by the setup adapter.
    #[serde(rename = "kernels")]
    _kernels: BTreeMap<String, IgnoredAny>,
    /// Container for global Qubes preferences, interpreted after resolution.
    #[serde(rename = "prefs")]
    _prefs: BTreeMap<String, IgnoredAny>,
    /// Required policy container. Its rules remain opaque to source selection.
    #[serde(rename = "qrexec_policy")]
    _qrexec_policy: Policy,
    /// Source fields shared with the explicit administrative resolver.
    #[serde(flatten)]
    pub declarations: TopologySources,
}

/// Source-bearing topology fields shared by validation and source resolution.
#[derive(Deserialize)]
pub struct TopologySources {
    /// Template sources in evaluation order. Null entries declare no build reference.
    templates: BTreeMap<String, Option<SourceDescriptor>>,
    /// Declared domains and their as-yet unresolved backends.
    domains: BTreeMap<String, DomainDeclaration>,
}

impl TopologySources {
    /// Traverse template and Linux sources for validation before invoking Nix.
    pub fn sources(&self) -> impl Iterator<Item = &SourceDescriptor> {
        self.template_sources()
            .map(|(_, source)| source)
            .chain(self.linux_sources().map(|(_, _, source)| source))
    }

    /// Identify every template with a source declaration.
    pub fn template_sources(&self) -> impl Iterator<Item = (&str, &SourceDescriptor)> {
        self.templates
            .iter()
            .filter_map(|(name, source)| Some((name.as_str(), source.as_ref()?)))
    }

    /// Identify the domain and component for every declared Linux boot source.
    pub fn linux_sources(&self) -> impl Iterator<Item = (&str, &'static str, &SourceDescriptor)> {
        self.linux_declarations().flat_map(|(name, sources)| {
            sources
                .sources()
                .map(move |(component, source)| (name, component, source))
        })
    }

    /// Traverse typed descriptor locations in the existing template and domain order.
    pub fn source_locations(
        &self,
    ) -> impl Iterator<Item = (super::SourceLocation, &SourceDescriptor)> {
        use super::SourceLocation;
        self.template_sources()
            .map(|(name, source)| (SourceLocation::Template(name.into()), source))
            .chain(self.linux_sources().map(|(domain, component, source)| {
                (
                    SourceLocation::Linux {
                        domain: domain.into(),
                        component,
                    },
                    source,
                )
            }))
    }

    /// Names of all declared Linux domains, including domains without source changes.
    pub fn linux_domains(&self) -> impl Iterator<Item = &str> {
        self.linux_declarations().map(|(name, _)| name)
    }

    fn linux_declarations(&self) -> impl Iterator<Item = (&str, &LinuxSources)> {
        self.domains
            .iter()
            .filter_map(|(name, domain)| match domain.backend.as_ref() {
                Some(Backend::Tagged(TaggedBackend::NixClosure(sources))) => {
                    Some((name.as_str(), sources.as_ref()))
                }
                _ => None,
            })
    }
}

#[derive(Deserialize)]
struct Policy {
    /// Declared rule array, checked structurally here and interpreted by the policy adapter.
    #[serde(rename = "rules")]
    _rules: Vec<IgnoredAny>,
}

#[derive(Deserialize)]
struct DomainDeclaration {
    /// Some template-based declarations omit the backend or set it to null.
    backend: Option<Backend>,
}

#[derive(Deserialize)]
#[serde(untagged)]
enum Backend {
    /// Modern tagged form with separate Linux source declarations.
    Tagged(TaggedBackend),
    /// Compatibility form with no backend discriminator.
    Legacy {
        /// Absent or null, so invalid tagged declarations cannot fall back to this form.
        #[serde(rename = "type")]
        _tag: Option<()>,
    },
}

#[derive(Deserialize)]
#[serde(tag = "type", rename_all = "kebab-case")]
enum TaggedBackend {
    /// NixOS shared-closure backend. Only its selected descriptors are build inputs.
    NixClosure(Box<LinuxSources>),
    /// Other backends do not resolve Linux artifacts during candidate validation.
    #[serde(other)]
    Other,
}

#[derive(Deserialize)]
struct LinuxSources {
    /// Guest system closure.
    system: Option<SourceDescriptor>,
    /// Guest kernel and its installation evidence.
    kernel: Option<SourceDescriptor>,
    /// Guest initial RAM filesystem.
    initrd: Option<SourceDescriptor>,
    /// Guest kernel module tree.
    modules: Option<SourceDescriptor>,
    /// Guest root filesystem image.
    root: Option<SourceDescriptor>,
    /// Guest view of retained software objects.
    store: Option<SourceDescriptor>,
}

impl LinuxSources {
    /// Enumerate optional Linux artifacts in the resolver's established order.
    fn sources(&self) -> impl Iterator<Item = (&'static str, &SourceDescriptor)> {
        [
            ("system", &self.system),
            ("kernel", &self.kernel),
            ("initrd", &self.initrd),
            ("modules", &self.modules),
            ("root", &self.root),
            ("store", &self.store),
        ]
        .into_iter()
        .filter_map(|(component, source)| Some((component, source.as_ref()?)))
    }
}

/// Deferred reference retained in an evaluated artifact declaration.
#[derive(Clone, Debug, PartialEq, Eq, Deserialize, Serialize)]
pub struct ArtifactReference {
    #[serde(rename = "type")]
    /// Protocol used to resolve the reference.
    #[serde(
        default,
        deserialize_with = "crate::wire::present",
        skip_serializing_if = "Option::is_none"
    )]
    kind: Option<Option<String>>,
    /// Attribute selected from the reviewed source.
    #[serde(
        default,
        deserialize_with = "crate::wire::present",
        skip_serializing_if = "Option::is_none"
    )]
    attr: Option<Option<String>>,
    /// Optional path below the resolved output.
    #[serde(
        default,
        deserialize_with = "crate::wire::present",
        skip_serializing_if = "Option::is_none"
    )]
    subpath: Option<Option<String>>,
    /// Evaluator extensions carried into configuration comparison.
    #[serde(flatten)]
    extra: BTreeMap<String, Value>,
}

impl ArtifactReference {
    /// Borrow the declared resolution protocol, if supplied.
    pub fn kind(&self) -> Option<&str> {
        self.kind.as_ref().and_then(Option::as_deref)
    }

    /// Borrow the selected output attribute, if supplied.
    pub fn attribute(&self) -> Option<&str> {
        self.attr.as_ref().and_then(Option::as_deref)
    }
}

/// Optional initrd or modules declaration alongside a Linux kernel.
#[derive(Clone, Debug, PartialEq, Eq, Deserialize, Serialize)]
pub struct BootComponent {
    /// Configured component name, when present.
    #[serde(
        default,
        deserialize_with = "crate::wire::present",
        skip_serializing_if = "Option::is_none"
    )]
    name: Option<Option<String>>,
    /// Resolved path supplying the boot component.
    #[serde(
        default,
        deserialize_with = "crate::wire::present",
        skip_serializing_if = "Option::is_none"
    )]
    source: Option<Option<String>>,
    /// Source to resolve before this artifact can be used.
    #[serde(
        default,
        deserialize_with = "crate::wire::present",
        skip_serializing_if = "Option::is_none"
    )]
    source_ref: Option<Option<ArtifactReference>>,
    /// Additional fields supplied by the evaluator.
    #[serde(flatten)]
    extra: BTreeMap<String, Value>,
}

/// Declared private-volume identity and capacity for a Linux guest.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PrivateState {
    /// Named private volume or explicit legacy boolean. Null and omission both select no name.
    #[serde(
        default,
        deserialize_with = "crate::wire::present",
        skip_serializing_if = "Option::is_none"
    )]
    persistent: Option<Option<PrivateVolumeSetting>>,
    /// Optional minimum capacity in bytes. Preserve the evaluator's explicit null.
    #[serde(
        default,
        deserialize_with = "crate::wire::present",
        skip_serializing_if = "Option::is_none"
    )]
    persistent_size: Option<Option<u64>>,
    /// Optional volatile-volume identity emitted by the evaluator.
    #[serde(
        default,
        deserialize_with = "crate::wire::present",
        skip_serializing_if = "Option::is_none"
    )]
    volatile: Option<Option<String>>,
    /// Other state settings retained for exact comparison of complete declarations.
    #[serde(flatten)]
    extra: BTreeMap<String, Value>,
}

impl PrivateState {
    /// Borrow the explicit persistent volume selection, when present.
    pub fn private_volume(&self) -> Option<&PrivateVolumeSetting> {
        self.persistent.as_ref()?.as_ref()
    }

    /// Return the requested minimum capacity in bytes, if the topology supplies it.
    pub fn minimum_size(&self) -> Option<u64> {
        self.persistent_size.flatten()
    }
}

/// Persistent volume configuration accepted by current and historical topology readers.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(untagged)]
pub enum PrivateVolumeSetting {
    /// Private backing identifier declared by the topology authoring code.
    Named(String),
    /// Older explicit enablement used before the topology supplied a volume name.
    Enabled(bool),
}

impl PrivateVolumeSetting {
    /// Whether the declaration selects persistent private storage.
    pub fn is_enabled(&self) -> bool {
        match self {
            Self::Named(_) => true,
            Self::Enabled(enabled) => *enabled,
        }
    }
}

/// Values accepted by upstream Qubes for preferences, properties and features.
#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(untagged)]
pub enum QubesScalar {
    /// Explicit request to clear the setting.
    Clear,
    /// Boolean rendered using Qubes spelling.
    Flag(bool),
    /// Native string value supplied to Qubes.
    Text(String),
    /// Numeric setting rendered as its JSON number.
    Number(serde_json::Number),
}

impl QubesScalar {
    /// Convert the decoded value to an upstream command argument.
    pub fn render(&self) -> String {
        match self {
            Self::Clear => "none".into(),
            Self::Flag(true) => "True".into(),
            Self::Flag(false) => "False".into(),
            Self::Text(text) => text.clone(),
            Self::Number(number) => number.to_string(),
        }
    }
}
