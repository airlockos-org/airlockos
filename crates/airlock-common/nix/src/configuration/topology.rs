//! Candidate topology evidence before build references are resolved into immutable objects.

use super::system::SourceDescriptor;
use crate::wire::string_enum;
use serde::{Deserialize, de::IgnoredAny};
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
    ) -> impl Iterator<Item = (super::SourceLocation<'_>, &SourceDescriptor)> {
        use super::SourceLocation;
        self.template_sources()
            .map(|(name, source)| (SourceLocation::Template(name), source))
            .chain(self.linux_sources().map(|(domain, component, source)| {
                (SourceLocation::Linux { domain, component }, source)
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
