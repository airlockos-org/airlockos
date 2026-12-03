//! Validate every topology reference before configuration apply, including external NetVM capability.

use crate::process::Runner;
use airlock_machine_core::model::{GuestReferences, HostReferences};
use airlock_nix_core::{
    admission::CheckStatus,
    configuration::references::{
        DomainReference, ReferenceFailure, ReferenceKind, ReferenceReport, ReferenceSchema,
    },
    identity::GuestName,
};
use anyhow::{Result, ensure};
use serde::{Deserialize, de::IgnoredAny};
use std::{
    collections::{BTreeMap, BTreeSet},
    path::Path,
};

/// The reference-bearing subset of both native and compatibility topologies.
#[derive(Deserialize)]
struct Topology {
    /// Configured guests and their dependencies.
    domains: BTreeMap<GuestName, Domain>,
    /// Only the names of declared templates participate in reference resolution.
    templates: Option<BTreeMap<GuestName, IgnoredAny>>,
    /// Host preferences that may name a guest.
    prefs: Option<GlobalPreferences>,
    /// Rule endpoints that may name a guest.
    qrexec_policy: Option<Policy>,
}

#[derive(Deserialize)]
struct Domain {
    /// Upstream network VM, if configured.
    netvm: Option<String>,
    /// Settings with optional guest references.
    prefs: Option<GuestReferences>,
    /// Template declared on the domain itself before backend-local template support.
    template: Option<String>,
    /// Guest backend and its optional template dependency.
    backend: Option<Backend>,
    /// Configured device classes with possible backends.
    devices: Option<Devices>,
}

#[derive(Deserialize)]
struct Backend {
    /// Omitted and null types use the legacy template backend.
    #[serde(rename = "type")]
    kind: Option<BackendKind>,
    /// Template fallback when no template is set on the domain.
    template: Option<String>,
}

#[derive(Deserialize, PartialEq, Eq)]
enum BackendKind {
    #[serde(rename = "qubes-template")]
    Template,
    /// Remaining backends do not contribute a template reference.
    #[serde(other)]
    Other,
}

#[derive(Deserialize)]
struct Devices {
    /// PCI assignments may specify an explicit backend VM.
    pci: Option<Vec<PciAssignment>>,
}

#[derive(Deserialize)]
struct PciAssignment {
    /// VM that owns this assigned device.
    backend: Option<String>,
}

#[derive(Deserialize)]
struct GlobalPreferences {
    /// VM from which dom0 reads the clock.
    clockvm: Option<String>,
    /// Provider default declarations shared with runtime planning.
    #[serde(flatten)]
    providers: HostReferences,
    /// Disposable VM used by management operations.
    management_dispvm: Option<String>,
    /// VM used for the host's update path.
    updatevm: Option<String>,
}

#[derive(Deserialize)]
struct Policy {
    /// Compatibility topologies may omit the rule list.
    rules: Option<Vec<PolicyEndpoints>>,
}

#[derive(Deserialize)]
struct PolicyEndpoints {
    /// Rule source, including reserved endpoint tokens.
    source: Option<String>,
    /// Rule target, including reserved endpoint tokens.
    target: Option<String>,
}

/// Retain the established report fields for either declared or observed references.
fn reference(
    kind: ReferenceKind,
    domain: Option<&str>,
    field: &str,
    target: &str,
) -> DomainReference {
    DomainReference {
        kind,
        domain: domain.map(str::to_owned),
        field: field.to_owned(),
        target: target.to_owned(),
    }
}

/// Collect concrete reference targets while retaining disabled and policy sentinel semantics.
fn collect(topology: &Topology) -> Result<Vec<DomainReference>> {
    use ReferenceKind::*;

    let mut references = Vec::new();
    let mut record = |kind, domain, field: &str, target: Option<&str>| {
        if let Some(target) = target
            && !["", "none", "None", "dom0", "@anyvm"].contains(&target)
        {
            references.push(reference(kind, domain, field, target));
        }
    };
    for (name, domain) in &topology.domains {
        let owner = Some(name.as_str());
        record(Netvm, owner, "netvm", domain.netvm.as_deref());
        if let Some(prefs) = &domain.prefs {
            record(Guivm, owner, "prefs.guivm", prefs.guivm.string_claim()?);
        }
        let backend = domain.backend.as_ref();
        if backend
            .and_then(|backend| backend.kind.as_ref())
            .unwrap_or(&BackendKind::Template)
            == &BackendKind::Template
        {
            let template = domain
                .template
                .as_deref()
                .or_else(|| backend.and_then(|backend| backend.template.as_deref()));
            record(Template, owner, "template", template);
        }
        if let Some(assignments) = domain
            .devices
            .as_ref()
            .and_then(|devices| devices.pci.as_ref())
        {
            for (index, assignment) in assignments.iter().enumerate() {
                record(
                    DeviceBackend,
                    owner,
                    &format!("devices.pci[{index}].backend"),
                    assignment.backend.as_deref(),
                );
            }
        }
    }
    if let Some(prefs) = &topology.prefs {
        for (field, value) in [
            ("clockvm", prefs.clockvm.as_deref()),
            (
                "default_dispvm",
                prefs.providers.default_dispvm.string_claim()?,
            ),
            (
                "default_guivm",
                prefs.providers.default_guivm.string_claim()?,
            ),
            (
                "default_netvm",
                prefs.providers.default_netvm.string_claim()?,
            ),
            (
                "default_template",
                prefs.providers.default_template.string_claim()?,
            ),
            ("management_dispvm", prefs.management_dispvm.as_deref()),
            ("updatevm", prefs.updatevm.as_deref()),
        ] {
            record(GlobalPref, None, field, value);
        }
    }
    if let Some(rules) = topology
        .qrexec_policy
        .as_ref()
        .and_then(|policy| policy.rules.as_ref())
    {
        for (index, rule) in rules.iter().enumerate() {
            record(
                QrexecSource,
                None,
                &format!("qrexec_policy.rules[{index}].source"),
                rule.source.as_deref(),
            );
            record(
                QrexecTarget,
                None,
                &format!("qrexec_policy.rules[{index}].target"),
                rule.target.as_deref(),
            );
        }
    }
    Ok(references)
}

/// Save a compatibility observation report.
fn report(
    output: &Path,
    topology: &Path,
    references: Vec<DomainReference>,
    existing_domains: Vec<String>,
    missing: Vec<ReferenceFailure>,
    reason: &str,
) -> Result<()> {
    crate::setup_config::report::save(
        output,
        &ReferenceReport {
            schema: ReferenceSchema::V1,
            status: if missing.is_empty() {
                CheckStatus::Passed
            } else {
                CheckStatus::Failed
            },
            reason: reason.to_owned(),
            topology: topology.to_owned(),
            references,
            existing_domains,
            missing,
        },
    )
}

/// Record one unusable external-network observation with its expected value.
fn problem(
    missing: &mut Vec<ReferenceFailure>,
    reference: DomainReference,
    observation: (&str, &str),
    reason: &str,
) {
    let (value, expected) = observation;
    missing.push(ReferenceFailure {
        reference,
        value: Some(value.to_owned()),
        expected: Some(expected.to_owned()),
        reason: Some(reason.to_owned()),
    });
}

/// Check declared and external identities, then check external providers' forwarding capability.
pub(super) fn validate(topology_path: &Path, output: &Path) -> Result<()> {
    use ReferenceKind::{GlobalPref, Netvm, NetworkCapability, StockNetworkChain};

    let topology: Topology = crate::state::configuration(topology_path)?;
    let references = collect(&topology)?;
    if references.is_empty() {
        return report(
            output,
            topology_path,
            references,
            Vec::new(),
            Vec::new(),
            "topology has no domain references",
        );
    }
    let runner = Runner::default();
    let observed = runner.text(
        "qvm-ls",
        &["--raw-data", "--fields", "NAME", "--no-spinner"],
    );
    let observed = match observed {
        Ok(value) => value,
        Err(error) => {
            let missing = references
                .iter()
                .cloned()
                .map(ReferenceFailure::from)
                .collect();
            report(
                output,
                topology_path,
                references,
                Vec::new(),
                missing,
                "cannot query existing Qubes domains",
            )?;
            return Err(
                error.context("cannot query existing Qubes domains for reference validation")
            );
        }
    };
    let existing = observed
        .lines()
        .filter(|name| !name.is_empty())
        .map(str::to_owned)
        .collect::<Vec<_>>();
    let mut candidate = topology
        .domains
        .keys()
        .map(GuestName::as_str)
        .collect::<BTreeSet<_>>();
    if let Some(templates) = &topology.templates {
        candidate.extend(templates.keys().map(GuestName::as_str));
    }
    let mut known = candidate.clone();
    known.extend(existing.iter().map(String::as_str));
    let mut missing = references
        .iter()
        .filter(|reference| !known.contains(reference.target.as_str()))
        .cloned()
        .map(ReferenceFailure::from)
        .collect::<Vec<_>>();
    if !missing.is_empty() {
        report(
            output,
            topology_path,
            references,
            existing,
            missing,
            "topology references missing domains",
        )?;
        anyhow::bail!("topology references missing domains");
    }
    let external = references
        .iter()
        .filter(|reference| {
            reference.kind == Netvm
                || (reference.kind == GlobalPref && reference.field == "default_netvm")
        })
        .map(|reference| reference.target.as_str())
        .filter(|name| !candidate.contains(*name))
        .collect::<BTreeSet<_>>();
    for name in external {
        let name: GuestName = name.parse()?;
        let name = name.as_str();
        let provides = runner
            .text("qvm-prefs", &[name, "provides_network"])
            .unwrap_or_default();
        if !["True", "true", "1"].contains(&provides.as_str()) {
            problem(
                &mut missing,
                reference(NetworkCapability, None, "provides_network", name),
                (&provides, "true"),
                "external NetVM does not provide network",
            );
        }
        if name == "sys-firewall" {
            let upstream = runner
                .text("qvm-prefs", &[name, "netvm"])
                .unwrap_or_default();
            if upstream != "sys-net" {
                problem(
                    &mut missing,
                    reference(StockNetworkChain, Some(name), "netvm", "sys-net"),
                    (&upstream, "sys-net"),
                    "stock sys-firewall is not routed through sys-net",
                );
            }
            if !existing.iter().any(|name| name == "sys-net") {
                let mut failure = ReferenceFailure::from(reference(
                    StockNetworkChain,
                    Some(name),
                    "netvm",
                    "sys-net",
                ));
                failure.reason = Some("stock sys-firewall upstream sys-net is missing".into());
                missing.push(failure);
                continue;
            }
            let provides = runner
                .text("qvm-prefs", &["sys-net", "provides_network"])
                .unwrap_or_default();
            if !["True", "true", "1"].contains(&provides.as_str()) {
                problem(
                    &mut missing,
                    reference(
                        StockNetworkChain,
                        Some("sys-net"),
                        "provides_network",
                        "sys-net",
                    ),
                    (&provides, "true"),
                    "stock sys-net does not provide network",
                );
            }
            let upstream = runner
                .text("qvm-prefs", &["sys-net", "netvm"])
                .unwrap_or_default();
            if !["", "none", "None"].contains(&upstream.as_str()) {
                problem(
                    &mut missing,
                    reference(StockNetworkChain, Some("sys-net"), "netvm", "none"),
                    (&upstream, "none"),
                    "stock sys-net should not be routed through another NetVM",
                );
            }
        }
    }
    let passed = missing.is_empty();
    report(
        output,
        topology_path,
        references,
        existing,
        missing,
        if passed {
            "all referenced domains are declared by the candidate or exist in Qubes"
        } else {
            "topology references unusable network domains"
        },
    )?;
    ensure!(passed, "topology references unusable network domains");
    Ok(())
}
