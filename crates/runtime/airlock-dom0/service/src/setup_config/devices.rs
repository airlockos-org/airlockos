//! Reconcile declared PCI assignments and retain dom0's active recovery network route.

use super::{
    report::{Action, ActionKind, VmAction},
    runtime::Session,
    wire::TopologyDomains,
};
use crate::model::{GuestPreferences, VmReference};
use airlock_deployment_core::devices::{Assignment, Definition, Matching, Mode, OptionValue};
use airlock_nix_core::identity::{GuestName, VmName};
use anyhow::{Context, Result, bail, ensure};
use serde::Deserialize;
use serde_json::Value;
use std::{
    collections::{BTreeMap, BTreeSet},
    fs,
};

/// Split human-supplied device lists while preserving first occurrence order.
fn words(value: &str) -> Vec<String> {
    let mut seen = BTreeSet::new();
    value
        .split(|ch: char| ch.is_ascii_whitespace() || ch == ',')
        .filter(|word| !word.is_empty() && seen.insert((*word).to_owned()))
        .map(str::to_owned)
        .collect()
}

/// Identify PCI interfaces supporting dom0's current default route, or an explicit test override.
fn recovery_ports(mut command: impl FnMut(&str, &[&str]) -> Result<String>) -> Result<Vec<String>> {
    if let Ok(value) = std::env::var("AIRLOCK_DOM0_DEFAULT_ROUTE_PCI_DEVICES")
        && !value.is_empty()
    {
        return Ok(words(&value));
    }
    let routes = command("ip", &["-o", "route", "show", "default"])?;
    let mut ports = BTreeSet::new();
    for line in routes.lines() {
        let fields = line.split_whitespace().collect::<Vec<_>>();
        for pair in fields.windows(2) {
            if pair[0] == "dev" && pair[1] != "lo" {
                let device = fs::canonicalize(format!(
                    "/sys/class/net/{interface}/device",
                    interface = pair[1]
                ));
                if let Ok(device) = device
                    && let Some(name) = device
                        .file_name()
                        .and_then(|name| name.to_str())
                        .and_then(|name| crate::qubes::pci::address(name).ok())
                {
                    ports.insert(name);
                }
            }
        }
    }
    crate::qubes::pci::recovery_ports(&ports.into_iter().collect::<Vec<_>>())
}

/// PCI-relevant declarations also accepted from legacy partial setup input.
#[derive(Deserialize)]
struct DeviceDomain {
    /// Optional assignments grouped by upstream device class.
    devices: Option<DeviceClasses>,
    /// Provider relationship used for automatic network PCI selection.
    #[serde(default)]
    netvm: VmReference,
    /// Preferences that decide whether networking is provided.
    #[serde(default, deserialize_with = "GuestPreferences::for_setup")]
    prefs: Option<GuestPreferences>,
    /// Feature selecting automatic PCI network assignment.
    features: Option<DeviceFeatures>,
}

#[derive(Deserialize)]
struct DeviceClasses {
    /// Ordered PCI declarations. Null or omission means automatic or no assignment.
    pci: Option<Vec<PciAssignment>>,
}

#[derive(Deserialize)]
struct DeviceFeatures {
    /// Only the literal string 1 opts in to automatic network assignment.
    #[serde(rename = "airlock-auto-network-pci")]
    automatic_pci: Option<String>,
}

/// Exact PCI declaration consumed by both manual and reviewed reconciliation.
#[derive(Deserialize)]
pub(crate) struct PciAssignment {
    /// Qubes backend naming the PCI bus.
    backend: VmName,
    /// Qubes PCI port and optional device identity.
    id: String,
    /// Requested attachment policy.
    mode: AttachMode,
    /// Match rule for device and port identity.
    #[serde(rename = "match")]
    matching: MatchRule,
    /// Upstream options, retaining their original JSON scalar or structured value.
    options: Option<BTreeMap<String, Value>>,
    /// Extensions retained so strict authorizations can distinguish an exact declaration.
    #[serde(flatten)]
    extensions: BTreeMap<String, Value>,
}

#[derive(Clone, Copy, Deserialize)]
#[serde(rename_all = "kebab-case")]
enum AttachMode {
    /// Attach when the device is available.
    AutoAttach,
    /// Ask before attaching the device.
    AskToAttach,
    /// Require the device for startup.
    Required,
}

impl AttachMode {
    /// Upstream spelling used in the assignment protocol and observations.
    fn as_str(self) -> &'static str {
        match self {
            Self::AutoAttach => "auto-attach",
            Self::AskToAttach => "ask-to-attach",
            Self::Required => "required",
        }
    }
}

impl From<AttachMode> for Mode {
    fn from(value: AttachMode) -> Self {
        match value {
            AttachMode::AutoAttach => Self::Auto,
            AttachMode::AskToAttach => Self::Ask,
            AttachMode::Required => Self::Required,
        }
    }
}

#[derive(Clone, Copy, Deserialize)]
#[serde(rename_all = "kebab-case")]
enum MatchRule {
    /// Match the declared port and identity.
    PortAndDevice,
    /// Match only the declared port.
    Port,
    /// Match the declared device independently of its port.
    Device,
}

impl MatchRule {
    /// Upstream spelling included in live-action diagnostics.
    fn as_str(self) -> &'static str {
        match self {
            Self::PortAndDevice => "port-and-device",
            Self::Port => "port",
            Self::Device => "device",
        }
    }
}

impl From<MatchRule> for Matching {
    fn from(value: MatchRule) -> Self {
        match value {
            MatchRule::PortAndDevice => Self::Exact,
            MatchRule::Port => Self::Port,
            MatchRule::Device => Self::Device,
        }
    }
}

impl DeviceDomain {
    fn assignments(&self) -> &[PciAssignment] {
        self.devices
            .as_ref()
            .and_then(|devices| devices.pci.as_deref())
            .unwrap_or_default()
    }

    fn provides_network(&self) -> bool {
        self.prefs
            .as_ref()
            .is_some_and(GuestPreferences::provides_network)
    }

    fn auto_feature(&self) -> &str {
        self.features
            .as_ref()
            .and_then(|features| features.automatic_pci.as_deref())
            .unwrap_or("")
    }

    fn netvm(&self) -> &str {
        self.netvm.as_deref().unwrap_or("")
    }

    /// The conventional root provider, or an explicit opt-in provider, receives automatic network PCI.
    fn automatic(&self, domain: &str) -> bool {
        self.assignments().is_empty()
            && (domain == "sys-net" || self.auto_feature() == "1")
            && self.provides_network()
            && (self.netvm().is_empty() || self.netvm().eq_ignore_ascii_case("none"))
    }
}

impl PciAssignment {
    /// Require the exact explicit wildcard assignment accepted for the physical GUI GPU.
    pub(crate) fn is_required_dom0_port(&self, port: &str) -> bool {
        self.backend.as_str() == "dom0"
            && self.id == port
            && matches!(self.mode, AttachMode::Required)
            && matches!(self.matching, MatchRule::Port)
            && self.options.as_ref().is_some_and(BTreeMap::is_empty)
            && self.extensions.is_empty()
    }

    fn options(&self) -> impl Iterator<Item = (&str, String)> {
        self.options.iter().flatten().map(|(key, value)| {
            let value = match value {
                Value::String(value) => value.clone(),
                other => other.to_string(),
            };
            (key.as_str(), value)
        })
    }

    /// Validate reviewed physical coordinates before they enter a privileged request.
    fn reviewed(&self) -> Result<Assignment> {
        ensure!(
            self.backend.as_str() == "dom0",
            "reviewed PCI assignments require the physical dom0 backend"
        );
        let (port, identity) = self
            .id
            .split_once(':')
            .map_or((self.id.as_str(), None), |(port, identity)| {
                (port, Some(identity))
            });
        crate::qubes::pci::validate_port(port)?;
        let mut options = self
            .options()
            .map(|(key, value)| {
                ensure!(
                    !key.is_empty()
                        && key
                            .bytes()
                            .all(|b| b.is_ascii_alphanumeric() || b"_-".contains(&b)),
                    "invalid PCI option key"
                );
                ensure!(
                    value.is_ascii() && !value.bytes().any(|b| b.is_ascii_control()),
                    "invalid PCI option value"
                );
                Ok((key.to_owned(), value))
            })
            .collect::<Result<BTreeMap<_, _>>>()?;
        // Qubes normalizes the older ro option into its current read-only property.
        if let Some(ro) = options.remove("ro") {
            let value = match ro.to_ascii_lowercase().as_str() {
                "1" | "true" | "yes" => "yes",
                "0" | "false" | "no" => "no",
                _ => bail!("invalid read-only assignment option"),
            };
            options.insert("read-only".into(), value.into());
        }
        Ok(Assignment {
            backend: self.backend.to_string(),
            port: port.into(),
            identity: identity.map(str::to_owned),
            mode: self.mode.into(),
            matching: self.matching.into(),
            options: options
                .into_iter()
                .map(|(name, value)| OptionValue { name, value })
                .collect(),
        })
    }
}

/// Issue one exact upstream assignment, retaining the original mode and match semantics.
fn assign(session: &mut Session, domain: &str, assignment: &PciAssignment) -> Result<()> {
    let backend = assignment.backend.as_str();
    let target = format!("{backend}:{device}", device = assignment.id);
    let mode = assignment.mode.as_str();
    let matching = assignment.matching.as_str();
    let options: Vec<_> = assignment
        .options()
        .map(|(key, value)| format!("{key}={value}"))
        .collect();
    if session.apply && matching == "port" {
        let current = session
            .command("qvm-device", &["pci", "list", "--assignments", backend])
            .unwrap_or_default();
        if current.lines().any(|line| {
            line.split_whitespace().next() == Some(&target)
                && line.contains(&format!("*{domain} ({mode}"))
                && options.iter().all(|option| line.contains(option))
        }) {
            return Ok(());
        }
    }
    let mut args = vec!["pci", "assign"];
    match assignment.mode {
        AttachMode::AutoAttach => {}
        AttachMode::AskToAttach => args.push("--ask"),
        AttachMode::Required => args.push("--required"),
    }
    match assignment.matching {
        MatchRule::PortAndDevice => {}
        MatchRule::Port => args.push("--port"),
        MatchRule::Device => args.push("--device"),
    }
    for option in &options {
        args.extend(["--option", option]);
    }
    args.extend([domain, &target]);
    session.change("qvm-device", &args)?;
    session.count("devices_changed")?;
    let value = format!("{target} mode={mode} match={matching}");
    session.action("domain-device", "assign", domain, "pci", &value)?;
    if session.apply && session.state(domain).is_ok_and(|state| state == "Running") {
        session.defer(domain, "domain-device", "pci", &value)?;
    }
    Ok(())
}

/// Apply explicit assignments or automatic network discovery; never silently replace an empty result.
pub(super) fn reconcile(session: &mut Session, domain: &str) -> Result<()> {
    let topology = TopologyDomains::<DeviceDomain>::deserialize(&session.topology)?;
    let name: GuestName = domain.parse()?;
    let definition = topology
        .domains
        .get(&name)
        .with_context(|| format!("requested VM is not declared: {domain}"))?;
    let explicit = definition.assignments();
    let auto = definition.automatic(domain);
    if session.apply && (!explicit.is_empty() || auto) {
        let names = session.command(
            "qvm-ls",
            &["--raw-data", "--fields", "NAME", "--no-spinner"],
        )?;
        ensure!(
            names.lines().any(|name| name == domain),
            "domain is missing before PCI assignment: {domain}"
        );
    }
    for assignment in explicit {
        assign(session, domain, assignment)?;
    }
    if auto {
        let devices = match std::env::var("AIRLOCK_DOM0_NETWORK_PCI_DEVICES") {
            Ok(value) if !value.is_empty() => words(&value),
            _ => words(&session.service(&["setup-config", "network-pci"])?),
        };
        let mut excluded = words(&std::env::var("AIRLOCK_SYS_NET_PCI_EXCLUDE").unwrap_or_default())
            .into_iter()
            .collect::<BTreeSet<_>>();
        if domain == "sys-net" {
            excluded.extend(recovery_ports(|program, args| {
                session.command(program, args)
            })?);
        }
        let devices = devices
            .into_iter()
            .filter(|device| !excluded.contains(device))
            .collect::<Vec<_>>();
        ensure!(
            !devices.is_empty(),
            "automatic network PCI assignment found no available dom0 network PCI devices"
        );
        for device in devices {
            assign(
                session,
                domain,
                &PciAssignment {
                    backend: "dom0".parse()?,
                    id: device,
                    mode: AttachMode::Required,
                    matching: MatchRule::Port,
                    options: None,
                    extensions: BTreeMap::new(),
                },
            )?;
        }
    }
    Ok(())
}

/// Decode exact desired PCI rules before the deployment's intent is published.
pub(crate) fn definitions<'de>(
    topology: impl serde::Deserializer<'de, Error = serde_json::Error>,
) -> Result<Vec<airlock_deployment_core::devices::Definition>> {
    TopologyDomains::<DeviceDomain>::deserialize(topology)?
        .domains
        .iter()
        .map(|(name, domain)| {
            Ok(Definition {
                name: name.to_string(),
                assignments: domain
                    .assignments()
                    .iter()
                    .map(PciAssignment::reviewed)
                    .collect::<Result<_>>()?,
                provides_network: domain.provides_network(),
                auto_feature: domain.auto_feature().into(),
                netvm: domain.netvm().to_lowercase(),
                excludes: words(&std::env::var("AIRLOCK_SYS_NET_PCI_EXCLUDE").unwrap_or_default()),
            })
        })
        .collect()
}

/// Replace the reviewed deployment helper with typed, directly dispatched assignment requests.
/// Boot/manual setup keeps its existing compatibility policy and report format.
pub(crate) fn apply_deployment(
    runner: &crate::process::Runner,
    authority: &crate::coordinator::approval::DurableAuthorization,
    record: &crate::model::Record,
    index: usize,
    log: &std::path::Path,
) -> Result<()> {
    use airlock_deployment_core::{devices, inventory::PowerState};
    let definition = authority
        .device_definitions()
        .get(index)
        .context("missing checked device definition")?;
    if definition.assignments.is_empty() && !devices::is_automatic(definition) {
        return Ok(());
    }
    let snapshot = crate::qubes::pci::observe()?;
    let raw = runner.text(
        "qvm-ls",
        &["--raw-data", "--fields", "NAME,STATE", "--no-spinner"],
    )?;
    let mut rows = raw
        .lines()
        .map(|line| {
            line.split_once('|')
                .context("invalid device power inventory")
        })
        .collect::<Result<Vec<_>>>()?
        .into_iter()
        .filter(|(name, _)| *name == definition.name);
    let (name, state) = rows.next().context("missing device power observation")?;
    ensure!(rows.next().is_none(), "duplicate device power observation");
    let routes = if definition.name == "sys-net" && devices::is_automatic(definition) {
        recovery_ports(|program, args| runner.text(program, args))?
    } else {
        Vec::new()
    };
    let observed = devices::Observation {
        name: name.into(),
        power: PowerState::classify(state),
        hardware: snapshot.devices,
        uses: snapshot.uses,
        recovery_routes: routes,
    };
    let mut selections = Vec::new();
    for (assignment, declaration) in definition.assignments.iter().enumerate() {
        let hardware = observed
            .hardware
            .iter()
            .find(|h| h.port == declaration.port)
            .context("declared PCI port missing from physical inventory")?;
        selections.push(authority.device_explicit(record, index, assignment, hardware, &observed)?);
    }
    if devices::is_automatic(definition) {
        for hardware in &observed.hardware {
            if devices::is_eligible(definition, hardware, &observed.recovery_routes) {
                selections.push(authority.device_automatic(record, index, hardware, &observed)?);
            }
        }
        ensure!(
            !selections.is_empty(),
            "automatic network PCI assignment found no eligible devices"
        );
    }

    // Complete ownership/eligibility and power checks precede this VM's first mutation.
    let mut requests = Vec::new();
    for selection in selections {
        if !crate::qubes::pci::assignment_current(&selection, &observed.uses) {
            requests.push(selection.permit(&observed).context(
                "PCI configuration change requires a halted VM with unchanged ownership",
            )?);
        }
    }
    for request in requests {
        let owner = request.owner().parse()?;
        let (backend, port, identity) = request.resource();
        let target = format!("{backend}:{port}:{identity}");
        crate::qubes::pci::assign(request, &observed.uses)?;
        let event = VmAction {
            kind: ActionKind::DomainDevice,
            action: Action::Assign,
            domain: Some(owner),
            restart: Some(false),
            field: Some("pci".into()),
            reason: None,
            details: BTreeMap::from([("value".into(), Value::from(target))]),
        };
        super::report::append(log, "rust-vm-actions.jsonl", &event)?;
    }
    Ok(())
}
