//! Coordinate explicit setup phases while Qubes and the existing storage service retain control.

use super::{
    backend, devices, policy,
    report::{Phase, Scope},
    runtime::{Session, path},
    wire::{BackendTag, BootDomain, TopologyDomains},
};
use crate::model::{Source, TOPOLOGY_SCHEMA, TemplateBundle};
use airlock_nix_core::identity::GuestName;
use anyhow::{Context, Result, ensure};
use clap::Parser;
use serde::{Deserialize, de::IgnoredAny};
use std::{
    collections::{BTreeMap, BTreeSet},
    fs,
    path::PathBuf,
};

/// Compatibility command line used by installed setup units and durable deployment helpers.
#[derive(Parser)]
pub(crate) struct Request {
    /// Installed launcher retained as the child-helper identity in common VM reconciliation.
    #[arg(long)]
    script: PathBuf,
    /// Read-only capability negotiation, before initializing logs or state.
    #[arg(long)]
    protocol: bool,
    /// Execute the declared changes through existing adapters.
    #[arg(long, conflicts_with = "plan")]
    apply: bool,
    /// Describe changes without executing mutating adapters.
    #[arg(long)]
    plan: bool,
    /// Decoded topology belonging to the selected machine generation.
    #[arg(long, default_value = "/etc/airlock/qubes-topology.json")]
    topology: PathBuf,
    /// Checked retained-generation selections for this exact topology; no environment fallback.
    #[arg(long, requires = "boot_selection_hash")]
    boot_selection: Option<PathBuf>,
    /// Digest from the invoking coordinator; modified records cannot downgrade to manual admission.
    #[arg(long, requires = "boot_selection")]
    boot_selection_hash: Option<airlock_nix_core::identity::LockHash>,
    /// Configure autostart VMs and their local NetVM dependencies.
    #[arg(long, conflicts_with = "deferred")]
    boot_critical: bool,
    /// Configure the remaining declared VMs after critical boot setup.
    #[arg(long)]
    deferred: bool,
    /// Prepare global policy, kernels, templates and labels only.
    #[arg(long, conflicts_with_all = ["finish_only", "backend_only", "devices_only"])]
    prepare_only: bool,
    /// Finish global connections and persist the combined receipts.
    #[arg(long, conflicts_with_all = ["backend_only", "devices_only"])]
    finish_only: bool,
    /// Reconcile only this VM's native backend under its caller's selected phase.
    #[arg(long, conflicts_with = "devices_only")]
    backend_only: Option<airlock_nix_core::identity::GuestName>,
    /// Reconcile only this VM's declared or automatic device assignments.
    #[arg(long)]
    devices_only: Option<airlock_nix_core::identity::GuestName>,
}

#[derive(Clone, Copy)]
enum Operation<'a> {
    All,
    Prepare,
    Finish,
    Backend(&'a GuestName),
    Devices(&'a GuestName),
}

impl Operation<'_> {
    fn completes(self, apply: bool) -> bool {
        apply && matches!(self, Self::All | Self::Finish)
    }

    fn phase(self) -> Phase {
        match self {
            Self::All => Phase::All,
            Self::Prepare => Phase::PrepareOnly,
            Self::Finish => Phase::FinishOnly,
            Self::Backend(_) => Phase::BackendOnly,
            Self::Devices(_) => Phase::DevicesOnly,
        }
    }
}

impl Request {
    fn selection(&self) -> Result<(Scope, Operation<'_>)> {
        ensure!(self.apply || self.plan, "setup requires --apply or --plan");
        let scope = if self.boot_critical {
            Scope::BootCritical
        } else if self.deferred {
            Scope::Deferred
        } else {
            Scope::All
        };
        let operation = if self.prepare_only {
            Operation::Prepare
        } else if self.finish_only {
            Operation::Finish
        } else if let Some(domain) = &self.backend_only {
            Operation::Backend(domain)
        } else if let Some(domain) = &self.devices_only {
            Operation::Devices(domain)
        } else {
            Operation::All
        };
        Ok((scope, operation))
    }
}

/// Expected evidence for a v4 setup invocation, using the same parser as the installed launcher.
pub(crate) struct BootInvocation {
    /// Guests covered by this request.
    pub(crate) scope: Scope,
    /// A successful invocation must supply verified completion evidence.
    pub(crate) completes: bool,
}

impl BootInvocation {
    pub(crate) fn parse(script: &str, args: &[std::ffi::OsString]) -> Result<Self> {
        use std::ffi::OsStr;
        let launcher = [
            OsStr::new(script),
            OsStr::new("--script"),
            OsStr::new(script),
        ];
        let request = Request::try_parse_from(
            launcher
                .into_iter()
                .chain(args.iter().map(|arg| arg.as_os_str())),
        )?;
        ensure!(!request.protocol, "protocol query cannot execute setup");
        let (scope, operation) = request.selection()?;
        Ok(Self {
            scope,
            completes: operation.completes(request.apply),
        })
    }
}

/// Global setup resources and per-VM preparation metadata in the effective topology.
#[derive(Deserialize)]
pub(super) struct Preparation {
    /// Kernel names and their already resolved installation sources.
    kernels: Option<BTreeMap<String, Source<String>>>,
    /// Declared Qubes templates, which setup may import when absent.
    templates: Option<BTreeMap<GuestName, TemplateBundle>>,
    /// Individual resource and label requirements.
    domains: BTreeMap<GuestName, PreparationDomain>,
}

#[derive(Deserialize)]
struct PreparationDomain {
    /// Backend descriptors checked for unresolved build references.
    backend: Option<PreparationBackend>,
    /// Features affecting global label creation.
    features: Option<LabelFeatures>,
    /// Qubes label name selected by the VM declaration.
    label: Option<String>,
}

#[derive(Deserialize)]
struct LabelFeatures {
    /// Optional color for defining the VM's custom Qubes label.
    #[serde(rename = "airlock-label-color")]
    color: Option<String>,
}

#[derive(Deserialize)]
struct PreparationBackend {
    /// Backend protocol used to select the native Linux source checks.
    #[serde(rename = "type")]
    kind: Option<BackendTag>,
    /// Guest system closure.
    system: Option<SourceReference>,
    /// Kernel artifact.
    kernel: Option<SourceReference>,
    /// Initial RAM filesystem artifact.
    initrd: Option<SourceReference>,
    /// Kernel modules artifact.
    modules: Option<SourceReference>,
    /// Guest root filesystem artifact.
    root: Option<SourceReference>,
    /// Shared store artifact.
    store: Option<SourceReference>,
}

#[derive(Deserialize)]
struct SourceReference {
    /// Any non-null unresolved reference blocks native setup. Setup does not evaluate references.
    source_ref: Option<IgnoredAny>,
}

/// Resolve only declared local NetVM relationships; external and disabled references add no edge.
fn dependency<'a>(
    domains: &'a BTreeMap<GuestName, BootDomain>,
    name: &GuestName,
) -> Option<&'a GuestName> {
    let provider = domains.get(name)?.provider()?;
    domains.get_key_value(&provider).map(|(name, _)| name)
}

/// Preserve setup's provider-first NetVM ordering and typed boot-scope selection.
pub(super) fn selected(
    topology: &TopologyDomains<BootDomain>,
    scope: Scope,
) -> Result<Vec<String>> {
    selected_domains(&topology.domains, scope)
}

/// Order typed setup declarations and select the requested boot scope.
pub(super) fn selected_domains(
    domains: &BTreeMap<GuestName, BootDomain>,
    scope: Scope,
) -> Result<Vec<String>> {
    ensure!(
        scope != Scope::Single,
        "single helper is not a complete setup scope"
    );
    let mut pending = domains.keys().cloned().collect::<Vec<_>>();
    let mut ordered = Vec::<GuestName>::new();
    let network: GuestName = "sys-net".parse()?;
    if domains.contains_key(&network) && dependency(domains, &network).is_none() {
        pending.retain(|name| *name != network);
        ordered.push(network);
    }
    while !pending.is_empty() {
        let before = pending.len();
        let mut next = Vec::new();
        for name in pending {
            if dependency(domains, &name).is_none_or(|parent| ordered.contains(parent)) {
                ordered.push(name);
            } else {
                next.push(name);
            }
        }
        ensure!(
            next.len() < before,
            "declared domain NetVM dependency cycle: {next:?}"
        );
        pending = next;
    }
    if scope == Scope::All {
        return Ok(ordered.into_iter().map(|name| name.to_string()).collect());
    }
    let mut critical = domains
        .iter()
        .filter(|(_, definition)| definition.autostart())
        .map(|(name, _)| name.clone())
        .collect::<BTreeSet<_>>();
    loop {
        let before = critical.len();
        let parents = critical
            .iter()
            .filter_map(|name| dependency(domains, name).cloned())
            .collect::<Vec<_>>();
        critical.extend(parents);
        if critical.len() == before {
            break;
        }
    }
    Ok(ordered
        .into_iter()
        .filter(|name| critical.contains(name) == (scope == Scope::BootCritical))
        .map(|name| name.to_string())
        .collect())
}

/// Domain-backed defaults must be assigned only after the declared VMs exist.
fn domain_default(name: &str) -> bool {
    matches!(
        name,
        "default_dispvm" | "default_guivm" | "default_netvm" | "updatevm"
    )
}

/// Reconcile one class of global settings, including explicit empty overrides.
fn globals(session: &mut Session, domain_backed: bool) -> Result<()> {
    let globals = session.topology.global_preferences()?.clone();
    for (key, value) in globals {
        if domain_default(&key) != domain_backed {
            continue;
        }
        let value = value.render();
        if session.apply && key == "default_kernel" && !value.is_empty() {
            backend::check_selection(&value)?;
        }
        if session.apply
            && session
                .command("qubes-prefs", &[&key])
                .is_ok_and(|current| {
                    airlock_deployment_core::configuration::value_matches(&value, Some(&current))
                })
        {
            let xml = path("AIRLOCK_QUBES_XML", "/var/lib/qubes/qubes.xml");
            if !value.is_empty() || (xml.is_file() && super::xml::explicit(&xml, None, &key)?) {
                continue;
            }
        }
        session.change("qubes-prefs", &[&key, &value])?;
        session.count("prefs_changed")?;
        session.action("global-pref", "set", "", &key, &value)?;
    }
    Ok(())
}

/// Reject unresolved source descriptors before any policy, VM or storage mutations.
fn preflight(resources: &Preparation) -> Result<()> {
    let mut unresolved = Vec::new();
    for (name, domain) in &resources.domains {
        let Some(backend) = domain.backend.as_ref() else {
            continue;
        };
        if !matches!(backend.kind, Some(BackendTag::Nix)) {
            continue;
        }
        for (component, source) in [
            ("system", &backend.system),
            ("kernel", &backend.kernel),
            ("initrd", &backend.initrd),
            ("modules", &backend.modules),
            ("root", &backend.root),
            ("store", &backend.store),
        ] {
            if source
                .as_ref()
                .is_some_and(|source| source.source_ref.is_some())
            {
                unresolved.push(format!("{name}.{component}"));
            }
        }
    }
    ensure!(
        unresolved.is_empty(),
        "Nix-native domain source reference was not resolved before setup-config: {unresolved:?}"
    );
    Ok(())
}

/// Publish selected policy paths directly; the compatibility report is output, never execution input.
fn prepare_policy(
    session: &mut Session,
    reconcile: impl FnOnce(policy::PolicyInput, &policy::Paths, bool) -> Result<bool>,
) -> Result<()> {
    let policy = session.topology.policy()?;
    if reconcile(policy, &session.policy_paths, session.apply)? {
        let target = session.policy_paths.target().to_owned();
        session.count("qrexec_policy_changed")?;
        session.action(
            "qrexec-policy",
            "reload",
            "",
            target
                .file_name()
                .and_then(|name| name.to_str())
                .context("policy filename")?,
            target.to_str().context("policy path")?,
        )?;
    }
    Ok(())
}

/// Prepare the reusable global resources and labels used by the selected VM scope.
fn prepare(session: &mut Session, domains: &[String]) -> Result<()> {
    let resources = session.topology.preparation()?;
    preflight(&resources)?;
    prepare_policy(session, policy::reconcile)?;
    for (name, kernel) in resources.kernels.unwrap_or_default() {
        backend::kernel(session, "", &name, &kernel.source)?;
    }
    globals(session, false)?;
    for (name, template) in resources.templates.unwrap_or_default() {
        ensure!(
            !template.has_reference(),
            "template source reference was not resolved before setup-config: {name}"
        );
        let names = session.command(
            "qvm-ls",
            &["--raw-data", "--fields", "NAME", "--no-spinner"],
        )?;
        if names.lines().any(|current| current == name.as_str()) {
            continue;
        }
        ensure!(
            template.imports_if_missing(),
            "template is missing and import is disabled: {name}"
        );
        let source = template
            .source()
            .filter(|source| !source.is_empty())
            .context("template source is empty")?;
        ensure!(
            PathBuf::from(source).join("root.img").is_file(),
            "template source root.img is missing: {source}"
        );
        let mut args = vec!["--really", "--keep-source", "--no-installed-by-rpm"];
        if template.skip_start() {
            args.push("--skip-start");
        }
        args.extend(["post-install", name.as_str(), source]);
        session.change("qvm-template-postprocess", &args)?;
        session.count("templates_changed")?;
        session.action("template", "import", name.as_str(), "source", source)?;
    }
    for domain in domains {
        let name: GuestName = domain.parse()?;
        let definition = resources
            .domains
            .get(&name)
            .context("setup VM is not declared")?;
        if let Some(color) = definition
            .features
            .as_ref()
            .and_then(|features| features.color.as_deref())
            .filter(|value| !value.is_empty())
        {
            let label = definition
                .label
                .as_deref()
                .context("missing custom label name")?;
            let service = path("AIRLOCK_DOM0_SERVICE", "airlock-dom0-service");
            session.change(
                service.to_str().context("service path")?,
                &["setup-config", "ensure-label", label, color],
            )?;
        }
    }
    Ok(())
}

/// Preserve the installed setup CLI while every decision and loop runs in native Rust.
pub(super) fn execute(request: Request) -> Result<()> {
    if request.protocol {
        ensure!(
            !request.apply
                && !request.plan
                && !request.prepare_only
                && !request.finish_only
                && request.backend_only.is_none()
                && request.devices_only.is_none(),
            "protocol query cannot execute setup"
        );
        println!("airlock.setup.v4");
        return Ok(());
    }
    let (scope, operation) = request.selection()?;
    let persist = match std::env::var("AIRLOCK_SETUP_CONFIG_PERSIST_STATE")
        .as_deref()
        .unwrap_or("1")
    {
        "1" | "true" | "yes" => true,
        "0" | "false" | "no" => false,
        _ => anyhow::bail!("unsupported AIRLOCK_SETUP_CONFIG_PERSIST_STATE value"),
    };
    let state = path("AIRLOCK_SYSTEM_STATE_DIR", "/var/lib/airlock/system");
    let guard = if persist && operation.completes(request.apply) {
        let guard = crate::config::writer(&state)?;
        crate::config::Generation::Setup.advance(&state)?;
        Some(guard)
    } else {
        None
    };
    let mut session = Session::new(&request.topology, request.apply, scope, operation.phase())?;
    let boot = request
        .boot_selection
        .as_ref()
        .map(|path| {
            session.topology.checked_boot(
                path,
                request
                    .boot_selection_hash
                    .as_ref()
                    .context("checked selection digest is missing")?,
            )
        })
        .transpose();
    let boot = match boot {
        Ok(boot) => boot,
        Err(error) => {
            // A rejected handoff must not leave an earlier successful setup receipt looking current.
            let failure = Err(error);
            session.finish(&failure)?;
            return failure;
        }
    };
    session.result.task = request
        .backend_only
        .as_ref()
        .map(|domain| super::report::tasks::Task::Vm {
            domain: domain.clone(),
            kind: super::report::tasks::Kind::Backend,
        })
        .or_else(|| {
            request
                .devices_only
                .as_ref()
                .map(|domain| super::report::tasks::Task::Vm {
                    domain: domain.clone(),
                    kind: super::report::tasks::Kind::Devices,
                })
        });
    let mut status =
        super::status::Display::new(scope, session.directory.join("setup-config.commands.log"));
    let result = (|| {
        status.show(
            1,
            "Checking the system",
            "Checking Xen, Qubes services, and the declared VMs.",
        );
        let capabilities =
            fs::read_to_string(path("AIRLOCK_XEN_CAPABILITIES", "/proc/xen/capabilities"))
                .unwrap_or_default();
        ensure!(
            capabilities
                .split_whitespace()
                .any(|value| value == "control_d"),
            "host is not a Xen control domain"
        );
        for service in [
            "qubes-db-dom0.service",
            "qubesd.service",
            "qubes-qrexec-policy-daemon.service",
        ] {
            session.command("systemctl", &["is-active", "--quiet", service])?;
        }
        ensure!(
            session.topology.schema()? == TOPOLOGY_SCHEMA,
            "unsupported topology schema"
        );
        if PathBuf::from("/etc/airlock/gui-gpu.json").exists() {
            let topology = path(
                "AIRLOCK_GUI_GPU_CHECK_TOPOLOGY",
                request.topology.to_str().context("topology path")?,
            );
            let output = session.service(&[
                "gpu",
                "check",
                "--topology",
                topology.to_str().context("GPU topology path")?,
                "--phase",
                "bootstrap",
            ])?;
            fs::write(session.directory.join("gui-gpu-check.json"), output)?;
        }
        if let Operation::Backend(domain) = operation {
            ensure!(
                session.topology.contains_domain(domain)?,
                "requested VM is not declared: {domain}"
            );
            return match boot
                .as_ref()
                .map(|boot| boot.get(domain.as_str()))
                .transpose()?
                .flatten()
            {
                Some(selected) => {
                    backend::reconcile_selected(&mut session, domain.as_str(), selected)
                }
                None => backend::reconcile(&mut session, domain.as_str()),
            };
        }
        if let Operation::Devices(domain) = operation {
            return devices::reconcile(&mut session, domain.as_str());
        }
        let domains = selected(session.topology.boot_domains()?, scope)?;
        if !matches!(operation, Operation::Finish) {
            status.show(
                2,
                "Preparing system images",
                "Checking reusable boot files and VM templates.",
            );
            prepare(&mut session, &domains)?;
            super::report::tasks::prepared(&session.directory, &session.result)?;
        }
        if matches!(operation, Operation::Prepare) {
            return Ok(());
        }
        if !matches!(operation, Operation::Finish) {
            let mut checked_definitions = None;
            for (index, domain) in domains.iter().enumerate() {
                status.show(
                    3,
                    &format!(
                        "VM {index} of {total}: {domain}",
                        index = index + 1,
                        total = domains.len()
                    ),
                    "Checking the VM and applying its configuration.",
                );
                if let Some(selected) = boot
                    .as_ref()
                    .map(|boot| boot.get(domain))
                    .transpose()?
                    .flatten()
                {
                    // Checked boot backends stay in Rust; helper selection cannot be lost in an environment hop.
                    if checked_definitions.is_none() {
                        checked_definitions = Some(session.topology.definitions(
                            request.script.to_str().context("setup script path")?,
                            &request.topology,
                        )?);
                    }
                    super::reconcile::apply_boot(
                        &crate::process::Runner::default(),
                        checked_definitions
                            .as_deref()
                            .expect("checked definitions were decoded"),
                        request.apply,
                        domain,
                        selected,
                    )?;
                } else {
                    session.service(&[
                        "setup-config",
                        "configure-domain",
                        "--topology",
                        request.topology.to_str().context("topology path")?,
                        "--script",
                        request.script.to_str().context("setup script path")?,
                        domain,
                        if request.apply { "--apply" } else { "--plan" },
                    ])?;
                }
            }
        }
        status.show(
            4,
            "Saving settings",
            "Applying default VM connections and saving setup state.",
        );
        globals(&mut session, true)
    })();
    if let Err(error) = &result {
        status.failed(&format!("{error:#}"));
    }
    session.finish(&result)?;
    if result.is_ok() {
        if guard.is_some() && scope != Scope::BootCritical {
            crate::config::current::Setup::Standalone {
                topology: &request.topology,
                report: &session.directory.join("setup-config.json"),
            }
            .publish(&state)?;
        }
        status.complete();
        println!("{result}", result = serde_json::to_value(&session.result)?);
    }
    result
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn boot_evidence_follows_the_parsed_request() -> Result<()> {
        let parse = |args: &[&str]| {
            BootInvocation::parse("/setup", &args.iter().map(Into::into).collect::<Vec<_>>())
        };
        assert!(parse(&["--apply", "--finish-only"])?.completes);
        let partial = parse(&["--apply", "--backend-only=app", "--deferred"])?;
        assert!(!partial.completes && partial.scope == Scope::Deferred);
        assert!(!parse(&["--plan", "--boot-critical"])?.completes);
        assert!(parse(&["--apply", "--deferred", "--boot-critical"]).is_err());
        Ok(())
    }
    use serde_json::json;

    /// Missing, redirected or malformed policy diagnostics cannot change execution destinations.
    #[test]
    fn policy_preparation_uses_selected_paths_instead_of_diagnostics() -> Result<()> {
        let temporary = tempfile::tempdir()?;
        let topology = temporary.path().join("topology.json");
        fs::write(
            &topology,
            serde_json::to_vec(&json!({"schema":"airlock.qubes-topology.v1","domains":{}}))?,
        )?;
        let logs = temporary.path().join("logs");
        let mut session = Session::at(&topology, false, Scope::All, Phase::All, logs.clone())?;
        let target = temporary.path().join("selected.policy");
        let rendered = logs.join("selected.rendered");
        session.policy_paths = policy::Paths::new(&target, &rendered)?;
        for (file, preview) in [
            (None, None),
            (
                Some(json!("/wrong/redirect.policy")),
                Some(json!("/wrong/preview")),
            ),
            (Some(json!(false)), Some(json!({"malformed":true}))),
        ] {
            session.result.diagnostics.remove("qrexec_policy_file");
            session.result.diagnostics.remove("qrexec_policy_rendered");
            if let Some(file) = file {
                session
                    .result
                    .diagnostics
                    .insert("qrexec_policy_file".into(), file);
            }
            if let Some(preview) = preview {
                session
                    .result
                    .diagnostics
                    .insert("qrexec_policy_rendered".into(), preview);
            }
            let mut dispatched = false;
            prepare_policy(&mut session, |_, paths, apply| {
                assert_eq!(paths.target(), target);
                assert_eq!(paths.rendered(), rendered);
                assert!(!apply);
                dispatched = true;
                Ok(true)
            })?;
            assert!(dispatched);
            assert_eq!(
                session.result.live_actions.last().unwrap().value.as_deref(),
                target.to_str()
            );
        }
        assert!(!target.exists());
        Ok(())
    }

    /// Boot-critical setup closes only local NetVM dependencies; deferred setup is its complement.
    #[test]
    fn setup_scopes_partition_provider_order() -> Result<()> {
        let topology = json!({"domains":{
            "app":{"prefs":{"autostart":true},"netvm":"sys-firewall"},
            "idle":{"prefs":{"autostart":false}},
            "sys-firewall":{"netvm":"sys-net"},
            "sys-net":{"netvm":null}
        }});
        let topology = TopologyDomains::deserialize(&topology)?;
        let critical = super::super::report::tasks::required(
            &topology,
            super::super::report::Scope::BootCritical,
        )?;
        let deferred = super::super::report::tasks::required(
            &topology,
            super::super::report::Scope::Deferred,
        )?;
        // Both phases need their own global preparation; each selected VM contributes three tasks.
        assert_eq!(critical.len(), 10);
        assert_eq!(deferred.len(), 4);
        assert!(matches!(
            critical[0],
            super::super::report::tasks::Task::Preparation
        ));
        assert_eq!(
            selected(&topology, Scope::All)?,
            ["sys-net", "idle", "sys-firewall", "app"]
        );
        assert_eq!(
            selected(&topology, Scope::BootCritical)?,
            ["sys-net", "sys-firewall", "app"]
        );
        assert_eq!(selected(&topology, Scope::Deferred)?, ["idle"]);
        Ok(())
    }

    /// A local cycle is rejected even when none of its members is autostarted.
    #[test]
    fn setup_rejects_netvm_cycles() {
        assert!(
            TopologyDomains::deserialize(&json!({"domains":{"a":{"netvm":"b"},"b":{"netvm":"a"}}}))
                .map_err(Into::into)
                .and_then(|topology| selected(&topology, Scope::All))
                .is_err()
        );
    }
}
