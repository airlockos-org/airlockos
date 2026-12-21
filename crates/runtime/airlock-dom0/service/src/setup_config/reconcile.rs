//! Reconcile common VM configuration in Rust for deployment and explicit setup.
//! The installed setup launcher dispatches global, storage and device adapters to
//! native Rust; common VM requests retain their existing deployment gates.

use super::{
    report::{Action, ActionKind, VmAction},
    wire::{QubesScalar, SetupBackend, TopologyDomains},
    *,
};
use crate::{
    model::{Record, VmReference},
    process::Runner,
};
use airlock_deployment_core::configuration::{self, Definition, Helper, Kind, Setting};
use serde::Deserialize;
use std::{collections::BTreeMap, ffi::OsString, path::Path, time::Duration};

/// The configuration portion of a topology, including supported partial setup inputs.
#[derive(Deserialize)]
struct DeclaredDomain {
    /// Known backend, or an older non-native VM declaration.
    #[serde(default)]
    backend: Option<SetupBackend<serde::de::IgnoredAny>>,
    /// Qubes class override. Omission uses the setup default for the backend.
    #[serde(rename = "class")]
    class_name: Option<String>,
    /// Optional Qubes label.
    label: Option<String>,
    /// Scalar property requests, including explicit clears.
    #[serde(default)]
    prefs: BTreeMap<String, QubesScalar>,
    /// Scalar feature requests, including explicit clears.
    #[serde(default)]
    features: BTreeMap<String, QubesScalar>,
    /// Boolean Qubes service selections.
    #[serde(default)]
    services: BTreeMap<String, bool>,
    /// Optional NetVM override, with distinct inherit and disable forms.
    #[serde(default)]
    netvm: VmReference,
    /// Optional template supplied when creating the VM.
    #[serde(default)]
    template: VmReference,
}

/// Preserve the existing argument grammar for dynamic Qubes setting names.
fn settings<T>(
    values: &BTreeMap<String, T>,
    render: impl Fn(&T) -> String,
) -> Result<Vec<Setting>> {
    values
        .iter()
        .map(|(key, value)| {
            ensure!(
                !key.is_empty()
                    && key
                        .bytes()
                        .all(|byte| byte.is_ascii_alphanumeric() || b"._-".contains(&byte)),
                "invalid Qubes setting name"
            );
            Ok(Setting {
                name: key.clone(),
                value: render(value),
            })
        })
        .collect()
}

/// Decode the complete definition set from the same immutable release as plan binding.
/// This is a trusted wire adapter; request selection and argv construction are verified.
pub(crate) fn definitions<'de>(
    topology: impl serde::Deserializer<'de, Error = serde_json::Error>,
    program: &str,
    path: &Path,
) -> Result<Vec<Definition>> {
    resolve(
        TopologyDomains::<DeclaredDomain>::deserialize(topology)?,
        program,
        path,
    )
}

/// Read a bounded topology directly into the declaration needed by domain setup.
pub(super) fn definitions_from_path(program: &str, path: &Path) -> Result<Vec<Definition>> {
    resolve(crate::state::configuration(path)?, program, path)
}

fn resolve(
    topology: TopologyDomains<DeclaredDomain>,
    program: &str,
    path: &Path,
) -> Result<Vec<Definition>> {
    topology
        .domains
        .into_iter()
        .map(|(name, domain)| {
            use airlock_deployment_core::storage::root_import;
            ensure!(
                ![root_import::BEGIN, root_import::FINISH]
                    .iter()
                    .any(|key| domain.features.contains_key(*key)),
                "root import boot identity is owned by storage"
            );
            ensure!(
                domain
                    .features
                    .get(root_import::FEATURE)
                    .is_none_or(|value| value.render() != root_import::PENDING),
                "reserved Airlock root import prohibition"
            );
            let native = matches!(domain.backend, Some(SetupBackend::Native(_)));
            let class = domain.class_name.as_deref().unwrap_or(if native {
                "StandaloneVM"
            } else {
                "AppVM"
            });
            let label = domain
                .label
                .as_deref()
                .unwrap_or(if native { "green" } else { "red" });
            ensure!(
                !native || class == "StandaloneVM",
                "nix-closure requires StandaloneVM"
            );
            let mut features = settings(&domain.features, QubesScalar::render)?;
            if native {
                // Only the root installer publishes these observations. Older topologies can
                // repeat them as features, including values left over from an earlier release.
                features.retain(|s| {
                    !matches!(
                        s.name.as_str(),
                        "airlock-root-source" | "airlock-root-artifact"
                    )
                });
            }
            if let Some(SetupBackend::Hermit(backend)) = &domain.backend {
                let artifact = &backend.guest.artifact;
                artifact.validate(false)?;
                ensure!(
                    class == "HermitVM",
                    "Hermit backend requires HermitVM class"
                );
                ensure!(
                    !features.iter().any(|setting| matches!(
                        setting.name.as_str(),
                        "airlock-hermit-artifact"
                            | "airlock-hermit-generation"
                            | "airlock-system-source"
                            | "airlock-hermit-scratch"
                    )),
                    "Hermit artifact feature is derived from the admitted backend"
                );
                features.push(Setting {
                    name: "airlock-hermit-generation".into(),
                    value: path.to_str().context("invalid generation path")?.into(),
                });
                features.push(Setting {
                    name: "airlock-system-source".into(),
                    value: backend.system.source.to_string(),
                });
                features.push(Setting {
                    name: "airlock-hermit-scratch".into(),
                    value: backend
                        .guest
                        .scratch
                        .as_ref()
                        .map(serde_json::to_string)
                        .transpose()?
                        .unwrap_or_default(),
                });
                features.push(Setting {
                    name: "airlock-hermit-artifact".into(),
                    value: serde_json::to_string(artifact)?,
                });
            }
            let mut properties = vec![Setting {
                name: "label".into(),
                value: label.into(),
            }];
            let mut prefs = settings(&domain.prefs, QubesScalar::render)?;
            let order = [
                "virt_mode",
                "kernel",
                "kernelopts",
                "memory",
                "maxmem",
                "qrexec_timeout",
                "default_user",
            ];
            prefs.sort_by_key(|s| {
                order
                    .iter()
                    .position(|key| *key == s.name)
                    .unwrap_or(order.len())
            });
            properties.extend(
                prefs
                    .into_iter()
                    .filter(|s| !native || !matches!(s.name.as_str(), "kernel" | "kernelopts")),
            );
            if !domain.netvm.is_inherited() {
                let reference = domain.netvm.as_deref().unwrap_or("none");
                properties.push(Setting {
                    name: "netvm".into(),
                    value: if ["", "none", "None", "null"].contains(&reference) {
                        "none".into()
                    } else {
                        reference.into()
                    },
                });
            }
            let template = domain
                .template
                .as_deref()
                .filter(|reference| !reference.is_empty() && *reference != "none")
                .map(str::to_owned);
            Ok(Definition {
                name: name.to_string(),
                class: class.into(),
                label: label.into(),
                template,
                properties,
                features,
                services: settings(&domain.services, |enabled| {
                    if *enabled { "on" } else { "off" }.into()
                })?,
                helper: Some(Helper {
                    program: program.into(),
                    topology: path.to_str().context("non-UTF8 topology path")?.into(),
                }),
            })
        })
        .collect()
}

type Deployment<'a> = (
    &'a crate::coordinator::approval::Configuring<'a>,
    &'a Record,
    &'a airlock_deployment_core::storage::staging::StagedGenerations,
);

#[derive(Clone, Copy)]
struct Local<'a> {
    // Complete declarations for relationship checks.
    definitions: &'a [Definition],
    // Only this VM is in scope for local work.
    domain: &'a str,
    // Manual and boot setup both support plan mode.
    apply: bool,
}

#[derive(Clone, Copy)]
enum Mode<'a> {
    Deployment(Deployment<'a>),
    Manual(Local<'a>),
    Boot(
        Local<'a>,
        &'a airlock_deployment_core::boot::SelectedGeneration,
    ),
}

/// Reconcile a reviewed deployment using only definitions from its checked configuration entry.
pub(crate) fn apply_deployment(
    runner: &Runner,
    configuration: &crate::coordinator::approval::Configuring<'_>,
    record: &Record,
    staged: &airlock_deployment_core::storage::staging::StagedGenerations,
) -> Result<()> {
    apply_inner(runner, Mode::Deployment((configuration, record, staged)))
}

/// Reconcile one domain selected by local setup using its own apply policy.
pub(super) fn apply_domain(
    runner: &Runner,
    definitions: &[Definition],
    apply: bool,
    domain: &str,
) -> Result<()> {
    apply_inner(
        runner,
        Mode::Manual(Local {
            definitions,
            apply,
            domain,
        }),
    )
}

/// A checked boot backend is consumed directly, without invoking an optional-selection helper.
pub(crate) fn apply_boot(
    runner: &Runner,
    definitions: &[Definition],
    apply: bool,
    domain: &str,
    selected: &airlock_deployment_core::boot::SelectedGeneration,
) -> Result<()> {
    ensure!(
        selected.selection().domain == domain,
        "checked setup names another VM"
    );
    apply_inner(
        runner,
        Mode::Boot(
            Local {
                definitions,
                apply,
                domain,
            },
            selected,
        ),
    )
}

fn apply_inner(runner: &Runner, mode: Mode<'_>) -> Result<()> {
    let (definitions, only, apply, deployment) = match mode {
        Mode::Deployment(context) => (context.0.definitions(), None, true, Some(context)),
        Mode::Boot(local, _) | Mode::Manual(local) => {
            (local.definitions, Some(local.domain), local.apply, None)
        }
    };
    let log = if deployment.is_some() {
        runner.configuration_log_directory()?
    } else {
        std::env::var_os("AIRLOCK_LOG_DIR")
            .map(PathBuf::from)
            .unwrap_or_else(|| "/var/log/airlock".into())
    };
    let run: crate::model::TransactionId = deployment
        .map(|(_, record, _)| record.id.clone())
        .map_or_else(
            || {
                std::env::var("AIRLOCK_SETUP_RUN_ID")
                    .unwrap_or_else(|_| std::process::id().to_string())
                    .try_into()
            },
            Ok,
        )?;
    let scoped = definitions
        .iter()
        .enumerate()
        .filter(|(_, d)| only.is_none_or(|name| d.name == name));
    for (_, definition) in scoped.clone() {
        super::report::tasks::clear(&log, &definition.name)?;
    }
    for (index, definition) in scoped.clone() {
        let registered = runner.text(
            "qvm-ls",
            &["--raw-data", "--fields", "NAME", "--no-spinner"],
        )?;
        let exists = registered.lines().any(|name| name == definition.name);
        if let Some((authority, record, _)) = deployment {
            if let Some(request) = authority.create(record, index, exists)? {
                runner.create_deployment(request)?;
                event(
                    &log,
                    ActionKind::Domain,
                    Action::Create,
                    definition,
                    "class",
                    &definition.class,
                    false,
                )?;
            }
        } else if !exists {
            manual(
                runner,
                "qvm-create",
                &configuration::create_arguments(definition),
                apply,
            )?;
            event(
                &log,
                ActionKind::Domain,
                Action::Create,
                definition,
                "class",
                &definition.class,
                false,
            )?;
        }
    }

    // Creation precedes relationship configuration during deployment. Boot scopes
    // retain their existing provider-first orchestration in the setup adapter.
    for (index, definition) in scoped {
        let backend = match mode {
            Mode::Deployment((authority, record, staged)) => super::backend::apply_deployment(
                authority, record, staged, index, definition, &log,
            )?,
            Mode::Boot(_, selected) => {
                super::backend::apply_boot(selected, definition, &log, apply)?
            }
            Mode::Manual(_) => helper(runner, definition, apply, Adapter::Backend, &log)?,
        };
        if backend.is_none() && deployment.is_some() {
            task_completed(
                &log,
                definition,
                &run,
                apply,
                super::report::tasks::Kind::Backend,
            )?;
        }
        let deferred = backend.as_ref().is_some_and(|report| {
            report.restart_actions.iter().any(|action| {
                matches!(
                    action.kind.as_deref(),
                    Some("domain-root" | "domain-store" | "domain-system")
                )
            })
        });
        ensure!(
            deployment.is_none() || !deferred,
            "deployment backend update requires a stopped VM"
        );
        let root_provider = definition
            .properties
            .iter()
            .any(|s| s.name == "provides_network" && s.value == "True")
            && definition
                .properties
                .iter()
                .filter(|s| s.name == "netvm")
                .all(|s| configuration::value_matches("none", Some(&s.value)));
        for (kind, values) in [
            (Kind::Property, &definition.properties),
            (Kind::Feature, &definition.features),
            (Kind::Service, &definition.services),
        ] {
            for (setting_index, setting) in values.iter().enumerate() {
                if matches!(kind, Kind::Property) && setting.name == "netvm" && !root_provider {
                    continue;
                }
                if matches!(kind, Kind::Feature) && deferred && boot_feature(&setting.name) {
                    continue;
                }
                reconcile_setting(
                    runner,
                    definitions,
                    configuration::Selection {
                        domain: index,
                        kind,
                        setting: setting_index,
                    },
                    deployment,
                    apply,
                    &log,
                )?;
            }
        }
        if let Some((authority, record, _)) = deployment {
            ensure!(
                authority
                    .device_definitions()
                    .get(index)
                    .is_some_and(|d| d.name == definition.name),
                "device/configuration index identity differs"
            );
            super::devices::apply_deployment(runner, authority, record, index, &log)?;
            task_completed(
                &log,
                definition,
                &run,
                apply,
                super::report::tasks::Kind::Devices,
            )?;
        } else {
            helper(runner, definition, apply, Adapter::Devices, &log)?;
        }
        if !root_provider {
            for (setting_index, _) in definition
                .properties
                .iter()
                .enumerate()
                .filter(|(_, setting)| setting.name == "netvm")
            {
                reconcile_setting(
                    runner,
                    definitions,
                    configuration::Selection {
                        domain: index,
                        kind: Kind::Property,
                        setting: setting_index,
                    },
                    deployment,
                    apply,
                    &log,
                )?;
            }
        }
        task_completed(
            &log,
            definition,
            &run,
            apply,
            super::report::tasks::Kind::Configuration,
        )?;
    }
    Ok(())
}

/// Record completion after all in-process work for this responsibility returned successfully.
fn task_completed(
    log: &Path,
    definition: &Definition,
    run: &crate::model::TransactionId,
    apply: bool,
    kind: super::report::tasks::Kind,
) -> Result<()> {
    let helper = definition
        .helper
        .as_ref()
        .context("missing task topology")?;
    super::report::tasks::completed(
        log,
        Path::new(&helper.topology),
        run,
        apply,
        super::report::tasks::Task::Vm {
            domain: definition.name.parse()?,
            kind,
        },
    )
}

/// Backend-selected boot identities must change together with root/store state.
fn boot_feature(name: &str) -> bool {
    matches!(
        name,
        "airlock-system-source"
            | "airlock-root-source"
            | "airlock-root-artifact"
            | "airlock-store-source"
            | "airlock-store-mode"
            | "airlock-store-generation"
            | "airlock-store-closure-hash"
            | "airlock-store-view-image"
            | "airlock-store-view-backend"
            | "airlock-store-blob-device"
            | "airlock-store-blob-volume"
            | "airlock-store-blob-map"
            | "airlock-store-filesystem"
            | "airlock-store-mountpoint"
            | "airlock-store-device"
            | "airlock-store-read-only"
    )
}

/// Native device reconciliation cannot be delegated under deployment authority.
#[derive(Clone, Copy)]
enum Adapter {
    /// Storage/backend compatibility boundary.
    Backend,
    /// Device helper for boot/manual setup only.
    Devices,
}

/// Invoke a single-VM adapter and read its informational, run-specific receipt.
fn helper(
    runner: &Runner,
    definition: &Definition,
    apply: bool,
    kind: Adapter,
    log: &Path,
) -> Result<Option<super::report::SetupReport>> {
    let mode = match kind {
        Adapter::Backend => "--backend-only",
        Adapter::Devices => "--devices-only",
    };
    if let Some(helper) = &definition.helper {
        manual(
            runner,
            &helper.program,
            &[
                if apply {
                    "--apply".into()
                } else {
                    "--plan".into()
                },
                "--topology".into(),
                helper.topology.clone(),
                mode.into(),
                definition.name.clone(),
            ],
            true,
        )?;
    }
    let list = log.join("rust-setup-helpers.jsonl");
    if !list.try_exists()? {
        return Ok(None);
    }
    let text = std::fs::read_to_string(list)?;
    let name: String =
        serde_json::from_str(text.lines().last().context("missing helper receipt name")?)?;
    ensure!(
        !name.contains('/') && name != "." && name != "..",
        "invalid helper receipt path"
    );
    Ok(Some(crate::state::read(
        &log.join(name).join("setup-config.json"),
    )?))
}

/// Observe one setting, then dispatch only the immutable setting selected by the gate.
fn reconcile_setting(
    runner: &Runner,
    definitions: &[Definition],
    selection: configuration::Selection,
    deployment: Option<Deployment<'_>>,
    apply: bool,
    log: &Path,
) -> Result<()> {
    let definition = &definitions[selection.domain];
    let values = match selection.kind {
        Kind::Property => &definition.properties,
        Kind::Feature => &definition.features,
        Kind::Service => &definition.services,
    };
    let setting = &values[selection.setting];
    let program = match selection.kind {
        Kind::Property => "qvm-prefs",
        Kind::Feature => "qvm-features",
        Kind::Service => "qvm-service",
    };
    if matches!(selection.kind, Kind::Property)
        && setting.name == "netvm"
        && !["none", "None", ""].contains(&setting.value.as_str())
        && apply
    {
        let registered = runner.text(
            "qvm-ls",
            &["--raw-data", "--fields", "NAME", "--no-spinner"],
        )?;
        if !registered.lines().any(|name| name == setting.value) {
            ensure!(
                !definitions.iter().any(|d| d.name == setting.value),
                "declared NetVM is missing"
            );
            let event = VmAction {
                kind: ActionKind::DomainPref,
                action: Action::Defer,
                domain: Some(definition.name.parse()?),
                restart: None,
                field: Some("netvm".into()),
                reason: Some("external NetVM does not exist yet; create the stock Qubes domain and rerun setup-config".into()),
                value: Some(setting.value.clone()),
                state: None,
            };
            super::report::append(log, "rust-vm-actions.jsonl", &event)?;
            return Ok(());
        }
    }
    let current = if apply {
        runner
            .text(program, &[&definition.name, &setting.name])
            .ok()
    } else {
        None
    };
    let property = matches!(selection.kind, Kind::Property)
        && matches!(setting.name.as_str(), "netvm" | "guivm");
    let explicit = !property || (apply && explicit_property(&definition.name, &setting.name)?);
    if let Some((authority, record, _)) = deployment {
        let raw = runner.text(
            "qvm-ls",
            &["--raw-data", "--fields", "NAME,STATE", "--no-spinner"],
        )?;
        let rows = raw
            .lines()
            .map(|row| row.split_once('|').context("invalid VM power observation"))
            .collect::<Result<Vec<_>>>()?;
        let mut matching = rows.iter().filter(|(name, _)| *name == definition.name);
        let (name, power) = *matching.next().context("missing VM power observation")?;
        ensure!(matching.next().is_none(), "duplicate VM power observation");
        let kind = selection.kind;
        if let Some(request) = authority
            .setting(
                record,
                selection,
                &configuration::SettingObservation {
                    name,
                    current: current.as_deref(),
                    explicit,
                    power: airlock_deployment_core::inventory::PowerState::classify(power),
                },
            )
            .with_context(|| {
                format!(
                    "reconcile {program} {name} {key} while {power}",
                    key = setting.name
                )
            })?
        {
            runner.setting_deployment(request)?;
            event(
                log,
                event_kind(kind),
                Action::Set,
                definition,
                &setting.name,
                &setting.value,
                false,
            )?;
        }
    } else if !configuration::value_matches(&setting.value, current.as_deref()) || !explicit {
        manual(
            runner,
            program,
            &[
                definition.name.clone(),
                setting.name.clone(),
                setting.value.clone(),
            ],
            apply,
        )?;
        let restart = apply
            && runner
                .text(
                    "qvm-ls",
                    &["--raw-data", "--fields", "NAME,STATE", "--no-spinner"],
                )?
                .lines()
                .any(|line| line == format!("{name}|Running", name = definition.name));
        event(
            log,
            event_kind(selection.kind),
            Action::Set,
            definition,
            &setting.name,
            &setting.value,
            restart,
        )?;
    }
    Ok(())
}

/// Missing XML does not establish that a matching connection override is explicit.
fn explicit_property(name: &str, property: &str) -> Result<bool> {
    let path = std::env::var_os("AIRLOCK_QUBES_XML")
        .map(PathBuf::from)
        .unwrap_or_else(|| "/var/lib/qubes/qubes.xml".into());
    if !path.try_exists()? {
        return Ok(false);
    }
    super::xml::explicit(&path, Some(&name.parse()?), property)
}

/// Manual/boot setup must never reuse a runner that is executing a deployment.
fn manual(runner: &Runner, program: &str, args: &[String], apply: bool) -> Result<()> {
    runner.require_manual_setup()?;
    println!("+ {program} {arguments}", arguments = args.join(" "));
    if apply {
        let mut env = vec![(
            "AIRLOCK_SETUP_RUN_ID".into(),
            std::env::var("AIRLOCK_SETUP_RUN_ID")
                .unwrap_or_else(|_| std::process::id().to_string())
                .into(),
        )];
        if let (Some(mode), Some(domain)) = (args.get(3), args.get(4))
            && matches!(mode.as_str(), "--backend-only" | "--devices-only")
        {
            let root = std::env::var_os("AIRLOCK_LOG_DIR")
                .map(PathBuf::from)
                .unwrap_or_else(|| "/var/log/airlock".into());
            env.push((
                "AIRLOCK_LOG_DIR".into(),
                super::report::helper_directory(&root, domain, mode)?.into_os_string(),
            ));
            // Preserve legacy/manual staging for compatibility helpers. Checked boot
            // selections use the in-process typed backend path instead of this environment.
            // This remains a manual/boot path, not deployment authorization.
            if mode == "--backend-only"
                && let Some(staged) = std::env::var_os("AIRLOCK_STAGED_GENERATIONS")
            {
                env.push(("AIRLOCK_STAGED_GENERATIONS".into(), staged));
            }
        }
        let output = runner.run(
            program,
            &args.iter().map(OsString::from).collect::<Vec<_>>(),
            Duration::from_secs(600),
            &env,
        )?;
        if !output.is_empty() {
            println!("{output}");
        }
    }
    Ok(())
}

/// Match the existing public setup action families.
fn event_kind(kind: Kind) -> ActionKind {
    match kind {
        Kind::Property => ActionKind::DomainPref,
        Kind::Feature => ActionKind::DomainFeature,
        Kind::Service => ActionKind::DomainService,
    }
}

/// Record observed/predicted configuration changes separately from durable authority.
fn event(
    directory: &Path,
    kind: ActionKind,
    action: Action,
    definition: &Definition,
    field: &str,
    value: &str,
    restart: bool,
) -> Result<()> {
    let event = VmAction {
        kind,
        action,
        domain: Some(definition.name.parse()?),
        restart: Some(restart),
        field: Some(field.into()),
        reason: restart.then(|| {
            "domain is running; restart required for this change to fully take effect".into()
        }),
        value: Some(value.into()),
        state: restart.then(|| "Running".into()),
    };
    super::report::append(directory, "rust-vm-actions.jsonl", &event)
}
