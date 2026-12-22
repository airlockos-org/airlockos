//! Validate resource declarations, then reconcile global settings around VM setup.

use super::{
    backend, policy,
    runtime::{Session, Tool, path},
    wire::BackendTag,
};
use crate::model::{Source, TemplateBundle};
use airlock_nix_core::identity::GuestName;
use anyhow::{Context, Result, ensure};
use serde::{Deserialize, de::IgnoredAny};
use std::{collections::BTreeMap, path::PathBuf};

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
        if session
            .read_setting("qubes-prefs", &[&key])?
            .is_some_and(|current| {
                airlock_deployment_core::configuration::value_matches(&value, Some(&current))
            })
        {
            let xml = path("AIRLOCK_QUBES_XML", "/var/lib/qubes/qubes.xml");
            if !value.is_empty() || (xml.is_file() && super::xml::explicit(&xml, None, &key)?) {
                continue;
            }
        }
        session.change(Tool::Defaults, &[&key, &value])?;
        session.count("prefs_changed")?;
        session.action("global-pref", "set", "", &key, &value)?;
    }
    Ok(())
}

/// Reject unresolved source descriptors before any policy, VM or storage mutations.
fn preflight(resources: &Preparation) -> Result<()> {
    for (name, template) in resources.templates.iter().flatten() {
        ensure!(
            !template.has_reference(),
            "template source reference was not resolved before setup-config: {name}"
        );
    }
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
pub(super) fn prepare(session: &mut Session, domains: &[String]) -> Result<()> {
    let resources = session.topology.preparation()?;
    preflight(&resources)?;
    prepare_policy(session, policy::reconcile)?;
    for (name, kernel) in resources.kernels.unwrap_or_default() {
        backend::kernel(session, "", &name, &kernel.source)?;
    }
    globals(session, false)?;
    templates(session, resources.templates.unwrap_or_default())?;
    labels(session, &resources.domains, domains)
}

pub(super) fn finish(session: &mut Session) -> Result<()> {
    globals(session, true)
}

fn templates(session: &mut Session, templates: BTreeMap<GuestName, TemplateBundle>) -> Result<()> {
    for (name, template) in templates {
        let names = session.command(
            Tool::List,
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
        session.change(Tool::Template, &args)?;
        session.count("templates_changed")?;
        session.action("template", "import", name.as_str(), "source", source)?;
    }
    Ok(())
}

fn labels(
    session: &mut Session,
    declarations: &BTreeMap<GuestName, PreparationDomain>,
    domains: &[String],
) -> Result<()> {
    for domain in domains {
        let name: GuestName = domain.parse()?;
        let definition = declarations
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
            session.change(
                Tool::Service,
                &["setup-config", "ensure-label", label, color],
            )?;
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::setup_config::report::{Phase, Scope};
    use serde_json::json;
    use std::fs;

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
        let mut session = Session::at(
            &topology,
            false,
            Scope::All,
            Phase::All,
            logs.clone(),
            "123".to_owned().try_into()?,
        )?;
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
}
