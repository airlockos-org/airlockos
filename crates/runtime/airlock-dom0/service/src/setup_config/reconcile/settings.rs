//! Decide ordering independently of command execution. Providers drop their
//! upstream before device setup, consumers connect after devices are ready.

use super::*;
use std::path::PathBuf;

pub(super) enum Step {
    /// Retained setting family and index into the corresponding VM declaration.
    Setting(Kind, usize),
    /// Reconcile the VM's complete PCI assignment set.
    Devices,
}

pub(super) fn steps(definition: &Definition, deferred: bool) -> impl Iterator<Item = Step> + '_ {
    let root_provider = definition
        .properties
        .iter()
        .any(|s| s.name == "provides_network" && s.value == "True")
        && definition
            .properties
            .iter()
            .filter(|s| s.name == "netvm")
            .all(|s| configuration::value_matches("none", Some(&s.value)));
    let late = move |setting: &Setting| !root_provider && setting.name == "netvm";
    let properties = definition.properties.iter().enumerate();
    properties
        .clone()
        .filter(move |(_, s)| !late(s))
        .map(|(i, _)| Step::Setting(Kind::Property, i))
        .chain(
            definition
                .features
                .iter()
                .enumerate()
                .filter(move |(_, s)| !deferred || !backend::deferred_feature(&s.name))
                .map(|(i, _)| Step::Setting(Kind::Feature, i)),
        )
        .chain((0..definition.services.len()).map(|i| Step::Setting(Kind::Service, i)))
        .chain([Step::Devices])
        .chain(
            properties
                .filter(move |(_, s)| late(s))
                .map(|(i, _)| Step::Setting(Kind::Property, i)),
        )
}

impl Reconciler<'_> {
    /// An absent external provider defers this connection. An absent local
    /// provider indicates a broken creation or ordering prerequisite.
    fn provider_ready(&self, definition: &Definition, setting: &Setting) -> Result<bool> {
        if configuration::value_matches("none", Some(&setting.value)) {
            return Ok(true);
        }
        let registered = self.runner.vm_names()?;
        if registered.lines().any(|name| name == setting.value) {
            return Ok(true);
        }
        ensure!(
            !self.definitions.iter().any(|d| d.name == setting.value),
            "declared NetVM is missing"
        );
        let reason = "external NetVM does not exist yet; create the stock Qubes domain and rerun setup-config";
        let event = VmAction {
            kind: ActionKind::DomainPref,
            action: Action::Defer,
            domain: Some(definition.name.parse()?),
            restart: None,
            field: Some("netvm".into()),
            reason: Some(reason.into()),
            value: Some(setting.value.clone()),
            state: None,
        };
        report::append(self.run.directory, "rust-vm-actions.jsonl", &event)?;
        Ok(false)
    }

    pub(super) fn setting(&self, selection: configuration::Selection) -> Result<()> {
        let runner = self.runner;
        let definitions = self.definitions;
        let log = self.run.directory;
        let apply = self.run.apply;
        let definition = &definitions[selection.domain];
        let values = match selection.kind {
            Kind::Property => &definition.properties,
            Kind::Feature => &definition.features,
            Kind::Service => &definition.services,
        };
        let setting = &values[selection.setting];
        let program = selection.kind.program();
        if apply
            && matches!(selection.kind, Kind::Property)
            && setting.name == "netvm"
            && !self.provider_ready(definition, setting)?
        {
            return Ok(());
        }
        let current = if apply {
            runtime::setting_value(runner, selection.kind, &definition.name, &setting.name)?
        } else {
            None
        };
        let explicit = !selection.kind.requires_override(&setting.name)
            || (apply && explicit_property(&definition.name, &setting.name)?);
        let kind = selection.kind;
        let restart = match &self.policy {
            Policy::Deployment { authority, .. } => {
                let name = definition.name.as_str();
                // The checked selector repeats the comparison against the authorized
                // definition. A skipped read can never authorize a write.
                let raw = (!kind.satisfied(setting, current.as_deref(), explicit))
                    .then(|| runner.setup_power())
                    .transpose()?;
                let power = raw
                    .as_deref()
                    .map(|rows| runtime::power_row(rows, name))
                    .transpose()?;
                let Some(request) = authority
                    .setting(
                        selection,
                        &configuration::SettingObservation {
                            name,
                            current: current.as_deref(),
                            explicit,
                            power: power
                                .map(airlock_deployment_core::inventory::PowerState::classify),
                        },
                    )
                    .with_context(|| {
                        format!(
                            "reconcile {program} {name} {key} while {state}",
                            key = setting.name,
                            state = power.unwrap_or("checking convergence")
                        )
                    })?
                else {
                    return Ok(());
                };
                runner.setting_deployment(request)?;
                None
            }
            Policy::Local(_) if kind.satisfied(setting, current.as_deref(), explicit) => {
                return Ok(());
            }
            Policy::Local(local) => local.setting(definition, kind, setting)?,
        };
        event(
            log,
            event_kind(kind),
            Action::Set,
            definition,
            &setting.name,
            &setting.value,
            restart,
        )
    }
}

/// Missing XML does not establish that a matching connection override is explicit.
fn explicit_property(name: &str, property: &str) -> Result<bool> {
    let path = std::env::var_os("AIRLOCK_QUBES_XML")
        .map(PathBuf::from)
        .unwrap_or_else(|| "/var/lib/qubes/qubes.xml".into());
    if !path.try_exists()? {
        return Ok(false);
    }
    crate::setup_config::xml::explicit(&path, Some(&name.parse()?), property)
}

/// Match the existing public setup action families.
fn event_kind(kind: Kind) -> ActionKind {
    match kind {
        Kind::Property => ActionKind::DomainPref,
        Kind::Feature => ActionKind::DomainFeature,
        Kind::Service => ActionKind::DomainService,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A deferred backend keeps its old boot identity. Unrelated settings still
    /// converge and the network edge is placed on the correct side of PCI work.
    #[test]
    fn settings_preserve_network_and_boot_dependencies() -> Result<()> {
        for (upstream, expected) in [
            ("none", vec!["netvm", "service", "devices"]),
            ("sys-net", vec!["service", "devices", "netvm"]),
        ] {
            let topology = serde_json::json!({"domains":{"app":{
                "prefs":{"provides_network":true}, "netvm":upstream,
                "features":{"airlock-system-source":"new","other":true},
                "services":{"enabled":true}
            }}});
            let definitions = crate::setup_config::definitions::definitions(
                &topology,
                "setup",
                Path::new("topology"),
            )?;
            let definition = &definitions[0];
            let mut actions = Vec::new();
            let mut features = Vec::new();
            for step in steps(definition, true) {
                match step {
                    Step::Setting(Kind::Property, i)
                        if definition.properties[i].name == "netvm" =>
                    {
                        actions.push("netvm")
                    }
                    Step::Setting(Kind::Property, _) => {}
                    Step::Setting(Kind::Feature, i) => {
                        features.push(definition.features[i].name.as_str())
                    }
                    Step::Setting(Kind::Service, _) => actions.push("service"),
                    Step::Devices => actions.push("devices"),
                }
            }
            assert_eq!(actions, expected);
            assert_eq!(features, ["other"]);
            assert_eq!(
                steps(definition, false)
                    .filter(|s| matches!(s, Step::Setting(Kind::Feature, _)))
                    .count(),
                2
            );
        }
        Ok(())
    }
}
