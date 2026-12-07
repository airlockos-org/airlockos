//! Compile reviewed VM settings permissions to exact Qubes read routes.

use crate::services::ClipboardConnection;
use airlock_nix_core::identity::{GuestName, VmName};
use anyhow::{Result, ensure};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};

/// Read authority for one named guest target.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case", deny_unknown_fields)]
pub enum SettingsRead {
    /// One Qubes property by its literal name.
    Property(String),
    /// One Qubes feature by its literal name.
    Feature(String),
    /// Current power and runtime state.
    CurrentState,
    /// Qubes Manager's bulk read, inventory and event operations for this target.
    Manager,
}

impl SettingsRead {
    /// Field names must be single literal Qubes arguments, never wildcard or policy syntax.
    pub fn valid(&self) -> bool {
        match self {
            Self::Property(key) | Self::Feature(key) => {
                !key.is_empty()
                    && key.len() <= 127
                    && key
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || b"_.-".contains(&b))
            }
            Self::CurrentState | Self::Manager => true,
        }
    }
}

/// A machine declaration binds the read operation to both endpoints.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Grant {
    /// Authenticated requesting guest.
    pub reader: GuestName,
    /// Selected VM whose state can be read.
    pub target: GuestName,
    /// Extent of the read.
    pub read: SettingsRead,
}

/// The installed profile supplies its inventory, optional desktop and clipboard assignments.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SettingsPolicy {
    /// Effective display provider of each VM; null disables its display connection.
    pub domains: BTreeMap<GuestName, Option<VmName>>,
    /// Primary GUI running the management desktop, if configured in this profile.
    pub gui: Option<GuestName>,
    /// Additional explicit per-pair permissions.
    pub grants: BTreeSet<Grant>,
    /// Machine clipboard contracts, potentially shared with a smaller boot profile.
    pub clipboards: Vec<ClipboardConnection>,
}

/// One checked method and Qubes argument for an exact source and destination.
#[derive(Debug, PartialEq, Eq, PartialOrd, Ord, Serialize)]
pub struct ReadRoute<'a> {
    /// Qubes source name.
    pub reader: &'a str,
    /// Named guest or dom0.
    pub target: &'a str,
    /// Read-only Qubes Admin API method.
    pub method: &'static str,
    /// Qubes argument pattern, including its '+' separator or a whole-method wildcard.
    pub argument: String,
}

/// Operations for one explicitly managed VM. Qubes filters the global list and events by target.
const MANAGER: &[(&str, &str)] = &[
    ("admin.vm.List", "+"),
    ("admin.Events", "*"),
    ("admin.vm.Stats", "+"),
    ("admin.vm.CurrentState", "+"),
    ("admin.vm.property.List", "+"),
    ("admin.vm.property.Get", "*"),
    ("admin.vm.property.GetAll", "+"),
    ("admin.vm.property.Help", "*"),
    ("admin.vm.property.GetDefault", "*"),
    ("admin.vm.feature.List", "+"),
    ("admin.vm.feature.Get", "*"),
    ("admin.vm.feature.CheckWithTemplate", "*"),
    ("admin.vm.feature.CheckWithNetvm", "*"),
    ("admin.vm.feature.CheckWithAdminVM", "*"),
    ("admin.vm.tag.List", "+"),
    ("admin.vm.volume.List", "+"),
    ("admin.vm.volume.Info", "*"),
    ("admin.vm.volume.ListSnapshots", "*"),
    ("admin.vm.firewall.Get", "+"),
];

/// Desktop-wide Qubes Manager queries addressed to dom0, separate from guest targets.
const GLOBAL: &[(&str, &str)] = &[
    ("admin.vm.List", "+"),
    ("admin.Events", "*"),
    ("admin.label.Get", "*"),
    ("admin.label.Index", "*"),
    ("admin.label.List", "+"),
    ("admin.vm.feature.Get", "+internal"),
    ("admin.vm.feature.Get", "+servicevm"),
    ("admin.vm.property.Get", "*"),
    ("admin.vm.property.GetAll", "+"),
    ("admin.vm.property.List", "+"),
    ("admin.vm.property.GetDefault", "*"),
    ("admin.vm.CurrentState", "+"),
    ("admin.vm.volume.List", "+"),
    ("admin.vm.device.pci.Available", "+"),
    ("admin.vm.device.mic.Available", "+"),
    ("admin.property.List", "+"),
    ("admin.property.Get", "*"),
    ("admin.property.GetAll", "+"),
    ("admin.property.GetDefault", "*"),
    ("admin.pool.List", "+"),
    ("admin.pool.Info", "*"),
    ("admin.pool.UsageDetails", "*"),
    ("admin.pool.ListDrivers", "+"),
    ("admin.vmclass.List", "+"),
];

/// Operations used by the Airlock app menu and session readiness for an assigned display.
const DESKTOP: &[(&str, &str)] = &[
    ("admin.vm.List", "+"),
    ("admin.vm.CurrentState", "+"),
    ("admin.vm.tag.List", "+"),
    ("admin.vm.property.Get", "+guivm"),
    ("admin.vm.property.Get", "+label"),
    ("admin.vm.property.Get", "+uuid"),
    ("admin.vm.property.Get", "+auto_cleanup"),
    ("admin.vm.feature.Get", "+internal"),
    ("admin.vm.feature.Get", "+menu-items"),
    (
        "admin.vm.feature.Get",
        "+supported-rpc.airlock.AppSessionReady",
    ),
];

impl SettingsPolicy {
    /// Resolve every grant against this profile; no guest argument can select a new method or peer.
    pub fn routes(&self) -> Result<BTreeSet<ReadRoute<'_>>> {
        let mut routes = BTreeSet::new();
        let mut add = |reader, target, method, argument: &str| {
            routes.insert(ReadRoute {
                reader,
                target,
                method,
                argument: argument.to_owned(),
            });
        };
        if let Some(gui) = &self.gui {
            ensure!(
                self.domains.contains_key(gui),
                "desktop reader {gui} absent"
            );
            for &(method, arg) in GLOBAL {
                add(gui.as_str(), "dom0", method, arg);
            }
            for (target, provider) in &self.domains {
                if provider.as_ref() == Some(gui.as_vm_name()) {
                    for &(method, arg) in DESKTOP {
                        add(gui.as_str(), target.as_str(), method, arg);
                    }
                }
            }
        }
        for Grant {
            reader,
            target,
            read,
        } in &self.grants
        {
            ensure!(
                self.domains.contains_key(reader) && self.domains.contains_key(target),
                "unknown settings endpoint {reader} -> {target}"
            );
            ensure!(
                read.valid(),
                "invalid settings field for {reader} -> {target}"
            );
            let (reader, target) = (reader.as_str(), target.as_str());
            match read {
                SettingsRead::Property(key) => {
                    add(reader, target, "admin.vm.property.Get", &format!("+{key}"))
                }
                SettingsRead::Feature(key) => {
                    add(reader, target, "admin.vm.feature.Get", &format!("+{key}"))
                }
                SettingsRead::CurrentState => add(reader, target, "admin.vm.CurrentState", "+"),
                SettingsRead::Manager => {
                    for &(method, arg) in MANAGER {
                        add(reader, target, method, arg);
                    }
                }
            }
        }
        for c in &self.clipboards {
            ensure!(c.validate(), "invalid clipboard connection for {}", c.gui);
            if !self.domains.contains_key(&c.gui) || !self.domains.contains_key(&c.service) {
                continue;
            }
            for target in c
                .participants
                .iter()
                .chain([&c.service])
                .filter(|t| self.domains.contains_key(*t))
            {
                add(
                    c.gui.as_str(),
                    target.as_str(),
                    "admin.vm.property.Get",
                    "+xid",
                );
            }
            add(
                c.gui.as_str(),
                c.service.as_str(),
                "admin.vm.CurrentState",
                "+",
            );
        }
        Ok(routes)
    }

    /// Order all specific permissions before the default denial for each settings method.
    pub fn render(&self) -> Result<String> {
        use std::fmt::Write;
        let mut text = String::new();
        for ReadRoute {
            reader,
            target,
            method,
            argument,
        } in self.routes()?
        {
            writeln!(
                text,
                "{method} {argument} {reader} {target} allow target=dom0"
            )?;
        }
        for method in MANAGER
            .iter()
            .chain(GLOBAL)
            .chain(DESKTOP)
            .map(|(method, _)| method)
            .collect::<BTreeSet<_>>()
        {
            writeln!(text, "{method} * @anyvm * deny")?;
        }
        Ok(text)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Verify the desktop, Manager and clipboard declarations have distinct targets and scope.
    #[test]
    fn settings_follow_the_declared_reader_target_and_operation() -> Result<()> {
        let policy: SettingsPolicy = serde_json::from_value(serde_json::json!({
            "domains":{"sys-gui":null, "usr-home":"sys-gui", "sys-clipboard":null, "sys-ctrl":null},
            "gui":"sys-gui",
            "grants":[{"reader":"sys-gui","target":"sys-ctrl","read":"manager"}],
            "clipboards":[{"gui":"sys-gui","service":"sys-clipboard","participants":["sys-gui","usr-home"]}]
        }))?;
        let routes = policy.routes()?;
        let allowed = |reader, target, method, field| {
            routes.iter().any(|r| {
                r.reader == reader
                    && r.target == target
                    && r.method == method
                    && (r.argument == field || r.argument == "*")
            })
        };
        assert!(allowed(
            "sys-gui",
            "usr-home",
            "admin.vm.property.Get",
            "+label"
        ));
        assert!(allowed(
            "sys-gui",
            "usr-home",
            "admin.vm.property.Get",
            "+xid"
        ));
        assert!(allowed(
            "sys-gui",
            "sys-clipboard",
            "admin.vm.CurrentState",
            "+"
        ));
        assert!(!allowed(
            "sys-gui",
            "sys-clipboard",
            "admin.vm.property.Get",
            "+label"
        ));
        assert!(!allowed(
            "sys-gui",
            "usr-home",
            "admin.vm.property.GetAll",
            "+"
        ));
        assert!(!allowed(
            "sys-gui",
            "usr-home",
            "admin.Events",
            "+property-set"
        ));
        assert!(allowed(
            "sys-gui",
            "sys-ctrl",
            "admin.vm.property.GetAll",
            "+"
        ));
        assert!(allowed(
            "sys-gui",
            "sys-ctrl",
            "admin.Events",
            "+property-set"
        ));
        assert!(!allowed("sys-gui", "dom0", "admin.vm.Stats", "+"));
        assert!(!routes.iter().any(|r| r.reader == "usr-home"));
        Ok(())
    }
}
