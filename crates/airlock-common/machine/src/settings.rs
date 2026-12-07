//! Compile reviewed VM settings permissions to exact Qubes read routes.

use crate::services::ClipboardConnection;
use airlock_machine_planning::settings::{self as verified, DESKTOP, Declaration, GLOBAL, MANAGER};
use airlock_nix_core::identity::{GuestName, VmName};
use anyhow::{Result, ensure};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};

pub use airlock_machine_planning::settings::{ReadRoute, SettingsRead};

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

impl SettingsPolicy {
    /// Reject invalid endpoints, argument syntax and clipboard memberships in the installed contract.
    pub fn validate(&self) -> Result<()> {
        if let Some(gui) = &self.gui {
            ensure!(
                self.domains.contains_key(gui),
                "desktop reader {gui} absent"
            );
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
        }
        for c in &self.clipboards {
            ensure!(c.validate(), "invalid clipboard connection for {}", c.gui);
        }
        Ok(())
    }

    /// Project decoded names and assignments into the verified compiler without expanding any grant.
    pub fn routes(&self) -> Result<BTreeSet<ReadRoute<'_>>> {
        self.validate()?;
        let gui = self.gui.as_ref().map(GuestName::as_str);
        let names = self
            .domains
            .keys()
            .map(GuestName::as_str)
            .collect::<Vec<_>>();
        let mut declarations = vec![Declaration::Global];
        for (target, provider) in &self.domains {
            declarations.push(Declaration::Display(
                target.as_str(),
                provider.as_ref().map(VmName::as_str),
            ));
        }
        for grant in &self.grants {
            declarations.push(Declaration::Grant(
                grant.reader.as_str(),
                grant.target.as_str(),
                &grant.read,
            ));
        }
        for c in &self.clipboards {
            declarations.push(Declaration::Clipboard(
                c.gui.as_str(),
                c.service.as_str(),
                c.participants.iter().map(GuestName::as_str).collect(),
            ));
        }
        let routes = verified::compile(&declarations, &names, gui).ok_or_else(|| {
            anyhow::anyhow!("invalid settings field or missing endpoint in installed profile")
        })?;
        Ok(routes.into_iter().collect())
    }

    /// Order all specific permissions before the default denial for each settings method.
    pub fn render(&self) -> Result<String> {
        use std::fmt::Write;
        let mut text = String::new();
        for route in self.routes()? {
            text.push_str(&route.allow_line());
        }
        for method in MANAGER
            .iter()
            .chain(GLOBAL.iter())
            .chain(DESKTOP.iter())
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
