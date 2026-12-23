//! Check the selected guests and the policy which dom0 installs for their calls.

use super::{System, read};
use crate::{
    model::{GuestFeatures, GuestPreferences, QrexecPolicy, VmReference, guest_primary_account},
    services::{
        policy_filename,
        qrexec::{Call, CheckedRoutes},
    },
    settings::SettingsPolicy,
};
use airlock_machine_planning::ipc_policy::CheckedPolicy;
use airlock_nix_core::{identity::GuestName, store_path::StorePath};
use anyhow::{Context, Result, ensure};
use serde::Deserialize;
use std::{
    collections::BTreeMap,
    fs,
    io::ErrorKind,
    os::unix::fs::{PermissionsExt, symlink},
    path::{Path, PathBuf},
    process::Command,
    time::Duration,
};

/// Inputs selected together by the host build for effective Qubes policy checks.
pub struct Routes {
    /// Final host configuration tree.
    pub etc: PathBuf,
    /// Python interpreter with the installed Qubes policy parser.
    pub python: PathBuf,
    /// Enforce deployment-only administration even before a profile has been installed.
    pub deployment: bool,
    /// When enabled, bind the input target to its exact retained system.
    pub input: Option<(GuestName, StorePath)>,
}

/// Compile the settings declarations used by the installed-policy check.
pub fn render_settings(contract: &Path) -> Result<String> {
    read::<SettingsPolicy>(contract)?.render()
}

#[derive(Deserialize)]
struct Topology {
    // Installed VM inventory, including backends without Linux artifacts.
    domains: BTreeMap<GuestName, Domain>,
    // A guest without an override inherits the machine's display provider.
    #[serde(default)]
    prefs: DisplayDefaults,
    // Runtime-owned part of the daemon's policy directory.
    qrexec_policy: Option<QrexecPolicy>,
}

#[derive(Default, Deserialize)]
struct DisplayDefaults {
    // Display inherited by guests without an explicit assignment.
    #[serde(default)]
    default_guivm: VmReference,
}

#[derive(Deserialize)]
struct Domain {
    // Qubes class used for policy matching.
    #[serde(rename = "class")]
    class_name: String,
    // Installed account and display references.
    #[serde(default)]
    prefs: GuestPreferences,
    // Qubes boot modes can override the daemon account for a standalone guest.
    #[serde(default)]
    features: GuestFeatures,
    // Only a selected input receiver needs a concrete Linux system.
    backend: Backend,
}

#[derive(Deserialize)]
struct Backend {
    // Normalized guest ABI.
    #[serde(rename = "type")]
    kind: String,
    // Immutable system referenced by a configured closure-backed VM.
    system: Option<System>,
}

/// Qubes normalizes an omitted argument to "+", then tries the base service on ENOENT.
fn executable_handler(etc: &Path, call: Call) -> Result<bool> {
    let directory = etc.join("qubes-rpc");
    let service = call.service();
    let argument = call.argument();
    let exact = directory.join(format!("{service}+{argument}"));
    let (path, metadata) = match fs::metadata(&exact) {
        Ok(metadata) => (exact, metadata),
        Err(error) if error.kind() == ErrorKind::NotFound => {
            let base = directory.join(service);
            let metadata = fs::metadata(&base)
                .with_context(|| format!("missing handler {}", base.display()))?;
            (base, metadata)
        }
        Err(error) => return Err(error.into()),
    };
    // In an unactivated NixOS etc tree a separate .mode overrides the store object's mode.
    let mut installed_mode = path.into_os_string();
    installed_mode.push(".mode");
    let mode = match fs::read_to_string(installed_mode) {
        Ok(mode) => u32::from_str_radix(mode.trim(), 8)?,
        Err(error) if error.kind() == ErrorKind::NotFound => metadata.permissions().mode(),
        Err(error) => return Err(error.into()),
    };
    let executable = if call.caller().is_some() {
        mode & 0o001 != 0
    } else {
        mode & 0o111 != 0
    };
    Ok(metadata.is_file() && executable)
}

/// Check the same account that Qubes passes to the guest's qrexec daemon.
fn guest_account(domain: &Domain, system: &Path) -> Result<()> {
    let account = guest_primary_account(|relative| {
        let path = system.join(relative);
        match fs::symlink_metadata(&path) {
            Ok(_) => Ok(Some(
                fs::read_to_string(&path).with_context(|| format!("reading {}", path.display()))?,
            )),
            Err(error) if error.kind() == ErrorKind::NotFound => Ok(None),
            Err(error) => Err(error.into()),
        }
    })?;
    domain.prefs.check_guest_account(&domain.features, &account)
}

const INPUT_CALLS: [Call; 4] = [
    Call::InputDevice,
    Call::Receiver,
    Call::Ready,
    Call::Retrying,
];

/// Inspect the effective Qubes handlers in the selected guest's final /etc.
fn observe_input(observed: &mut CheckedRoutes, etc: &Path) -> Result<()> {
    for call in INPUT_CALLS {
        let executable = executable_handler(etc, call)?;
        ensure!(
            observed.observe(call, executable, None),
            "input handler {service}+{argument} is not executable",
            service = call.service(),
            argument = call.argument()
        );
    }
    Ok(())
}

/// Require every input handler on a standalone guest, including the event transport.
pub fn input(etc: &Path) -> Result<()> {
    let mut observed = CheckedRoutes::empty();
    observe_input(&mut observed, etc)?;
    ensure!(
        observed.complete(false, false, true),
        "required guest input call was not checked"
    );
    Ok(())
}

/// Compare the grants used by the policy compiler with the installed VM relationships.
fn check_settings(etc: &Path, topology: &Topology) -> Result<()> {
    let settings: SettingsPolicy = read(&etc.join("airlock/settings-reads.json"))?;
    ensure!(
        settings.domains.keys().eq(topology.domains.keys()),
        "settings permission inventory differs from installed topology"
    );
    for (name, domain) in &topology.domains {
        let display = match domain.prefs.references.guivm.reference()? {
            VmReference::Inherit => &topology.prefs.default_guivm,
            setting => setting,
        };
        let provider = match display {
            VmReference::Named(provider) => Some(provider),
            _ => None,
        };
        ensure!(
            settings.domains[name].as_ref() == provider,
            "settings display assignment differs from installed topology for {name}"
        );
    }
    let clipboard_path = etc.join("airlock/clipboards.json");
    let clipboards = match fs::symlink_metadata(&clipboard_path) {
        Ok(_) => read(&clipboard_path)?,
        Err(error) if error.kind() == ErrorKind::NotFound => Vec::new(),
        Err(error) => return Err(error.into()),
    };
    ensure!(
        settings.clipboards == clipboards,
        "settings clipboard assignments differ from installed clipboard configuration"
    );
    ensure!(
        settings.gui.is_some()
            == etc
                .join("qubes/policy.d/50-airlock-sys-gui.policy")
                .try_exists()?
            || !topology.domains.keys().any(|vm| vm.as_str() == "sys-gui"),
        "settings desktop differs from installed GUI policy"
    );
    settings.validate()
}

/// Evaluate the merged policy directory with Qubes' own parser, independently of rendering.
fn check_policy(
    request: &Routes,
    domains: &BTreeMap<GuestName, Domain>,
    policy: Option<QrexecPolicy>,
) -> Result<()> {
    let runtime = tempfile::tempdir()?;
    // The daemon reads one directory, including relative !include paths. The managed
    // filename always belongs to the topology publisher even if shipped by a package.
    for entry in fs::read_dir(request.etc.join("qubes/policy.d"))? {
        let entry = entry?;
        if entry.file_name() != policy_filename() {
            symlink(
                fs::canonicalize(entry.path())?,
                runtime.path().join(entry.file_name()),
            )?;
        }
    }
    let managed = CheckedPolicy::decode(policy.map_or_else(Vec::new, |p| p.rules))
        .context("invalid managed topology policy")?;
    fs::write(runtime.path().join(policy_filename()), managed.text())?;
    let classes: BTreeMap<_, _> = domains
        .iter()
        .map(|(name, domain)| (name, &domain.class_name))
        .collect();
    let inventory = serde_json::to_string(&classes)?;
    let protected =
        request.deployment || request.etc.join("airlock/machine-profile").try_exists()?;
    let call = Call::Controller;
    // The installed-policy oracle reads the declarations directly. Only the fixed
    // role vocabularies are shared with the compiler.
    use airlock_machine_planning::settings::{DESKTOP, GLOBAL, MANAGER};
    let roles = serde_json::json!({"manager": MANAGER, "global": GLOBAL, "desktop": DESKTOP});
    let output = airlock_nix_core::runtime::process::run(
        Command::new(&request.python)
            .args(["-I", "-c", include_str!("qrexec_policy.py")])
            .arg(&request.etc)
            .arg(runtime.path())
            .args([
                inventory.as_str(),
                if protected { "deployment" } else { "guest" },
                call.service(),
                call.argument(),
            ])
            .arg(roles.to_string()),
        None,
        Some(Duration::from_secs(90)),
    )?;
    ensure!(
        output.status.success(),
        "installed qrexec policy: {error}",
        error = String::from_utf8_lossy(&output.stderr)
    );

    Ok(())
}

/// Check the installed policy and executable handlers together with each guest's effective account.
pub fn check(request: &Routes) -> Result<()> {
    let topology: Topology = read(&request.etc.join("airlock/qubes-topology.json"))?;
    for (name, domain) in &topology.domains {
        if domain.backend.kind == "nix-closure" {
            let system = domain
                .backend
                .system
                .as_ref()
                .and_then(|s| s.source.as_ref())
                .with_context(|| format!("missing selected Linux system for {name}"))?;
            guest_account(domain, Path::new(system.as_str()))
                .with_context(|| format!("{name} account"))?;
        }
    }
    check_settings(&request.etc, &topology)?;
    check_policy(request, &topology.domains, topology.qrexec_policy)?;
    let mut observed = CheckedRoutes::empty();
    let declared = |call: Call| {
        call.caller()
            .is_some_and(|source| topology.domains.keys().any(|name| name.as_str() == source))
    };
    let controller = declared(Call::Controller);
    let assistant = declared(Call::Assistant);
    for (call, required) in [(Call::Controller, controller), (Call::Assistant, assistant)] {
        if !required {
            continue;
        }
        let executable = executable_handler(&request.etc, call)?;
        ensure!(
            observed.observe(call, executable, Some(true)),
            "missing executable handler for {call:?}"
        );
    }
    if let Some((target, expected)) = &request.input {
        let domain = topology
            .domains
            .get(target)
            .with_context(|| format!("input target {target} absent from topology"))?;
        ensure!(
            domain.backend.kind == "nix-closure",
            "input target {target} needs a Linux system"
        );
        let system = domain
            .backend
            .system
            .as_ref()
            .and_then(|s| s.source.as_ref())
            .with_context(|| format!("input target {target} has no installed system"))?;
        ensure!(
            system == expected,
            "input target {target} differs between configured system and installed topology"
        );
        observe_input(&mut observed, &Path::new(system.as_str()).join("etc"))
            .with_context(|| format!("dom0 input target {target}"))?;
    }
    ensure!(
        observed.complete(controller, assistant, request.input.is_some()),
        "required qrexec call was not checked"
    );
    Ok(())
}

#[cfg(test)]
mod tests;
