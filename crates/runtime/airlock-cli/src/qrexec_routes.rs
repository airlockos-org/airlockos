//! Check the selected guests and the policy which dom0 installs for their calls.

use airlock_machine_core::{
    model::{QrexecPolicy, VmReference},
    services::{
        policy_filename,
        qrexec::{Call, CheckedRoutes},
    },
    settings::SettingsPolicy,
};
use airlock_machine_planning::ipc_policy::CheckedPolicy;
use airlock_nix_core::{
    configuration::topology::QubesScalar, identity::GuestName, store_path::StorePath,
};
use anyhow::{Context, Result, ensure};
use clap::Parser;
use serde::Deserialize;
use std::{
    collections::BTreeMap,
    ffi::OsString,
    fs,
    io::ErrorKind,
    os::unix::fs::{PermissionsExt, symlink},
    path::{Path, PathBuf},
    process::{Command, ExitCode},
};

#[derive(Parser)]
struct Request {
    /// Final dom0 /etc tree, including policy, handlers and installed topology.
    etc: PathBuf,
    /// Interpreter containing the same Qubes policy parser as the policy daemon.
    python: PathBuf,
    /// Enforce deployment-only administration for every declared guest.
    #[arg(long)]
    deployment: bool,
    /// Guest selected by an enabled physical input sender.
    #[arg(long, requires = "input_system")]
    input_target: Option<GuestName>,
    /// Guest system retained by the machine build even when topology paths are detached.
    #[arg(long, requires = "input_target")]
    input_system: Option<StorePath>,
}

#[derive(Parser)]
struct Render {
    /// Frozen machine settings declarations selected by dom0.
    contract: PathBuf,
}

/// Read the same typed declarations for the policy compiler and installed-directory check.
fn settings(path: &Path) -> Result<SettingsPolicy> {
    Ok(serde_json::from_slice(
        &fs::read(path).with_context(|| format!("reading {}", path.display()))?,
    )?)
}

/// Render the closed settings policy to the Qubes package during the build.
pub(super) fn render_from(args: impl IntoIterator<Item = OsString>) -> ExitCode {
    let request = Render::parse_from(args);
    match settings(&request.contract).and_then(|policy| policy.render()) {
        Ok(text) => {
            print!("{text}");
            ExitCode::SUCCESS
        }
        Err(error) => {
            eprintln!("invalid machine settings policy: {error:#}");
            ExitCode::FAILURE
        }
    }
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
    #[serde(default)]
    default_guivm: VmReference,
}

#[derive(Default, Deserialize)]
struct GuestPreferences {
    // Account dom0 installs as the Qubes default for this VM.
    default_user: Option<String>,
    // An explicit Qubes boot mode takes precedence over the feature-selected mode.
    bootmode: Option<String>,
    #[serde(default)]
    guivm: VmReference,
}

#[derive(Deserialize)]
struct Domain {
    // Qubes class used for policy matching.
    #[serde(rename = "class")]
    class_name: String,
    #[serde(default)]
    prefs: GuestPreferences,
    // Qubes boot modes can override the daemon account for a standalone guest.
    #[serde(default)]
    features: BTreeMap<String, QubesScalar>,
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

#[derive(Deserialize)]
struct System {
    // A reference may be unresolved for an unrelated backend.
    source: Option<StorePath>,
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
    let user = domain
        .prefs
        .default_user
        .as_deref()
        .context("missing Qubes default_user")?;
    ensure!(
        !user.is_empty()
            && user != "root"
            && user
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"_-+,.".contains(&b)),
        "invalid unprivileged Qubes default_user {user:?}"
    );

    let active = domain
        .features
        .get("boot-mode.active")
        .map(QubesScalar::render);
    let mode = domain.prefs.bootmode.as_deref().or_else(|| {
        active.as_deref().filter(|m| {
            domain
                .features
                .contains_key(&format!("boot-mode.kernelopts.{m}"))
        })
    });
    if let Some(mode) = mode.filter(|m| *m != "default")
        && let Some(account) = domain
            .features
            .get(&format!("boot-mode.default-user.{mode}"))
    {
        ensure!(
            account.render() == user,
            "Qubes boot mode {mode} overrides default_user {user}"
        );
    }

    match fs::read_to_string(system.join("airlock-primary-user")) {
        Ok(account) => ensure!(
            account == user,
            "Qubes default_user {user} differs from the guest's primary account {account:?}"
        ),
        // Earlier Airlock systems recorded the primary account in the installed StartApp handler configuration.
        Err(error) if error.kind() == ErrorKind::NotFound => {
            let config = fs::read_to_string(system.join("etc/qubes/rpc-config/qubes.StartApp"))
                .context("cannot determine the selected guest's primary account")?;
            ensure!(
                config.trim() == format!("force-user='{user}'"),
                "Qubes default_user {user} differs from the legacy guest's configured account"
            );
        }
        Err(error) => return Err(error.into()),
    }
    Ok(())
}

fn check(request: &Request) -> Result<()> {
    let topology_path = request.etc.join("airlock/qubes-topology.json");
    let topology: Topology = serde_json::from_slice(
        &fs::read(&topology_path).context("reading installed Qubes topology")?,
    )?;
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
    let mut observed = CheckedRoutes::empty();
    let classes: BTreeMap<_, _> = topology
        .domains
        .iter()
        .map(|(name, domain)| (name, &domain.class_name))
        .collect();
    let declared = |call: Call| -> bool {
        call.caller()
            .is_some_and(|source| classes.keys().any(|name| name.as_str() == source))
    };
    let controller = declared(Call::Controller);
    let assistant = declared(Call::Assistant);
    let protected =
        request.deployment || request.etc.join("airlock/machine-profile").try_exists()?;
    {
        let settings = settings(&request.etc.join("airlock/settings-reads.json"))?;
        ensure!(
            settings.domains.keys().eq(classes.keys().copied()),
            "settings permission inventory differs from installed topology"
        );
        for (name, domain) in &topology.domains {
            let display = match &domain.prefs.guivm {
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
        let clipboard_path = request.etc.join("airlock/clipboards.json");
        let clipboards = match fs::read(&clipboard_path) {
            Ok(bytes) => serde_json::from_slice(&bytes)?,
            Err(error) if error.kind() == ErrorKind::NotFound => Vec::new(),
            Err(error) => return Err(error.into()),
        };
        ensure!(
            settings.clipboards == clipboards,
            "settings clipboard assignments differ from installed clipboard configuration"
        );
        ensure!(
            settings.gui.is_some()
                == request
                    .etc
                    .join("qubes/policy.d/50-airlock-sys-gui.policy")
                    .try_exists()?
                || !topology.domains.keys().any(|vm| vm.as_str() == "sys-gui"),
            "settings desktop differs from installed GUI policy"
        );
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
        let managed =
            CheckedPolicy::decode(topology.qrexec_policy.map_or_else(Vec::new, |p| p.rules))
                .context("invalid managed topology policy")?;
        fs::write(runtime.path().join(policy_filename()), managed.text())?;
        let inventory = serde_json::to_string(&classes)?;
        let call = Call::Controller;
        // The installed-policy oracle reads the declarations directly. Only the fixed
        // role vocabularies are shared with the compiler.
        use airlock_machine_planning::settings::{DESKTOP, GLOBAL, MANAGER};
        settings.validate()?;
        let roles = serde_json::json!({"manager": MANAGER, "global": GLOBAL, "desktop": DESKTOP});
        let output = Command::new(&request.python)
            .args(["-I", "-c", include_str!("qrexec_policy.py")])
            .arg(&request.etc)
            .arg(runtime.path())
            .args([
                inventory.as_str(),
                if protected { "deployment" } else { "guest" },
                call.service(),
                call.argument(),
            ])
            .arg(roles.to_string())
            .output()?;
        ensure!(
            output.status.success(),
            "installed qrexec policy: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        for call in [Call::Controller, Call::Assistant]
            .into_iter()
            .filter(|call| declared(*call))
        {
            let executable = executable_handler(&request.etc, call)?;
            ensure!(
                observed.observe(call, executable, Some(true)),
                "missing executable handler for {call:?}"
            );
        }
    }
    if let Some(target) = &request.input_target {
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
            Some(system) == request.input_system.as_ref(),
            "input target {target} differs between configured system and installed topology"
        );
        let guest = Path::new(system.as_str()).join("etc");
        for call in [Call::Receiver, Call::Ready, Call::Retrying] {
            let executable = executable_handler(&guest, call).with_context(|| {
                format!("dom0 -> {target} {}+{}", call.service(), call.argument())
            })?;
            ensure!(
                observed.observe(call, executable, None),
                "input handler {} in {target} is not executable",
                call.service()
            );
        }
    }
    ensure!(
        observed.complete(controller, assistant, request.input_target.is_some()),
        "required qrexec call was not checked"
    );
    Ok(())
}

pub(super) fn main_from(args: impl IntoIterator<Item = OsString>) -> ExitCode {
    match check(&Request::parse_from(args)) {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("qrexec route check failed: {error:#}");
            ExitCode::FAILURE
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The selected account must match the system even when another account exists in the guest.
    #[test]
    fn selected_linux_account_agrees_with_qrexec() -> Result<()> {
        let root = tempfile::tempdir()?;
        let mut domain: Domain = serde_json::from_value(serde_json::json!({
            "class": "StandaloneVM", "backend": {"type": "nix-closure"}, "prefs": {"default_user": "alice"}
        }))?;
        let legacy = root.path().join("etc/qubes/rpc-config");
        fs::create_dir_all(&legacy)?;
        fs::write(legacy.join("qubes.StartApp"), "force-user='alice'\n")?;
        guest_account(&domain, root.path())?;
        let declaration = root.path().join("airlock-primary-user");
        fs::write(&declaration, "user")?;
        assert!(guest_account(&domain, root.path()).is_err());
        fs::write(declaration, "alice")?;
        guest_account(&domain, root.path())?;
        domain.prefs.bootmode = Some("rescue".into());
        domain.features.insert(
            "boot-mode.default-user.rescue".into(),
            QubesScalar::Text("root".into()),
        );
        assert!(guest_account(&domain, root.path()).is_err());
        Ok(())
    }

    /// Qubes checks the exact descriptor even for an empty argument. NixOS applies copied-file
    /// modes during activation, so an executable store source alone cannot establish dispatch.
    #[test]
    fn exact_descriptor_and_activation_mode_take_precedence() -> Result<()> {
        let root = tempfile::tempdir()?;
        let rpc = root.path().join("qubes-rpc");
        fs::create_dir(&rpc)?;
        for call in [Call::Receiver, Call::Ready, Call::Retrying] {
            let base = rpc.join(call.service());
            if !base.exists() {
                fs::write(&base, "")?;
            }
            fs::set_permissions(&base, fs::Permissions::from_mode(0o555))?;
            assert!(executable_handler(root.path(), call)?);
            let exact = format!("{}+{}", call.service(), call.argument());
            fs::hard_link(&base, rpc.join(&exact))?;
            fs::write(rpc.join(format!("{exact}.mode")), "0444\n")?;
            assert!(!executable_handler(root.path(), call)?);
        }
        Ok(())
    }

    /// Run the installed policy parser on a full directory including an earlier !include.
    #[test]
    #[ignore = "requires AIRLOCK_QUBES_PYTHON from the machine package set"]
    fn machine_control_requires_effective_permission_for_each_caller() -> Result<()> {
        let temp = tempfile::tempdir()?;
        let etc = temp.path();
        let policy = etc.join("qubes/policy.d");
        fs::create_dir_all(policy.join("include"))?;
        fs::create_dir(etc.join("qubes-rpc"))?;
        fs::create_dir(etc.join("airlock"))?;
        fs::write(etc.join("airlock/machine-profile"), "test")?;
        fs::write(
            etc.join("airlock/settings-reads.json"),
            r#"{"gui":null,"domains":{"sys-ctrl":null,"usr-assistant":null},"grants":[{"reader":"usr-assistant","target":"sys-ctrl","read":{"property":"xid"}}],"clipboards":[]}"#,
        )?;
        fs::write(
            policy.join("07-settings.policy"),
            "admin.vm.property.Get +xid usr-assistant sys-ctrl allow target=dom0\nadmin.vm.property.Get * @anyvm * deny\n",
        )?;
        let handler = etc.join("qubes-rpc/airlock.Ctrl.MachineControl");
        fs::write(&handler, "")?;
        fs::set_permissions(&handler, fs::Permissions::from_mode(0o555))?;
        fs::write(
            etc.join("airlock/qubes-topology.json"),
            serde_json::to_vec(&serde_json::json!({
                "domains": {
                    "sys-ctrl": {"class":"StandaloneVM","backend":{"type":"qubes-standalone"}},
                    "usr-assistant": {"class":"StandaloneVM","backend":{"type":"qubes-standalone"}}
                }
            }))?,
        )?;
        fs::write(
            policy.join("05-retired.policy"),
            "* * @tag:airlock-retired * deny\n* * @anyvm @tag:airlock-retired deny\n",
        )?;
        fs::write(
            policy.join("43-control.policy"),
            "airlock.Ctrl.MachineControl +status sys-ctrl dom0 allow
airlock.Ctrl.MachineControl +status usr-assistant dom0 allow
airlock.Ctrl.ReviewControl + sys-ctrl dom0 allow
airlock.Ctrl.GuestPlan * sys-ctrl dom0 allow
airlock.Ctrl.GuestApply * sys-ctrl dom0 allow
airlock.Ctrl.MachinePlan * sys-ctrl dom0 allow
airlock.Ctrl.MachineApply * sys-ctrl dom0 allow
airlock.Ctrl.MachinePrepare + sys-ctrl dom0 allow
airlock.Ctrl.BuildPrepare + sys-ctrl dom0 allow
airlock.Pool.AdmitCandidate * sys-ctrl dom0 allow
airlock.Pool.AdmitBuild * sys-ctrl dom0 allow
",
        )?;
        fs::write(
            policy.join("10-override.policy"),
            "!include include/override\n",
        )?;
        let entry = policy.join("include/override");
        let request = Request {
            etc: etc.to_owned(),
            deployment: true,
            python: std::env::var_os("AIRLOCK_QUBES_PYTHON")
                .context("missing Qubes Python")?
                .into(),
            input_target: None,
            input_system: None,
        };
        fs::write(
            &entry,
            "airlock.Ctrl.MachineControl +different sys-ctrl dom0 deny\n",
        )?;
        check(&request)?;
        fs::write(
            &entry,
            "airlock.Ctrl.MachineControl +status sys-ctrl dom0 allow user=DEFAULT\n",
        )?;
        check(&request)?;
        // Earlier policy must neither shadow a required field nor expand it to another
        // field, source, bulk read, event stream or VM outside the selected inventory.
        let override_path = policy.join("06-read-override.policy");
        for rule in [
            "admin.vm.property.Get +xid usr-assistant sys-ctrl deny",
            "admin.vm.property.Get +netvm usr-assistant sys-ctrl ask",
            "admin.vm.property.Get * usr-assistant sys-ctrl allow target=dom0",
            "admin.vm.feature.Get +xid usr-assistant sys-ctrl allow target=dom0",
            "admin.vm.property.Get +xid sys-ctrl usr-assistant allow target=dom0",
            "admin.vm.property.GetAll + usr-assistant sys-ctrl allow target=dom0",
            "admin.Events * usr-assistant sys-ctrl allow target=dom0",
            "admin.vm.property.Get +xid future-reader sys-ctrl allow target=dom0",
        ] {
            fs::write(&override_path, format!("{rule}\n"))?;
            assert!(
                check(&request)
                    .unwrap_err()
                    .to_string()
                    .contains(rule.split_whitespace().next().unwrap())
            );
        }
        fs::remove_file(override_path)?;
        for (source, action) in [
            ("sys-ctrl", "deny"),
            ("usr-assistant", "ask"),
            ("sys-ctrl", "allow target=usr-assistant"),
        ] {
            fs::write(
                &entry,
                format!("airlock.Ctrl.MachineControl +status {source} dom0 {action}\n"),
            )?;
            let failure = check(&request).unwrap_err().to_string();
            assert!(failure.contains(&format!("{source} -> dom0")), "{failure}");
        }
        for action in ["allow", "ask"] {
            fs::write(
                &entry,
                format!("admin.vm.property.Set +future-setting usr-assistant sys-ctrl {action}\n"),
            )?;
            assert!(
                check(&request)
                    .unwrap_err()
                    .to_string()
                    .contains("+future-setting")
            );
            fs::write(
                &entry,
                format!(
                    "admin.vm.device.pci.Assign +future-device usr-assistant sys-ctrl {action}\n"
                ),
            )?;
            assert!(
                check(&request)
                    .unwrap_err()
                    .to_string()
                    .contains("+future-device")
            );
            fs::write(
                &entry,
                format!("airlock.Ctrl.MachineControl +maintenance sys-ctrl dom0 {action}\n"),
            )?;
            assert!(
                check(&request)
                    .unwrap_err()
                    .to_string()
                    .contains("+maintenance")
            );
        }
        Ok(())
    }
}
