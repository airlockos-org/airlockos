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
    domain.prefs =
        serde_json::from_value(serde_json::json!({"default_user":"alice", "bootmode":"rescue"}))?;
    domain.features =
        serde_json::from_value(serde_json::json!({"boot-mode.default-user.rescue":"root"}))?;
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
    for call in INPUT_CALLS {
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

/// Readiness can succeed even when the service carrying device events cannot execute.
#[test]
fn readiness_handlers_alone_cannot_satisfy_the_input_routes() -> Result<()> {
    let root = tempfile::tempdir()?;
    let rpc = root.path().join("qubes-rpc");
    fs::create_dir(&rpc)?;
    let mut readiness = CheckedRoutes::empty();
    for call in [Call::Receiver, Call::Ready, Call::Retrying] {
        let path = rpc.join(format!(
            "{service}+{argument}",
            service = call.service(),
            argument = call.argument()
        ));
        fs::write(&path, "")?;
        fs::set_permissions(&path, fs::Permissions::from_mode(0o555))?;
        assert!(readiness.observe(call, executable_handler(root.path(), call)?, None));
    }
    assert!(!readiness.complete(false, false, true));

    let device = rpc.join(Call::InputDevice.service());
    fs::write(&device, "")?;
    fs::set_permissions(&device, fs::Permissions::from_mode(0o444))?;
    assert!(observe_input(&mut CheckedRoutes::empty(), root.path()).is_err());
    fs::set_permissions(&device, fs::Permissions::from_mode(0o555))?;
    let mut all = CheckedRoutes::empty();
    observe_input(&mut all, root.path())?;
    assert!(all.complete(false, false, true));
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
    let request = Routes {
        etc: etc.to_owned(),
        deployment: true,
        python: std::env::var_os("AIRLOCK_QUBES_PYTHON")
            .context("missing Qubes Python")?
            .into(),
        input: None,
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
        "qubes.UpdatesProxy * sys-ctrl @default allow target=usr-assistant",
        "qubes.ConnectTCP +443 sys-ctrl usr-assistant ask",
        "qubes.ConnectUDP +53 sys-ctrl usr-assistant allow",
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
            format!("admin.vm.device.pci.Assign +future-device usr-assistant sys-ctrl {action}\n"),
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
