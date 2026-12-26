//! Exercise authoring identities, snapshots and preparation through the public Rust API.

use airlock_config::model::{
    self, AuthoringError as Error, GiB, Machine, Memory, MiB, Vm, VmHandle,
};
use airlock_machine_core::model::VmReference as ReferenceSetting;

/// Registered declarations with host defaults for independent model scenarios.
struct Fixture {
    /// Machine whose ownership and finalization rules are under test.
    machine: Machine,
    /// Network driver at the root of the uplink graph.
    network: VmHandle<model::NetworkDriver>,
    /// Firewall shared by personal VMs and disposable builds.
    firewall: VmHandle<model::Firewall>,
    /// Personal VM used by the GUI launch target.
    home: VmHandle<model::Personal>,
    /// GUI selected by the host's display default.
    gui: VmHandle<model::Gui>,
    /// Admission controller selected by the host.
    controller: VmHandle<model::Controller>,
}

/// Declare a valid graph without assigning any VM to a machine yet.
fn declarations() -> Fixture {
    let mut machine = Machine::default();
    let network = Vm::network("sys-net", GiB(2)).unwrap();
    let firewall = Vm::firewall("sys-firewall", &network).unwrap();
    let home = Vm::personal("usr-home", &firewall, GiB(16)).unwrap();
    let gui = Vm::gui("sys-gui", &home).unwrap();
    let controller = Vm::controller("sys-ctrl", &firewall, GiB(32)).unwrap();
    machine.set_host(&gui, &firewall, &controller);

    Fixture {
        machine,
        network,
        firewall,
        home,
        gui,
        controller,
    }
}

impl Fixture {
    /// Register these exact declarations in dependency order.
    fn register(&mut self) {
        self.machine.add(&self.network).unwrap();
        self.machine.add(&self.firewall).unwrap();
        self.machine.add(&self.home).unwrap();
        self.machine.add(&self.gui).unwrap();
        self.machine.add(&self.controller).unwrap();
    }
}

/// Build one complete, valid machine before applying a scenario's changes.
fn fixture() -> Fixture {
    let mut fixture = declarations();
    fixture.register();
    fixture
}

/// The machine default must never connect the controller to its worker's firewall.
#[test]
fn only_the_worker_gets_the_build_route() {
    let f = fixture();
    let machine = f.machine.finish().unwrap();
    let controller = machine
        .vms()
        .find(|vm| &vm.name == f.controller.name())
        .unwrap();
    assert!(controller.role.uplink().is_none());
    assert!(
        matches!(&controller.role, model::Role::Controller { worker_firewall, .. } if worker_firewall == f.firewall.name())
    );
    assert_eq!(
        machine.relationships().domains[&controller.name].netvm,
        ReferenceSetting::Disabled
    );
    let mut other = declarations();
    let foreign = Vm::controller("sys-ctrl", &f.firewall, GiB(8)).unwrap();
    assert!(other.machine.add(&foreign).is_err());
}

/// GUI association supplies both the read authority and the publisher's revocation lifetime.
#[test]
fn preferences_membership_restarts_publishers_without_waking_stopped_guests() {
    use airlock_config::components::{desktop, preferences};
    use airlock_machine_core::{model::Topology, planning};
    use serde_json::json;
    use std::collections::{BTreeMap, BTreeSet};

    /// Project declared features and GUI links into real planner inputs with inert artifact paths.
    fn topology(snapshot: &model::MachineSnapshot) -> Topology {
        let system = "/nix/store/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa-test-system";
        let domains = snapshot.vms().map(|vm| (vm.name.to_string(), json!({
            "class":"StandaloneVM", "netvm":null, "template":null,
            "features":vm.features, "prefs":{"guivm":match &vm.guivm {
                ReferenceSetting::Named(name) => json!(name),
                _ => serde_json::Value::Null,
            }},
            "backend":{
                "type":"nix-closure", "system":{"source":system},
                "root":{"source":format!("{system}/root.img")}, "kernel":{"name":"test"},
                "store":{"source":system,"mode":"shared-closure","mountpoint":"/nix/store",
                    "device":"/dev/xvde","blobDevice":"/dev/xvdf","viewBackend":"erofs-objectmap"}
            }
        }))).collect::<BTreeMap<_, _>>();
        serde_json::from_value(json!({"schema":"airlock.qubes-topology.v1","domains":domains}))
            .unwrap()
    }

    let mut f = fixture();
    f.gui.add_module(desktop::gnome());
    let other = Vm::gui("sys-other-gui", &f.home).unwrap();
    other.add_module(desktop::gnome());
    f.machine.add(&other).unwrap();
    let plain = Vm::gui("sys-plain-gui", &f.home).unwrap();
    f.machine.add(&plain).unwrap();
    let before = f.machine.finish().unwrap();
    let sources = before
        .vms()
        .filter(|vm| !vm.features["airlock-desktop-preferences-source"].is_empty())
        .map(|vm| vm.name.as_str())
        .collect::<BTreeSet<_>>();
    assert_eq!(sources, BTreeSet::from(["usr-home", "sys-ctrl"]));
    assert_eq!(
        preferences::policy(before.vms()),
        concat!(
            "airlock.DesktopPreferences + @tag:guivm-sys-gui sys-gui allow autostart=no\n",
            "airlock.DesktopPreferences + @tag:guivm-sys-other-gui sys-other-gui allow autostart=no\n",
            "airlock.DesktopPreferences * @anyvm @anyvm deny\n",
        )
    );

    f.home.set_gui(&other);
    let after = f.machine.finish().unwrap();
    let running = [
        f.gui.name().clone(),
        other.name().clone(),
        f.home.name().clone(),
    ]
    .into_iter()
    .collect();
    let plan = planning::plan(&topology(&before), &topology(&after), &running, &[], false).unwrap();
    assert!(plan.stop.contains(f.gui.name()));
    assert!(plan.stop.contains(other.name()));
    assert!(plan.stop.contains(f.home.name()));
    assert!(!plan.start.contains(f.controller.name()));
    // A provider without GNOME clears the source, preserving planner reset semantics.
    f.home.set_gui(&plain);
    let disabled = f.machine.finish().unwrap();
    assert!(
        disabled
            .vms()
            .find(|vm| vm.name == *f.home.name())
            .unwrap()
            .features["airlock-desktop-preferences-source"]
            .is_empty()
    );
    planning::plan(
        &topology(&after),
        &topology(&disabled),
        &running,
        &[],
        false,
    )
    .unwrap();
}

/// Evaluate the generated policy with Qubes' own parser and real disposable caller identities.
#[test]
#[ignore = "requires explicitly prepared Qubes parser and AIRLOCK_QUBES_PROBE_BIN"]
fn preferences_policy_uses_upstream_gui_tags() {
    use airlock_config::components::{desktop, preferences};
    use serde_json::json;
    use std::io::Write;
    use std::process::{Command, Stdio};

    let mut f = fixture();
    f.gui.add_module(desktop::gnome());
    let other = Vm::gui("sys-other-gui", &f.home).unwrap();
    other.add_module(desktop::gnome());
    f.machine.add(&other).unwrap();
    let snapshot = f.machine.finish().unwrap();
    let mut request = json!({
        "policy": preferences::policy(snapshot.vms()),
        "domains":["dom0","sys-gui","sys-other-gui","sys-net",
            {"name":"usr-home", "tags":["guivm-sys-gui"]},
            {"name":"disp7421", "type":"DispVM", "tags":["guivm-sys-gui"]},
            {"name":"reassigned", "tags":["guivm-sys-other-gui"]},
            {"name":"disp-unrelated", "type":"DispVM", "tags":[]}],
        "queries":[
            ["airlock.DesktopPreferences","+","usr-home","sys-gui"],
            ["airlock.DesktopPreferences","+","disp7421","sys-gui"],
            ["airlock.DesktopPreferences","+","reassigned","sys-other-gui"],
            ["airlock.DesktopPreferences","+","reassigned","sys-gui"],
            ["airlock.DesktopPreferences","+","usr-home","sys-other-gui"],
            ["airlock.DesktopPreferences","+","disp-unrelated","sys-gui"],
            ["airlock.DesktopPreferences","+","sys-net","sys-gui"],
            ["airlock.DesktopPreferences","+write","usr-home","sys-gui"],
            ["airlock.DesktopPreferences","+query","usr-home","sys-gui"],
            ["admin.vm.feature.Set","+","usr-home","sys-gui"],
            ["airlock.DesktopPreferences","+","usr-home","dom0"]]
    });
    let evaluate = |request: &serde_json::Value| {
        let mut child = Command::new(std::env::var_os("AIRLOCK_QUBES_PROBE_BIN").unwrap())
            .arg("policy")
            .env(
                "PYTHONPATH",
                std::env::var_os("AIRLOCK_POLICY_PYTHONPATH").unwrap(),
            )
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()
            .unwrap();
        child
            .stdin
            .take()
            .unwrap()
            .write_all(&serde_json::to_vec(&request).unwrap())
            .unwrap();
        let output = child.wait_with_output().unwrap();
        assert!(output.status.success());
        serde_json::from_slice::<serde_json::Value>(&output.stdout).unwrap()
    };
    assert_eq!(
        evaluate(&request),
        json!([
            true, true, true, false, false, false, false, false, false, false, false
        ])
    );
    // Policy evaluates current Qubes membership on every new subscription. Existing
    // streams are closed by GUI lifecycle changes or their bounded exporter lease.
    request["domains"][4]["tags"] = json!(["guivm-sys-other-gui"]);
    assert_eq!(
        evaluate(&request),
        json!([
            false, true, true, false, true, false, false, false, false, false, false
        ])
    );
    request["domains"][4]["tags"] = json!([]);
    assert_eq!(
        evaluate(&request),
        json!([
            false, true, true, false, false, false, false, false, false, false, false
        ])
    );
}

/// Diagnostic authority follows declaration ownership and frozen inventories, not equal-looking names.
#[test]
fn diagnostics_validate_membership_and_freeze_component_sources() {
    use airlock_config::components::diagnostics::{self, Reader, Source};
    let mut local = fixture();
    let foreign = fixture();
    diagnostics::enable(&mut local.machine, &foreign.home);
    dependency_error(
        local.machine.finish().err().unwrap(),
        true,
        ("diagnostics", "observer", "usr-home"),
    );

    let missing = Vm::personal("usr-home", &local.firewall, GiB(8)).unwrap();
    diagnostics::enable(&mut local.machine, &missing);
    dependency_error(
        local.machine.finish().err().unwrap(),
        false,
        ("diagnostics", "observer", "usr-home"),
    );

    diagnostics::enable(&mut local.machine, &local.home);
    let initial = local.machine.finish().unwrap();
    let endpoints = initial.diagnostic_access().unwrap().endpoints();
    assert_eq!(endpoints.len(), 1);
    assert_eq!(endpoints[0].target.as_str(), "usr-home");
    assert_eq!(endpoints[0].sources.len(), 1);
    assert_eq!(endpoints[0].sources[0].id.as_str(), "services");
    airlock_config::generate(&initial).unwrap();
    assert!(
        local
            .machine
            .allow_diagnostics(&foreign.network, &["services"])
            .is_err()
    );
    local
        .machine
        .allow_diagnostics(&local.network, &["services"])
        .unwrap();
    let before = local.machine.finish().unwrap();
    local.network.add_module(
        model::VmModule::from(rusix::nixos::NixosModule::empty()).with_diagnostic_source(Source {
            id: "component-kernel".parse().unwrap(),
            description: "Component-owned kernel evidence".into(),
            reader: Reader::Kernel {},
        }),
    );
    let unchanged = local.machine.finish().unwrap();
    for machine in [&before, &unchanged] {
        let endpoints = machine.diagnostic_access().unwrap().endpoints();
        assert_eq!(endpoints.len(), 2);
        assert!(
            endpoints.iter().all(|endpoint| endpoint.sources.len() == 1
                && endpoint.sources[0].id.as_str() == "services")
        );
        assert!(
            !diagnostics::policy(machine.diagnostic_access().unwrap())
                .contains("Diagnostics + usr-home dom0 allow")
        );
    }
    local
        .machine
        .allow_diagnostics(&local.network, &["component-kernel"])
        .unwrap();
    local
        .machine
        .allow_host_diagnostics(&["console-sys-net"])
        .unwrap();
    let after = local.machine.finish().unwrap();
    let endpoints = after.diagnostic_access().unwrap().endpoints();
    assert_eq!(endpoints.len(), 3);
    let ids = |name: &str| {
        endpoints
            .iter()
            .find(|e| e.target.as_str() == name)
            .unwrap()
            .sources
            .iter()
            .map(|s| s.id.as_str())
            .collect::<Vec<_>>()
    };
    assert_eq!(ids("sys-net"), ["services", "component-kernel"]);
    assert_eq!(ids("dom0"), ["console-sys-net"]);
    airlock_config::generate(&after).unwrap();
    let policy = diagnostics::policy(after.diagnostic_access().unwrap());
    for rule in policy
        .lines()
        .map(|line| line.split_whitespace().collect::<Vec<_>>())
        .filter(|fields| fields[4] == "allow")
    {
        assert_eq!(rule[2], "usr-home");
        assert!(rule.contains(&"autostart=no"));
    }
    local
        .machine
        .allow_diagnostics(&local.network, &["unknown-reader"])
        .unwrap();
    assert!(matches!(
        local.machine.finish(),
        Err(Error::InvalidDiagnostics { .. })
    ));
    diagnostics::enable(&mut local.machine, &local.gui);
    assert_eq!(
        local
            .machine
            .finish()
            .unwrap()
            .diagnostic_access()
            .unwrap()
            .endpoints()
            .len(),
        1
    );
    local.network.add_diagnostic_source(Source {
        id: "journal".parse().unwrap(),
        description: "Duplicate".into(),
        reader: Reader::Kernel {},
    });
    assert!(matches!(
        local.machine.finish(),
        Err(Error::InvalidDiagnostics { .. })
    ));
}

/// Check the error category and the VM, relationship and target reported to the author.
fn dependency_error(error: Error, foreign: bool, expected: (&str, &str, &str)) {
    let (vm, relation, target) = match error {
        Error::ForeignMachine {
            vm,
            relation,
            target,
        } if foreign => (vm, relation, target),
        Error::MissingDependency {
            vm,
            relation,
            target,
        } if !foreign => (vm, relation, target),
        other => panic!("unexpected dependency error: {other:?}"),
    };
    assert_eq!((vm.as_str(), relation, target.as_str()), expected);
}

/// Failed registration leaves the recipient unchanged and the candidate usable in its owner.
fn registration<R>(
    mut source: Fixture,
    candidate: VmHandle<R>,
    foreign: bool,
    relation: &str,
    target: &str,
) {
    let mut recipient = fixture();
    if foreign {
        source.register();
    }

    let error = recipient.machine.add(&candidate).unwrap_err();
    dependency_error(
        error,
        foreign,
        (candidate.name().as_str(), relation, target),
    );
    assert_eq!(recipient.machine.finish().unwrap().vms().count(), 5);

    if !foreign {
        source.register();
    }
    source.machine.add(&candidate).unwrap();
}

/// Recheck edits after a successful snapshot before allowing another export.
#[test]
fn finish_rejects_invalid_resources() {
    for fault in ["reversed-memory", "zero-memory", "zero-cpu", "zero-private"] {
        let mut f = fixture();
        f.machine.finish().unwrap();

        match fault {
            "reversed-memory" => f.network.set_memory(Memory::Ballooned {
                initial: MiB(2048),
                maximum: MiB(1024),
            }),
            "zero-memory" => f.network.set_memory(Memory::Fixed(MiB(0))),
            "zero-cpu" => f.network.set_vcpus(0),
            "zero-private" => {
                let empty = Vm::personal("usr-empty", &f.network, GiB(0)).unwrap();
                f.machine.add(&empty).unwrap();
            }
            _ => unreachable!(),
        }

        let expected = if fault == "zero-private" {
            "usr-empty"
        } else {
            "sys-net"
        };
        assert!(
            matches!(f.machine.finish(), Err(Error::InvalidResources { vm, .. })
            if vm == expected),
            "fault: {fault}"
        );
    }
}

/// Reject same-name substitutes and leave failed registrations retryable.
#[test]
fn registration_requires_the_actual_dependency() {
    for foreign in [false, true] {
        let source = declarations();
        let candidate = Vm::firewall("new-firewall", &source.network).unwrap();
        registration(source, candidate, foreign, "network", "sys-net");

        let source = declarations();
        let candidate = Vm::personal("usr-new", &source.firewall, GiB(16)).unwrap();
        registration(source, candidate, foreign, "network", "sys-firewall");

        let source = declarations();
        let candidate = Vm::gui("new-gui", &source.home).unwrap();
        registration(source, candidate, foreign, "launch target", "usr-home");
    }
}

/// Keep membership exclusive even after the original machine is dropped.
#[test]
fn membership_cannot_be_transferred() {
    for drop_owner in [false, true] {
        let mut owner = Some(fixture());
        let network = owner.as_ref().unwrap().network.clone();
        if drop_owner {
            drop(owner.take());
        }

        let mut other = Machine::default();
        dependency_error(
            other.add(&network).unwrap_err(),
            true,
            ("sys-net", "registration", "sys-net"),
        );
        assert_eq!(other.finish().unwrap().vms().count(), 0);
    }
}

/// Distinguish invalid names, duplicate identities and repeated registration.
#[test]
fn registration_failures_are_atomic_and_retryable() {
    use model::{AuthoringError as Error, GiB, Machine, Vm};
    let mut machine = Machine::default();
    let network = Vm::network("sys-net", GiB(2)).unwrap();
    let firewall = Vm::firewall("sys-firewall", &network).unwrap();
    assert!(
        matches!(machine.add(&firewall), Err(Error::MissingDependency {
        vm, relation: "network", target,
    }) if vm == "sys-firewall" && target == "sys-net")
    );
    assert_eq!(machine.finish().unwrap().vms().count(), 0);

    machine.add(&network).unwrap();
    machine.add(&firewall).unwrap();
    assert!(
        matches!(machine.add(&network.clone()), Err(Error::AlreadyRegistered { name })
        if name == "sys-net")
    );
    let duplicate = Vm::network("sys-net", GiB(2)).unwrap();
    assert!(
        matches!(machine.add(&duplicate), Err(Error::DuplicateName { name })
        if name == "sys-net")
    );
    assert!(
        matches!(Vm::network("dom0", GiB(2)), Err(Error::InvalidName { name, .. })
        if name == "dom0")
    );

    let mut other = Machine::default();
    other.add(&duplicate).unwrap();
    assert_eq!(machine.finish().unwrap().vms().count(), 2);
}

/// Reject unresolved and foreign GUI handles, including expired declarations.
#[test]
fn display_reference_requires_actual_membership() {
    for state in ["missing", "foreign", "dropped"] {
        let f = fixture();
        let mut source = declarations();
        f.home.set_gui(&source.gui);
        if state == "foreign" {
            source.register();
        }
        if state == "dropped" {
            drop(source);
        }

        dependency_error(
            f.machine.finish().err().expect("invalid machine"),
            state == "foreign",
            ("usr-home", "GUI", "sys-gui"),
        );
        f.home.set_gui(&f.gui);
        f.machine.finish().unwrap();
    }
}

/// Check typed host defaults against declaration ownership at finalization.
#[test]
fn host_references_require_actual_membership() {
    for (relation, foreign, target) in [
        ("default GUI", false, "sys-gui"),
        ("default network", false, "sys-firewall"),
        ("admission controller", false, "sys-ctrl"),
        ("default GUI", true, "sys-gui"),
    ] {
        let mut f = fixture();
        let mut source = declarations();
        if foreign {
            source.register();
        }
        match relation {
            "default GUI" => f.machine.set_host(&source.gui, &f.firewall, &f.controller),
            "default network" => f.machine.set_host(&f.gui, &source.firewall, &f.controller),
            "admission controller" => f.machine.set_host(&f.gui, &f.firewall, &source.controller),
            _ => unreachable!(),
        }

        dependency_error(
            f.machine.finish().err().expect("invalid machine"),
            foreign,
            ("host", relation, target),
        );
    }
}

/// Require an explicit display assignment or a configured host default.
#[test]
fn missing_host_default_is_structured() {
    use model::{AuthoringError as Error, GiB, Machine, Vm};
    let mut machine = Machine::default();
    let network = Vm::network("sys-net", GiB(2)).unwrap();
    machine.add(&network).unwrap();
    let home = Vm::personal("usr-home", &network, GiB(16)).unwrap();
    machine.add(&home).unwrap();
    assert!(matches!(machine.finish(), Err(Error::MissingHostReference {
        vm, relation: "default GUI",
    }) if vm == "usr-home"));
}

/// Resolve display assignments and order startup without a launch-target cycle.
#[test]
fn gui_launch_target_and_display_assignment_can_point_back() {
    let Fixture {
        mut machine,
        firewall,
        home,
        gui,
        ..
    } = fixture();
    home.set_gui(&gui);
    let command = Vm::command("usr-cmd", &firewall, GiB(8)).unwrap();
    machine.add(&command).unwrap();
    let frozen = machine.finish().unwrap();

    let order = frozen.relationships().ordered().unwrap();
    let index = |name: &str| order.iter().position(|n| n.as_str() == name).unwrap();
    assert!(index("sys-gui") < index("usr-home"));
    assert!(index("sys-net") < index("sys-firewall"));
    assert!(index("sys-firewall") < index("usr-home"));

    let host = frozen.host().unwrap();
    assert_eq!(host.gui.as_str(), "sys-gui");
    assert_eq!(host.network.as_str(), "sys-firewall");
    assert_eq!(host.controller.as_str(), "sys-ctrl");
    for vm in frozen.vms() {
        let expected = match vm.name.as_str() {
            "sys-net" | "sys-firewall" => ReferenceSetting::Disabled,
            "sys-gui" => ReferenceSetting::Named("dom0".parse().unwrap()),
            "usr-cmd" => ReferenceSetting::Inherit,
            _ => ReferenceSetting::Named("sys-gui".parse().unwrap()),
        };
        assert_eq!(vm.guivm, expected);
        if let model::Role::Gui {
            default_application,
            ..
        } = &vm.role
        {
            assert_eq!(default_application.as_str(), "usr-home");
        }
    }
}

/// Keep all frozen values stable through edits, failed retries and builder disposal.
#[test]
fn snapshots_detach_resources_modules_and_relationships() {
    let Fixture {
        mut machine,
        network,
        firewall,
        home,
        gui,
        controller,
        ..
    } = fixture();
    let copied = firewall.clone();
    copied.set_vcpus(3);
    copied.add_module(
        rusix::nixos::NixosModule::empty()
            .system_packages(vec![rusix::interop::Nixpkgs::from_module().get("git")]),
    );
    let frozen = machine.finish().unwrap();
    firewall.set_vcpus(0);
    assert!(matches!(
        machine.finish(),
        Err(Error::InvalidResources { .. })
    ));
    firewall.set_vcpus(4);
    copied.add_module(
        rusix::nixos::NixosModule::empty()
            .system_packages(vec![rusix::interop::Nixpkgs::from_module().get("ripgrep")]),
    );

    let second_firewall = Vm::firewall("another-firewall", &network).unwrap();
    machine.add(&second_firewall).unwrap();
    let second_gui = Vm::gui("another-gui", &home).unwrap();
    machine.add(&second_gui).unwrap();
    home.set_gui(&second_gui);
    machine.set_host(&gui, &second_firewall, &controller);
    let later = machine.finish().unwrap();
    drop((
        machine,
        network,
        firewall,
        copied,
        home,
        gui,
        controller,
        second_firewall,
        second_gui,
    ));

    let old = frozen
        .vms()
        .find(|vm| vm.name.as_str() == "sys-firewall")
        .unwrap();
    let new = later
        .vms()
        .find(|vm| vm.name.as_str() == "sys-firewall")
        .unwrap();
    assert_eq!(old.settings.vcpus, 3);
    assert_eq!(new.settings.vcpus, 4);
    assert_eq!(old.modules.len(), 1);
    assert_eq!(new.modules.len(), 2);
    for (module, package) in new.modules.iter().zip(["git", "ripgrep"]) {
        assert!(
            rusix::nixos::compile_module(module)
                .unwrap()
                .module
                .source
                .contains(package)
        );
    }
    assert_eq!(frozen.host().unwrap().network.as_str(), "sys-firewall");
    assert_eq!(later.host().unwrap().network.as_str(), "another-firewall");
    let old_home = frozen
        .vms()
        .find(|vm| vm.name.as_str() == "usr-home")
        .unwrap();
    let new_home = later
        .vms()
        .find(|vm| vm.name.as_str() == "usr-home")
        .unwrap();
    assert_eq!(
        old_home.guivm,
        ReferenceSetting::Named("sys-gui".parse().unwrap())
    );
    assert_eq!(
        new_home.guivm,
        ReferenceSetting::Named("another-gui".parse().unwrap())
    );
    assert_eq!(old_home.role.uplink().unwrap().as_str(), "sys-firewall");
}

/// Reject names that contradict existing bootstrap scripts and admission policy.
#[test]
fn host_preserves_required_upstream_identities() {
    for (role, expected) in [("gui", "sys-gui"), ("controller", "sys-ctrl")] {
        let mut f = fixture();
        let actual = format!("renamed-{role}");
        if role == "gui" {
            let renamed = Vm::gui(&actual, &f.home).unwrap();
            f.machine.add(&renamed).unwrap();
            f.machine.set_host(&renamed, &f.firewall, &f.controller);
        } else {
            let renamed = Vm::controller(&actual, &f.firewall, GiB(32)).unwrap();
            f.machine.add(&renamed).unwrap();
            f.machine.set_host(&f.gui, &f.firewall, &renamed);
        }

        assert!(matches!(f.machine.finish(), Err(Error::RequiredIdentity {
            expected: required, actual: observed, ..
        }) if required == expected && observed == actual));
    }
}

/// Use runtime semantics for inherited, disabled and external provider references.
#[test]
fn common_dependencies_cover_defaults_devices_and_resets() {
    use airlock_machine_core::model::{GuestReferences, HostReferences};
    use airlock_machine_core::relationships::{Relationships, VmRelationships};
    use serde_json::json;
    let mut graph = Relationships {
        prefs: HostReferences {
            default_netvm: ReferenceSetting::Named("sys-net".parse().unwrap()).into(),
            default_guivm: ReferenceSetting::Named("sys-gui".parse().unwrap()).into(),
            default_audiovm: ReferenceSetting::Named("sys-audio".parse().unwrap()).into(),
            ..HostReferences::default()
        },
        ..Relationships::default()
    };
    let app = "usr-home".parse().unwrap();
    graph.domains.insert(
        app,
        VmRelationships {
            netvm: ReferenceSetting::Inherit,
            template: ReferenceSetting::Named("tpl-base".parse().unwrap()),
            prefs: GuestReferences {
                audiovm: ReferenceSetting::Disabled.into(),
                dispvm: ReferenceSetting::Named("disp-web".parse().unwrap()).into(),
                ..GuestReferences::default()
            },
            devices: serde_json::from_value(json!({"usb": [{"backend": "sys-usb"}]})).unwrap(),
            service_providers: Vec::new(),
        },
    );
    let dependencies = graph.dependencies(false).unwrap();
    let names: Vec<_> = dependencies
        .values()
        .next()
        .unwrap()
        .iter()
        .map(|n| n.as_str())
        .collect();
    assert_eq!(
        names,
        ["disp-web", "sys-gui", "sys-net", "sys-usb", "tpl-base"]
    );
    assert!(
        !graph
            .dependencies(true)
            .unwrap()
            .values()
            .next()
            .unwrap()
            .iter()
            .any(|name| name.as_str() == "sys-gui")
    );

    for reset in [
        ReferenceSetting::Disabled,
        ReferenceSetting::Empty,
        ReferenceSetting::Named("dom0".parse().unwrap()),
    ] {
        graph.domains.values_mut().next().unwrap().netvm = reset;
        assert!(
            !graph
                .dependencies(false)
                .unwrap()
                .values()
                .next()
                .unwrap()
                .iter()
                .any(|name| name.as_str() == "sys-net")
        );
    }
}

/// Exercise shared cycle and device-shape checks without fake artifact metadata.
#[test]
fn common_ordering_rejects_display_cycles_and_bad_devices() {
    let Fixture { machine, .. } = fixture();
    let mut graph = machine.finish().unwrap().relationships();
    let gui_name = "sys-gui".parse().unwrap();
    graph.domains.get_mut(&gui_name).unwrap().prefs.guivm =
        ReferenceSetting::Named("usr-home".parse().unwrap()).into();
    assert!(
        graph
            .ordered()
            .unwrap_err()
            .to_string()
            .contains("dependency cycle")
    );
    graph.domains.get_mut(&gui_name).unwrap().prefs.guivm = ReferenceSetting::Disabled.into();
    graph.domains.get_mut(&gui_name).unwrap().devices =
        serde_json::from_value(serde_json::json!({"usb": 4})).unwrap();
    assert!(
        graph
            .dependencies(false)
            .unwrap_err()
            .to_string()
            .contains("invalid device assignments")
    );
}

/// Reject missing and foreign service targets even when a local VM has the same name.
#[test]
fn capture_contribution_retains_declaration_identity() {
    use airlock_config::components::{desktop, screen_capture};

    for scenario in ["missing", "foreign", "same-name", "valid"] {
        let mut f = fixture();
        f.gui.add_module(desktop::gnome());
        let base_modules = f
            .machine
            .finish()
            .unwrap()
            .vms()
            .find(|vm| vm.name == *f.gui.name())
            .unwrap()
            .modules
            .len();

        match scenario {
            "missing" | "valid" => {
                let target = Vm::personal("usr-other", &f.firewall, GiB(8)).unwrap();
                screen_capture::connect(&f.gui, &target);
                if scenario == "valid" {
                    f.machine.add(&target).unwrap();
                    let frozen = f.machine.finish().unwrap();
                    let gui = frozen
                        .vms()
                        .find(|vm| vm.name.as_str() == "sys-gui")
                        .unwrap();
                    assert_eq!(gui.modules.len(), base_modules + 1);
                } else {
                    dependency_error(
                        f.machine.finish().err().expect("invalid machine"),
                        false,
                        ("sys-gui", "capture destination", "usr-other"),
                    );
                }
            }
            "foreign" => {
                let source = fixture();
                screen_capture::connect(&f.gui, &source.home);
                dependency_error(
                    f.machine.finish().err().expect("invalid machine"),
                    true,
                    ("sys-gui", "capture destination", "usr-home"),
                );
            }
            "same-name" => {
                let target = Vm::personal("usr-home", &f.firewall, GiB(8)).unwrap();
                screen_capture::connect(&f.gui, &target);
                drop(target);

                dependency_error(
                    f.machine.finish().err().expect("invalid machine"),
                    false,
                    ("sys-gui", "capture destination", "usr-home"),
                );
            }
            _ => unreachable!(),
        }
    }
}

/// Reject missing and duplicate GNOME capability declarations.
#[test]
fn capture_requires_one_gnome_component() {
    use airlock_config::components::{desktop, screen_capture};

    for count in [0, 2] {
        let f = fixture();
        for _ in 0..count {
            f.gui.add_module(desktop::gnome());
        }
        screen_capture::connect(&f.gui, &f.home);

        assert!(matches!(
            f.machine.finish(),
            Err(Error::InvalidCapture { .. })
        ));
    }
}

/// Reassign a destination without retaining the earlier grant or mutating an earlier snapshot.
#[test]
fn capture_reconnection_does_not_mutate_frozen_artifacts() {
    let Fixture {
        mut machine,
        firewall,
        home,
        gui,
        ..
    } = fixture();
    use airlock_config::components::{desktop, screen_capture};
    gui.add_module(desktop::gnome());
    screen_capture::connect(&gui, &home);
    let before = machine.finish().unwrap();
    let other = Vm::personal("other-files", &firewall, GiB(8)).unwrap();
    machine.add(&other).unwrap();
    let policy = screen_capture::policy(before.capture_connections());
    assert!(policy.contains("airlock.CaptureImport +image"));
    assert!(!policy.contains("airlock.CaptureOpen +"));
    assert!(policy.contains("airlock.CaptureOpen * @anyvm @anyvm deny"));
    screen_capture::connect_with_open(&gui, &other);
    let after = machine.finish().unwrap();
    assert!(
        screen_capture::policy(after.capture_connections()).contains("airlock.CaptureOpen +image")
    );
    assert_eq!(before.capture_connections()[0].target.as_str(), "usr-home");
    assert_eq!(
        after.capture_connections()[0].target.as_str(),
        "other-files"
    );
    assert!(!screen_capture::policy(after.capture_connections()).contains("usr-home"));
    // Only the capture receiver disappears; independent GUI components remain.
    assert_eq!(
        before
            .vms()
            .find(|vm| vm.name.as_str() == "usr-home")
            .unwrap()
            .modules
            .len(),
        after
            .vms()
            .find(|vm| vm.name.as_str() == "usr-home")
            .unwrap()
            .modules
            .len()
            + 1
    );
}

/// Exercise the source-to-artifact boundary without evaluating or building a system.
#[test]
fn preparation_separates_source_and_rejects_changed_artifacts() {
    let directory = tempfile::tempdir().unwrap();
    let source = &directory.path().join("source");
    std::fs::create_dir(source).unwrap();
    std::fs::write(source.join("declarations.rs"), "// configuration source\n").unwrap();
    std::fs::write(source.join(".gitignore"), "/target/\n").unwrap();
    for arguments in [
        vec!["init", "-q"],
        vec!["add", "."],
        vec![
            "-c",
            "user.name=Test",
            "-c",
            "user.email=test@example.invalid",
            "commit",
            "-qm",
            "source",
        ],
    ] {
        assert!(
            std::process::Command::new("git")
                .current_dir(source)
                .args(arguments)
                .status()
                .unwrap()
                .success()
        );
    }
    std::fs::write(source.join("editor-state"), "untracked").unwrap();
    let cache = &source.join("target/nix");
    let emit = |tree: &std::path::Path| -> Result<(), Box<dyn std::error::Error>> {
        let generated = airlock_config::flake("applications")?;
        std::fs::write(tree.join("flake.nix"), generated.source)?;
        Ok(())
    };
    let first = airlock_config::preparation::prepare(source, cache, emit).unwrap();
    let same = airlock_config::preparation::prepare(source, cache, emit).unwrap();
    assert_eq!(first, same);
    assert!(!first.join("target").exists());

    let external = airlock_config::preparation::prepare(
        source,
        &source.parent().unwrap().join("external-cache"),
        emit,
    )
    .unwrap();
    assert_eq!(first.file_name(), external.file_name());
    assert!(!first.join(".git").exists());
    assert!(!first.join("editor-state").exists());
    assert!(!source.join("flake.nix").exists());
    assert!(first.join("airlock-prepared.json").is_file());

    // A generated receipt cannot be supplied by the emitter or redirect its writes.
    let sentinel = directory.path().join("sentinel");
    std::fs::write(&sentinel, "original").unwrap();
    let collision = airlock_config::preparation::prepare(source, cache, |tree| {
        std::os::unix::fs::symlink(&sentinel, tree.join("airlock-prepared.json"))?;
        Ok(())
    });
    assert!(collision.is_err());
    assert_eq!(std::fs::read_to_string(sentinel).unwrap(), "original");

    let reuse = || airlock_config::preparation::reuse_leased(source, cache, &first);
    drop(reuse().unwrap());
    std::fs::create_dir(first.join("extra")).unwrap();
    assert!(reuse().is_err());
    std::fs::remove_dir(first.join("extra")).unwrap();

    std::fs::write(first.join("flake.nix"), "changed artifact").unwrap();
    assert!(airlock_config::preparation::prepare(source, cache, emit).is_err());

    let raced = airlock_config::preparation::prepare(source, cache, |tree| {
        emit(tree)?;
        std::fs::write(source.join("declarations.rs"), "// edited source")?;
        Ok(())
    });
    assert!(raced.unwrap_err().to_string().contains("source changed"));

    let changed = airlock_config::preparation::prepare(source, cache, emit).unwrap();
    assert_ne!(changed, first);
    let read = |name: &str| -> serde_json::Value {
        serde_json::from_slice(&std::fs::read(changed.join(name)).unwrap()).unwrap()
    };
    let captured = read("airlock-source.json");
    let prepared = read("airlock-prepared.json");
    assert_eq!(prepared["revision"], captured["revision"]);
    assert_eq!(prepared["dirty"], true);
    assert_eq!(prepared["dirty"], captured["dirty"]);

    use airlock_config::preparation::cache;
    let active = cache::lease(cache, &first).unwrap();
    cache::pin(cache, &first, "validation").unwrap();
    cache::pin(cache, &changed, "validation").unwrap();
    assert!(cache::pin(cache, &changed, "../escape").is_err());
    assert!(cache::lease(cache, &external).is_err());
    let preview = cache::prune(cache, 0, false).unwrap();
    assert!(preview.candidates.is_empty());
    assert_eq!(preview.protected.len(), 2);
    drop(active);
    let unknown = cache.join("f".repeat(64));
    std::fs::create_dir(&unknown).unwrap();
    std::fs::write(unknown.join("airlock-prepared.json"), "unmanaged").unwrap();

    let preview = cache::prune(cache, 0, false).unwrap();
    assert_eq!(preview.candidates.len(), 1);
    assert!(first.exists());
    let removed = cache::prune(cache, 0, true).unwrap();
    assert_eq!(removed.candidates.len(), 1);
    assert!(!first.exists());
    assert!(changed.exists());
    cache::unpin(cache, "validation").unwrap();
    assert_eq!(
        cache::prune(cache, 1, true).unwrap().retained,
        vec![changed.clone()]
    );
    assert!(changed.exists());
    cache::prune(cache, 0, true).unwrap();
    assert!(!changed.exists());
    assert!(unknown.exists());

    assert!(airlock_config::preparation::prepare(source, &source.join("cache"), emit).is_err());
}

#[test]
fn backends_share_roles_and_freeze_independent_snapshots() {
    use model::{GuestBackend, HermitApplication, Role};

    let linux = Vm::nixos("service-linux", MiB(256)).unwrap();
    let hermit = Vm::hermit("sys-clipboard", MiB(32), HermitApplication::Clipboard).unwrap();
    let mut machine = Machine::default();
    machine.add(&linux).unwrap();
    machine.add(&hermit).unwrap();
    let snapshot = machine.finish().unwrap();
    assert!(snapshot.vms().all(|vm| matches!(vm.role, Role::Service)));
    let frozen = snapshot
        .vms()
        .find(|vm| vm.name.as_str() == "sys-clipboard")
        .unwrap();
    assert!(matches!(frozen.backend, GuestBackend::Hermit { .. }));
    assert!(frozen.modules.is_empty());
    assert_eq!(frozen.settings.root_image.0, 0);
    assert_eq!(frozen.guivm, ReferenceSetting::Disabled);
    hermit.set_memory(Memory::Fixed(MiB(64)));
    assert_eq!(frozen.settings.memory.bounds().0.0, 32);
    assert!(machine.finish().is_ok());
}

/// Typed firewall settings survive finalization as metadata on the native VM.
#[test]
fn hermit_firewall_parameters_survive_snapshot_validation() {
    use airlock_firewall_parameters::{Document, FEATURE, decode};

    let network = Vm::network("sys-net", GiB(2)).unwrap();
    let firewall = Vm::hermit_firewall("sys-firewall", &network).unwrap();
    let parameters = Document {
        report_interval_seconds: 1,
        ..Document::default()
    };
    firewall.set_firewall_parameters(parameters).unwrap();
    let mut machine = Machine::default();
    machine.add(&network).unwrap();
    machine.add(&firewall).unwrap();

    let snapshot = machine.finish().unwrap();
    let frozen = snapshot
        .vms()
        .find(|vm| vm.name.as_str() == "sys-firewall")
        .unwrap();
    assert_eq!(
        *decode(Some(frozen.features[FEATURE].as_bytes()))
            .unwrap()
            .document(),
        parameters
    );

    assert!(matches!(frozen.settings.label, model::Label::Green));
    assert_eq!(frozen.settings.root_image.0, 0);
    assert_eq!(frozen.settings.memory.bounds(), (MiB(256), MiB(256)));
    assert_eq!(frozen.settings.vcpus, 1);
    assert_eq!(frozen.role.uplink(), Some(network.name()));

    assert!(firewall.set_feature(FEATURE, "{}").is_err());
    assert!(
        firewall
            .set_firewall_parameters(Document {
                report_interval_seconds: 0,
                ..parameters
            })
            .is_err()
    );
}

#[test]
fn hermit_rejects_linux_capabilities_and_unsupported_resources() {
    use model::HermitApplication;

    let hermit = Vm::hermit("sys-clipboard", MiB(32), HermitApplication::Clipboard).unwrap();
    let mut machine = Machine::default();
    machine.add(&hermit).unwrap();
    hermit.set_vcpus(2);
    assert!(machine.finish().is_err());
    hermit.set_vcpus(1);
    hermit.set_memory(Memory::Ballooned {
        initial: MiB(32),
        maximum: MiB(64),
    });
    assert!(machine.finish().is_err());
    hermit.set_memory(Memory::Fixed(MiB(32)));
    hermit.set_feature("qrexec", "1").unwrap();
    assert!(machine.finish().is_err());
}

/// Typed clipboard connections derive membership, policy and lifecycle edges together.
#[test]
fn clipboard_requires_explicit_membership_and_checks_service_ownership() {
    use airlock_config::components::clipboard;
    let mut f = fixture();
    let service = Vm::hermit(
        "sys-clipboard",
        MiB(128),
        model::HermitApplication::Clipboard,
    )
    .unwrap();
    clipboard::connect(&f.gui, &service);
    assert!(matches!(
        f.machine.finish(),
        Err(Error::MissingDependency { .. })
    ));
    f.machine.add(&service).unwrap();
    let private = f.machine.finish().unwrap();
    assert_eq!(
        private.clipboard_connections()[0].participants,
        [f.gui.name().clone()]
    );
    assert!(!clipboard::policy(private.clipboard_connections()).contains("usr-home"));
    assert!(f.machine.allow_clipboard(&f.gui, &fixture().home).is_err());
    f.machine.allow_clipboard(&f.gui, &f.home).unwrap();
    let frozen = f.machine.finish().unwrap();
    let connection = &frozen.clipboard_connections()[0];
    assert!(connection.participants.contains(&f.home.name().clone()));
    assert!(connection.participants.contains(&f.gui.name().clone()));
    assert!(!connection.participants.contains(&service.name().clone()));
    assert!(connection.principal("dom0").is_none());
    let policy = clipboard::policy(frozen.clipboard_connections());
    assert!(policy.contains("airlock.ClipboardConnect + usr-home sys-gui allow user=root"));
    assert!(policy.contains("airlock.ClipboardConnect * @anyvm @anyvm deny"));
    let graph = frozen.relationships();
    let order = graph.ordered().unwrap();
    let position = |name: &str| order.iter().position(|vm| vm.as_str() == name).unwrap();
    assert!(position("sys-gui") < position("sys-clipboard"));
    assert!(position("sys-clipboard") < position("usr-home"));
    // Service references must survive the planner's optional removal of display edges.
    let dependencies = graph.dependencies(true).unwrap();
    assert!(dependencies[service.name()].contains(f.gui.name()));
    assert!(dependencies[f.home.name()].contains(service.name()));
    airlock_config::generate(&frozen).unwrap();

    service.set_memory(Memory::Fixed(MiB(16)));
    assert!(matches!(
        f.machine.finish(),
        Err(Error::InvalidClipboard { .. })
    ));
    service.set_memory(Memory::Fixed(MiB(24)));
    let second = Vm::gui("sys-other-gui", &f.home).unwrap();
    f.machine.add(&second).unwrap();
    f.home.set_gui(&second);
    let updated = f.machine.finish().unwrap();
    airlock_config::generate(&updated).unwrap();
    assert!(
        !updated.clipboard_connections()[0]
            .participants
            .contains(f.home.name())
    );
    assert!(
        frozen.clipboard_connections()[0]
            .participants
            .contains(f.home.name())
    );
    clipboard::connect(&second, &service);
    assert!(matches!(
        f.machine.finish(),
        Err(Error::InvalidClipboard { .. })
    ));
}

/// Scratch storage is an explicit Hermit resource and cannot introduce Linux storage.
#[test]
fn hermit_scratch_capacity_is_explicit_and_bounded() {
    use airlock_config::model::{GuestBackend, HermitApplication, Machine, MiB, Vm};
    for size in [0, 257] {
        let mut machine = Machine::default();
        let vm = Vm::hermit_with_scratch(
            "sys-clipboard",
            MiB(128),
            HermitApplication::Clipboard,
            MiB(size),
        )
        .unwrap();
        machine.add(&vm).unwrap();
        assert!(machine.finish().is_err());
    }
    let mut machine = Machine::default();
    let vm = Vm::hermit_with_scratch(
        "sys-clipboard",
        MiB(128),
        HermitApplication::Clipboard,
        MiB(128),
    )
    .unwrap();
    machine.add(&vm).unwrap();
    let snapshot = machine.finish().unwrap();
    let vm = snapshot.vms().next().unwrap();
    assert!(matches!(
        vm.backend,
        GuestBackend::Hermit {
            scratch: Some(MiB(128)),
            ..
        }
    ));
    assert_eq!(vm.settings.root_image.0, 0);
}

/// A settings permission binds two registered identities and a literal field in this machine.
#[test]
fn settings_read_requires_owned_endpoints_and_a_literal_field() {
    use model::SettingsRead;
    let mut f = fixture();
    let foreign = fixture();
    let unregistered = declarations();
    let xid = SettingsRead::Property("xid".into());
    assert!(
        f.machine
            .allow_settings_read(&f.gui, &f.home, xid.clone())
            .is_ok()
    );
    assert!(matches!(
        f.machine
            .allow_settings_read(&foreign.gui, &f.home, xid.clone()),
        Err(Error::ForeignMachine { .. })
    ));
    assert!(matches!(
        f.machine
            .allow_settings_read(&f.gui, &unregistered.home, xid),
        Err(Error::MissingDependency { .. })
    ));
    assert!(
        f.machine
            .allow_settings_read(&f.gui, &f.home, SettingsRead::Feature("*".into()))
            .is_err()
    );
}
