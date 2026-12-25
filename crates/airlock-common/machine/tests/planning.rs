//! Check Qubes reference projection and deployment effects through the production planner.

use airlock_machine_core::{
    model::{BootFlag, GenerationInfo, QrexecPolicy, Topology, VmReference},
    planning,
    relationships::{Relationships, VmRelationships},
};
use airlock_nix_core::identity::GuestName;
use serde_json::json;
use std::collections::{BTreeMap, BTreeSet};

/// Edit a feature in the fixture's wire document and re-decode the declaration.
fn set_feature(
    domain: &mut airlock_machine_core::model::Domain,
    key: &str,
    value: serde_json::Value,
) {
    let mut features = serde_json::to_value(&domain.features).unwrap();
    features[key] = value;
    domain.features = serde_json::from_value(features).unwrap();
}

/// Parse fixture names without inventing a second name-validation rule.
fn names(names: &[&str]) -> BTreeSet<GuestName> {
    names.iter().map(|name| name.parse().unwrap()).collect()
}

/// Give the relationship resolver declarations without requiring built artifacts.
fn relationships(names: &[&str]) -> Relationships {
    Relationships {
        domains: names
            .iter()
            .map(|name| (name.parse().unwrap(), VmRelationships::default()))
            .collect(),
        prefs: Default::default(),
    }
}

/// Build a typed topology whose immutable artifact paths are never accessed by pure planning.
fn topology(names: &[&str]) -> Topology {
    let system = "/nix/store/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa-test-system";
    let domain = json!({
        "class": "StandaloneVM", "netvm": null, "template": null,
        "backend": {
            "type": "nix-closure", "system": {"source": system},
            "root": {"source": format!("{system}/root.img")}, "kernel": {"name": "test"},
            "store": {"source": system, "mode": "shared-closure", "mountpoint": "/nix/store",
                "device": "/dev/xvde", "blobDevice": "/dev/xvdf", "viewBackend": "erofs-objectmap"},
        },
    });
    let domains: BTreeMap<_, _> = names.iter().map(|name| (*name, domain.clone())).collect();
    serde_json::from_value(json!({"schema": "airlock.qubes-topology.v1", "domains": domains}))
        .unwrap()
}

/// Application-only effects remain reviewed on both upgrade and rollback. Changing
/// any other machine setting forces the ordinary lifecycle, even for another VM.
#[test]
fn live_profiles_require_exact_running_personal_stores() {
    let old = topology(&["usr-home", "usr-work", "sys-ctrl"]);
    let running = names(&["usr-home", "usr-work", "sys-ctrl"]);
    let mut raw = serde_json::to_value(&old).unwrap();
    for name in ["usr-home", "usr-work"] {
        raw["domains"][name]["backend"]["store"]["source"] =
            json!("/nix/store/bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb-next");
    }
    let after: Topology = serde_json::from_value(raw.clone()).unwrap();
    for (from, to) in [(&old, &after), (&after, &old)] {
        let mut plan = planning::applications(from, to, &running).unwrap();
        assert!(plan.live_applications && plan.effects().required_stopped().is_empty());
        assert_eq!(
            plan.stage.iter().map(GuestName::as_str).collect::<Vec<_>>(),
            ["usr-home", "usr-work"]
        );
        assert!(plan.effects().project().unwrap().contains(&"usr-home"));
        plan.stop.push("usr-home".parse().unwrap());
        assert!(plan.effects().project().is_none());
    }
    assert!(planning::applications(&old, &old, &running).is_none());
    assert!(planning::applications(&old, &after, &names(&["usr-work"])).is_none());
    for (key, value) in [
        ("/domains/usr-home/netvm", json!("sys-ctrl")),
        ("/domains/usr-work/backend/kernel/name", json!("changed")),
        (
            "/domains/sys-ctrl/backend/store/source",
            json!("/nix/store/cccccccccccccccccccccccccccccccc-other"),
        ),
    ] {
        let mut next = raw.clone();
        *next.pointer_mut(key).unwrap() = value;
        assert!(
            planning::applications(&old, &serde_json::from_value(next).unwrap(), &running)
                .is_none()
        );
    }
    let mut policy = after;
    policy.extra.insert("futurePolicy".into(), json!(true));
    assert!(planning::applications(&old, &policy, &running).is_none());
}

/// Prepared descriptors keep the same identity through topology, generation and approval records.
#[test]
fn prepared_descriptor_children_decode_across_runtime_records() {
    let baseline = serde_json::to_value(topology(&["sys-gui"])).unwrap();
    let root = "/nix/store/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa-descriptors";
    for source in [root.to_owned(), format!("{root}/sys-gui")] {
        let mut raw = baseline.clone();
        raw["domains"]["sys-gui"]["backend"]["store"]["source"] = json!(source);
        let topology: Topology = serde_json::from_value(raw.clone()).unwrap();
        topology.validate().unwrap();
        let backend = &topology.domains[&"sys-gui".parse().unwrap()].backend;
        let info: GenerationInfo = serde_json::from_value(json!({
            "schema":"airlock.closure-store.generation-info.v1", "status":"passed",
            "domain":"sys-gui-runtime-store", "generation":1, "selected":false, "manifest":"/pool/manifest.json", "system":backend.system.source,
            "root_source":backend.nixos().unwrap().root.source, "kernel_name":backend.nixos().unwrap().kernel.name,
            "closure_source":source, "store":{
                "mode":"shared-closure", "closure_hash":"a".repeat(64), "mountpoint":backend.nixos().unwrap().store.mountpoint,
                "device":backend.nixos().unwrap().store.device, "blob_device":backend.nixos().unwrap().store.blob_device,
                "view_backend":backend.nixos().unwrap().store.view_backend,
            },
            "verification":{"status":"passed"},
            "approval":{"transport":"qrexec", "approved_by":"usr-assistant", "source":source},
        }))
        .unwrap();
        let (_, approved_source) = info.evidence.approval.unwrap().transferred().unwrap();
        assert_eq!(info.closure_source, backend.nixos().unwrap().store.source);
        assert_eq!(approved_source, backend.nixos().unwrap().store.source);

        // Whole system identities still cannot name a child within a store object.
        raw["domains"]["sys-gui"]["backend"]["system"]["source"] = json!(format!("{root}/system"));
        assert!(serde_json::from_value::<Topology>(raw).is_err());
    }
}

#[test]
fn inherited_disabled_external_and_gui_relationships_keep_their_meaning() {
    let mut graph = relationships(&["usr-home", "sys-net", "sys-gui"]);
    graph.prefs.default_netvm = VmReference::Named("sys-net".parse().unwrap()).into();
    graph.prefs.default_guivm = VmReference::Named("sys-gui".parse().unwrap()).into();
    for provider in ["sys-net", "sys-gui"] {
        let provider = graph.domains.get_mut(&provider.parse().unwrap()).unwrap();
        provider.netvm = VmReference::Disabled;
        provider.prefs.guivm = VmReference::Disabled.into();
    }
    let home = graph.domains.get_mut(&"usr-home".parse().unwrap()).unwrap();
    home.prefs.audiovm = VmReference::Named("sys-audio".parse().unwrap()).into();
    home.devices =
        serde_json::from_value(json!({"block": [{"backend": "sys-usb"}, {"backend": "dom0"}]}))
            .unwrap();
    let home = "usr-home".parse().unwrap();
    assert_eq!(
        graph.dependencies(false).unwrap()[&home],
        names(&["sys-net", "sys-gui", "sys-audio", "sys-usb"])
    );
    assert_eq!(
        graph.dependencies(true).unwrap()[&home],
        names(&["sys-net", "sys-audio", "sys-usb"])
    );
    let provider = "sys-net".parse().unwrap();
    assert_eq!(
        graph.network_clients(&provider).unwrap(),
        vec![home.clone()]
    );
    // The external providers remain visible to admission, but cannot become declared lifecycle targets.
    assert_eq!(graph.ordered().unwrap().len(), 3);

    let domain = graph.domains.get_mut(&home).unwrap();
    domain.netvm = VmReference::Disabled;
    domain.prefs.guivm = VmReference::Disabled.into();
    assert_eq!(
        graph.dependencies(false).unwrap()[&home],
        names(&["sys-audio", "sys-usb"])
    );
    assert!(graph.network_clients(&provider).unwrap().is_empty());
    graph.domains.get_mut(&home).unwrap().netvm = VmReference::Empty;
    assert!(graph.network_clients(&provider).unwrap().is_empty());
    assert!(!graph.dependencies(false).unwrap()[&home].contains(&"sys-net".parse().unwrap()));
}

#[test]
fn cycles_and_invalid_references_fail_but_self_and_dom0_references_are_ignored() {
    let mut graph = relationships(&["usr-home", "sys-net"]);
    graph
        .domains
        .get_mut(&"usr-home".parse().unwrap())
        .unwrap()
        .netvm = VmReference::Named("sys-net".parse().unwrap());
    graph
        .domains
        .get_mut(&"sys-net".parse().unwrap())
        .unwrap()
        .netvm = VmReference::Named("usr-home".parse().unwrap());
    assert!(graph.ordered().is_err());
    graph
        .domains
        .get_mut(&"sys-net".parse().unwrap())
        .unwrap()
        .netvm = VmReference::Named("sys-net".parse().unwrap());
    assert_eq!(
        graph.ordered().unwrap(),
        vec![
            "sys-net".parse::<GuestName>().unwrap(),
            "usr-home".parse().unwrap()
        ]
    );
    graph
        .domains
        .get_mut(&"usr-home".parse().unwrap())
        .unwrap()
        .prefs
        .guivm = serde_json::from_value(json!(42)).unwrap();
    assert!(graph.dependencies(false).is_err());
    graph
        .domains
        .get_mut(&"usr-home".parse().unwrap())
        .unwrap()
        .prefs
        .guivm = VmReference::Named("dom0".parse().unwrap()).into();
    assert!(graph.dependencies(false).is_ok());
    graph
        .domains
        .get_mut(&"usr-home".parse().unwrap())
        .unwrap()
        .devices = serde_json::from_value(json!({"block": {"backend": "sys-net"}})).unwrap();
    assert!(graph.dependencies(false).is_err());
}

#[test]
fn configuration_changes_propagate_and_new_dependencies_expand_startup() {
    let mut old = topology(&["usr-home", "sys-net", "usr-other"]);
    old.domains
        .get_mut(&"usr-home".parse().unwrap())
        .unwrap()
        .netvm = VmReference::Named("sys-net".parse().unwrap());
    old.domains
        .get_mut(&"usr-home".parse().unwrap())
        .unwrap()
        .prefs
        .autostart = Some(BootFlag::Boolean(true));
    let initial = planning::plan(&old, &old, &names(&[]), &[], false).unwrap();
    assert_eq!(
        initial.start,
        vec![
            "sys-net".parse::<GuestName>().unwrap(),
            "usr-home".parse().unwrap()
        ]
    );
    let mut new = old.clone();
    set_feature(
        new.domains.get_mut(&"sys-net".parse().unwrap()).unwrap(),
        "test-change",
        json!("1"),
    );
    let plan = planning::plan(
        &old,
        &new,
        &names(&["usr-home", "sys-net", "usr-other"]),
        &[],
        false,
    )
    .unwrap();
    assert_eq!(
        plan.affected.into_iter().collect::<BTreeSet<_>>(),
        names(&["sys-net", "usr-home"])
    );
    assert_eq!(
        plan.stop,
        vec![
            "usr-home".parse::<GuestName>().unwrap(),
            "sys-net".parse().unwrap()
        ]
    );
    // An unchanged running VM remains a legitimate startup reconciliation root.
    assert!(plan.start.contains(&"usr-other".parse().unwrap()));

    // Startup expansion uses the candidate edges, while impact propagation uses the baseline.
    old.domains
        .get_mut(&"usr-home".parse().unwrap())
        .unwrap()
        .netvm = VmReference::Disabled;
    let mut new = old.clone();
    new.domains
        .get_mut(&"usr-home".parse().unwrap())
        .unwrap()
        .netvm = VmReference::Named("sys-net".parse().unwrap());
    let plan = planning::plan(&old, &new, &names(&["usr-home"]), &[], false).unwrap();
    assert_eq!(plan.stop, vec!["usr-home".parse::<GuestName>().unwrap()]);
    assert_eq!(
        plan.start,
        vec![
            "sys-net".parse::<GuestName>().unwrap(),
            "usr-home".parse().unwrap()
        ]
    );
}

#[test]
fn a_newly_declared_provider_affects_existing_external_dependents() {
    let mut old = topology(&["usr-home"]);
    old.domains
        .get_mut(&"usr-home".parse().unwrap())
        .unwrap()
        .netvm = VmReference::Named("sys-net".parse().unwrap());
    let mut new = old.clone();
    new.domains.insert(
        "sys-net".parse().unwrap(),
        topology(&["sys-net"])
            .domains
            .remove(&"sys-net".parse().unwrap())
            .unwrap(),
    );
    let plan = planning::plan(&old, &new, &names(&["usr-home"]), &[], false).unwrap();
    assert_eq!(
        plan.affected.into_iter().collect::<BTreeSet<_>>(),
        names(&["sys-net", "usr-home"])
    );
    assert_eq!(plan.stop, vec!["usr-home".parse::<GuestName>().unwrap()]);
    assert_eq!(
        plan.start,
        vec![
            "sys-net".parse::<GuestName>().unwrap(),
            "usr-home".parse().unwrap()
        ]
    );
}

#[test]
fn gui_preservation_omits_only_eligible_soft_dependencies() {
    let mut old = topology(&["sys-gui", "usr-home"]);
    let home = old.domains.get_mut(&"usr-home".parse().unwrap()).unwrap();
    home.prefs = serde_json::from_value(json!({"guivm":"sys-gui"})).unwrap();
    set_feature(home, "airlock-gui-reconnect", json!("1"));
    let mut new = old.clone();
    set_feature(
        new.domains.get_mut(&"sys-gui".parse().unwrap()).unwrap(),
        "test-change",
        json!("1"),
    );
    let running = names(&["sys-gui", "usr-home"]);
    let plan = planning::plan(&old, &new, &running, &[], false).unwrap();
    assert_eq!(plan.stop, vec!["sys-gui".parse::<GuestName>().unwrap()]);
    assert_eq!(
        plan.gui_reconnect[&"sys-gui".parse().unwrap()],
        vec!["usr-home".parse::<GuestName>().unwrap()]
    );
    // A simultaneous hard network dependency on the provider forbids preserving the client.
    old.domains
        .get_mut(&"usr-home".parse().unwrap())
        .unwrap()
        .netvm = VmReference::Named("sys-gui".parse().unwrap());
    new.domains
        .get_mut(&"usr-home".parse().unwrap())
        .unwrap()
        .netvm = VmReference::Named("sys-gui".parse().unwrap());
    let plan = planning::plan(&old, &new, &running, &[], false).unwrap();
    assert_eq!(
        plan.stop,
        vec![
            "usr-home".parse::<GuestName>().unwrap(),
            "sys-gui".parse().unwrap()
        ]
    );
    assert!(plan.gui_reconnect.is_empty());
}

#[test]
fn declaration_order_does_not_change_the_serialized_plan() {
    let first = topology(&["usr-home", "sys-net", "usr-other"]);
    let second = topology(&["usr-other", "sys-net", "usr-home"]);
    let running = names(&["usr-home", "sys-net"]);
    let first = planning::plan(&first, &first, &running, &[], false).unwrap();
    let second = planning::plan(&second, &second, &running, &[], false).unwrap();
    assert_eq!(
        serde_json::to_value(first).unwrap(),
        serde_json::to_value(second).unwrap()
    );
}

#[test]
fn wire_shapes_retain_optional_reset_and_invalid_reference_semantics() {
    let mut graph = relationships(&["usr-home", "sys-net"]);
    graph.prefs.default_netvm = serde_json::from_value(json!(42)).unwrap();
    graph
        .domains
        .get_mut(&"sys-net".parse().unwrap())
        .unwrap()
        .netvm = VmReference::Disabled;
    let home = "usr-home".parse().unwrap();
    assert!(graph.dependencies(false).is_err());
    graph.domains.get_mut(&home).unwrap().netvm = VmReference::Named("sys-net".parse().unwrap());
    graph.prefs.default_dispvm = VmReference::Named("disp-external".parse().unwrap()).into();
    let refs = &graph.dependencies(false).unwrap()[&home];
    assert_eq!(refs, &names(&["sys-net", "disp-external"]));
    assert_eq!(
        graph.ordered().unwrap(),
        vec!["sys-net".parse::<GuestName>().unwrap(), home.clone()]
    );

    let d = graph.domains.get_mut(&home).unwrap();
    d.prefs.guivm = serde_json::from_value(json!([])).unwrap();
    assert!(graph.dependencies(false).is_err());
    assert!(graph.dependencies(true).is_ok());
    graph.domains.get_mut(&home).unwrap().prefs.guivm = VmReference::Disabled.into();
    graph.domains.get_mut(&home).unwrap().devices =
        serde_json::from_value(json!({"block": {"backend": "sys-net"}})).unwrap();
    assert!(graph.dependencies(false).is_err());
    // Non-object device containers and assignment rows without a backend remain optional.
    graph.domains.get_mut(&home).unwrap().devices = serde_json::from_value(json!([42])).unwrap();
    assert!(graph.dependencies(false).is_ok());
    graph.domains.get_mut(&home).unwrap().devices =
        serde_json::from_value(json!({"block": [42, {}, {"backend": "bad/name"}]})).unwrap();
    assert!(graph.dependencies(false).is_err());
    graph.domains.get_mut(&home).unwrap().devices =
        serde_json::from_value(json!({"block": [42, {}, {"backend": "sys-net"}]})).unwrap();
    assert_eq!(
        graph.dependencies(false).unwrap()[&home],
        names(&["sys-net", "disp-external"])
    );
}

#[test]
fn changed_added_removed_and_autostart_roots_preserve_distinct_semantics() {
    let mut old = topology(&["changed", "removed", "running", "stopped"]);
    old.domains
        .get_mut(&"running".parse().unwrap())
        .unwrap()
        .prefs
        .autostart = Some(BootFlag::Boolean(false));
    old.domains
        .get_mut(&"stopped".parse().unwrap())
        .unwrap()
        .prefs = serde_json::from_value(json!({"autostart":"true"})).unwrap();
    let mut new = old.clone();
    let removed = new.domains.remove(&"removed".parse().unwrap()).unwrap();
    new.domains.insert("added".parse().unwrap(), removed);
    set_feature(
        new.domains.get_mut(&"changed".parse().unwrap()).unwrap(),
        "change",
        json!("yes"),
    );
    new.domains
        .get_mut(&"running".parse().unwrap())
        .unwrap()
        .prefs
        .autostart = Some(BootFlag::Boolean(false));
    // A string spelling is not a boolean opt-in.
    new.domains
        .get_mut(&"stopped".parse().unwrap())
        .unwrap()
        .prefs = serde_json::from_value(json!({"autostart":"true"})).unwrap();
    let retirement = ["removed".parse().unwrap()];
    let running = names(&["removed", "running"]);
    assert!(planning::plan(&old, &new, &running, &[], false).is_err());
    let plan = planning::plan(&old, &new, &running, &retirement, false).unwrap();
    assert_eq!(
        plan.changed.into_iter().collect::<BTreeSet<_>>(),
        names(&["added", "changed"])
    );
    assert_eq!(plan.start, vec!["running".parse::<GuestName>().unwrap()]);
    assert_eq!(plan.stop, vec!["removed".parse::<GuestName>().unwrap()]);
    assert_eq!(plan.retire, retirement);

    new.domains
        .get_mut(&"added".parse().unwrap())
        .unwrap()
        .prefs
        .autostart = Some(BootFlag::Boolean(true));
    let plan = planning::plan(&old, &new, &running, &retirement, false).unwrap();
    assert_eq!(
        plan.start.into_iter().collect::<BTreeSet<_>>(),
        names(&["added", "running"])
    );
}

#[test]
fn only_kernel_and_host_preference_changes_seed_all_candidate_vms() {
    let old = topology(&["first", "second"]);
    let mut new = old.clone();
    new.qrexec_policy = Some(QrexecPolicy { rules: Vec::new() });
    new.templates.insert(
        "external".into(),
        serde_json::from_value(json!({})).unwrap(),
    );
    let plan = planning::plan(&old, &new, &names(&[]), &[], false).unwrap();
    assert!(plan.changed.is_empty());
    assert!(plan.start.is_empty());

    new.kernels
        .insert("new".into(), serde_json::from_value(json!({})).unwrap());
    let plan = planning::plan(&old, &new, &names(&[]), &[], false).unwrap();
    assert_eq!(
        plan.changed.into_iter().collect::<BTreeSet<_>>(),
        names(&["first", "second"])
    );
    assert!(plan.start.is_empty());

    let mut new = old.clone();
    new.prefs = serde_json::from_value(json!({"update":true})).unwrap();
    let plan = planning::plan(&old, &new, &names(&["first"]), &[], false).unwrap();
    assert_eq!(
        plan.changed.into_iter().collect::<BTreeSet<_>>(),
        names(&["first", "second"])
    );
    assert_eq!(plan.stop, vec!["first".parse::<GuestName>().unwrap()]);
}

#[test]
fn gui_preservation_respects_opt_in_changes_defaults_and_transitive_hard_dependents() {
    let mut old = topology(&["sys-gui", "service", "usr-home"]);
    old.domains
        .get_mut(&"usr-home".parse().unwrap())
        .unwrap()
        .prefs = serde_json::from_value(json!({"guivm":"sys-gui"})).unwrap();
    set_feature(
        old.domains.get_mut(&"usr-home".parse().unwrap()).unwrap(),
        "airlock-gui-reconnect",
        json!("1"),
    );
    let running = names(&["sys-gui", "usr-home"]);
    let mut new = old.clone();
    set_feature(
        new.domains.get_mut(&"sys-gui".parse().unwrap()).unwrap(),
        "update",
        json!("yes"),
    );
    let plan = planning::plan(&old, &new, &running, &[], false).unwrap();
    assert_eq!(
        plan.gui_reconnect[&"sys-gui".parse().unwrap()],
        vec!["usr-home".parse::<GuestName>().unwrap()]
    );
    assert!(
        planning::plan(&old, &new, &names(&["sys-gui"]), &[], false)
            .unwrap()
            .gui_reconnect
            .is_empty()
    );

    // A changed client cannot be preserved even when it still opts in.
    set_feature(
        new.domains.get_mut(&"usr-home".parse().unwrap()).unwrap(),
        "client-update",
        json!("yes"),
    );
    let plan = planning::plan(&old, &new, &running, &[], false).unwrap();
    assert!(plan.gui_reconnect.is_empty());
    assert!(plan.stop.contains(&"usr-home".parse().unwrap()));

    let mut new = old.clone();
    set_feature(
        new.domains.get_mut(&"sys-gui".parse().unwrap()).unwrap(),
        "update",
        json!("yes"),
    );
    for topology in [&mut old, &mut new] {
        topology
            .domains
            .get_mut(&"usr-home".parse().unwrap())
            .unwrap()
            .netvm = VmReference::Named("service".parse().unwrap());
        topology
            .domains
            .get_mut(&"service".parse().unwrap())
            .unwrap()
            .netvm = VmReference::Named("sys-gui".parse().unwrap());
    }
    let plan = planning::plan(&old, &new, &running, &[], false).unwrap();
    assert!(plan.gui_reconnect.is_empty());
    assert_eq!(
        plan.stop,
        vec![
            "usr-home".parse::<GuestName>().unwrap(),
            "sys-gui".parse().unwrap()
        ]
    );

    // A host-default change seeds all VMs even when their local declarations are equal.
    let mut new = old.clone();
    new.prefs = serde_json::from_value(json!({"unrelated-default":true})).unwrap();
    assert!(
        planning::plan(&old, &new, &running, &[], false)
            .unwrap()
            .gui_reconnect
            .is_empty()
    );
}

#[test]
fn configuration_encoding_preserves_typed_equality_and_inherited_reference_distinctions() {
    let mut old = topology(&["client"]);
    old.domains
        .get_mut(&"client".parse().unwrap())
        .unwrap()
        .extra
        .insert("numeric-extension".into(), json!(-0.0));
    let mut new = old.clone();
    new.domains
        .get_mut(&"client".parse().unwrap())
        .unwrap()
        .extra
        .insert("numeric-extension".into(), json!(0.0));
    assert_eq!(old, new);
    assert!(
        planning::plan(&old, &new, &names(&[]), &[], false)
            .unwrap()
            .changed
            .is_empty()
    );

    // The serialized None cases must not collapse Inherit and Disabled.
    new.domains
        .get_mut(&"client".parse().unwrap())
        .unwrap()
        .netvm = VmReference::Inherit;
    assert_ne!(old, new);
    assert_eq!(
        planning::plan(&old, &new, &names(&[]), &[], false)
            .unwrap()
            .changed,
        vec!["client".parse::<GuestName>().unwrap()]
    );
}

/// Deployments and rollbacks may leave immutable directories behind; they cannot rebind
/// a selected name or drop a bundle that the next topology still needs.
#[test]
fn kernel_upgrade_preserves_legacy_and_rollback_selections() {
    let version = |name: &str, source: &str| {
        let mut wire = serde_json::to_value(topology(&["usr-home"])).unwrap();
        wire["kernels"] = json!({name: {"source": source}});
        wire["domains"]["usr-home"]["backend"]["kernel"]["name"] = json!(name);
        wire["domains"]["usr-home"]["prefs"]["kernel"] = json!(name);
        serde_json::from_value::<Topology>(wire).unwrap()
    };
    let old = version("legacy", "/old");
    let new = version("new-bundle", "/new");
    assert!(planning::plan(&old, &new, &names(&[]), &[], false).is_ok());
    assert!(planning::plan(&new, &old, &names(&[]), &[], true).is_ok());
    assert!(planning::plan(&old, &version("legacy", "/new"), &names(&[]), &[], false).is_err());
    let mut missing = new.clone();
    missing.kernels.clear();
    assert!(planning::plan(&new, &missing, &names(&[]), &[], false).is_err());
}

/// Either endpoint of even a deny rule protects the same name from removal and recovery cleanup.
#[test]
fn policy_endpoints_protect_retirement_and_recovery_together() {
    let old = topology(&["kept", "retired"]);
    let retired: GuestName = "retired".parse().unwrap();
    for (source, target) in [("retired", "kept"), ("kept", "retired"), ("kept", "other")] {
        let mut new = topology(&["kept"]);
        new.qrexec_policy = Some(serde_json::from_value(json!({"rules":[{
            "service":"test.Service", "argument":"*", "source":source, "target":target, "action":"deny"
        }]})).unwrap());
        let protected = target != "other";
        assert_eq!(
            planning::references_domain(&new, &retired).unwrap(),
            protected
        );
        let result = planning::plan(
            &old,
            &new,
            &BTreeSet::new(),
            std::slice::from_ref(&retired),
            false,
        );
        if protected {
            assert_eq!(
                result.err().unwrap().to_string(),
                "policy references a removed VM"
            );
        } else {
            result.unwrap();
        }
    }
}

/// Only the NixOS system, closure and matching boot token may change together.
#[test]
fn guest_system_change_preserves_qubes_settings() {
    use airlock_machine_core::model::Domain;

    let mut prior =
        serde_json::to_value(topology(&["usr-home"])).unwrap()["domains"]["usr-home"].take();
    let system = prior["backend"]["system"]["source"].as_str().unwrap();
    prior["prefs"] = json!({"kernelopts": format!("quiet airlock.system={system}")});
    let base: Domain = serde_json::from_value(prior.clone()).unwrap();
    assert!(!base.linux_system_change_only(&base).unwrap());

    let system = "/nix/store/bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb-next";
    let mut next = prior;
    next["backend"]["system"]["source"] = json!(system);
    next["backend"]["store"]["source"] = json!(format!("{system}-store"));
    let allowed = |raw| {
        base.linux_system_change_only(&serde_json::from_value(raw).unwrap())
            .unwrap()
    };
    assert!(!allowed(next.clone()));
    next["prefs"]["kernelopts"] = json!(format!("quiet airlock.system={system}"));
    assert!(allowed(next.clone()));
    for (pointer, value) in [
        ("/netvm", json!("sys-net")),
        ("/backend/root/source", json!(format!("{system}/root.img"))),
        ("/backend/kernel/name", json!("other")),
        ("/backend/store/device", json!("/dev/xvdg")),
        (
            "/prefs/kernelopts",
            json!(format!("debug airlock.system={system}")),
        ),
    ] {
        let mut changed = next.clone();
        *changed.pointer_mut(pointer).unwrap() = value;
        assert!(!allowed(changed), "{pointer}");
    }
}
