//! Compare reuse decisions and actual release artifacts.
use super::*;

#[test]
fn module_presence_and_role_bound_application_reuse() -> Result<()> {
    let tmp = tempfile::tempdir()?;
    let modules = tmp.path().join("vms");
    std::fs::create_dir(&modules)?;
    let home = "usr-home".parse()?;
    let network = "sys-net".parse()?;
    let path = modules.join("usr-home.nix");
    let capture = || inputs::capture(tmp.path()).unwrap().unwrap();
    std::fs::write(
        &path,
        "{ pkgs, ... }: { airlock.applications = [ pkgs.firefox ]; }",
    )?;
    let installed = capture();
    let app = installed.guests.get(&home);
    assert_eq!(change(&home, app, app), Change::Unchanged);
    assert_eq!(change(&home, None, app), Change::Profile);
    assert_eq!(change(&home, app, None), Change::Profile);
    assert_eq!(change(&network, None, app), Change::System);

    std::fs::write(&path, "{ pkgs, ... }: { services.foo.enable = true; }")?;
    let configured = capture();
    let system = configured.guests.get(&home);
    assert_eq!(change(&home, app, system), Change::System);
    assert_eq!(change(&home, system, None), Change::System);
    Ok(())
}

#[test]
fn mixed_changes_rebuild_all_changed_guests_and_shared_edits_disable_reuse() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let root = dir.path();
    let modules = root.join("vms");
    std::fs::create_dir(&modules)?;
    let capture = || inputs::capture(root).unwrap();
    let home: GuestName = "usr-home".parse()?;
    let work: GuestName = "usr-work".parse()?;
    let net: GuestName = "sys-net".parse()?;
    let names = BTreeSet::from([home.clone(), work.clone(), net.clone()]);
    let release: StorePath = "/nix/store/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa-release".parse()?;
    let seed = Seed {
        schema: "airlock.evaluation-seed.v1".into(),
        profile: "qemu-lab".into(),
        inputs: capture(),
        guests: names
            .iter()
            .map(|name| (name.clone(), release.clone()))
            .collect(),
        release,
    };
    let plan = || seed.plan(capture().as_ref(), &names);
    assert_eq!(plan(), Some(Plan::Profiles(BTreeSet::new())));
    for name in [&home, &work] {
        std::fs::write(
            modules.join(format!("{name}.nix")),
            "{ pkgs, ... }: { airlock.applications = [ pkgs.firefox ]; }",
        )?;
    }
    assert_eq!(plan(), Some(Plan::Profiles(BTreeSet::from([home, work]))));
    std::fs::write(
        modules.join("usr-work.nix"),
        "{ pkgs, ... }: { services.foo.enable = true; }",
    )?;
    assert_eq!(plan(), Some(Plan::Guests(BTreeSet::from([net.clone()]))));
    assert_eq!(seed.plan(capture().as_ref(), &BTreeSet::from([net])), None);
    std::fs::write(modules.join("unknown.nix"), "{ pkgs, ... }: {}")?;
    assert_eq!(plan(), None);
    std::fs::remove_file(modules.join("unknown.nix"))?;
    std::fs::write(root.join("flake.lock"), "different")?;
    assert_eq!(plan(), None);
    Ok(())
}

/// Compare two independent private states on the same reviewed QEMU input.
/// The deployment variant needs the image seed and its pinned flake inputs.
#[test]
#[ignore = "requires a prepared QEMU app change, pinned inputs and installed evaluation seed"]
fn application_release_matches_full_evaluation() -> Result<()> {
    use super::super::{Request, build, provenance};
    use std::{env, path::PathBuf};

    let source = PathBuf::from(env::var("AIRLOCK_COMPONENT_SOURCE")?);
    let executable = PathBuf::from(env::var("AIRLOCK_COMPONENT_NIX")?);
    let store = PathBuf::from(env::var("AIRLOCK_NIX_ROOT")?);
    let temp = tempfile::tempdir_in(env::var("AIRLOCK_LOG_DIR")?)?;
    let identity = provenance(&source, None)?;
    let release = |name: &str, expected: Option<&SourceIdentity>| -> Result<PathBuf> {
        let path = build(Request {
            source: &source,
            state: &temp.path().join(name),
            profile: "qemu-lab",
            nix: &executable,
            store: &store,
            expected,
        })?;
        Ok(store.join(path.as_str().trim_start_matches('/')))
    };
    let incremental = release("incremental", Some(&identity))?;
    let full = release("full", None)?;
    let record = |directory: &std::path::Path, file: &str| -> Result<Value> {
        Ok(read_json(
            &directory.join(file),
            super::super::RECORD_LIMIT,
        )?)
    };
    let evidence = record(&incremental, "component-builds.json")?;
    assert_eq!(evidence["components"], serde_json::json!({}));
    assert!(!evidence["reuse"]["profiles"].as_array().unwrap().is_empty());
    assert!(
        record(&full, "component-builds.json")?
            .get("reuse")
            .is_none()
    );
    for file in ["release.json", "topology.json", "root-artifacts.json"] {
        assert_eq!(record(&incremental, file)?, record(&full, file)?, "{file}");
    }
    Ok(())
}
