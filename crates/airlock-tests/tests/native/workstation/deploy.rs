//! Review transport and deployment admission.

use super::*;

/// Plan and apply import committed source; every normal operation then uses the reviewed machine command namespace.
#[test]
fn reviewed_deployment_uses_machine_namespace() -> Result<()> {
    let fixture = Repository::new()?;
    for action in ["plan", "apply", "status", "verify", "resume", "rollback"] {
        run(
            &mut fixture.command(&["deploy", action, "--target", "user@fixture"]),
            None,
        )?
        .checked()?;
        let calls = fixture.calls("ssh")?;
        assert_eq!(
            calls.last().unwrap(),
            &json!([
                "--",
                "user@fixture",
                format!("'airlock' 'machine' '{action}'")
            ])
        );
    }
    let mut archive = tar::Archive::new(GzDecoder::new(fs::File::open(
        fixture.path("received.tar.gz"),
    )?));
    let mut names = archive
        .entries()?
        .map(|entry| Ok(entry?.path()?.into_owned()))
        .collect::<Result<Vec<_>>>()?;
    names.sort();
    assert_eq!(
        names,
        ["manifest.json", "repo.bundle"].map(std::path::PathBuf::from)
    );
    Ok(())
}

/// Invalid repair requests and dirty builds are rejected before network or build tools run.
#[test]
fn invalid_deployment_requests_fail_before_side_effects() -> Result<()> {
    let fixture = Repository::new()?;
    for (args, expected) in [
        (
            vec!["resume", "--update-coordinator"],
            "requires guest activation",
        ),
        (vec!["apply", "--host-repair"], "requires development-shell"),
        (
            vec!["status", "--host-repair", "--development-shell"],
            "requires development-shell",
        ),
        (vec!["guest-plan"], "--receipt is required"),
    ] {
        let mut arguments = vec!["deploy"];
        arguments.extend(args);
        arguments.extend(["--target", "fixture"]);
        let output = run(&mut fixture.command(&arguments), None)?;
        assert!(!output.status.success());
        let error = String::from_utf8_lossy(&output.stderr);
        assert!(error.contains(expected), "{error}");
    }
    fs::write(fixture.root.join("uncommitted"), "work")?;
    let output = run(&mut fixture.command(&["deploy", "build"]), None)?;
    assert!(!output.status.success());
    assert!(String::from_utf8_lossy(&output.stderr).contains("commit repository changes"));
    assert!(fixture.calls("ssh")?.is_empty());
    assert!(fixture.calls("nix")?.is_empty());
    Ok(())
}

/// Development recovery updates only the coordinator; machine builds select the explicitly supplied checkout.
#[test]
fn development_recovery_and_build_select_exact_source() -> Result<()> {
    let fixture = Repository::new()?;
    let release = "/nix/store/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa-built";
    fixture.configure(json!({"shell": true, "release": release, "inventory": release}))?;
    for action in ["resume", "rollback"] {
        run(
            &mut fixture.command(&[
                "deploy",
                action,
                "--target",
                "fixture",
                "--development-shell",
                "--update-coordinator",
            ]),
            None,
        )?
        .checked()?;
        let builds = fixture.calls("nix")?;
        assert!(
            builds
                .iter()
                .any(|args| args.as_array().unwrap().iter().any(|arg| arg
                    .as_str()
                    .is_some_and(|word| word.ends_with("#airlock-dom0-service"))))
        );
        assert!(
            !builds
                .iter()
                .any(|args| args.to_string().contains("machine-release"))
        );
        let units = fixture.calls("systemd-run")?;
        let command = units.last().unwrap().as_array().unwrap();
        assert_eq!(
            &command[command.len() - 2..],
            &[
                json!(format!("{release}/bin/airlock-dom0-service")),
                json!(action)
            ]
        );
    }
    assert_eq!(
        report(&mut fixture.command(&["deploy", "build"]))?["release"],
        release
    );
    let calls = fixture.calls("nix")?;
    let source = calls
        .iter()
        .flat_map(|args| args.as_array().unwrap())
        .filter_map(Value::as_str)
        .find(|arg| arg.ends_with("/airlock-machine#airlock-machine-release-usb-lab"))
        .context("machine flake")?;
    let prepared = std::path::Path::new(
        source
            .trim_start_matches("path:")
            .split('#')
            .next()
            .unwrap(),
    );
    let identity: Value = serde_json::from_slice(&fs::read(prepared.join("airlock-source.json"))?)?;
    assert_eq!(
        identity["revision"],
        git(
            &fixture.root.join("airlock-machine"),
            &["rev-parse", "HEAD"]
        )?
    );
    Ok(())
}
