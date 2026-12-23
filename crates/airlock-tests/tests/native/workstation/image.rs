//! USB build preparation, input identity and failure reporting.

use super::*;

/// Credentials precede an unprivileged build, and failures never authorize a write or reuse an old result.
#[test]
fn combined_usb_build_prepares_once_and_provisions_only_its_successful_image() -> Result<()> {
    for outcome in [
        "success",
        "success_with_key",
        "missing_key",
        "prepare_fail",
        "noisy_ready",
        "replace_private",
        "vendor_missing",
        "generator_missing",
        "generator_wrong_version",
        "packer_missing",
        "inspect_fail",
        "build_fail",
        "missing_result",
        "source_change",
        "snapshot_change",
        "publish_fail",
        "provision_fail",
    ] {
        let fixture = Repository::new()?;
        fs::create_dir_all(fixture.root.join("crates"))?;
        fs::write(fixture.root.join("crates/application.rs"), "application")?;
        git(&fixture.root, &["add", "crates"])?;
        git(&fixture.root, &["commit", "-qm", "Applications"])?;
        let revision = git(&fixture.root, &["rev-parse", "HEAD"])?;
        fs::write(
            fixture.root.join("flake.lock"),
            serde_json::to_vec(&application_lock(json!({"rev":revision})))?,
        )?;
        git(&fixture.root, &["commit", "-qam", "Application pin"])?;
        let captured_revision = git(&fixture.root, &["rev-parse", "HEAD"])?;
        let captured_machine = git(
            &fixture.root.join("airlock-machine"),
            &["rev-parse", "HEAD"],
        )?;
        let vendor = if outcome == "source_change" {
            fixture.path("authoring input with spaces")
        } else {
            fixture.path("data/cache/authoring-vendor")
        };
        if outcome != "vendor_missing" {
            fs::create_dir_all(&vendor)?;
            fs::write(vendor.join("source.txt"), "prepared authoring source")?;
        }

        let mut flow = json!({});
        if !matches!(outcome, "success" | "success_with_key") {
            flow[outcome] = json!(true);
        }
        flow["vendor_source"] = json!(vendor);
        let packer = fixture.path("data/cache/packer-vendor");
        if outcome != "packer_missing" {
            fs::create_dir_all(&packer)?;
            fs::write(packer.join("source.txt"), "prepared packer source")?;
        }
        flow["packer_source"] = json!(packer);
        fixture.configure(json!({"usb_flow":flow}))?;
        if outcome == "success" {
            let mut prepare = fixture.command(&["prepare-build-inputs"]);
            prepare
                .env_remove("AIRLOCK_CRATE2NIX")
                .env_remove("AIRLOCK_CARGO_VENDOR")
                .env_remove("AIRLOCK_PACKER_CARGO_VENDOR");
            run(&mut prepare, None)?.checked()?;
            let calls = fixture.calls("cargo")?;
            assert_eq!(calls.len(), 3);
            assert_eq!(calls[0][0], "install");
            assert_eq!(calls[1][0], "vendor");
            assert_eq!(calls[2][0], "vendor");
        }
        airlock_tests::process::peer_link(&fixture.path("tools"), "make")?;
        let usb = airlock_tests::process::peer_link(&fixture.path("tools"), "airlock-usb")?;
        let public = fixture.path("public key with spaces");
        if outcome == "success_with_key" {
            fs::write(&public, "public key fixture")?;
        }
        let results = fixture.path("results");
        fs::create_dir(&results)?;
        symlink(
            "/nix/store/bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb-older-image",
            results.join("usb-image"),
        )?;

        let mut command = fixture.command(&[
            "usb-build-provision",
            "--usb-bin",
            usb.to_str().unwrap(),
            "--serial",
            "fixture-serial",
            "--nix-root",
            fixture.path("store").to_str().unwrap(),
            "--result-link-dir",
            results.to_str().unwrap(),
            "--resize-backup-dir",
            fixture.path("backups").to_str().unwrap(),
        ]);
        if matches!(outcome, "success_with_key" | "missing_key") {
            command.arg("--public-key").arg(&public);
        }
        command.env_remove("AIRLOCK_CARGO_VENDOR");
        command.env("AIRLOCK_PACKER_CARGO_VENDOR", &packer);
        if outcome == "success" {
            command.env_remove("AIRLOCK_CRATE2NIX");
        } else if outcome == "generator_missing" {
            command.env("AIRLOCK_CRATE2NIX", fixture.path("missing-crate2nix"));
        }
        if outcome == "source_change" {
            command.env("AIRLOCK_CARGO_VENDOR", &vendor);
        }
        let output = run(&mut command, None)?;
        if matches!(
            outcome,
            "vendor_missing"
                | "missing_key"
                | "inspect_fail"
                | "generator_missing"
                | "generator_wrong_version"
                | "packer_missing"
        ) {
            assert!(!output.status.success());
            let expected = match outcome {
                "missing_key" => "SSH public key is missing",
                "inspect_fail" => "USB target lookup failed",
                "generator_missing" => "make prepare-dependencies",
                "generator_wrong_version" => "expected crate2nix 0.15.0",
                "packer_missing" => "prepared packer dependencies are missing",
                _ => "make prepare-dependencies",
            };
            assert!(String::from_utf8_lossy(&output.stderr).contains(expected));
            assert!(fixture.calls("sudo")?.is_empty());
            assert!(fixture.calls("make")?.is_empty());
            assert_eq!(fs::read_dir(&results)?.count(), 1);
            continue;
        }

        let succeeds = matches!(outcome, "success" | "success_with_key" | "source_change");
        assert_eq!(
            output.status.success(),
            succeeds,
            "{outcome}: {errors}",
            errors = String::from_utf8_lossy(&output.stderr)
        );
        assert_eq!(fixture.path("usb-provisioned").exists(), succeeds);
        assert_eq!(fixture.calls("sudo")?.len(), 1);
        let stderr = String::from_utf8_lossy(&output.stderr);
        let before_prompt = stderr.split("fixture sudo password prompt").next().unwrap();
        assert_eq!(
            before_prompt.lines().last(),
            Some(
                "Target USB: /dev/fixture-usb | Fixture USB disk | 223.6 GiB (240057409536 bytes) | Serial: fixture-serial"
            ),
            "target details must be the last line before sudo"
        );
        let helper_calls = fixture.calls("airlock-usb")?;
        assert_eq!(helper_calls.len(), 2);
        assert_eq!(helper_calls[0][0], "inspect-target");
        let helper_args = helper_calls[1].as_array().context("helper arguments")?;
        let key_argument = helper_args.iter().position(|arg| arg == "--public-key");
        if outcome == "success_with_key" {
            assert_eq!(
                helper_args[key_argument.context("key was not forwarded")? + 1],
                public.to_str().unwrap()
            );
        } else {
            assert!(key_argument.is_none());
        }
        assert_eq!(
            fixture.calls("make")?.len(),
            usize::from(!matches!(outcome, "prepare_fail" | "noisy_ready"))
        );
        if [
            "build_fail",
            "missing_result",
            "replace_private",
            "snapshot_change",
            "publish_fail",
        ]
        .contains(&outcome)
        {
            assert!(fixture.path("usb-cancelled").exists());
        }
        if outcome == "build_fail" {
            assert_eq!(output.status.code(), Some(42));
        }
        let source: Value = serde_json::from_slice(&fs::read(fixture.path("usb-source.json"))?)?;
        assert_eq!(source["revision"], captured_revision);
        assert_eq!(source["machine_revision"], captured_machine);
        if outcome == "source_change" {
            assert_ne!(
                git(&fixture.root, &["rev-parse", "HEAD"])?,
                captured_revision
            );
            assert_ne!(
                git(
                    &fixture.root.join("airlock-machine"),
                    &["rev-parse", "HEAD"]
                )?,
                captured_machine
            );
            assert_eq!(
                fs::read_to_string(fixture.root.join("crates/application.rs"))?,
                "active uncommitted edit"
            );
            assert_eq!(
                fs::read_to_string(vendor.join("source.txt"))?,
                "changed active cache"
            );
        }
        let published = [
            "success",
            "success_with_key",
            "source_change",
            "provision_fail",
            "replace_private",
        ]
        .contains(&outcome);
        assert_eq!(
            fs::read_link(results.join("usb-image"))?,
            std::path::PathBuf::from(if published {
                "/nix/store/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa-usb-image"
            } else {
                "/nix/store/bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb-older-image"
            })
        );
        assert_eq!(
            fs::read_dir(&results)?.count(),
            1,
            "private result was not released"
        );
    }

    Ok(())
}

/// Make rejects stale committed applications before build work, while unrelated commits and dirty edits are ignored.
#[test]
fn image_build_rejects_stale_application_content_before_prerequisites() -> Result<()> {
    let fixture = Repository::new()?;
    fs::create_dir_all(fixture.root.join("crates"))?;
    let application = fixture.root.join("crates/application.rs");
    fs::write(&application, "initial application\n")?;
    git(&fixture.root, &["add", "crates"])?;
    git(&fixture.root, &["commit", "-qm", "Application source"])?;
    let revision = git(&fixture.root, &["rev-parse", "HEAD"])?;
    fs::write(
        fixture.root.join("flake.lock"),
        serde_json::to_vec(&application_lock(json!({"rev": revision})))?,
    )?;
    git(&fixture.root, &["commit", "-qam", "Pin application source"])?;
    run(&mut fixture.command(&["check-image-source"]), None)?.checked()?;

    fs::write(&application, "staged application\n")?;
    git(&fixture.root, &["add", "crates"])?;
    fs::write(&application, "unstaged application\n")?;
    fs::write(fixture.root.join("crates/untracked.rs"), "untracked\n")?;
    run(&mut fixture.command(&["check-image-source"]), None)?.checked()?;

    git(
        &fixture.root,
        &["commit", "-qm", "Change application source"],
    )?;
    let dev = binary("AIRLOCK_DEV_BIN", "airlock-dev");
    for goal in ["usb-image", "usb-builder-offline-check", "usb-install"] {
        let mut command = Command::new("make");
        command.current_dir(common::root()).args([
            "--no-print-directory",
            "--jobs=4",
            goal,
            "AIRLOCK_IMAGE_BUILD_LIMITED=0",
        ]);
        command.arg(format!(
            "AIRLOCK_DEV={dev} --repository-root {root}",
            dev = airlock_tests::process::quote(dev.to_str().unwrap()),
            root = airlock_tests::process::quote(fixture.root.to_str().unwrap()),
        ));
        fixture.environment(&mut command);
        command.env("AIRLOCK_LOG_DIR", fixture.path("install logs"));
        let output = run(&mut command, None)?;
        assert!(!output.status.success());
        assert!(String::from_utf8_lossy(&output.stderr).contains("application pin"));
        assert!(String::from_utf8_lossy(&output.stderr).contains("is stale"));
    }

    assert!(!fixture.path("logs/build-cpu-budget.json").exists());
    assert!(fixture.calls("nix")?.is_empty());
    assert!(fixture.calls("cargo")?.is_empty());
    let run = fixture.path("install logs/usb-install/latest-failed");
    let transcript = fs::read_to_string(run.join("console.log"))?;
    assert!(transcript.contains("application pin"));
    assert!(transcript.contains("is stale"));
    let summary: Value = serde_json::from_slice(&fs::read(run.join("summary.json"))?)?;
    assert_eq!(summary["status"], "failed");
    assert!(
        summary["phases"]
            .as_array()
            .unwrap()
            .iter()
            .any(|phase| phase["stage"] == "source-check")
    );

    Ok(())
}

/// Human build logs omit setup chatter without changing JSON stdout, failures or explicit log protocols.
#[test]
fn image_build_logs_preserve_diagnostics_and_exit_status() -> Result<()> {
    let fixture = Repository::new()?;
    let diagnostics = "nixos-disk-image>\nimage> structuredAttrs is enabled\nnixos-disk-image> copying store\nimage> structuredAttrs is enabled: warning\nerror: fixture failure\n";
    let release = "/nix/store/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa-built";
    fixture.configure(json!({"nix_stderr": diagnostics, "nix_exit": 42, "release": release}))?;

    for (format, expected) in [
        (
            None,
            "nixos-disk-image> copying store\nimage> structuredAttrs is enabled: warning\nerror: fixture failure\n",
        ),
        (Some("--log-format=internal-json"), diagnostics),
    ] {
        let mut command = fixture.command(&["nix", "build", "--print-build-logs", "--json"]);
        if let Some(format) = format {
            command.arg(format);
        }
        let output = run(&mut command, None)?;
        assert_eq!(output.status.code(), Some(42));
        assert_eq!(output.stderr, expected.as_bytes());
        assert_eq!(
            serde_json::from_slice::<Value>(&output.stdout)?,
            json!([{"outputs": {"out": release}}])
        );
    }

    fixture.configure(json!({
        "nix_stderr": "nixos-disk-image> copying store\nnixos-disk-image>\nimage> structuredAttrs is enabled\n",
        "nix_wait_stdin": true,
        "nix_exit": 42,
        "release": release,
    }))?;
    let mut dialogue =
        Dialogue::spawn(&mut fixture.command(&["nix", "build", "--print-build-logs", "--json"]))?;
    let deadline = Instant::now() + Duration::from_secs(45);
    loop {
        let diagnostics = dialogue.errors()?;
        if diagnostics.contains("Airlock build: Nix command still running") {
            assert!(diagnostics.contains("last output: nixos-disk-image> copying store"));
            break;
        }
        ensure!(
            Instant::now() < deadline,
            "quiet build emitted no status: {diagnostics}"
        );
        ensure!(
            dialogue.running()?,
            "quiet build exited before release: {diagnostics}"
        );
        std::thread::sleep(Duration::from_millis(50));
    }
    assert!(dialogue.running()?);
    dialogue.send(b"x")?;
    assert_eq!(
        dialogue.reply(Duration::from_secs(5))?,
        json!([{"outputs": {"out": release}}])
    );
    assert_eq!(dialogue.finish()?.code(), Some(42));
    Ok(())
}
