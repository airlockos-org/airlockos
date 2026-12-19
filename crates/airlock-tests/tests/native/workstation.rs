//! Exercise committed source selection and reviewed deployment through the prepared workstation command.

use crate::common;
use airlock_tests::{
    dialogue::Dialogue,
    process::{binary, run},
    repository::{Repository, git},
};
use anyhow::{Context, Result, ensure};
use flate2::read::GzDecoder;
use serde_json::{Value, json};
use std::{
    fs,
    os::unix::fs::symlink,
    process::Command,
    time::{Duration, Instant},
};

/// Read a successful CLI report without obscuring tool diagnostics.
fn report(command: &mut Command) -> Result<Value> {
    Ok(serde_json::from_slice(&run(command, None)?.checked()?)?)
}

/// Record the application pin through the same machine input edge as a real lock.
fn application_lock(locked: Value) -> Value {
    json!({
        "version": 7,
        "root": "root",
        "nodes": {
            "root": {"inputs":{"airlock-machine":"airlock-machine"}},
            "airlock-machine": {"inputs":{"airlock-apps":"airlock-apps"}},
            "airlock-apps": {"locked":locked}
        }
    })
}

/// Stream both output pipes before exit, retain non-newline prompts, and never observe stdin.
#[test]
fn usb_install_log_streams_and_preserves_failure_and_recent_runs() -> Result<()> {
    let fixture = Repository::new()?;
    let config: Value = serde_json::from_slice(&fs::read(fixture.path("peer.json"))?)?;
    let shell = config["bash"].as_str().context("fixture shell")?;
    let logs = fixture.path("install logs");
    let parent = logs.join("usb-install");
    let dev = binary("AIRLOCK_DEV_BIN", "airlock-dev");
    let script = r#"
        printf 'output before input\n'
        printf 'diagnostic before input\n' >&2
        printf 'Input: '
        IFS= read -r answer
        test "$answer" = 'private fixture input' || exit 99
        printf '\n'
        printf '%100000s\n' stdout-tail
        printf '%100000s\n' stderr-tail >&2
        "$1" --repository-root "$2" build-phase --stage fixture-build -- "$BASH" -c 'exit 42'
    "#;
    let mut command = fixture.command(&["usb-install-log", "--", shell, "-c", script, "fixture"]);
    command
        .arg(&dev)
        .arg(&fixture.root)
        .env("AIRLOCK_LOG_DIR", &logs);
    let mut dialogue = Dialogue::spawn(&mut command)?;
    dialogue.until(b"Input: ", Duration::from_secs(5))?;
    assert!(dialogue.running()?);
    let failed_run = fs::canonicalize(parent.join("latest"))?;
    let active: Value = serde_json::from_slice(&fs::read(failed_run.join("summary.json"))?)?;
    assert_eq!(active["status"], "running");
    assert_eq!(
        active["revision"],
        git(&fixture.root, &["rev-parse", "HEAD"])?
    );
    let partial = fs::read_to_string(failed_run.join("console.log"))?;
    assert!(partial.contains("output before input"));
    // stdout and stderr are separate pipes, so wait for the observer to drain both.
    let deadline = Instant::now() + Duration::from_secs(5);
    while !fs::read_to_string(failed_run.join("console.log"))?.contains("diagnostic before input") {
        ensure!(
            Instant::now() < deadline,
            "stderr was not streamed before child exit"
        );
        std::thread::sleep(Duration::from_millis(10));
    }

    // A later successful start keeps latest even if the older command fails afterwards.
    let mut newer =
        fixture.command(&["usb-install-log", "--", shell, "-c", "printf 'newer run\n'"]);
    newer
        .env("AIRLOCK_LOG_DIR", &logs)
        .env("TZ", "JST-9")
        .env("USB_SERIAL", "TEST123");
    let success = run(&mut newer, None)?;
    assert!(success.status.success());
    let stdout = String::from_utf8_lossy(&success.stdout);
    let result = stdout
        .lines()
        .last()
        .context("missing USB install result")?;
    assert!(result.contains("USB INSTALL SUCCEEDED"));
    assert!(result.contains("TEST123"));
    assert!(!stdout.contains("[stdout]"));
    assert!(!String::from_utf8_lossy(&success.stderr).contains("USB INSTALL SUCCEEDED"));
    let successful_run = fs::canonicalize(parent.join("latest"))?;
    assert_ne!(failed_run, successful_run);
    dialogue.send(b"private fixture input\n")?;
    // Drain the large stdout stream while the logger concurrently drains stderr.
    dialogue.until(b"stdout-tail\n", Duration::from_secs(5))?;
    assert_eq!(dialogue.finish()?.code(), Some(42));
    assert_eq!(fs::canonicalize(parent.join("latest"))?, successful_run);
    assert_eq!(fs::canonicalize(parent.join("latest-failed"))?, failed_run);
    let summary: Value = serde_json::from_slice(&fs::read(failed_run.join("summary.json"))?)?;
    assert_eq!(summary["status"], "failed");
    assert_eq!(summary["exit_code"], 42);
    assert!(summary["finished_at"].is_string());
    assert!(summary["elapsed_seconds"].as_f64().unwrap() > 0.0);
    assert!(
        summary["phases"]
            .as_array()
            .unwrap()
            .iter()
            .any(|phase| { phase["stage"] == "fixture-build" && phase["state"] == "failed" })
    );
    let transcript = fs::read_to_string(failed_run.join("console.log"))?;
    assert!(transcript.contains("stderr-tail"));
    assert!(transcript.contains("stdout-tail"));
    assert!(transcript.contains("Z +"));
    assert!(transcript.contains("[stdout]"));
    assert!(transcript.contains("[stderr]"));
    assert!(!transcript.contains("private fixture input"));
    let successful: Value =
        serde_json::from_slice(&fs::read(successful_run.join("summary.json"))?)?;
    assert_eq!(successful["status"], "succeeded");
    assert_eq!(successful["exit_code"], 0);
    for (field, label) in [("started_at", "Started"), ("finished_at", "Finished")] {
        let utc = successful[field].as_str().context("missing UTC stamp")?;
        let hour = (utc[11..13].parse::<u8>()? + 9) % 24;
        let minutes_seconds = &utc[14..19];
        assert!(
            result.contains(&format!("{label} {hour:02}:{minutes_seconds} JST")),
            "{result}"
        );
    }
    Ok(())
}

/// Controlling-terminal password tools retain access to /dev/tty without entering the transcript.
#[test]
fn usb_install_log_preserves_private_terminal_prompts() -> Result<()> {
    let fixture = Repository::new()?;
    let config: Value = serde_json::from_slice(&fs::read(fixture.path("peer.json"))?)?;
    let shell = config["bash"].as_str().context("fixture shell")?;
    let logs = fixture.path("install logs");
    let dev = binary("AIRLOCK_DEV_BIN", "airlock-dev");
    let child = r#"
        stty -echo </dev/tty
        printf 'TTY password: ' >/dev/tty
        IFS= read -r answer </dev/tty
        stty echo </dev/tty
        test "$answer" = 'private tty input' || exit 99
        printf 'TTY_DONE\n'
    "#;
    let arguments = [
        dev.to_str().unwrap(),
        "--repository-root",
        fixture.root.to_str().unwrap(),
        "usb-install-log",
        "--",
        shell,
        "-c",
        child,
    ];
    let quoted = arguments
        .iter()
        .map(|arg| airlock_tests::process::quote(arg))
        .collect::<Vec<_>>()
        .join(" ");
    let mut command = Command::new(common::tool("script")?);
    command.args(["--quiet", "--return", "--command", &quoted, "/dev/null"]);
    fixture.environment(&mut command);
    command.env("AIRLOCK_LOG_DIR", &logs).env("SHELL", shell);
    let mut dialogue = Dialogue::spawn(&mut command)?;
    dialogue.until(b"TTY password: ", Duration::from_secs(5))?;
    dialogue.send(b"private tty input\n")?;
    dialogue.until(b"TTY_DONE", Duration::from_secs(5))?;
    assert!(dialogue.finish()?.success());
    let transcript = fs::read_to_string(logs.join("usb-install/latest/console.log"))?;
    assert!(transcript.contains("TTY_DONE"));
    assert!(!transcript.contains("TTY password:"));
    assert!(!transcript.contains("private tty input"));
    Ok(())
}

/// Spawn failures and ordinary termination signals must leave a discoverable final outcome.
#[test]
fn usb_install_log_retains_spawn_errors_and_interruptions() -> Result<()> {
    let fixture = Repository::new()?;
    let logs = fixture.path("install logs");
    let latest = logs.join("usb-install/latest");
    let mut missing =
        fixture.command(&["usb-install-log", "--", "/missing-airlock-install-fixture"]);
    missing.env("AIRLOCK_LOG_DIR", &logs);
    let failure = run(&mut missing, None)?;
    assert_eq!(failure.status.code(), Some(1));
    let stderr = String::from_utf8_lossy(&failure.stderr);
    assert!(stderr.contains("USB INSTALL FAILED"));
    assert!(stderr.contains("console.log"));
    assert!(!stderr.contains("[stderr]"));
    let summary: Value = serde_json::from_slice(&fs::read(latest.join("summary.json"))?)?;
    assert_eq!(summary["status"], "failed");
    assert!(summary["error"].is_string());

    let config: Value = serde_json::from_slice(&fs::read(fixture.path("peer.json"))?)?;
    let shell = config["bash"].as_str().context("fixture shell")?;
    let mut interrupted = fixture.command(&[
        "usb-install-log",
        "--",
        shell,
        "-c",
        r#"
        kill -TERM "$PPID"
        IFS= read -r unused
    "#,
    ]);
    interrupted.env("AIRLOCK_LOG_DIR", &logs);
    let mut dialogue = Dialogue::spawn(&mut interrupted)?;
    assert_eq!(dialogue.finish()?.code(), Some(143));
    let summary: Value = serde_json::from_slice(&fs::read(latest.join("summary.json"))?)?;
    assert_eq!(summary["status"], "interrupted");
    assert_eq!(summary["signal"], 15);
    assert_eq!(summary["exit_code"], 143);
    assert!(fs::read_to_string(latest.join("console.log"))?.contains("USB INSTALL INTERRUPTED"));
    assert_eq!(
        fs::canonicalize(&latest)?,
        fs::canonicalize(logs.join("usb-install/latest-failed"))?
    );
    Ok(())
}

/// Credentials precede an unprivileged build, and failures never authorize a write or reuse an old result.
#[test]
fn combined_usb_build_prepares_once_and_provisions_only_its_successful_image() -> Result<()> {
    for outcome in [
        "success",
        "success_with_key",
        "missing_key",
        "prepare_fail",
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
            usize::from(outcome != "prepare_fail")
        );
        if [
            "build_fail",
            "missing_result",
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

/// A bounded Make invocation covers prerequisites, nested wrappers, threads and subprocesses.
#[test]
fn image_build_budget_reserves_a_physical_core_through_make_and_children() -> Result<()> {
    let fixture = tempfile::tempdir()?;
    let dev = binary("AIRLOCK_DEV_BIN", "airlock-dev");
    let peer = binary("AIRLOCK_TEST_PEER_BIN", "airlock-test-peer");
    let quote = |path: &std::path::Path| airlock_tests::process::quote(path.to_str().unwrap());
    let makefile = fixture.path().join("Makefile");
    fs::write(
        &makefile,
        format!(
            r#".PHONY: all prerequisite
all: prerequisite
	@{peer} observe-build-cpus all
prerequisite:
	@{dev} --repository-root {root} build-budget -- {peer} observe-build-cpus prerequisite
"#,
            peer = quote(&peer),
            dev = quote(&dev),
            root = quote(fixture.path()),
        ),
    )?;
    let inherited = rustix::thread::sched_getaffinity(None)?;
    let config = "store = /private-store\nbuild-dir = /scratch\n";
    let output = run(
        Command::new(&dev)
            .arg("--repository-root")
            .arg(fixture.path())
            .args(["build-budget", "--", "make", "--no-print-directory", "-f"])
            .arg(&makefile)
            .env("AIRLOCK_LOG_DIR", fixture.path().join("logs"))
            .env("NIX_CONFIG", config)
            .env("CARGO_BUILD_JOBS", "999"),
        None,
    )?
    .checked()?;
    let observations = std::str::from_utf8(&output)?
        .lines()
        .map(serde_json::from_str::<Value>)
        .collect::<std::result::Result<Vec<_>, _>>()?;
    assert_eq!(observations.len(), 2);
    assert_eq!(observations[0]["stage"], "prerequisite");
    assert_eq!(observations[1]["stage"], "all");
    let budget: Value = serde_json::from_slice(&fs::read(
        fixture.path().join("logs/build-cpu-budget.json"),
    )?)?;
    let cpus = budget["build_cpus"].as_array().context("build CPUs")?;
    let reserved = budget["reserved_core_cpus"]
        .as_array()
        .context("reserved CPUs")?;
    assert!(!cpus.is_empty() && !reserved.is_empty());
    for cpu in cpus {
        assert!(inherited.is_set(cpu.as_u64().unwrap() as usize));
        assert!(!reserved.contains(cpu));
    }
    for observation in observations {
        for key in ["cpus", "thread_cpus", "child_cpus"] {
            assert_eq!(observation[key], budget["build_cpus"]);
        }
        assert_eq!(observation["cargo_jobs"], cpus.len().to_string());
        let actual = observation["nix_config"].as_str().unwrap();
        assert!(actual.starts_with(config));
        assert!(actual.ends_with(&format!(
            "max-jobs = {nix_jobs}\ncores = {nix_cores}\n",
            nix_jobs = budget["nix_jobs"].as_u64().unwrap(),
            nix_cores = budget["nix_cores"].as_u64().unwrap()
        )));
    }
    assert_eq!(rustix::thread::sched_getaffinity(None)?, inherited);

    // GNU Make executes recursive recipe lines under --dry-run. The outer wrapper
    // therefore runs, while every actual image-build prerequisite remains inert.
    let budget_path = fixture.path().join("logs/build-cpu-budget.json");
    for goal in ["usb-image", "usb-builder-offline-check", "usb-install"] {
        fs::remove_file(&budget_path)?;
        run(
            Command::new("make")
                .current_dir(common::root())
                .args([
                    "--no-print-directory",
                    "--dry-run",
                    goal,
                    "AIRLOCK_IMAGE_BUILD_LIMITED=0",
                ])
                .arg(format!(
                    "AIRLOCK_DEV={dev} --repository-root {root}",
                    dev = quote(&dev),
                    root = quote(fixture.path())
                ))
                .env("AIRLOCK_LOG_DIR", fixture.path().join("logs"))
                .env_remove("AIRLOCK_IMAGE_BUILD_LIMITED"),
            None,
        )?
        .checked()?;
        let budget: Value = serde_json::from_slice(&fs::read(&budget_path)?)?;
        assert_eq!(budget["build_cpus"], json!(cpus));
    }

    let output = run(
        Command::new(dev)
            .arg("--repository-root")
            .arg(fixture.path())
            .args(["build-budget", "--"])
            .arg(peer)
            .env("CARGO_BUILD_JOBS", "1")
            .env("AIRLOCK_TEST_PEER_MODE", "journalctl")
            .env("AIRLOCK_TEST_EXIT_CODE", "23"),
        None,
    )?;
    assert_eq!(output.status.code(), Some(23));
    Ok(())
}

/// The initial compiler and linker run on one already allowed CPU before the Rust wrapper exists.
#[test]
fn image_build_bootstrap_limits_compilation_before_native_policy_is_available() -> Result<()> {
    let fixture = tempfile::tempdir()?;
    let tools = fixture.path().join("tools");
    fs::create_dir(&tools)?;
    airlock_tests::process::peer_link(&tools, "cargo")?;
    let mut paths = vec![tools];
    paths.extend(std::env::split_paths(
        &std::env::var_os("PATH").context("PATH")?,
    ));
    let record = fixture.path().join("bootstrap.json");
    for target in ["usb-image", "usb-install"] {
        let result = run(
            Command::new("make")
                .arg("--no-print-directory")
                .arg("-C")
                .arg(common::root())
                .arg(target)
                .arg("AIRLOCK_DEV_BIN=")
                .env("PATH", std::env::join_paths(&paths)?)
                .env("AIRLOCK_TEST_CPU_BOOTSTRAP_RECORD", &record),
            None,
        )?;
        assert!(!result.status.success());
        let record: Value = serde_json::from_slice(&fs::read(&record)?)?;
        let cpus = record["cpus"].as_array().context("bootstrap CPUs")?;
        assert_eq!(cpus.len(), 1);
        assert!(
            rustix::thread::sched_getaffinity(None)?.is_set(cpus[0].as_u64().unwrap() as usize)
        );
        let args = record["args"].as_array().context("bootstrap arguments")?;
        assert!(
            args.windows(2)
                .any(|pair| pair == [json!("--jobs"), json!("1")])
        );
    }

    Ok(())
}

/// Explicitly exercise the real local Nix sandbox using only a pre-existing private-store shell.
#[test]
#[ignore = "explicit tiny Nix build; requires AIRLOCK_NIX_ROOT and AIRLOCK_CPU_PROBE_BASH"]
fn image_build_budget_is_inherited_by_nix_builders() -> Result<()> {
    let store = std::path::PathBuf::from(std::env::var("AIRLOCK_NIX_ROOT")?);
    anyhow::ensure!(
        store.is_absolute() && store != std::path::Path::new("/"),
        "private store root required"
    );
    let bash: airlock_nix_core::store_path::StorePath =
        std::env::var("AIRLOCK_CPU_PROBE_BASH")?.parse()?;
    anyhow::ensure!(
        store
            .join(bash.as_str().trim_start_matches('/'))
            .join("bin/bash")
            .is_file(),
        "explicitly prepare the probe shell"
    );
    let fixture = tempfile::tempdir()?;
    let expression = fixture.path().join("probe.nix");
    let script = r#"
        {
          while IFS= read -r line; do
            case "$line" in Cpus_allowed_list:*) printf '%s\n' "$line";; esac
          done < /proc/self/status
          printf 'NIX_BUILD_CORES=%s\n' "$NIX_BUILD_CORES"
        } > "$out"
    "#;
    fs::write(
        &expression,
        format!(
            r#"
        builtins.derivation {{
          name = "airlock-cpu-budget-probe-{identity}";
          system = builtins.currentSystem;
          builder = (builtins.storePath "{bash}") + "/bin/bash";
          args = [ "-c" {script} ];
          preferLocalBuild = true;
          allowSubstitutes = false;
        }}
    "#,
            identity = fixture
                .path()
                .file_name()
                .unwrap()
                .to_string_lossy()
                .trim_start_matches('.'),
            bash = bash.as_str(),
            script = serde_json::to_string(script)?,
        ),
    )?;
    let result = run(
        Command::new(binary("AIRLOCK_DEV_BIN", "airlock-dev"))
            .arg("--repository-root")
            .arg(fixture.path())
            .env("AIRLOCK_LOG_DIR", fixture.path().join("logs"))
            .args(["build-budget", "--"])
            .arg(common::tool("nix")?)
            .args(["--extra-experimental-features", "nix-command", "--store"])
            .arg(&store)
            .args([
                "build",
                "--impure",
                "--no-link",
                "--print-out-paths",
                "--file",
            ])
            .arg(expression),
        None,
    )?
    .checked()?;
    let output: airlock_nix_core::store_path::StorePath =
        std::str::from_utf8(&result)?.trim().parse()?;
    let observed = fs::read_to_string(store.join(output.as_str().trim_start_matches('/')))?;
    let budget: Value = serde_json::from_slice(&fs::read(
        fixture.path().join("logs/build-cpu-budget.json"),
    )?)?;
    let list = observed
        .lines()
        .find_map(|line| line.strip_prefix("Cpus_allowed_list:"))
        .context("builder affinity")?;
    let mut actual = Vec::new();
    for item in list.trim().split(',') {
        let (start, end) = item.split_once('-').unwrap_or((item, item));
        actual.extend(start.parse::<usize>()?..=end.parse::<usize>()?);
    }
    assert_eq!(json!(actual), budget["build_cpus"]);
    assert!(observed.lines().any(|line| line
        == format!(
            "NIX_BUILD_CORES={count}",
            count = budget["nix_cores"].as_u64().unwrap()
        )));
    println!(
        "{}",
        json!({"budget":budget,"builder_observation":observed,"output":output.as_str()})
    );
    Ok(())
}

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

/// Source wrapping protects an active prepared artifact from pruning and preserves the caller's checkout and refs.
#[test]
fn local_nix_keeps_prepared_source_leased_until_exit() -> Result<()> {
    let fixture = Repository::new()?;
    let machine = fixture.root.join("airlock-machine");
    fs::create_dir(machine.join("vms"))?;
    let module = r#"{ test.payload = builtins.readFile ./payload.txt; }"#;
    fs::write(machine.join("vms/usr-home.nix"), module)?;
    fs::write(machine.join("vms/payload.txt"), "reviewed user data")?;
    git(&machine, &["add", "vms"])?;
    let revision = fixture.advance_machine()?;
    let refs = git(&machine, &["show-ref"])?;
    fixture.configure(json!({"prune": true, "nix_exit": 7}))?;
    let mut command = fixture.command(&["nix", "--", "build", ".#image"]);
    command
        .current_dir(&fixture.root)
        .env_remove("AIRLOCK_PREPARED_CACHE");
    command.env(
        "AIRLOCK_TEST_DEV_EXECUTABLE",
        binary("AIRLOCK_DEV_BIN", "airlock-dev"),
    );
    assert_eq!(run(&mut command, None)?.status.code(), Some(7));
    let calls = fixture.calls("nix")?;
    let source = calls[0][1].as_str().context("prepared reference")?;
    assert!(source.starts_with("path:") && source.ends_with("#image"));
    let prepared = std::path::Path::new(
        source
            .trim_start_matches("path:")
            .split('#')
            .next()
            .unwrap(),
    )
    .canonicalize()?;
    assert_eq!(
        prepared.parent(),
        Some(fixture.path("data/cache/prepared").as_path())
    );
    assert!(!prepared.join(".git").exists());
    assert!(!prepared.join("target").exists());
    assert_eq!(
        fs::read_to_string(prepared.join("airlock-machine/vms/usr-home.nix"))?,
        module
    );
    assert_eq!(
        fs::read_to_string(prepared.join("airlock-machine/vms/payload.txt"))?,
        "reviewed user data"
    );
    assert!(prepared.join("flake.nix").is_file());
    let pruning: Value = serde_json::from_slice(&fs::read(fixture.path("pruning.json"))?)?;
    assert_eq!(pruning["candidates"], json!([]));
    assert_eq!(pruning["protected"], json!([&prepared]));
    assert_eq!(
        fs::read_to_string(prepared.join("airlock-machine/README"))?,
        "unpublished feature\n"
    );
    let metadata: Value = serde_json::from_slice(&fs::read(
        prepared.join("airlock-machine/airlock-source.json"),
    )?)?;
    assert_eq!(metadata["revision"], revision);
    assert_eq!(git(&machine, &["show-ref"])?, refs);
    assert_eq!(git(&fixture.root, &["status", "--porcelain"])?, "");

    // Blanket cleanup must honor the same per-tree lock as explicit pruning.
    let lease = fs::File::open(
        fixture
            .path("data/cache/prepared/.locks")
            .join(prepared.file_name().unwrap()),
    )?;
    lease.lock_shared()?;
    fs::create_dir_all(fixture.path("data/cache/rpms"))?;
    fs::write(fixture.path("data/cache/rpms/unused"), "old")?;
    run(
        fixture
            .command(&["clean", "cache"])
            .env("AIRLOCK_QUBES_CACHE_DIR", fixture.path("data/cache/rpms"))
            .env_remove("AIRLOCK_PREPARED_CACHE"),
        None,
    )?
    .checked()?;
    assert!(!fixture.path("data/cache/rpms/unused").exists());
    assert!(prepared.join("flake.nix").is_file());
    drop(lease);

    let mut command = fixture.command(&["source", "prune", "--keep", "0", "--apply"]);
    command.env_remove("AIRLOCK_PREPARED_CACHE");
    let removed = report(&mut command)?;
    assert_eq!(removed["candidates"][0]["path"], json!(&prepared));
    assert!(!prepared.exists());
    Ok(())
}

/// Missing, unpinned, staged or modified machine source cannot reach Nix.
#[test]
fn invalid_machine_source_stops_before_nix() -> Result<()> {
    for problem in ["missing", "mismatch", "staged", "dirty"] {
        let fixture = Repository::new()?;
        let machine = fixture.root.join("airlock-machine");
        let expected = match problem {
            "missing" => {
                git(
                    &fixture.root,
                    &["submodule", "deinit", "--force", "airlock-machine"],
                )?;
                "not initialized"
            }
            "mismatch" => {
                fixture.advance_machine()?;
                git(&fixture.root, &["reset", "--quiet", "HEAD~"])?;
                "does not match"
            }
            "staged" => {
                fixture.advance_machine()?;
                git(&fixture.root, &["reset", "--soft", "HEAD~"])?;
                let pin = git(&fixture.root, &["ls-tree", "HEAD", "--", "airlock-machine"])?;
                git(
                    &machine,
                    &[
                        "switch",
                        "--quiet",
                        "--detach",
                        pin.split_whitespace().nth(2).unwrap(),
                    ],
                )?;
                "Commit the staged"
            }
            _ => {
                fs::write(machine.join("README"), "dirty\n")?;
                "Commit or stash"
            }
        };
        let reference = format!("{root}#image", root = fixture.root.display());
        let output = run(
            &mut fixture.command(&["nix", "--", "eval", &reference]),
            None,
        )?;
        assert!(!output.status.success());
        let error = String::from_utf8_lossy(&output.stderr);
        assert!(error.contains(expected), "{problem}: {error}");
        assert!(fixture.calls("nix")?.is_empty());
    }
    Ok(())
}

/// Publication checks query the actual upstream main rather than accepting cached refs or a feature branch.
#[test]
fn publication_requires_the_actual_upstream_main() -> Result<()> {
    let fixture = Repository::new()?;
    run(&mut fixture.command(&["check-publish"]), None)?.checked()?;
    let revision = fixture.advance_machine()?;
    let machine = fixture.root.join("airlock-machine");
    git(
        &machine,
        &["update-ref", "refs/remotes/origin/main", &revision],
    )?;
    git(
        &machine,
        &[
            "push",
            "--quiet",
            fixture.upstream.to_str().unwrap(),
            "HEAD:refs/heads/feature",
        ],
    )?;
    let output = run(&mut fixture.command(&["check-publish"]), None)?;
    assert!(!output.status.success());
    assert!(String::from_utf8_lossy(&output.stderr).contains("Publish the machine commit on main"));
    git(
        &machine,
        &[
            "push",
            "--quiet",
            fixture.upstream.to_str().unwrap(),
            "HEAD:refs/heads/main",
        ],
    )?;
    run(&mut fixture.command(&["check-publish"]), None)?.checked()?;
    Ok(())
}

/// The workstation wrapper selects the external store, and native Nix refuses to spawn without explicit selection.
#[test]
fn workstation_nix_requires_guarded_store_selection() -> Result<()> {
    let fixture = Repository::new()?;
    let data = fixture.path("external data");
    let script = common::root().join("crates/tooling/airlock-dev/scripts/lib/airlock-env.sh");
    let mut command = Command::new("bash");
    for (key, _) in std::env::vars_os() {
        if key.to_string_lossy().starts_with("AIRLOCK_")
            || ["NIX_CONFIG", "TMPDIR", "XDG_CACHE_HOME", "CARGO_TARGET_DIR"]
                .iter()
                .any(|name| key == *name)
        {
            command.env_remove(key);
        }
    }
    command
        .env(
            "AIRLOCK_DEV_BIN",
            common::binary("AIRLOCK_DEV_BIN", "airlock-dev"),
        )
        .env("AIRLOCK_DATA_ROOT", &data);
    command
        .args([
            "-c",
            "source \"$1\" && printf '%s\\n%s\\n' \"$AIRLOCK_NIX_ROOT\" \"$NIX_CONFIG\"",
            "bash",
        ])
        .arg(script);
    let text = String::from_utf8(run(&mut command, None)?.checked()?)?;
    assert_eq!(
        text,
        format!(
            "{store}\nstore = {store}\n",
            store = data.join("nix-root").display()
        )
    );
    assert!(data.join("logs").is_dir());
    assert!(data.join("cache/prepared").is_dir());
    assert!(data.join("build/cargo").is_dir());
    fs::remove_dir_all(&data)?;
    run(&mut command, None)?.checked()?;
    assert!(data.join("logs").is_dir());
    assert!(!fixture.root.join(".airlock-logs").exists());
    assert!(!fixture.root.join(".airlock-cache").exists());

    let rejected = run(
        fixture
            .command(&["environment", "exports"])
            .env("AIRLOCK_DATA_ROOT", "relative"),
        None,
    )?;
    assert!(!rejected.status.success());
    assert!(fixture.calls("nix")?.is_empty());
    let mut command = fixture.command(&["nix", "--", "--version"]);
    command
        .env_remove("AIRLOCK_USE_HOST_NIX_STORE")
        .env_remove("AIRLOCK_NIX_CONFIGURED")
        .env_remove("NIX_CONFIG");
    let output = run(&mut command, None)?;
    assert!(!output.status.success());
    assert!(String::from_utf8_lossy(&output.stderr).contains("guarded Airlock store"));
    assert!(fixture.calls("nix")?.is_empty());
    Ok(())
}

/// Automatic retention respects active leases, named pins, grace periods and a busy cache, without breaking preparation.
#[test]
fn automatic_source_retention_preserves_pins_and_active_leases() -> Result<()> {
    use rustix::fs::{FlockOperation, flock};
    use std::{
        fs::File,
        time::{Duration, SystemTime},
    };

    let fixture = Repository::new()?;
    let prepare = |automatic: bool| -> Result<std::path::PathBuf> {
        let mut command = fixture.command(&["source", "prepare"]);
        if automatic {
            command.env_remove("AIRLOCK_PREPARED_AUTO_PRUNE");
        } else {
            command.env("AIRLOCK_PREPARED_AUTO_PRUNE", "0");
        }
        Ok(std::path::PathBuf::from(
            report(&mut command)?["source"]
                .as_str()
                .context("prepared source")?,
        ))
    };
    let old = SystemTime::now() - Duration::from_secs(48 * 60 * 60);
    let mut trees = Vec::new();
    for index in 0..10 {
        fs::write(
            fixture.root.join("README"),
            format!("configuration {index}\n"),
        )?;
        let tree = prepare(false)?;
        let lock = tree
            .parent()
            .unwrap()
            .join(".locks")
            .join(tree.file_name().unwrap());
        File::options()
            .write(true)
            .open(lock)?
            .set_modified(old + Duration::from_secs(index))?;
        trees.push(tree);
    }
    fs::write(fixture.root.join("README"), "current configuration\n")?;
    let current = prepare(false)?;
    let cache = current.parent().unwrap();
    run(
        &mut fixture.command(&["source", "pin", trees[0].to_str().unwrap(), "evidence"]),
        None,
    )?
    .checked()?;
    for tree in &trees[2..6] {
        File::options()
            .write(true)
            .open(cache.join(".locks").join(tree.file_name().unwrap()))?
            .set_modified(SystemTime::now() - Duration::from_secs(3600))?;
    }
    let active = File::open(cache.join(".locks").join(trees[1].file_name().unwrap()))?;
    flock(&active, FlockOperation::LockShared)?;
    let busy = File::open(cache.join(".cache.lock"))?;
    flock(&busy, FlockOperation::LockShared)?;
    assert_eq!(prepare(true)?, current);
    assert!(trees.iter().all(|tree| tree.exists()));
    drop(busy);

    assert_eq!(prepare(true)?, current);
    assert!(trees[..6].iter().all(|tree| tree.exists()));
    assert!(trees[6..].iter().all(|tree| !tree.exists()));
    for (index, tree) in trees[2..6].iter().enumerate() {
        File::options()
            .write(true)
            .open(cache.join(".locks").join(tree.file_name().unwrap()))?
            .set_modified(old + Duration::from_secs(index as u64))?;
    }
    assert_eq!(prepare(true)?, current);
    assert!(!trees[2].exists());
    assert!(trees[3..6].iter().all(|tree| tree.exists()));
    assert!(trees[0].exists() && trees[1].exists());
    drop(active);
    File::options()
        .write(true)
        .open(cache.join(".locks").join(trees[1].file_name().unwrap()))?
        .set_modified(old)?;
    assert_eq!(prepare(true)?, current);
    assert!(!trees[1].exists());
    assert!(trees[0].exists());

    fs::write(cache.join(".pins/broken"), "invalid pin")?;
    let result = run(&mut fixture.command(&["source", "prepare"]), None)?;
    assert!(String::from_utf8_lossy(&result.stderr).contains("cache cleanup skipped"));
    assert_eq!(
        serde_json::from_slice::<Value>(&result.checked()?)?["source"],
        json!(current)
    );
    Ok(())
}

/// An unpublished local application pin is fetched through a temporary Git view without rewriting the upstream or local refs.
#[test]
fn local_application_pin_is_available_to_nix_without_publication() -> Result<()> {
    let fixture = Repository::new()?;
    let upstream = fixture.path("apps-upstream.git");
    git(
        &fixture.root,
        &[
            "clone",
            "--quiet",
            "--bare",
            fixture.root.to_str().unwrap(),
            upstream.to_str().unwrap(),
        ],
    )?;
    fs::write(
        fixture.root.join("app-change"),
        "unpublished application code",
    )?;
    git(&fixture.root, &["add", "app-change"])?;
    git(&fixture.root, &["commit", "-qm", "Application change"])?;
    let revision = git(&fixture.root, &["rev-parse", "HEAD"])?;
    let uri = format!("file://{path}", path = upstream.display());
    fs::write(
        fixture.root.join("flake.lock"),
        serde_json::to_vec(&application_lock(json!({
            "type": "git", "dir": "crates", "url": uri, "rev": revision, "ref": "refs/heads/main", "submodules": false
        })))?,
    )?;
    git(&fixture.root, &["commit", "-qam", "Pin application source"])?;
    let before = git(&fixture.root, &["show-ref"])?;
    fixture.configure(json!({"fetch_remote": uri}))?;
    let mut command = fixture.command(&["nix", "--", "build", ".#image"]);
    command.current_dir(&fixture.root);
    run(&mut command, None)?.checked()?;
    assert_eq!(
        fs::read_to_string(fixture.path("fetched"))?.trim(),
        revision
    );
    assert_ne!(git(&upstream, &["rev-parse", "HEAD"])?, revision);
    assert_eq!(git(&fixture.root, &["show-ref"])?, before);
    assert_eq!(git(&fixture.root, &["status", "--porcelain"])?, "");
    Ok(())
}

/// Host repair captures the recorded image baseline while retaining the candidate revision as separate repair provenance.
#[test]
fn host_repair_preserves_recorded_image_source() -> Result<()> {
    use sha2::{Digest, Sha256};

    let fixture = Repository::new()?;
    let machine = fixture.root.join("airlock-machine");
    let image = git(&fixture.root, &["rev-parse", "HEAD"])?;
    let baseline = git(&machine, &["rev-parse", "HEAD"])?;
    let original = fs::read(machine.join("flake.lock"))?;
    fs::write(machine.join("flake.lock"), "{\"candidate\":true}\n")?;
    git(&machine, &["commit", "-qam", "Candidate"])?;
    let candidate = git(&machine, &["rev-parse", "HEAD"])?;
    git(&fixture.root, &["commit", "-qam", "Pin candidate"])?;
    let release = "/nix/store/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa-built";
    let topology = json!({"domains": {}});
    let topology_hash = format!("{hash:x}", hash = Sha256::digest(b"{\"domains\": {}}"));
    fixture.configure(json!({
        "shell": true, "release": release, "inventory": release,
        "snapshot": {"host": release, "profile": "usb-lab", "devMode": true,
            "boot": {"revision": image}, "manifest": null, "topology": topology, "topologyHash": topology_hash},
        "boot": {"revision": baseline, "profile": "usb-lab", "coordinator": format!("{release}/bin/airlock-dom0-service")}
    }))?;
    run(
        &mut fixture.command(&[
            "deploy",
            "plan",
            "--target",
            "fixture",
            "--development-shell",
            "--host-repair",
        ]),
        None,
    )?
    .checked()?;
    let directory = fs::read_dir(fixture.path("logs/machine-host-repair"))?
        .next()
        .context("repair evidence")??
        .path();
    let saved: Value = serde_json::from_slice(&fs::read(directory.join("snapshot.json"))?)?;
    assert_eq!(saved["revision"], baseline);
    assert_ne!(baseline, candidate);
    assert_eq!(
        saved["lockHash"],
        format!("{hash:x}", hash = Sha256::digest(original))
    );
    assert_eq!(saved["repairRevision"], candidate);
    assert!(saved["baselineFlake"].as_str().unwrap().contains("%20"));
    assert_eq!(saved["topologyHash"], topology_hash);
    Ok(())
}
