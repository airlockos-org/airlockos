//! Native CLI control and source submission preserve authority, streaming and committed source identity.

use crate::common;
use airlock_tests::dialogue::Dialogue;
use anyhow::Result;
use serde_json::{Value, json};
use std::{fs, path::PathBuf, process::Command, time::Duration};

const RELEASE: &str = "/nix/store/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa-machine-release";

/// One private user workspace and inert controller RPC endpoint.
struct Cli {
    // Owns source, response data and recorded RPC evidence for one scenario.
    temporary: tempfile::TempDir,
}

impl Cli {
    /// Prepare a qrexec process peer without contacting Qubes or building any prerequisites.
    fn new() -> Result<Self> {
        let temporary = tempfile::tempdir()?;
        common::peer_link(temporary.path(), "qrexec-client-vm")?;
        Ok(Self { temporary })
    }

    /// Resolve fixture-owned paths without relying on the invocation directory.
    fn path(&self, name: &str) -> PathBuf {
        self.temporary.path().join(name)
    }

    /// Run the real CLI with a private home, Git configuration and process-local RPC capture.
    fn command(&self, arguments: &[&str]) -> Command {
        self.invoke(common::binary("AIRLOCK_CLI_BIN", "airlock"), arguments)
    }

    /// Run a local system tool with the same isolated fixture and RPC evidence.
    fn internal(&self, arguments: &[&str]) -> Command {
        self.invoke(
            common::binary("AIRLOCK_INTERNAL_BIN", "airlock-internal"),
            arguments,
        )
    }

    fn invoke(&self, binary: PathBuf, arguments: &[&str]) -> Command {
        let mut command = Command::new(binary);
        command
            .args(arguments)
            .current_dir(self.temporary.path())
            .env("HOME", self.path("home"))
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .env("GIT_CONFIG_GLOBAL", self.path("gitconfig"))
            .env("AIRLOCK_TEST_SUBMISSION", self.path("rpc.json"))
            .env(
                "PATH",
                format!(
                    "{root}:{path}",
                    root = self.temporary.path().display(),
                    path = std::env::var("PATH").unwrap()
                ),
            )
            .env_remove("GIT_DIR")
            .env_remove("GIT_INDEX_FILE")
            .env_remove("GIT_WORK_TREE")
            .env_remove("GIT_COMMON_DIR");
        command
    }

    /// Read the request that actually crossed the process boundary.
    fn request(&self) -> Result<Value> {
        Ok(serde_json::from_slice(&fs::read(self.path("rpc.json"))?)?)
    }

    /// Create and commit a minimal source checkout with an explicit test-only Git identity.
    fn source(&self) -> Result<PathBuf> {
        let source = self.path("home/airlockos-machine");
        fs::create_dir_all(&source)?;
        fs::write(source.join("flake.lock"), "{}\n")?;
        for arguments in [
            vec!["init", "-q"],
            vec!["add", "."],
            vec![
                "-c",
                "user.name=CLI test",
                "-c",
                "user.email=test@example.invalid",
                "-c",
                "commit.gpgsign=false",
                "commit",
                "-qm",
                "Committed source",
            ],
        ] {
            common::run(
                Command::new("git")
                    .arg("-C")
                    .arg(&source)
                    .args(arguments)
                    .env("GIT_CONFIG_NOSYSTEM", "1")
                    .env("GIT_CONFIG_GLOBAL", self.path("gitconfig"))
                    .env_remove("GIT_DIR")
                    .env_remove("GIT_INDEX_FILE")
                    .env_remove("GIT_WORK_TREE")
                    .env_remove("GIT_COMMON_DIR"),
                None,
            )?
            .checked()?;
        }
        Ok(source)
    }
}

/// Help works in an empty environment; invalid authority, path and identity inputs never reach a VM.
#[test]
fn cli_help_and_invalid_requests_have_no_runtime_side_effects() -> Result<()> {
    let cli = Cli::new()?;
    for (arguments, expected) in [
        (vec![], "deploy"),
        (vec!["--help"], "diagnostics"),
        (vec!["machine", "--help"], "status"),
        (vec!["deploy", "--help"], "prepare"),
        (vec!["deploy", "apply", "--help"], "--target"),
        (vec!["release", "--help"], "prune-plan"),
        (vec!["trash", "--help"], "list"),
        (vec!["diagnostics", "--help"], "catalog"),
    ] {
        let output = common::run(
            cli.command(&arguments).env("PATH", cli.temporary.path()),
            None,
        )?;
        assert!(output.status.success());
        assert!(String::from_utf8_lossy(&output.stdout).contains(expected));
        assert!(output.stderr.is_empty());
    }
    for (option, value) in [("--input-target", "sys-gui"), ("--input-system", RELEASE)] {
        let result = common::run(
            &mut cli.internal(&["check", "qrexec-routes", "/etc", "python", option, value]),
            None,
        )?;
        assert_eq!(result.status.code(), Some(2));
    }
    for arguments in [
        vec!["deploy", "prepare", "--target", "dom0"],
        vec!["deploy", "apply", "--target"],
        vec!["deploy", "build", "--target", "usr-home"],
        vec!["deploy", "status", "--request-id", "invalid"],
        vec!["deploy", "status"],
        vec!["machine", "status", "--before-expiry"],
        vec![
            "release",
            "prune-plan",
            "--release",
            RELEASE,
            "--allow-unexpired-trash",
            "../vm",
        ],
        vec![
            "release",
            "prune-plan",
            "--release",
            "/nix/store/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa-machine-release/../other",
        ],
    ] {
        assert_eq!(
            common::run(&mut cli.command(&arguments), None)?
                .status
                .code(),
            Some(2)
        );
        assert!(!cli.path("rpc.json").exists());
    }
    Ok(())
}

/// Observations preserve exact targets. Recovery and destructive maintenance require local dom0.
#[test]
fn cli_control_uses_fixed_authority_and_typed_targets() -> Result<()> {
    let cli = Cli::new()?;
    for (args, action) in [
        (["machine", "status"], "status"),
        (["trash", "list"], "trash-list"),
        (["release", "list"], "release-list"),
    ] {
        common::run(&mut cli.command(&args), None)?.checked()?;
        assert_eq!(
            cli.request()?,
            json!({"args": ["dom0", "airlock.Ctrl.MachineControl+status"],
            "request": {"schema": "airlock.machine-control.v1", "action": action}})
        );
    }
    common::run(
        &mut cli.command(&[
            "release",
            "prune-plan",
            "--release",
            RELEASE,
            "--allow-unexpired-trash",
            "123-vm",
        ]),
        None,
    )?
    .checked()?;
    assert_eq!(
        cli.request()?,
        json!({
            "args": ["dom0", "airlock.Ctrl.MachineControl+status"],
            "request": {"schema": "airlock.machine-control.v1", "action": "release-prune-plan",
                "release": RELEASE, "allow_unexpired_trash": ["123-vm"]}
        })
    );

    fs::remove_file(cli.path("rpc.json"))?;

    // Recovery and destructive maintenance must not even be advertised or parsed in a guest.
    for arguments in [
        vec!["machine", "verify"],
        vec!["machine", "resume"],
        vec!["machine", "rollback"],
        vec![
            "release",
            "prune",
            "--release",
            RELEASE,
            "--confirm",
            RELEASE,
        ],
        vec![
            "release",
            "retain",
            "--release",
            RELEASE,
            "--retain",
            "false",
        ],
        vec![
            "trash",
            "purge",
            "--identity",
            "123-vm",
            "--confirm",
            "123-vm",
            "--before-expiry",
        ],
    ] {
        let help = common::run(&mut cli.command(&[arguments[0], "--help"]), None)?.checked()?;
        assert!(
            !String::from_utf8(help)?
                .lines()
                .any(|line| line.split_whitespace().next() == Some(arguments[1]))
        );
        let output = common::run(&mut cli.command(&arguments), None)?;
        assert_eq!(output.status.code(), Some(2));
        assert!(!cli.path("rpc.json").exists());
    }
    let identity = "a".repeat(32);
    common::run(
        cli.command(&["deploy", "status", "--request-id", &identity])
            .env(
                "AIRLOCK_TEST_SUBMISSION_REPLY",
                format!(
                    "{}\n",
                    json!({
                        "status": "queued", "request_id": identity,
                    })
                ),
            ),
        None,
    )?
    .checked()?;
    assert_eq!(
        cli.request()?,
        json!({"args": ["sys-ctrl", "airlock.Ctrl.ReviewStatus"], "request": {"request_id": identity}})
    );
    Ok(())
}

/// Control output streams before RPC exit and preserves the controller's diagnostics and failure status exactly.
#[test]
fn cli_streams_control_output_and_preserves_controller_exit() -> Result<()> {
    let cli = Cli::new()?;
    let reply = "{\"status\":\"failed\",\"error\":\"activation failed\"}\n";
    let output = common::run(
        cli.command(&["machine", "status"])
            .env("AIRLOCK_TEST_SUBMISSION_REPLY", reply)
            .env("AIRLOCK_TEST_SUBMISSION_ERROR", "diagnostic\n")
            .env("AIRLOCK_TEST_SUBMISSION_EXIT", "7"),
        None,
    )?;
    assert_eq!(output.status.code(), Some(7));
    assert_eq!(output.stdout, reply.as_bytes());
    assert_eq!(output.stderr, b"diagnostic\n");
    let started = std::time::Instant::now();
    let mut process = Dialogue::spawn(
        cli.command(&["machine", "status"])
            .env("AIRLOCK_TEST_SUBMISSION_DELAY", "2000"),
    )?;
    assert_eq!(
        process.reply(Duration::from_secs(1))?,
        json!({"status": "passed"})
    );
    assert!(started.elapsed() < Duration::from_secs(1));
    assert!(process.finish()?.success());
    Ok(())
}

/// Source commands send only committed source to the controller and bind archive provenance to request identity.
#[test]
fn cli_source_submission_uploads_committed_provenance_and_preserves_decisions() -> Result<()> {
    let cli = Cli::new()?;
    let source = cli.source()?;
    for (action, options, wire) in [
        ("build", vec![], "machine-build"),
        ("prepare", vec![], "machine-prepare"),
        ("apply", vec![], "machine-apply"),
        ("prepare", vec!["--target", "usr-home"], "prepare"),
        ("apply", vec!["--target", "usr-home"], "apply"),
    ] {
        let mut arguments = vec!["deploy", action, "--repo", source.to_str().unwrap()];
        arguments.extend(options.iter());
        common::run(&mut cli.command(&arguments), None)?.checked()?;
        let record = cli.request()?;
        assert_eq!(
            record["args"],
            json!(["sys-ctrl", "airlock.Ctrl.GuestDeploy"])
        );
        assert_eq!(record["request"]["action"], wire);
        assert_eq!(
            record["request"]["target"],
            if options.is_empty() {
                Value::Null
            } else {
                json!("usr-home")
            }
        );
        assert_eq!(
            record["request"]["schema"],
            "airlock.sys-ctrl-guest-request.v1"
        );
        assert_eq!(record["members"], json!(["manifest.json", "repo.bundle"]));
        for field in ["revision", "lock_hash"] {
            assert_eq!(record["manifest"][field], record["request"][field]);
        }
    }
    common::run(&mut cli.command(&["deploy", "prepare"]), None)?.checked()?;
    assert_eq!(cli.request()?["request"]["action"], "machine-prepare");
    for exit in [20, 21, 22, 23, 24] {
        assert_eq!(
            common::run(
                cli.command(&["deploy", "apply", "--repo", source.to_str().unwrap()])
                    .env("AIRLOCK_TEST_SUBMISSION_EXIT", exit.to_string()),
                None
            )?
            .status
            .code(),
            Some(exit)
        );
    }
    fs::remove_file(cli.path("rpc.json"))?;
    fs::write(source.join("flake.lock"), "changed\n")?;
    let result = common::run(
        &mut cli.command(&["deploy", "prepare", "--repo", source.to_str().unwrap()]),
        None,
    )?;
    assert_eq!(result.status.code(), Some(1));
    assert!(String::from_utf8_lossy(&result.stdout).contains("commit or stash"));
    assert!(!cli.path("rpc.json").exists());
    Ok(())
}

/// NixOS supplies linked records. Reject ambiguous installed data without contacting Qubes.
#[test]
fn offline_network_check_reads_the_selected_tree_and_rejects_duplicate_declarations() -> Result<()>
{
    let cli = Cli::new()?;
    fs::write(
        cli.path("built.json"),
        r#"{"domains":{"work":{"netvm":null}}}"#,
    )?;
    std::os::unix::fs::symlink("built.json", cli.path("topology.json"))?;
    let check = || {
        common::run(
            &mut cli.internal(&["check", "network-routes", "topology.json", "contract.json"]),
            None,
        )
    };
    fs::write(cli.path("contract.json"), r#"{"work":{"role":"guest"}}"#)?;
    check()?.checked()?;
    fs::write(
        cli.path("contract.json"),
        r#"{"work":{"role":"driver"},"work":{"role":"guest"}}"#,
    )?;
    let rejected = check()?;
    assert_eq!(rejected.status.code(), Some(1));
    assert!(String::from_utf8_lossy(&rejected.stderr).contains("contract.json"));
    assert!(!cli.path("rpc.json").exists());
    Ok(())
}
