//! Policy publication, reload and target binding.

use super::*;

/// An invalid VM must fail before even the global preparation phase publishes policy.
#[test]
fn invalid_domain_blocks_policy_publication() -> Result<()> {
    let mut desired = topology();
    desired["domains"]["app"] = domain("green", Value::Null);
    desired["domains"]["app"]["features"]["--invalid"] = json!("value");
    desired["qrexec_policy"]["rules"] = json!([
        {"service":"airlock.PolicyProbe","argument":"*","source":"dom0","target":"sys-config-vault","action":"allow"}
    ]);
    let setup = Setup::new(desired, json!({}), json!({}))?;
    for args in [vec![], vec!["--prepare-only"]] {
        let result = setup.command("--apply")?.args(args).output()?;
        assert!(!result.status.success());
        let error = String::from_utf8_lossy(&result.stderr);
        assert!(error.contains("invalid Qubes setting name"), "{error}");
        assert!(
            !setup
                .peers
                .path("policy.d/90-airlock.policy")
                .try_exists()?
        );
        assert!(
            !setup
                .peers
                .path("logs/task-preparation.json")
                .try_exists()?
        );
    }
    Ok(())
}

/// Policy refresh retries the fixed service even when a previous publication left matching bytes.
#[test]
fn policy_reconciliation_has_a_reload_fallback_and_is_idempotent() -> Result<()> {
    let mut desired = topology();
    desired["qrexec_policy"]["rules"] = json!([
        {"service":"airlock.PolicyProbe","argument":"*","source":"dom0","target":"sys-config-vault","action":"allow"},
        {"service":"airlock.PolicyProbe","argument":"*","source":"@anyvm","target":"@anyvm","action":"deny"}
    ]);
    let mut setup = Setup::new(desired, json!({}), json!({}))?;
    setup.peers.rules(
        "systemctl",
        json!([
            {"args":["reload","qubes-qrexec-policy-daemon.service"],"exit":1},
            {"prefix":["is-active"]},
            {"args":["try-restart","qubes-qrexec-policy-daemon.service"]}
        ]),
    )?;
    assert_eq!(setup.run("--apply")?["qrexec_policy_changed"], 1);
    let policy = fs::read_to_string(setup.peers.path("policy.d/90-airlock.policy"))?;
    assert!(policy.contains("airlock.PolicyProbe * dom0 sys-config-vault allow\n"));
    assert!(policy.contains("airlock.PolicyProbe * @anyvm @anyvm deny\n"));
    assert!(
        setup.peers.calls()?.iter().any(
            |call| call["args"] == json!(["try-restart", "qubes-qrexec-policy-daemon.service"])
        )
    );

    fs::write(setup.peers.path("calls.jsonl"), "")?;
    assert_eq!(setup.run("--apply")?["qrexec_policy_changed"], 0);
    assert!(
        setup
            .peers
            .calls()?
            .iter()
            .any(|call| call["args"] == json!(["reload", "qubes-qrexec-policy-daemon.service"]))
    );
    Ok(())
}

/// The direct policy CLI cannot skip a failed refresh, acknowledge an inactive daemon or substitute a target.
#[test]
fn policy_cli_retries_published_bytes_and_binds_the_configured_target() -> Result<()> {
    let mut peers = Peers::new()?;
    let directory = peers.path("policy.d");
    fs::create_dir(&directory)?;
    let target = directory.join("90-airlock.policy");
    let source = peers.path("topology.json");
    let mut desired = topology();
    desired["qrexec_policy"]["rules"] = json!([
        {"service":"airlock.Probe","argument":"+one","source":"dom0","target":"usr-home","action":"allow"}
    ]);
    fs::write(&source, serde_json::to_vec(&desired)?)?;
    let call =
        |peers: &Peers, target: &std::path::Path| -> Result<airlock_vm_service::support::Output> {
            common::run(
                peers
                    .command(common::binary("AIRLOCK_DOM0_BIN", "airlock-dom0-service"))?
                    .args(["setup-config", "policy", "--apply", "--topology"])
                    .arg(&source)
                    .arg("--rendered")
                    .arg(peers.path("preview"))
                    .arg("--target")
                    .arg(target)
                    .env("AIRLOCK_QUBES_POLICY_DIR", &directory),
                None,
            )
        };
    peers.rules(
        "systemctl",
        json!([
            {"args":["reload","qubes-qrexec-policy-daemon.service"],"exit":1},
            {"args":["try-restart","qubes-qrexec-policy-daemon.service"],"exit":1}
        ]),
    )?;
    assert!(!call(&peers, &target)?.status.success());
    let published = fs::read_to_string(&target)?;
    assert!(published.contains("airlock.Probe +one dom0 usr-home allow\n"));

    peers.rules(
        "systemctl",
        json!([
            {"args":["reload","qubes-qrexec-policy-daemon.service"],"exit":1},
            {"args":["try-restart","qubes-qrexec-policy-daemon.service"]},
            {"args":["is-active","--quiet","qubes-qrexec-policy-daemon.service"]}
        ]),
    )?;
    let output = call(&peers, &target)?;
    assert!(
        output.status.success(),
        "{error}",
        error = String::from_utf8_lossy(&output.stderr)
    );
    assert_eq!(String::from_utf8(output.stdout)?.trim(), "false");
    assert_eq!(fs::read_to_string(&target)?, published);

    peers.rules(
        "systemctl",
        json!([
            {"args":["reload","qubes-qrexec-policy-daemon.service"],"exit":1},
            {"args":["try-restart","qubes-qrexec-policy-daemon.service"]},
            {"args":["is-active","--quiet","qubes-qrexec-policy-daemon.service"],"exit":1}
        ]),
    )?;
    assert!(!call(&peers, &target)?.status.success());
    fs::write(peers.path("calls.jsonl"), "")?;
    let wrong = directory.join("10-other.policy");
    assert!(!call(&peers, &wrong)?.status.success());
    assert!(!wrong.exists());
    assert!(peers.calls()?.is_empty());
    Ok(())
}
