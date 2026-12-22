use super::*;

/// Domain references are validated before setup, including the existing stock firewall's upstream dependency.
#[test]
fn configuration_domain_references_gate_archive_and_apply() -> Result<()> {
    for archive in [false, true] {
        for (domains, reason) in [
            (vec!["dom0", "dev"], "topology references missing domains"),
            (
                vec!["dom0", "dev", "sys-firewall"],
                "topology references unusable network domains",
            ),
            (vec!["dom0", "dev", "sys-firewall", "sys-net"], ""),
        ] {
            let mut config = Config::new()?;
            config.topology["domains"]["dev"] = json!({"class": "StandaloneVM", "template": null, "label": "green", "netvm": "sys-firewall", "prefs": {}, "backend": {"type": "qubes-standalone", "template": null}});
            config.data["domains"] = json!(domains);
            config.pack()?;
            let result = if archive {
                let retained = config.path("logs/config-candidate-validated.tar");
                fs::write(&retained, "previous")?;
                let output = common::run(
                    &mut config.command(
                        "archive",
                        &[
                            "--candidate-tar",
                            config.path("staged.tar").to_str().unwrap(),
                            "--validate-only",
                        ],
                    )?,
                    None,
                )?;
                assert_eq!(output.status.success(), reason.is_empty());
                if reason.is_empty() {
                    assert_eq!(
                        fs::read(&retained)?,
                        fs::read(config.path("candidate.tar"))?
                    );
                } else {
                    assert_eq!(fs::read(&retained)?, b"previous");
                }
                config.read("logs/config-archive.json")?
            } else {
                config.apply(reason.is_empty())?
            };
            assert_eq!(
                result["status"],
                if reason.is_empty() {
                    "passed"
                } else {
                    "failed"
                }
            );
            let references = &result["domain_references_result"];
            assert_eq!(references["status"], result["status"], "{result}");
            if reason.is_empty() {
                assert!(
                    references["references"]
                        .as_array()
                        .unwrap()
                        .iter()
                        .any(|reference| reference["kind"] == "netvm"
                            && reference["domain"] == "dev"
                            && reference["target"] == "sys-firewall")
                );
                if !archive {
                    assert!(config.path("setup-topology.json").is_file());
                }
            } else {
                assert_eq!(result["reason"], reason);
                assert!(!config.path("setup-topology.json").exists());
                let missing = references["missing"].as_array().unwrap();
                assert!(missing.iter().any(|reference| reference["target"]
                    == if reason.contains("missing domains") {
                        "sys-firewall"
                    } else {
                        "sys-net"
                    }));
            }
        }
    }
    Ok(())
}

/// Source references build only their selected outputs, and direct sources survive temporary checkout cleanup.
#[test]
fn configuration_materialization_preserves_template_and_closure_boot_sources() -> Result<()> {
    for references in [false, true] {
        let mut config = Config::new()?;
        let source_root = if references {
            config.path("built")
        } else {
            config.path("candidate/sources")
        };
        for name in ["system", "kernel", "root", "store", "template"] {
            fs::create_dir_all(source_root.join(name))?;
        }
        fs::write(source_root.join("system/init"), "init")?;
        fs::write(source_root.join("root/root.img"), "root image")?;
        fs::write(source_root.join("kernel/vmlinuz"), "kernel")?;
        fs::write(
            source_root.join("store/store-paths"),
            "/nix/store/test-system\n",
        )?;
        fs::write(source_root.join("store/manifest.json"), "{}")?;
        fs::write(source_root.join("template/root.img"), "template disk")?;
        fs::write(
            source_root.join("template/template.conf"),
            "name=test-template\n",
        )?;
        let artifact = |name: &str| {
            if references {
                json!({"source": null, "source_ref": {"type": "flake-output", "attr": format!("packages.x86_64-linux.{name}"), "subpath": ""}})
            } else {
                json!({"source": format!("sources/{name}"), "source_ref": null})
            }
        };
        let mut backend = json!({"type": "nix-closure", "kernel": {"name": "fixture-kernel"}, "state": {"persistent": "work-private"}});
        for name in ["system", "root", "store", "kernel"] {
            backend[name] = artifact(name);
        }
        if !references {
            // The retained file must survive removal of the checkout containing this link.
            symlink("root/root.img", source_root.join("selected-root"))?;
            backend["root"]["source"] = json!("sources/selected-root");
        }
        backend["kernel"]["name"] = json!("fixture-kernel");
        backend["store"]["mode"] = json!("shared-closure");
        backend["store"]["device"] = json!("/dev/xvde");
        backend["store"]["read_only"] = json!(true);
        config.topology["domains"]["work"] = json!({"class": "StandaloneVM", "template": null, "label": "blue", "netvm": null, "backend": backend});
        let mut template = artifact("template");
        template["import"] = json!(true);
        template["skip_start"] = json!(true);
        config.topology["templates"]["test-template"] = template;
        let mut kernel = artifact("kernel");
        kernel["install"] = json!(true);
        config.topology["kernels"]["fixture-kernel"] = kernel;
        if references {
            for name in ["system", "root", "store", "template", "kernel"] {
                config.data["outputs"][format!("packages.x86_64-linux.{name}")] =
                    json!(source_root.join(name));
            }
        } else {
            // Direct fixture sources are part of the committed bundle selected by the validation receipt.
            common::run(
                Command::new("git")
                    .arg("-C")
                    .arg(config.path("candidate"))
                    .args(["add", "."]),
                None,
            )?
            .checked()?;
            common::run(
                Command::new("git")
                    .arg("-C")
                    .arg(config.path("candidate"))
                    .args([
                        "-c",
                        "user.name=Configuration test",
                        "-c",
                        "user.email=test@example.invalid",
                        "-c",
                        "commit.gpgsign=false",
                        "commit",
                        "-qm",
                        "Committed artifact sources",
                    ]),
                None,
            )?
            .checked()?;
        }
        config.pack()?;
        config.apply(true)?;
        let topology = config.read("setup-topology.json")?;
        for name in ["system", "root", "store"] {
            let source = topology["domains"]["work"]["backend"][name]["source"]
                .as_str()
                .unwrap();
            assert!(std::path::Path::new(source).exists());
            assert!(topology["domains"]["work"]["backend"][name]["source_ref"].is_null());
            if !references {
                assert!(source.starts_with(config.path("state/sources").to_str().unwrap()));
                if name == "root" {
                    assert_eq!(fs::read(source)?, b"root image");
                    fs::write(source, "previous")?;
                    let old = config.path("previous-root");
                    fs::hard_link(source, &old)?;
                    common::json(
                        config
                            .command("apply", &["--apply"])?
                            .env("AIRLOCK_CONFIG_APPLY_STAGE", "resolve"),
                        None,
                    )?;
                    assert_eq!(fs::read(source)?, b"root image");
                    assert_eq!(fs::read(old)?, b"previous");
                }
            }
        }
        assert!(topology["templates"]["test-template"]["source"].is_string());
        assert!(topology["templates"]["test-template"]["source_ref"].is_null());
        let builds = config.read("logs/config-apply-nix-domain-builds.json")?;
        assert_eq!(
            builds["builds"].as_array().unwrap().len(),
            if references { 4 } else { 0 }
        );
        let system_builds = config.read("logs/config-apply-system-builds.json")?;
        assert_eq!(system_builds["builds"], json!([]));
        assert_eq!(
            config.read("logs/config-system-apply.json")?["profile_status"],
            "skipped"
        );
        if references {
            // Never silently select the last output even when it is otherwise valid.
            let template = source_root.join("template");
            config.data["outputs"]["packages.x86_64-linux.template"] =
                json!(format!("/other\n{template}", template = template.display()));
            let rejected = config
                .command("apply", &["--apply"])?
                .env("AIRLOCK_CONFIG_APPLY_STAGE", "resolve")
                .output()?;
            assert!(!rejected.status.success());
            let failed = config.read("logs/config-apply-template-builds.json")?;
            assert_eq!(failed["builds"][0]["status"], "failed");
            assert_eq!(failed["builds"][0]["output_path"], "");
        }
    }
    Ok(())
}
