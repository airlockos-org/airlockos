//! Local command recording and shell transport for development-only workstation tests.

mod build;

mod usb;

use anyhow::{Context, Result, bail, ensure};
use serde_json::{Value, json};
use std::{
    fs,
    io::{Read, Write},
    os::unix::process::CommandExt,
    path::Path,
    process::Command,
};

/// Record one child-tool invocation before returning its finite response or executing a local fixture shell.
pub(crate) fn execute(root: &Path, name: &str, args: &[String]) -> Result<()> {
    let config: Value = serde_json::from_slice(&fs::read(root.join("peer.json"))?)?;
    let name = if config["usb_flow"].is_object()
        && name == "airlock-test-peer"
        && args
            .first()
            .is_some_and(|arg| matches!(arg.as_str(), "inspect-target" | "provision-after-build"))
    {
        "airlock-usb"
    } else {
        name
    };
    airlock_tests::peers::append(&root.join(format!("{name}.jsonl")), &json!(args))?;

    let flow = &config["usb_flow"];
    match name {
        "cargo" => build::cargo(args),
        "crate2nix" => build::generator(&config, args),
        "nix" => build::nix(root, &config, args),
        "airlock-image-check" => build::image(args),
        "airlock-usb" if flow.is_object() => usb::helper(root, flow, args),
        "make" if flow.is_object() => usb::build(root, flow, args),
        "nix-store" if flow.is_object() => usb::publish(flow, args),
        "nix-store" => bail!("unexpected export"),
        "sudo" => sudo(flow.is_object(), args),
        _ => transport(root, &config, name, args),
    }
    .with_context(|| format!("workstation peer {name}"))
}

/// Both test protocols require their own explicit sudo framing.
fn sudo(usb: bool, args: &[String]) -> Result<()> {
    let (program, arguments) = match args {
        [separator, program, rest @ ..] if usb && separator == "--" => {
            eprintln!("fixture sudo password prompt");
            (program, rest)
        }
        [stdin, prompt, _, program, rest @ ..] if !usb && stdin == "-S" && prompt == "-p" => {
            (program, rest)
        }
        _ => bail!("invalid fixture sudo invocation"),
    };
    Err(Command::new(program).args(arguments).exec().into())
}

fn transport(root: &Path, config: &Value, name: &str, args: &[String]) -> Result<()> {
    let bash = config["bash"].as_str().context("fixture shell")?;
    match name {
        "ssh" if config["shell"].as_bool() == Some(true) => {
            let mut command = Command::new(bash);
            if args == ["-tt", "--", "fixture", "airlock-dom0-shell"] {
                println!("DEVELOPMENT: dom0 shell.");
                std::io::stdout().flush()?;
                command.args(["--noprofile", "--norc"]);
            } else {
                command.arg("-c").arg(args.last().context("SSH command")?);
            }
            return Err(command.exec().into());
        }
        "ssh" => {
            if args.last().is_some_and(|arg| arg.contains("import")) {
                let mut bytes = Vec::new();
                std::io::stdin().read_to_end(&mut bytes)?;
                fs::write(root.join("received.tar.gz"), bytes)?;
            } else {
                println!("{}", json!({"status": "fixture"}));
            }
        }
        "bash" => {
            if !args.is_empty() {
                return Err(Command::new(bash).args(args).exec().into());
            }
            let mut script = String::new();
            std::io::stdin().read_to_string(&mut script)?;
            script = script.replace(
                "/var/lib/airlock/machine/receipts",
                root.join("receipts").to_str().context("receipts path")?,
            );
            if config["snapshot"].is_object() {
                let tool = root.join("tools/native-dom0");
                script = script.replace(
                    "/run/current-system/sw/bin/airlock-dom0-service",
                    tool.to_str().context("dom0 tool path")?,
                );
                if let Some(release) = config["release"].as_str() {
                    script = script.replace(
                        &format!("{release}/bin/airlock-dom0-service"),
                        tool.to_str().context("dom0 tool path")?,
                    );
                }
            }
            return Err(Command::new(bash).args(["-c", &script]).exec().into());
        }
        "stat" => {
            let key = if args.last().is_some_and(|arg| arg == "/nix/store") {
                "dom0_space"
            } else {
                "bridge_space"
            };
            println!(
                "{report}",
                report = config[key].as_str().unwrap_or("10000000 4096")
            );
        }
        "systemd-run" => println!("started fixture worker"),
        "native-dom0" => {
            let reply = if args
                .first()
                .is_some_and(|arg| arg == "development-snapshot")
            {
                config["snapshot"].clone()
            } else {
                json!({})
            };
            println!("{reply}");
        }
        "cat" if config["boot"].is_object() => println!("{boot}", boot = config["boot"]),
        "cat" => {
            let status = Command::new(config["cat"].as_str().context("fixture cat")?)
                .args(args)
                .status()?;
            ensure!(status.success(), "fixture cat failed");
        }
        _ => bail!("unexpected workstation peer: {name} {args:?}"),
    }
    Ok(())
}
