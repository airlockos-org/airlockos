//! Inert process peers keep integration scenarios in Rust without exposing test commands in services.

mod builder;

mod configuration;

mod desktop_peer;

mod flow;

mod gui_protocol;

mod image_gate;

mod image_storage;

mod machine;

mod maintenance;

mod menus;

mod network;

mod preparation;

mod process_peer;

mod replies;

mod rpc;

mod submission;

mod terminal;

mod workstation;

use anyhow::{Context, Result, bail, ensure};
use serde_json::json;
use std::{
    fs,
    io::{BufRead, Write},
    os::unix::process::CommandExt,
    path::Path,
    process::Command,
};

/// Read one named command argument without guessing a Qubes command's option order.
fn option<'a>(arguments: &'a [String], option: &str) -> Result<&'a str> {
    arguments
        .iter()
        .position(|value| value == option)
        .and_then(|index| arguments.get(index + 1))
        .map(String::as_str)
        .with_context(|| format!("missing argument {option}"))
}

/// Strip `argv[0]` once. Every peer gets only its command arguments.
fn main() -> Result<()> {
    let args: Vec<_> = std::env::args().collect();
    let (program, args) = args.split_first().context("peer executable")?;
    let name = Path::new(program)
        .file_name()
        .and_then(|s| s.to_str())
        .context("peer executable name")?;
    route(name, args).with_context(|| format!("test peer {name}"))
}

/// Tool-specific intercepts take precedence over a scenario's ordinary command replies.
/// Named peer modes are the fallback for standalone fixtures and their subprocesses.
fn route(name: &str, args: &[String]) -> Result<()> {
    if name == "cargo"
        && let Some(record) = std::env::var_os("AIRLOCK_TEST_CPU_BOOTSTRAP_RECORD")
    {
        fs::write(
            record,
            serde_json::to_vec(&json!({"cpus":preparation::build_cpus()?,"args":args}))?,
        )?;
        std::process::exit(37);
    }

    if name == "mkfs.erofs" {
        return image_storage::erofs(args);
    }
    if name == "dmsetup"
        && let Some(fixture) = std::env::var_os("AIRLOCK_TEST_MAPPER_REPORT")
    {
        return image_storage::mapper(Path::new(&fixture), args);
    }
    if name == "terminal-relay" {
        let root =
            std::env::var_os("AIRLOCK_TEST_TERMINAL_ROOT").context("terminal fixture root")?;
        return terminal::execute(Path::new(&root), args);
    }
    if let Some(root) = std::env::var_os("AIRLOCK_TEST_BUILDER_ROOT") {
        return builder::execute(Path::new(&root), name, args);
    }
    if let Some(root) = std::env::var_os("AIRLOCK_TEST_NETWORK_ROOT") {
        return network::execute(Path::new(&root), name, args);
    }
    if let Some(root) = std::env::var_os("AIRLOCK_TEST_FLOW") {
        return flow::execute(Path::new(&root), name);
    }
    if let Some(root) = std::env::var_os("AIRLOCK_TEST_WORKSTATION") {
        return workstation::execute(Path::new(&root), name, args);
    }
    if let Some(root) = std::env::var_os("AIRLOCK_TEST_IMAGE_GATE") {
        return image_gate::execute(Path::new(&root), name, args);
    }
    if let Some(root) = std::env::var_os("AIRLOCK_TEST_CONFIGURATION") {
        return configuration::execute(Path::new(&root), name, args);
    }
    if name == "storage-bridge" {
        let root =
            std::env::var_os("AIRLOCK_TEST_STORAGE_BRIDGE_ROOT").context("storage fixture root")?;
        return airlock_tests::attachment::execute(Path::new(&root));
    }
    if let Some(capture) = std::env::var_os("AIRLOCK_TEST_SUBMISSION") {
        return submission::execute(Path::new(&capture), args);
    }
    if let Some(root) = std::env::var_os("AIRLOCK_TEST_MACHINE_ROOT") {
        return machine::execute(Path::new(&root), name, args);
    }
    if let Some(configuration) = std::env::var_os("AIRLOCK_TEST_MENUS") {
        return menus::execute(Path::new(&configuration), name, args);
    }
    if let Some(root) = std::env::var_os("AIRLOCK_TEST_RPC_ROOT") {
        return rpc::execute(Path::new(&root), name, args);
    }
    if let Some(specification) = std::env::var_os("AIRLOCK_TEST_REPLIES") {
        return replies::execute(Path::new(&specification), name, args);
    }

    let mode = std::env::var("AIRLOCK_TEST_PEER_MODE").ok();
    standalone(mode.as_deref().unwrap_or(name), args)
}

fn standalone(mode: &str, args: &[String]) -> Result<()> {
    match mode {
        "build-cpu-child" => println!("{}", serde_json::to_string(&preparation::build_cpus()?)?),
        "airlock-dom0-service" => image_storage::storage(args)?,
        "airlock-sys-gui-service" | "xdg-user-dir" | "input-qrexec" => {
            desktop_peer::execute(mode, args)?
        }
        name if name.starts_with("capture-") => desktop_peer::execute(name, args)?,
        "nix" => {
            fs::write(
                std::env::var_os("AIRLOCK_TEST_NIX_ARGS").context("Nix verification receipt")?,
                serde_json::to_vec(args)?,
            )?;
            std::process::exit(
                std::env::var("AIRLOCK_TEST_NIX_EXIT")
                    .unwrap_or_else(|_| "0".into())
                    .parse()?,
            );
        }
        "journalctl" => {
            println!("early boot evidence");
            std::io::stdout().flush()?;
            std::process::exit(std::env::var("AIRLOCK_TEST_EXIT_CODE")?.parse()?);
        }
        "qrexec-client" => {
            let error =
                Command::new(std::env::var_os("AIRLOCK_TEST_RECEIVER").context("receiver")?)
                    .args(["storage", "artifact", "receive-incremental", "--pool-root"])
                    .arg(std::env::var_os("AIRLOCK_TEST_POOL").context("pool")?)
                    .args(["--expected-domain", "usr-home", "--approved-by", "sys-ctrl"])
                    .exec();
            return Err(error.into());
        }
        "receipt-peer" => {
            let mut request = String::new();
            std::io::stdin().lock().read_line(&mut request)?;
            println!("{}", std::env::var("AIRLOCK_TEST_RECEIPT")?);
        }

        "boot-cache-maintenance" => maintenance::execute(args)?,
        "airlock-test-peer" => operation(args)?,
        _ => bail!("unknown peer mode: {mode}"),
    }
    Ok(())
}

/// Direct operations are invoked by test drivers and by the native prerequisite build.
fn operation(arguments: &[String]) -> Result<()> {
    let (operation, args) = arguments.split_first().context("missing peer operation")?;
    match operation.as_str() {
        "image-assembly" => {
            preparation::assembly(Path::new(args.first().context("assembly marker")?))?
        }
        "observe-build-cpus" => preparation::observe_build_cpus(args)?,
        "host-capabilities" => println!("{}", airlock_tests::system::capabilities()),
        "systemd-order-setup" => systemd_setup(args)?,
        "systemd-order-start" => fs::write(args.first().context("systemd marker")?, "started\n")?,
        "prepare-gui-tests" => gui_protocol::prepare(
            Path::new(args.first().context("patch source")?),
            Path::new(args.get(1).context("C fixture output")?),
        )?,
        "prepare-memory" => preparation::memory(
            Path::new(args.first().context("memory accounting header")?),
            Path::new(args.get(1).context("C fixture output")?),
        )?,
        "recover-mounted" => image_storage::recover_mounted(args)?,
        other => process_peer::execute(other, args)?,
    }
    Ok(())
}

fn systemd_setup(args: &[String]) -> Result<()> {
    let [systemctl, daemon, restart, success] = args else {
        bail!("missing systemd setup arguments");
    };
    let change = |action: &str| -> Result<()> {
        ensure!(
            Command::new(systemctl)
                .args(["--user", action, daemon])
                .status()?
                .success(),
            "inert daemon {action} failed"
        );
        Ok(())
    };
    change("stop")?;
    if restart == "true" {
        change("start")?;
    }
    ensure!(success == "true", "selected setup failure");
    Ok(())
}
