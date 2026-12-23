//! Desktop service substitutes and input sender lifetime tests.

use anyhow::{Context, Result, bail, ensure};
use serde_json::json;
use std::{
    fs,
    os::unix::process::CommandExt,
    path::Path,
    process::{Command, Stdio},
};

pub(super) fn execute(mode: &str, args: &[String]) -> Result<()> {
    match mode {
        "airlock-sys-gui-service" => {
            fs::write(
                std::env::var_os("AIRLOCK_ARGS_RECEIPT").context("argument receipt")?,
                serde_json::to_vec(args)?,
            )?;
        }
        "xdg-user-dir" => {
            println!("{home}/Media", home = std::env::var("HOME")?);
        }
        "capture-open-peer" => {
            airlock_tests::peers::append(
                Path::new(&std::env::var_os("AIRLOCK_TEST_CAPTURE_CALLS").context("peer log")?),
                &json!(args),
            )?;
        }
        "capture-systemctl" => println!("DISPLAY=:99"),
        "capture-xdpyinfo" => ensure!(
            std::env::var("DISPLAY").as_deref() == Ok(":99"),
            "unexpected display"
        ),
        "capture-qrexec" => {
            ensure!(
                !Path::new(&std::env::var("AIRLOCK_TEST_CAPTURE_FAILURE")?).exists(),
                "receiving VM unavailable"
            );
            let service = args.get(1).context("capture RPC service")?;
            if service == "airlock.AppSessionReady" {
                return Ok(());
            }
            let (name, kind) = service.split_once('+').context("capture RPC kind")?;
            let operation = if name == "airlock.CaptureImport" {
                "capture-receive"
            } else {
                "capture-open"
            };
            let home = std::env::var("AIRLOCK_TEST_CAPTURE_REMOTE")?;
            return Err(Command::new(
                std::env::var_os("AIRLOCK_TEST_CAPTURE_VM").context("capture VM service")?,
            )
            .args([operation, kind])
            .env("HOME", &home)
            .env("XDG_STATE_HOME", format!("{home}/state"))
            .env("QREXEC_REMOTE_DOMAIN", "sys-gui")
            .exec()
            .into());
        }
        "input-qrexec" => input(args)?,
        _ => bail!("unknown desktop peer {mode}"),
    }
    Ok(())
}

fn input(args: &[String]) -> Result<()> {
    let node = args
        .get(3)
        .context("input sender command")?
        .rsplit(' ')
        .next()
        .context("sender command")?
        .trim_matches('\'');
    let child = Command::new(std::env::current_exe()?)
        .arg("hold")
        .env("AIRLOCK_TEST_PEER_MODE", "airlock-test-peer")
        .stdin(Stdio::null())
        .spawn()?;
    let path = std::env::var_os("AIRLOCK_TEST_CALLS").context("calls")?;
    airlock_tests::peers::append(
        Path::new(&path),
        &json!({"args":args,"node":node,"pid":std::process::id(),"child":child.id()}),
    )?;

    if node.ends_with("event2") && Path::new(&std::env::var("AIRLOCK_TEST_FAILURE")?).exists() {
        std::process::exit(1);
    }
    super::process_peer::hold();

    Ok(())
}
