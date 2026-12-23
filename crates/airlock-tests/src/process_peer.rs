//! Protocol and lifetime behaviours used to exercise process supervision.

use anyhow::{Context, Result, bail, ensure};
use std::{
    fs,
    io::{Read, Write},
    process::Command,
    time::Duration,
};

/// Hold inherited pipes open until the test's cancellation or cleanup kills this process.
pub(super) fn hold() {
    std::thread::sleep(Duration::from_secs(30));
}

pub(super) fn execute(operation: &str, args: &[String]) -> Result<()> {
    let marker = || args.first().context("missing peer PID marker");
    match operation {
        "hold" => hold(),
        "large-output" => {
            let bytes = vec![b'x'; 2 * 1024 * 1024];
            if args.first().map(String::as_str) == Some("stderr") {
                std::io::stderr().write_all(&bytes)?;
            } else {
                std::io::stdout().write_all(&bytes)?;
            }
        }
        "orphan-output" => {
            let child = Command::new(std::env::current_exe()?).arg("hold").spawn()?;
            fs::write(marker()?, child.id().to_string())?;
        }
        "summary" => {
            let mut bytes = Vec::new();
            std::io::stdin().read_to_end(&mut bytes)?;
            ensure!(bytes.len() >= 7, "missing header");
            println!("{}", bytes.len());
            println!("{}", std::str::from_utf8(&bytes[..7])?);
        }
        "exit" => {}
        "cat" => {
            std::io::copy(&mut std::io::stdin(), &mut std::io::stdout())?;
        }
        "escape" => {
            Command::new(std::env::current_exe()?)
                .args(["detached", marker()?])
                .spawn()?;
            hold();
        }
        "detached" => {
            rustix::process::setsid()?;
            fs::write(marker()?, std::process::id().to_string())?;
            hold();
        }
        "change-group" => {
            let parent = rustix::process::getppid().context("parent process")?;
            rustix::process::setpgid(None, Some(rustix::process::getpgid(Some(parent))?))?;
            fs::write(marker()?, std::process::id().to_string())?;
            hold();
        }

        _ => bail!("unknown peer operation: {operation}"),
    }
    Ok(())
}
