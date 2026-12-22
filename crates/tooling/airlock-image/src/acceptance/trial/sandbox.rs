//! Build the isolated process invocation without starting a process or changing the store.
use super::*;

fn shell(root: &Path, paths: &BTreeSet<String>) -> Result<String> {
    for path in paths {
        let name = Path::new(path)
            .file_name()
            .context("store name")?
            .to_str()
            .context("non-UTF-8 store path")?;
        if name
            .get(33..)
            .and_then(|s| s.strip_prefix("bash-"))
            .is_some_and(|v| v.as_bytes().first().is_some_and(u8::is_ascii_digit))
        {
            let shell = format!("{path}/bin/bash");
            if physical(root, &shell)?.is_file() {
                return Ok(shell);
            }
        }
    }
    anyhow::bail!("the pinned builder closure lacks Bash for /bin/sh")
}

pub(super) fn command(args: &Args, staged: &StagedInputs<'_>, trial: &Path) -> Result<Command> {
    let shell = shell(&args.source_store_root, &staged.inputs.paths)?;
    let mut command = Command::new("bwrap");
    command
        .args([
            "--die-with-parent",
            "--unshare-net",
            "--ro-bind",
            "/",
            "/",
            "--bind",
        ])
        .arg(trial)
        .arg(trial)
        .arg("--bind")
        .arg(trial.join("store/nix"))
        .arg("/nix");
    command
        .arg("--ro-bind")
        .arg(&staged.lower)
        .arg(&staged.lower)
        .arg("--overlay-src")
        .arg(&staged.lower)
        .arg("--overlay")
        .arg(trial.join("upper"))
        .arg(trial.join("work"))
        .arg("/nix/store");
    command
        .arg("--ro-bind")
        .arg(trial.join("etc"))
        .arg("/etc")
        .args([
            "--dev-bind",
            "/dev",
            "/dev",
            "--proc",
            "/proc",
            "--clearenv",
        ]);
    for (key, value) in [
        ("HOME", trial.join("home")),
        ("XDG_CACHE_HOME", trial.join("cache")),
        ("TMPDIR", trial.join("tmp")),
    ] {
        command.arg("--setenv").arg(key).arg(value);
    }
    offline_build(&mut command, args, staged, trial, &shell)?;
    Ok(command)
}

fn offline_build(
    command: &mut Command,
    args: &Args,
    staged: &StagedInputs<'_>,
    trial: &Path,
    shell: &str,
) -> Result<()> {
    command
        .args([
            "--setenv",
            "NIX_CONFIG",
            "store = /\nsubstituters = \n",
            "--",
        ])
        .arg(&args.nix_bin)
        .args([
            "--extra-experimental-features",
            "nix-command flakes",
            "--store",
            "/",
            "--option",
            "build-hook",
            "",
            "--option",
            "sandbox",
            "true",
            "--option",
            "sandbox-fallback",
            "false",
            "--option",
            "sandbox-paths",
        ])
        .arg(format!("/bin/sh={shell}"))
        .args([
            "--option",
            "extra-sandbox-paths",
            "",
            "build",
            "--offline",
            "--no-write-lock-file",
        ]);
    for (key, source) in &staged.inputs.sources {
        command
            .arg("--override-input")
            .arg(key)
            .arg(input_reference(
                source.path.as_str(),
                source.revision.as_ref(),
            )?);
    }
    command
        .arg(format!(
            "path:{source}#nixosConfigurations.airlock-domain-usr-home.config.system.build.toplevel",
            source=trial.join("machine").display()
        ))
        .args(["--no-link", "--json"]);
    ensure!(
        command.get_args().count() < 9000,
        "too many sandbox arguments"
    );

    Ok(())
}
