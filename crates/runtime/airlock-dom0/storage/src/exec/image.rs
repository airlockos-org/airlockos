//! Nix verification and EROFS builders use a fixed tool and operation per invocation.
use super::{BULK, timed_command, tool};
use anyhow::{Context, Result, ensure};
use std::path::Path;

pub(crate) fn copy_pool(seed: &Path, root: &Path) -> Result<()> {
    timed_command(
        "cp",
        &[
            "-a",
            "--sparse=always",
            &seed.to_string_lossy(),
            &root.to_string_lossy(),
        ],
        None,
        BULK,
    )?;
    Ok(())
}

pub(crate) fn hashes<'a>(hashes: impl Iterator<Item = &'a str>) -> Result<String> {
    let mut args = vec![
        "--extra-experimental-features",
        "nix-command",
        "hash",
        "convert",
        "--hash-algo",
        "sha256",
        "--to",
        "base16",
        "--",
    ];
    for hash in hashes {
        ensure!(hash.len() <= 128, "oversized NAR hash");
        args.push(hash);
    }
    timed_command("nix", &args, None, BULK)
}

/// Return the exact command with its output for the verification receipt.
pub(crate) fn verify(
    paths: &[String],
    recursive: bool,
    no_trust: bool,
) -> Result<(Vec<String>, String)> {
    let mut args = vec![
        "--extra-experimental-features",
        "nix-command",
        "store",
        "verify",
    ];
    if recursive {
        args.push("--recursive");
    }
    if no_trust {
        args.push("--no-trust");
    }
    args.extend(paths.iter().map(String::as_str));
    let stdout = timed_command("nix", &args, None, BULK)?;

    Ok((
        std::iter::once("nix")
            .chain(args)
            .map(str::to_owned)
            .collect(),
        stdout,
    ))
}

/// Authenticate the exact NAR identities in a private metadata-only cache. This
/// command cannot fetch content. The controller has measured the received NARs.
pub(crate) fn verify_signatures<'a>(
    cache: &Path,
    paths: impl Iterator<Item = &'a str>,
) -> Result<()> {
    let uri = format!(
        "file://{path}",
        path = cache.to_str().context("invalid cache directory")?
    );
    let mut args = vec![
        "--extra-experimental-features",
        "nix-command",
        "store",
        "verify",
        "--offline",
        "--store",
        &uri,
        "--no-contents",
        "--sigs-needed",
        "1",
    ];
    for path in paths {
        args.push(path);
    }
    timed_command("nix", &args, None, std::time::Duration::from_secs(30))?;
    Ok(())
}

fn erofs(args: &[&str]) -> Result<()> {
    timed_command(&tool("mkfs.erofs", "AIRLOCK_MKFS_EROFS"), args, None, BULK)?;
    Ok(())
}

pub(crate) fn builder(image: &Path, source: &Path) -> Result<()> {
    erofs(&[
        "--quiet",
        "--incremental=data",
        "--all-root",
        "-T",
        "1",
        "-U",
        "00000000-0000-0000-0000-000000000001",
        image.to_str().context("invalid image path")?,
        source.to_str().context("invalid staging path")?,
    ])
}

pub(crate) fn metadata(metadata: &Path, source: &Path, logical: u64, append: bool) -> Result<()> {
    ensure!(
        logical > 0 && logical.is_multiple_of(512) && logical / 512 <= u32::MAX.into(),
        "invalid EROFS backing length"
    );
    let mode = format!("--tar=ddtaridx:{logical}");
    let mut args = vec!["--quiet", &mode, "-T", "1"];
    if append {
        args.push("--incremental=data");
    }
    let image = metadata.to_str().context("invalid metadata path")?;
    args.extend([image, source.to_str().context("invalid index source path")?]);
    erofs(&args)?;
    if append {
        timed_command("fsck.erofs", &[image], None, BULK)?;
    }
    Ok(())
}

pub(crate) fn index(uuid: &str, metadata: &Path, source: &str) -> Result<()> {
    erofs(&[
        "--quiet",
        "--tar=i",
        "-T",
        "1",
        "-U",
        uuid,
        &metadata.to_string_lossy(),
        source,
    ])
}
