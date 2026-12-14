//! Prepare immutable package fragments and indexes independently of dom0's service implementation.

use airlock_nix_core::artifact::cache;
use anyhow::{Context, Result, bail, ensure};
use std::{
    env,
    fs::File,
    io::{self, Write},
    path::{Path, PathBuf},
};

/// Concatenate exactly one ordered group. The image preparer checks each installed extent
/// against the independently cached fragment identity before publishing any view.
fn segment(manifest: &Path, output: &Path) -> Result<()> {
    let members: Vec<(String, PathBuf)> = serde_json::from_reader(File::open(manifest)?)?;
    ensure!(!members.is_empty(), "empty image segment");

    let mut backing = File::create_new(output)?;
    let mut end = 0u64;
    for (logical, directory) in members {
        let identity = cache::fragment(&directory, &logical)?;
        let offset = end
            .checked_next_multiple_of(cache::ALIGNMENT)
            .context("segment offset overflow")?;
        backing.write_all(&[0; cache::ALIGNMENT as usize][..(offset - end) as usize])?;
        let mut source = File::open(directory.join("object.tar"))?;
        let copied = io::copy(&mut source, &mut backing)?;
        ensure!(
            copied == identity.size,
            "fragment size changed during packing"
        );
        end = offset
            .checked_add(copied)
            .context("segment size overflow")?;
    }
    Ok(())
}

/// Accept fixed build-time operations; no pool paths or Qubes control interface are exposed.
fn run() -> Result<()> {
    let args: Vec<_> = env::args_os().skip(1).collect();
    match args.as_slice() {
        [operation, logical, source, output] if operation == "fragment" => {
            cache::pack(
                logical
                    .to_str()
                    .ok_or_else(|| anyhow::anyhow!("non-UTF8 store path"))?,
                Path::new(source),
                Path::new(output),
            )?;
        }
        [operation, manifest, output] if operation == "segment" => {
            segment(Path::new(manifest), Path::new(output))?;
        }
        [operation, manifest, output, mkfs] if operation == "index" => {
            cache::build_index(Path::new(manifest), Path::new(output), mkfs)?;
        }
        _ => bail!(
            "usage: airlock-store-cache fragment STORE_PATH SOURCE OUTPUT | segment MANIFEST OUTPUT | index MANIFEST OUTPUT MKFS"
        ),
    }
    Ok(())
}

fn main() -> std::process::ExitCode {
    match run() {
        Ok(()) => std::process::ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("airlock-store-cache: {error:#}");
            std::process::ExitCode::FAILURE
        }
    }
}
