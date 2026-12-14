//! Keep the segment writer independent of the source receiver and the placement planner.

#![forbid(unsafe_code)]

use airlock_store_segment::{ALIGNMENT, fragment_offset};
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
        let identity = airlock_store_packer::fragment(&directory, &logical)?;
        let offset = fragment_offset(end)?;
        backing.write_all(&[0; ALIGNMENT as usize][..(offset - end) as usize])?;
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

fn main() -> Result<()> {
    let args: Vec<_> = env::args_os().skip(1).collect();
    let [manifest, output] = args.as_slice() else {
        bail!("usage: airlock-store-segment MANIFEST OUTPUT");
    };
    segment(Path::new(manifest), Path::new(output))
}
