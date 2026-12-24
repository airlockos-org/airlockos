//! Prepare a retained-generation experiment in disposable nested dom0.
//! Resolve the guest from the last completed machine transaction. Nothing
//! is attached, selected or activated here.

#![forbid(unsafe_code)]

use airlock_dom0_storage::increment;
use anyhow::Result;
use clap::Parser;
use std::{fs, path::PathBuf};

/// Lab fixture identities from the approved machine and guest inventory.
#[derive(Parser)]
struct Trial {
    // VM whose two runtime generations are under test.
    guest: String,
    // Fresh directory in private dom0 scratch space.
    output: PathBuf,
}

/// Write a small index and exact guest expectations. Publish the index last.
fn main() -> Result<()> {
    let trial = Trial::parse();
    let delta = increment::prepare(&trial.guest.parse()?)?;
    let output = trial.output;
    fs::create_dir(&output)?;
    for (name, objects) in [("before", delta.before), ("added", delta.added)] {
        fs::write(
            output.join(name),
            objects.into_iter().collect::<Vec<_>>().join("\n"),
        )?;
    }
    fs::write(output.join("boot"), delta.boot)?;
    fs::write(output.join("target"), delta.target)?;
    fs::copy(delta.metadata, output.join("index.erofs"))?;
    println!("target generation {}", delta.generation);
    Ok(())
}
