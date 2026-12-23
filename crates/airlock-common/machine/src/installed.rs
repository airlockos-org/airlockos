//! Offline checks of the built host and guest trees before activation.
//! Host policy and networking deliberately decode different required parts of the topology.

pub mod network;

pub mod qrexec;

use crate::boot::units;
use airlock_nix_core::{state::read_json, store_path::StorePath};
use anyhow::{Context, Result};
use serde::{Deserialize, de::DeserializeOwned};
use std::{fs, path::Path};

#[derive(Deserialize)]
struct System {
    // Some installed backends have no selected Linux store object.
    source: Option<StorePath>,
}

/// Resolve NixOS links and enforce the same 16 MiB record bound used by dom0.
fn read<T: DeserializeOwned>(path: &Path) -> Result<T> {
    let source = fs::canonicalize(path).with_context(|| format!("resolve {path:?}"))?;
    read_json(&source, 16 * 1024 * 1024).with_context(|| format!("decode {path:?}"))
}

/// Check the installed transaction and any probe programs selected for this guest.
pub fn boot_units(
    analyzer: &Path,
    units: &Path,
    policy: &Path,
    guest_bin: Option<&Path>,
) -> Result<()> {
    let policy = read(policy)?;
    if let Some(bin) = guest_bin {
        units::check_probe_programs(&policy, bin)?;
    }
    units::check(&policy, analyzer, units)
}
