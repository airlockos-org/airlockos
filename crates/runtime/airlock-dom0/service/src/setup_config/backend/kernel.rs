//! Publish checked Qubes kernel bundles before selecting them for a guest.

use super::{Session, path, physical};
use airlock_nix_core::runtime::kernel_bundle::{self, Change};
use anyhow::{Context, Result};
use std::path::Path;

/// Check a named installation before dom0 selects it, including kernels installed by Qubes.
pub(in crate::setup_config) fn check_selection(name: &str) -> Result<()> {
    anyhow::ensure!(kernel_bundle::valid_name(name), "invalid Qubes kernel name");
    let base = path("AIRLOCK_QUBES_KERNEL_BASE", "/var/lib/qubes/vm-kernels");
    kernel_bundle::check_required(&base.join(name))
        .with_context(|| format!("checking installed Qubes kernel {name}"))
}

/// Plan or durably install the same complete bundle used by the offline image builder.
pub(in crate::setup_config) fn install(
    session: &mut Session,
    domain: &str,
    name: &str,
    source: &str,
) -> Result<()> {
    let base = path("AIRLOCK_QUBES_KERNEL_BASE", "/var/lib/qubes/vm-kernels");
    let change = kernel_bundle::install(
        &base,
        name,
        Path::new(source),
        &physical("/nix/store/"),
        session.apply,
    )
    .with_context(|| format!("installing Qubes kernel {name} from {source}"))?;
    let action = match change {
        Change::Current => return Ok(()),
        Change::Install => "install",
        Change::Adopt => "adopt",
    };
    session.count("kernels_changed")?;
    session.action("kernel", action, domain, name, source)?;
    Ok(())
}
