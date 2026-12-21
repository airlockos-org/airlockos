//! Remove the staging store only after authenticating independent recovery.

use super::*;
use airlock_deployment_core::boot::bootstrap::Cleanup;

/// Final storage accounting published when sealing a bootable image.
#[derive(Serialize)]
pub(crate) struct HostInstallReport {
    /// Version of the host install report.
    schema: &'static str,
    /// Number of store objects preserved for independent recovery.
    recovery_objects: usize,
    /// Allocated bytes in the independent recovery store.
    recovery_allocated_bytes: u64,
    /// Number of ordinary store objects remaining outside the retained stores.
    ordinary_host_objects_remaining: usize,
    /// Bytes allocated by the sealed host and guest pool.
    pool_allocated_bytes: u64,
    /// Combined allocated bytes before removing ordinary store objects.
    installation_pool_plus_store_allocated_bytes: u64,
}

/// Verify recovery before replacing the staging inventory with the retained pool.
pub(crate) fn install_host(
    root: &Path,
    recovery_paths: &Path,
    recovery_system: &str,
) -> Result<HostInstallReport> {
    let plan = Bootstrap::check(root, recovery_paths, recovery_system)?;
    plan.install()
}

struct Bootstrap<'a> {
    // Image root whose staging entries and independent boot files were checked.
    root: &'a Path,
    // Authenticated host inventory and physical storage owner.
    host: host::ValidatedHost,
    // Existing package roots required by the independent recovery entry.
    recovery: Vec<String>,
    // Only these previously inspected staging entries may be removed.
    discard: Vec<String>,
    // Original pool and staging allocation before any deletion.
    combined: u64,
    // Physical allocation of the verified pool.
    pool_bytes: u64,
}

fn inventory(directory: &Path) -> Result<Vec<String>> {
    children(directory)?
        .into_iter()
        .map(|path| {
            Ok(path
                .file_name()
                .and_then(|s| s.to_str())
                .context("invalid staging store entry")?
                .to_owned())
        })
        .collect()
}

impl<'a> Bootstrap<'a> {
    fn check(root: &'a Path, recovery_paths: &Path, recovery_system: &str) -> Result<Self> {
        let pool = root.join(host::POOL.trim_start_matches('/'));
        let store = root.join("nix/store");
        let destination = root.join("var/lib/airlock/recovery-store");
        for path in [&pool, &store, &destination] {
            pool_path(root, path)?;
        }
        ensure!(
            !destination.try_exists()?,
            "recovery destination already exists"
        );
        let host = host::verified_seed(&pool)?;
        let mut required: BTreeSet<String> = fs::read_to_string(recovery_paths)?
            .lines()
            .map(str::to_owned)
            .collect();
        ensure!(
            required.contains(recovery_system),
            "recovery system absent from its closure"
        );
        ensure!(
            !crate::boot_artifacts::inventory(&root.join("boot"), recovery_system)?.is_empty(),
            "independent recovery boot entry not installed"
        );

        let mut recovery = Vec::new();
        let mut discard = Vec::new();
        for name in inventory(&store)? {
            let logical = format!("/nix/store/{name}");
            if !name.starts_with('.') {
                ensure!(
                    host.paths().contains(&logical),
                    "unpublished staging object {logical}"
                );
                if required.remove(&logical) {
                    recovery.push(name);
                    continue;
                }
            }
            discard.push(name);
        }
        ensure!(
            required.is_empty(),
            "recovery closure missing from image store"
        );
        let pool_bytes = host::allocated(&pool)?;
        let combined = pool_bytes
            .checked_add(host::allocated(&store)?)
            .context("image allocation overflow")?;
        Ok(Self {
            root,
            host,
            recovery,
            discard,
            combined,
            pool_bytes,
        })
    }

    fn install(self) -> Result<HostInstallReport> {
        let root = self.root;
        let store = root.join("nix/store");
        let destination = root.join("var/lib/airlock/recovery-store");
        crate::boot_artifacts::seal(self.host.pool(), &root.join("boot"), false, false)?;
        mkdir(&destination)?;
        for name in &self.recovery {
            fs::rename(store.join(name), destination.join(name))?;
        }
        sync_dir(&destination)?;
        sync_dir(&store)?;
        failpoint("image-after-recovery-preserved")?;

        let cleanup = Cleanup::check(
            &self.recovery,
            &inventory(&destination)?,
            self.discard,
            &inventory(&store)?,
        )
        .context("recovery or staging inventory changed")?;
        for name in cleanup.entries() {
            remove(&store.join(name))?;
        }
        sync_dir(&store)?;
        ensure!(
            children(&store)?.is_empty(),
            "unexpected staging objects after install"
        );

        let receipt = HostInstallReport {
            schema: "airlock.host-store.install.v1",
            recovery_objects: self.recovery.len(),
            recovery_allocated_bytes: host::allocated(&destination)?,
            ordinary_host_objects_remaining: 0,
            pool_allocated_bytes: self.pool_bytes,
            installation_pool_plus_store_allocated_bytes: self.combined,
        };
        write(
            &root.join("var/lib/airlock/host-store-install.json"),
            &serde_json::to_value(&receipt)?,
            0o644,
        )?;
        rustix::fs::syncfs(&std::fs::File::open(root)?)?;
        Ok(receipt)
    }
}
