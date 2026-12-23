//! Select and cache bootstrap files before the guest verifies and installs them.

use super::*;
use std::os::unix::fs::PermissionsExt;

/// Download into the explicit workstation cache, publishing only a complete transfer.
fn download(url: &str) -> Result<PathBuf> {
    let name = url
        .split('?')
        .next()
        .unwrap_or(url)
        .trim_end_matches('/')
        .rsplit('/')
        .next()
        .filter(|name| !name.is_empty() && ![".", ".."].contains(name))
        .context("URL has no filename")?;
    let directory = path(
        "AIRLOCK_QUBES_CACHE_DIR",
        airlock_dev_paths::root()?.join("cache/rpms"),
    );
    fs::create_dir_all(&directory)?;
    let destination = directory.join(name);
    // Only one curl may resume this partial file, even while it becomes the final entry.
    let lock = File::options()
        .create(true)
        .truncate(false)
        .write(true)
        .open(directory.join(format!(".{name}.lock")))?;
    lock.lock()?;
    if destination
        .metadata()
        .is_ok_and(|metadata| metadata.len() > 0)
    {
        airlock_fs::sync_published_parent(&destination)?;
        return Ok(destination);
    }
    let partial = destination.with_file_name(format!("{name}.part"));
    let mut command = Command::new("curl");
    command.args(["--fail", "--location", "--silent", "--show-error"]);
    if partial.metadata().is_ok_and(|metadata| metadata.len() > 0) {
        command.args(["--continue-at", "-"]);
    }
    support::output(command.arg("--output").arg(&partial).arg("--").arg(url))?;
    publish_download(&destination, &partial)?;
    Ok(destination)
}

/// Leave interrupted curl output available for resume until the download completes.
fn publish_download(destination: &Path, partial: &Path) -> Result<()> {
    ensure!(partial.metadata()?.len() > 0, "empty bootstrap download");
    airlock_fs::replace_prepared(
        destination,
        airlock_fs::ParentSymlinks::Follow,
        fs::Permissions::from_mode(0o644),
        tempfile::TempPath::try_from_path(partial)?,
        || Ok(()),
    )?;
    Ok(())
}

/// Cache only missing explicitly selected bootstrap assets; downloaded content is still verified in dom0.
pub(super) fn prepare(
    context: &Context,
    service: Option<&str>,
) -> Result<BTreeMap<String, String>> {
    let mut overrides = BTreeMap::new();
    if !toggle("AIRLOCK_BOOTSTRAP_QUBES", true)? || !toggle("AIRLOCK_CACHE_QUBES_ASSETS", true)? {
        return Ok(overrides);
    }
    let kernel = std::env::var_os("AIRLOCK_QUBES_KERNEL_RPM").filter(|v| !v.is_empty());
    let modules = std::env::var_os("AIRLOCK_QUBES_KERNEL_MODULES_RPM").filter(|v| !v.is_empty());
    ensure!(
        kernel.is_some() == modules.is_some(),
        "kernel RPM and modules RPM must be set together"
    );
    let mut selected = Vec::new();
    if toggle("AIRLOCK_QUBES_VERIFY_RPMS", true)? && setting("AIRLOCK_QUBES_GPG_KEY", "").is_empty()
    {
        selected.push((
            "AIRLOCK_QUBES_GPG_KEY",
            "AIRLOCK_QUBES_GPG_KEY_URL",
            "https://keys.qubes-os.org/keys/qubes-release-4.3-signing-key.asc",
        ));
    }
    if kernel.is_none() {
        selected.extend([(
"AIRLOCK_QUBES_KERNEL_RPM",
"AIRLOCK_QUBES_KERNEL_URL",
"https://ftp.qubes-os.org/repo/yum/r4.3/current/dom0/fc41/rpm/kernel-qubes-vm-6.12.64-1.qubes.fc41.x86_64.rpm",
),(
"AIRLOCK_QUBES_KERNEL_MODULES_RPM",
"AIRLOCK_QUBES_KERNEL_MODULES_URL",
"https://ftp.qubes-os.org/repo/yum/r4.3/current/dom0/fc41/rpm/kernel-modules-6.12.64-1.qubes.fc41.x86_64.rpm",
)]);
    }
    if setting("AIRLOCK_QUBES_TEMPLATE_RPM", "").is_empty() {
        selected.push((
"AIRLOCK_QUBES_TEMPLATE_RPM",
"AIRLOCK_QUBES_TEMPLATE_URL",
"https://ftp.qubes-os.org/repo/yum/r4.3/templates-itl/rpm/qubes-template-fedora-43-xfce-4.3.0-202601041226.noarch.rpm",
));
    }
    for (key, url, default) in selected {
        let source = download(&setting(url, default))?;
        let guest = format!(
            "/var/cache/airlock/qubes-rpms/{name}",
            name = source
                .file_name()
                .context("cached filename")?
                .to_string_lossy()
        );
        let size = fs::metadata(&source)?.len().to_string();
        if context
            .remote(&["stat", "-c", "%s", &guest])
            .ok()
            .as_deref()
            != Some(&size)
        {
            let name = source
                .file_name()
                .and_then(|name| name.to_str())
                .context("cached filename")?;
            let mut command = vec!["sudo", "-n"];
            if let Some(service) = service {
                command.extend([service, "config", "bootstrap-assets"]);
            } else {
                command.push("airlock-qube-bootstrap");
            }
            command.extend(["cache", "--", name, &size]);
            files(
                context.connection(false)?.arg(support::join(&command)),
                Some(&source),
                &context.logs.join("vm-gui-cache-transfer.log"),
            )
            .context("guest cache transfer failed, publication may be unconfirmed")?;
        } else {
            // A retry may see a complete file left by an unconfirmed rename.
            context
                .remote(&["sudo", "-n", "sync", "/var/cache/airlock/qubes-rpms"])
                .context("guest cache entry visible but directory durability is unconfirmed")?;
        }
        overrides.insert(key.into(), guest);
    }
    Ok(overrides)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// An empty download cannot displace a cache entry, and readers keep the old bytes.
    #[test]
    fn cache_requires_complete_download() -> Result<()> {
        let cache = tempfile::tempdir()?;
        let path = cache.path().join("key");
        let partial = cache.path().join("key.part");
        let previous = cache.path().join("previous");
        fs::write(&path, "old")?;
        fs::hard_link(&path, &previous)?;
        fs::write(&partial, "")?;
        assert!(publish_download(&path, &partial).is_err());
        assert_eq!(fs::read(&path)?, b"old");
        fs::write(&partial, "new")?;
        publish_download(&path, &partial)?;
        assert_eq!(fs::read(path)?, b"new");
        assert_eq!(fs::read(previous)?, b"old");
        assert!(!partial.exists());
        Ok(())
    }
}
