//! Validate the full local closure before asking the guest which paths it lacks.

use super::*;

pub(super) fn resolve(roots: BTreeSet<&StorePath>) -> Result<BTreeSet<StorePath>> {
    let reply = support::text(
        Command::new("nix-store")
            .arg("-qR")
            .args(roots.iter().map(|p| p.as_str())),
    )?;
    checked(&roots, &reply)
}

fn checked(roots: &BTreeSet<&StorePath>, reply: &str) -> Result<BTreeSet<StorePath>> {
    let closure = reply
        .lines()
        .map(str::parse::<StorePath>)
        .collect::<airlock_nix_core::Result<BTreeSet<_>>>()?;
    ensure!(
        !roots.is_empty() && roots.iter().all(|p| closure.contains(*p)),
        "local closure does not contain every selected root"
    );
    Ok(closure)
}

/// Only accept missing objects from the requested batch. A remote failure must
/// stop the import instead of being interpreted as an empty destination store.
fn missing_paths(batch: &[&StorePath], reply: &str) -> Result<BTreeSet<StorePath>> {
    let mut missing = BTreeSet::new();
    for line in reply.lines() {
        let path = line.parse::<StorePath>()?;
        ensure!(
            batch.contains(&&path) && missing.insert(path),
            "unexpected missing store path"
        );
    }
    Ok(missing)
}

fn query_missing(context: &Context, closure: &BTreeSet<StorePath>) -> Result<BTreeSet<StorePath>> {
    let paths = closure.iter().collect::<Vec<_>>();
    let mut missing = BTreeSet::new();
    // Bound SSH command length even with maximum-sized Nix object names.
    for batch in paths.chunks(128) {
        let mut command = vec![
            "sudo",
            "-n",
            "nix-store",
            "--check-validity",
            "--print-invalid",
        ];
        command.extend(batch.iter().map(|path| path.as_str()));
        missing.extend(missing_paths(batch, &context.remote(&command)?)?);
    }
    Ok(missing)
}

pub(super) fn import_missing(context: &Context, closure: &BTreeSet<StorePath>) -> Result<usize> {
    let missing = query_missing(context, closure)?;
    if !missing.is_empty() {
        let export = context.logs.join("vm-gui-warm-export.nar");
        files(
            Command::new("nix-store")
                .arg("--export")
                .args(missing.iter().map(|path| path.as_str())),
            None,
            &export,
        )?;
        let mut import = context.connection(false)?;
        import.arg("sudo -n nix-store --import");
        files(
            &mut import,
            Some(&export),
            &context.logs.join("vm-gui-warm-import.log"),
        )?;
        ensure!(
            query_missing(context, closure)?.is_empty(),
            "warm import left unregistered store objects"
        );
        fs::remove_file(export)?;
    }

    Ok(missing.len())
}

#[test]
fn remote_store_reply_cannot_expand_the_export() -> Result<()> {
    let path: StorePath = "/nix/store/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa-item".parse()?;
    let batch = [&path];
    assert!(missing_paths(&batch, "")?.is_empty());
    assert!(missing_paths(&batch, path.as_str())?.contains(&path));
    assert!(missing_paths(&batch, &format!("{path}\n{path}")).is_err());
    assert!(missing_paths(&batch, &format!("{path}-other")).is_err());
    assert!(missing_paths(&batch, "unavailable").is_err());
    Ok(())
}

#[test]
fn closure_requires_every_requested_root() -> Result<()> {
    let path: StorePath = "/nix/store/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa-item".parse()?;
    let roots = BTreeSet::from([&path]);
    assert!(checked(&roots, "").is_err());
    assert!(checked(&roots, &format!("{path}-other")).is_err());
    assert!(checked(&roots, path.as_str()).is_ok());
    Ok(())
}
