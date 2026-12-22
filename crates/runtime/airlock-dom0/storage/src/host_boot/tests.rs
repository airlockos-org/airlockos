//! Boot selection must identify one exact system before storage assembly starts.

use super::boot_system;

/// Ambiguous roots and escaping specialisations cannot select a host generation.
#[test]
fn rejects_ambiguous_or_escaping_init_paths() {
    for cmdline in [
        "",
        "init=/bin/init",
        "init=/nix/store/../init",
        "init=/nix/store/a/b/init",
        "init=/nix/store/a/init init=/nix/store/b/init",
        "init=/nix/store/a/specialisation/../init",
        "init=/nix/store/a/specialisation/x/y/init",
    ] {
        assert!(boot_system(cmdline).is_err(), "{cmdline:?}");
    }
}

/// A specialisation remains part of the selected system identity.
#[test]
fn preserves_exact_selected_system() {
    for suffix in ["", "/specialisation/usb-lab"] {
        let system = format!("/nix/store/{hash}-system{suffix}", hash = "a".repeat(32));
        assert_eq!(
            boot_system(&format!("quiet init={system}/init")).unwrap(),
            system
        );
    }
}

/// Only mounts established by this attempt are unwound, even if one unmount fails.
#[test]
fn rollback_skips_failed_mounts_and_continues_past_cleanup_errors() -> anyhow::Result<()> {
    use std::path::Path;
    let mut mounts = super::Mounts::default();
    let base = Path::new("base");
    let overlay = Path::new("overlay");
    mounts.install(base, || Ok(()))?;
    mounts.install(overlay, || Ok(()))?;
    assert!(
        mounts
            .install(Path::new("busy"), || anyhow::bail!("busy"))
            .is_err()
    );
    let mut released = Vec::new();
    mounts.rollback(|path| {
        released.push(path.to_owned());
        anyhow::ensure!(path != overlay, "busy");
        Ok(())
    });
    assert_eq!(released, [overlay, base]);
    Ok(())
}

/// An incomplete overlay cannot supply the host init required for publication.
#[test]
fn requires_selected_init_inside_the_assembled_store() -> anyhow::Result<()> {
    let root = tempfile::tempdir()?;
    let system = "/nix/store/selected";
    let init = root.path().join("nix/store/selected/init");
    std::fs::create_dir_all(&init)?;
    assert!(super::require_init(root.path(), system).is_err());
    std::fs::remove_dir(&init)?;
    std::fs::write(&init, "init")?;
    super::require_init(root.path(), system)?;
    assert!(super::require_init(root.path(), "/nix/store/other").is_err());
    assert!(super::require_init(root.path(), "/nix/../nix/store/selected").is_err());
    Ok(())
}
