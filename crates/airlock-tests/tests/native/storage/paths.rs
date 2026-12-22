use super::*;

/// Maintenance refuses redirected directories and leaves unrelated bytes intact.
#[test]
fn directory_symlinks_cannot_redirect_maintenance() -> Result<()> {
    for operation in ["gc", "recover"] {
        let store = Store::new()?;
        store.run(&["pool", "status", "--pool-root", store.pool_text()])?;
        let outside = store.temporary.path().join("outside");
        let generation = outside.join("generations/1");
        fs::create_dir_all(&generation)?;
        fs::write(generation.join("sentinel"), b"preserve outside bytes")?;
        std::os::unix::fs::symlink(&outside, store.pool.join("domains/redirect"))?;

        assert!(
            !common::run(
                &mut store.command(&["pool", operation, "--pool-root", store.pool_text()]),
                None
            )?
            .status
            .success()
        );
        assert_eq!(
            fs::read(generation.join("sentinel"))?,
            b"preserve outside bytes"
        );
    }
    Ok(())
}

/// Initialization validates existing paths before creating pool metadata or directories.
#[test]
fn initialization_rejects_symlinks_before_creating_directories() -> Result<()> {
    let store = Store::new()?;
    let outside = store.temporary.path().join("outside");
    fs::create_dir(&outside)?;
    fs::create_dir(&store.pool)?;
    std::os::unix::fs::symlink(&outside, store.pool.join("objects"))?;
    assert!(
        !common::run(
            &mut store.command(&["pool", "status", "--pool-root", store.pool_text()]),
            None
        )?
        .status
        .success()
    );
    assert_eq!(fs::read_dir(outside)?.count(), 0);
    assert!(!store.pool.join("MANIFEST.json").exists());
    Ok(())
}
