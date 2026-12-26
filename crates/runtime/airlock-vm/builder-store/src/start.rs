//! Build the immutable registration first, then attach private output and publish readiness.

use super::{
    Role, atomic, base, command, directory,
    mounts::{Journal, Layout, ensure_unmounted},
    paths, text,
};
use airlock_nix_core::builder_store::Ready;
use anyhow::{Context, Result, anyhow, ensure};
use std::fs;

pub(super) fn start(
    layout: &Layout<'_>,
    role: Role,
    user: &str,
    store_device: &str,
    blob_device: &str,
    nix_store: &str,
) -> Result<()> {
    let mut journal = layout.begin()?;
    ensure!(
        !blob_device.contains([',', '\n', '\r']),
        "invalid builder blob device"
    );
    let uid = command("id", &["-u", "--", user], None)?.trim().parse()?;
    let gid = command("id", &["-g", "--", user], None)?.trim().parse()?;
    let result = (|| {
        journal.mount(
            &layout.pool,
            &[
                "-t",
                "erofs",
                "-o",
                &format!("ro,nodev,nosuid,device={blob_device}"),
                store_device,
            ],
        )?;
        let (identity, registration) = base::identity(&layout.pool.join(".airlock-builder"))?;
        let identity = base::record_base(layout.state, role, identity)?;
        import_lower(layout, &mut journal, nix_store, registration)?;
        paths::prepare_upper(layout.state, uid, gid)?;
        let uri = attach_upper(layout, &mut journal)?;
        atomic(
            &layout.ready(),
            &Ready {
                role,
                identity,
                uri,
                mounts: journal.completed()?,
            },
        )
    })();
    if let Err(error) = result {
        return match journal.rollback() {
            Ok(()) => Err(error),
            Err(cleanup) => Err(anyhow!(
                "{error:#}; builder cleanup also failed: {cleanup:#}"
            )),
        };
    }
    Ok(())
}

/// Rebuild the database on each start so clones cannot inherit unapproved rows.
fn import_lower(
    layout: &Layout<'_>,
    journal: &mut Journal<'_>,
    nix_store: &str,
    registration: Vec<u8>,
) -> Result<()> {
    let db = &layout.database;
    directory(db.parent().context("missing database parent")?)?;
    match fs::symlink_metadata(db) {
        Ok(metadata) => {
            ensure!(metadata.is_dir(), "invalid lower Nix database directory");
            ensure_unmounted(db)?;
            fs::remove_dir_all(db)?;
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
        Err(error) => return Err(error.into()),
    }
    let scaffold = layout.runtime.join("lower-scaffold");
    directory(&scaffold.join(".links"))?;
    journal.mount(&layout.lower_store, &[
        "-t", "overlay", "overlay", "-o",
        &format!(
            "ro,nodev,nosuid,index=off,metacopy=off,redirect_dir=nofollow,lowerdir={pool}:{links}",
            pool=text(&layout.pool)?, links=text(&scaffold)?
        ),
    ])?;
    command(
        nix_store,
        &[
            "--store",
            text(&layout.lower)?,
            "--option",
            "build-users-group",
            "",
            "--load-db",
        ],
        Some(registration),
    )?;
    journal.mount(db, &["--bind", text(db)?])?;
    command("mount", &["-o", "remount,bind,ro", text(db)?], None)?;
    ensure!(
        rustix::fs::statvfs(db)?
            .f_flag
            .contains(rustix::fs::StatVfsMountFlags::RDONLY),
        "builder registration database is still writable"
    );
    Ok(())
}

fn attach_upper(layout: &Layout<'_>, journal: &mut Journal<'_>) -> Result<String> {
    let upper = layout.state.join("upper");
    journal.mount(&layout.merged_store, &[
        "-t", "overlay", "overlay", "-o",
        &format!(
            "nodev,nosuid,index=off,metacopy=off,redirect_dir=nofollow,lowerdir={lower},upperdir={upper},workdir={work}",
            lower=text(&layout.lower_store)?, upper=text(&upper)?, work=text(&layout.state.join("work"))?
        ),
    ])?;
    let lower_uri = format!(
        "local?root={root}&read-only=true",
        root = text(&layout.lower)?
    );
    Ok(format!(
        "local-overlay://?root={merged}&lower-store={lower}&upper-layer={upper}",
        merged = encode(text(&layout.state.join("merged"))?),
        lower = encode(&lower_uri),
        upper = encode(text(&upper)?)
    ))
}

fn encode(value: &str) -> String {
    value
        .bytes()
        .map(|b| {
            if b.is_ascii_alphanumeric() || b"-._~".contains(&b) {
                char::from(b).to_string()
            } else {
                format!("%{b:02X}")
            }
        })
        .collect()
}
