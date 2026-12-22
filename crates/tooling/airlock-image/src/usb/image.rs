//! Capture the result coordinate once. A later change to the link cannot
//! select bytes from one output while supplying another output's authority.
use airlock_nix_core::store_path::StorePath;
use anyhow::{Context, Result, ensure};
use rustix::fs::{CWD, Mode, OFlags, ResolveFlags, openat2};
use std::{
    fs::{self, File},
    path::{Path, PathBuf},
};

pub(crate) struct Publication {
    // Logical output as reported to the owner of the waiting build.
    pub(crate) output: String,
    // Canonical image selected within that output.
    pub(crate) path: PathBuf,
    // Retain this descriptor through inspection, hashing and copying.
    pub(crate) file: File,
}

impl Publication {
    pub(crate) fn open(link: &Path, nix_root: Option<&Path>) -> Result<Self> {
        let coordinate = match fs::read_link(link) {
            Ok(path) => path,
            Err(error) if error.kind() == std::io::ErrorKind::InvalidInput => {
                fs::canonicalize(link)?
            }
            Err(error) => return Err(error.into()),
        };
        let output = coordinate
            .to_str()
            .context("non-UTF-8 image publication")?
            .to_owned();
        let result = if coordinate.starts_with("/nix/store") {
            let store: StorePath = output.parse()?;
            let root = fs::canonicalize(nix_root.unwrap_or(Path::new("/")))?;
            // A redirect at the object root would change the identity of the output.
            root.join(store.as_str().trim_start_matches('/'))
        } else {
            fs::canonicalize(
                link.parent()
                    .context("missing result parent")?
                    .join(coordinate),
            )?
        };
        let path = result_image(&result)?;
        let file: File = openat2(
            CWD,
            &path,
            OFlags::RDONLY | OFlags::CLOEXEC | OFlags::NONBLOCK,
            Mode::empty(),
            ResolveFlags::NO_SYMLINKS,
        )?
        .into();
        ensure!(
            file.metadata()?.is_file(),
            "published image must be a regular file"
        );
        Ok(Self { output, path, file })
    }
}

pub(crate) fn result_image(result: &Path) -> Result<PathBuf> {
    let kind = result.symlink_metadata()?.file_type();
    if kind.is_file() && result.extension().is_some_and(|e| e == "img") {
        return Ok(result.to_owned());
    }
    ensure!(kind.is_dir(), "Expected an image file or output directory");
    let mut image = None;
    for entry in fs::read_dir(result)? {
        let path = entry?.path();
        if path.extension().is_none_or(|e| e != "img") {
            continue;
        }
        let canonical = fs::canonicalize(path)?;
        ensure!(
            canonical.starts_with(result) && canonical.metadata()?.is_file(),
            "Invalid image in the selected build output"
        );
        ensure!(
            image.is_none(),
            "Multiple raw images in the selected build output"
        );
        image = Some(canonical);
    }
    image.with_context(|| format!("No raw .img under {output}", output = result.display()))
}
