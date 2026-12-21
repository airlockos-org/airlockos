//! Bounded transport for configuration records shared by dom0 and guest receivers.

use anyhow::{Context, Result, ensure};
use std::{
    collections::BTreeSet,
    fs::{File, OpenOptions},
    path::{Component, Path},
};

/// Maximum size of the received tar and its aggregate extracted contents.
pub const ARCHIVE_LIMIT: u64 = 8 * 1024 * 1024 * 1024;

/// Extract only explicitly allowed regular files into a private scratch directory.
/// The caller owns the directory and supplies trusted names, flat for dom0 or
/// nested for guest records. Discard all partial output if any check fails.
pub fn unpack(
    source: &Path,
    destination: &Path,
    allowed: &[&str],
    required: &[&str],
) -> Result<()> {
    let input = File::open(source)?;
    ensure!(
        input.metadata()?.len() <= ARCHIVE_LIMIT,
        "configuration archive exceeds its size limit"
    );
    let mut archive = tar::Archive::new(input);
    let mut seen = BTreeSet::new();
    let mut total = 0u64;
    for entry in archive.entries()? {
        let mut entry = entry?;
        let member = entry.path()?.into_owned();
        let member = member.to_str().context("non-UTF-8 configuration member")?;
        ensure!(
            allowed.contains(&member),
            "unexpected configuration tar member: {member}"
        );
        ensure!(
            seen.insert(member.to_owned()),
            "duplicate configuration tar member: {member}"
        );
        ensure!(
            entry.header().entry_type().is_file(),
            "configuration tar member is not a regular file: {member}"
        );
        total = total
            .checked_add(entry.size())
            .context("archive size overflow")?;
        ensure!(
            total <= ARCHIVE_LIMIT,
            "configuration contents exceed size limit"
        );
        let path = Path::new(member);
        ensure!(
            path.components()
                .all(|part| matches!(part, Component::Normal(_))),
            "invalid configuration member path"
        );
        if let Some(parent) = path
            .parent()
            .filter(|parent| !parent.as_os_str().is_empty())
        {
            std::fs::create_dir_all(destination.join(parent))?;
        }
        let mut output = OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(destination.join(member))?;
        std::io::copy(&mut entry, &mut output)?;
    }
    ensure!(
        required.iter().all(|member| seen.contains(*member)),
        "configuration tar is missing required members"
    );
    Ok(())
}

#[test]
fn nested_member_requires_explicit_admission_and_exclusive_creation() -> Result<()> {
    let temp = tempfile::tempdir()?;
    let archive = temp.path().join("input.tar");
    let mut tar = tar::Builder::new(File::create(&archive)?);
    let mut header = tar::Header::new_gnu();
    header.set_size(1);
    header.set_cksum();
    let member = "host/result.json";
    tar.append_data(&mut header, member, &b"1"[..])?;
    tar.finish()?;
    drop(tar);
    let extract = |allowed: &[&str]| unpack(&archive, temp.path(), allowed, allowed);
    assert!(extract(&["result.json"]).is_err());
    extract(&[member])?;
    assert!(extract(&[member]).is_err());
    assert_eq!(std::fs::read(temp.path().join(member))?, b"1");
    Ok(())
}
