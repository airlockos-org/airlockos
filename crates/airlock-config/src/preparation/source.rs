//! Capture tracked edits and each submodule's identity alongside the files they describe.
use super::{Result, digest, output};
use airlock_nix_core::configuration::CapturedSource;
use std::{collections::BTreeMap, fs, io::Write, path::Path, process::Command};

/// The metadata and its serialized digest come from the same Git observation.
pub(super) struct Capture {
    /// Identity of the top-level checkout, used in the preparation receipt.
    pub metadata: CapturedSource,
    /// Tracked bytes and each nested airlock-source.json before running the emitter.
    pub files: BTreeMap<String, String>,
}

/// Read Git metadata without including ignored editor or build output in the artifact.
fn git(source: &Path, args: &[&str]) -> Result<Vec<u8>> {
    output(Command::new("git").arg("-C").arg(source).args(args))
}

/// Copy indexed source files and recursively capture initialized Git submodules.
/// Working edits to tracked files are included; deleted files and ignored output are omitted.
pub(super) fn snapshot(source: &Path, destination: &Path) -> Result<Capture> {
    let entries = git(source, &["ls-files", "--stage", "-z", "--", "."])?;
    let mut files = BTreeMap::new();
    for entry in entries
        .split(|byte| *byte == 0)
        .filter(|part| !part.is_empty())
    {
        let entry = std::str::from_utf8(entry)?;
        let (metadata, name) = entry.split_once('\t').ok_or("invalid Git index entry")?;
        let mode = metadata
            .split_whitespace()
            .next()
            .ok_or("missing Git file mode")?;
        let from = source.join(name);
        let to = destination.join(name);
        if mode == "160000" {
            fs::create_dir_all(&to)?;
            for (child, hash) in snapshot(&from, &to)?.files {
                files.insert(format!("{name}/{child}"), hash);
            }
            continue;
        }
        let metadata = match fs::symlink_metadata(&from) {
            Ok(metadata) => metadata,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => continue,
            Err(error) => return Err(error.into()),
        };

        fs::create_dir_all(to.parent().ok_or("source file lacks parent")?)?;
        if metadata.file_type().is_symlink() {
            std::os::unix::fs::symlink(fs::read_link(&from)?, &to)?;
        } else if metadata.is_file() {
            fs::copy(&from, &to)?;
        } else {
            return Err(format!("unsupported tracked file {name}").into());
        }
        files.insert(name.to_owned(), digest(&to)?);
    }

    let head = String::from_utf8(git(source, &["show", "-s", "--format=%H %ct", "HEAD"])?)?;
    let (revision, timestamp) = head
        .trim()
        .split_once(' ')
        .ok_or("missing Git source identity")?;
    let metadata = CapturedSource {
        revision: revision.parse()?,
        timestamp: Some(timestamp.parse()?),
        dirty: Some(!git(source, &["status", "--porcelain", "--untracked-files=no"])?.is_empty()),
    };
    let path = destination.join("airlock-source.json");
    let bytes = serde_json::to_vec_pretty(&serde_json::to_value(&metadata)?)?;
    fs::File::create_new(&path)?.write_all(&bytes)?;
    files.insert("airlock-source.json".into(), digest(&path)?);

    Ok(Capture { metadata, files })
}
