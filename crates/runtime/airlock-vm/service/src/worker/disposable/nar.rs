//! Stream the canonical Nix archive for an immutable store path. This writer
//! runs only in the disposable. The controller still checks each registered
//! length and SHA-256 digest before handing any archive to Nix.
use anyhow::{Result, ensure};
use std::{
    fs,
    io::{self, Read, Write},
    os::unix::{ffi::OsStrExt, fs::PermissionsExt},
    path::Path,
};

/// NAR strings and file contents are length-prefixed and padded to eight bytes.
fn padding(out: &mut impl Write, len: u64) -> io::Result<()> {
    out.write_all(&[0; 8][..(len.wrapping_neg() % 8) as usize])
}

fn string(out: &mut impl Write, bytes: &[u8]) -> io::Result<()> {
    let len = bytes.len() as u64;
    out.write_all(&len.to_le_bytes())?;
    out.write_all(bytes)?;
    padding(out, len)
}

/// Preserve raw Unix names and link targets. A store symlink is data, including
/// when it points at a directory or does not resolve in the worker's namespace.
fn node(out: &mut impl Write, path: &Path, depth: usize) -> Result<()> {
    ensure!(depth <= 256, "worker archive nesting limit exceeded");
    let info = path.symlink_metadata()?;
    string(out, b"(")?;
    string(out, b"type")?;
    if info.is_dir() {
        string(out, b"directory")?;
        let mut names = fs::read_dir(path)?
            .map(|entry| entry.map(|entry| entry.file_name()))
            .collect::<io::Result<Vec<_>>>()?;
        names.sort_unstable();
        for name in names {
            string(out, b"entry")?;
            string(out, b"(")?;
            string(out, b"name")?;
            string(out, name.as_bytes())?;
            string(out, b"node")?;
            node(out, &path.join(name), depth + 1)?;
            string(out, b")")?;
        }
    } else if info.is_symlink() {
        string(out, b"symlink")?;
        string(out, b"target")?;
        string(out, fs::read_link(path)?.as_os_str().as_bytes())?;
    } else {
        ensure!(info.is_file(), "unsupported worker archive entry");
        string(out, b"regular")?;
        if info.permissions().mode() & 0o100 != 0 {
            string(out, b"executable")?;
            string(out, b"")?;
        }
        string(out, b"contents")?;
        out.write_all(&info.len().to_le_bytes())?;
        let mut contents = fs::File::open(path)?.take(info.len());
        ensure!(
            io::copy(&mut contents, out)? == info.len(),
            "short worker file"
        );
        padding(out, info.len())?;
    }
    string(out, b")")?;
    Ok(())
}

pub(super) fn dump(out: &mut impl Write, path: &Path) -> Result<()> {
    string(out, b"nix-archive-1")?;
    node(out, path, 0)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{
        ffi::OsStr,
        os::unix::{fs::symlink, net::UnixListener},
        process::Command,
    };

    #[test]
    fn refuses_special_files() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let _socket = UnixListener::bind(dir.path().join("socket"))?;
        assert!(dump(&mut io::sink(), dir.path()).is_err());
        Ok(())
    }

    #[test]
    #[ignore = "requires nix-store on PATH"]
    fn matches_nix_for_mixed_trees_and_concatenated_archives() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let root = dir.path();
        let link = root.join("link");
        symlink("../outside", &link)?;
        fs::create_dir(root.join("empty"))?;
        let file = root.join(OsStr::from_bytes(b"binary-\\xff"));
        fs::write(&file, [42; 131_073])?;
        fs::set_permissions(&file, fs::Permissions::from_mode(0o755))?;
        for size in 0..=8 {
            fs::write(root.join(format!("padding-{size}")), vec![1; size])?;
        }
        let mut actual = Vec::new();
        let mut expected = Vec::new();
        for path in [root, file.as_path(), link.as_path()] {
            dump(&mut actual, path)?;
            let output = Command::new("nix-store").arg("--dump").arg(path).output()?;
            ensure!(output.status.success(), "reference dump failed");
            expected.extend(output.stdout);
            ensure!(
                actual == expected,
                "archive differs from Nix at {}",
                path.display()
            );
        }
        Ok(())
    }
}
