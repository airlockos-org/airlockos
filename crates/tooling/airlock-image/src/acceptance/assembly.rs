//! Stage the output link and input copies privately until the builder and final checks agree.
use super::*;

pub(super) struct ImageCommand {
    /// Exact command, excluding the optional CLI argument separator.
    command: Vec<OsString>,
    /// Argument replaced with a staging link during assembly.
    index: usize,
    /// Canonical publication location protected by the output lock.
    pub(super) target: PathBuf,
}

impl ImageCommand {
    pub(super) fn parse(command: &[OsString]) -> Result<Option<Self>> {
        if command.is_empty() {
            return Ok(None);
        }
        let command = if command[0] == "--" {
            &command[1..]
        } else {
            command
        };
        ensure!(
            command
                .first()
                .is_some_and(|arg| !arg.is_empty() && !arg.as_encoded_bytes().starts_with(b"-")),
            "image command needs an executable"
        );
        ensure!(
            !command
                .iter()
                .any(|arg| arg.as_encoded_bytes().starts_with(b"--out-link=")),
            "image command requires one separate --out-link argument"
        );
        let positions: Vec<_> = command
            .iter()
            .enumerate()
            .filter(|(_, word)| *word == "--out-link")
            .map(|(i, _)| i)
            .collect();
        ensure!(
            positions.len() == 1,
            "image command requires exactly one --out-link"
        );
        let target = PathBuf::from(
            command
                .get(positions[0] + 1)
                .context("image command needs --out-link value")?,
        );
        let name = target
            .file_name()
            .context("image output must name a file")?;
        let parent = target
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or(Path::new("."));
        fs::create_dir_all(parent)?;

        Ok(Some(Self {
            command: command.to_vec(),
            index: positions[0] + 1,
            target: fs::canonicalize(parent)?.join(name),
        }))
    }

    pub(super) fn assemble(&self, args: &Args, accepted: &cache::Accepted<'_>) -> Result<()> {
        let capture = accepted.capture();
        let captured = &capture.identity;
        let fingerprint = &capture.fingerprint;
        let final_link = &self.target;
        let _workspace_lock = args
            .usb_workspace
            .as_ref()
            .map(|path| -> Result<File> {
                fs::create_dir_all(path)?;
                lock(&path.join("build.lock"), "assemble USB image")
            })
            .transpose()?;
        let parent = args.cache_dir.join("snapshots");
        fs::create_dir_all(&parent)?;
        let snapshot = tempfile::Builder::new()
            .prefix(&format!("{fingerprint}-"))
            .tempdir_in(&parent)?;
        for (name, source) in [
            ("seed.tar.gz", &args.seed_archive),
            ("inputs.json", &args.manifest),
        ] {
            fs::copy(source, snapshot.path().join(name))?;
        }
        let matches = || -> Result<bool> {
            Ok(
                file_digest(&snapshot.path().join("seed.tar.gz"))? == captured.hashes.seed_archive
                    && file_digest(&snapshot.path().join("inputs.json"))?
                        == captured.hashes.manifest,
            )
        };
        ensure!(matches()?, "image input snapshot changed before assembly");

        let mut command = self.command.clone();
        let link_parent = final_link.parent().context("image output parent")?;
        let staging = tempfile::Builder::new()
            .prefix(".airlock-image-")
            .tempdir_in(link_parent)?;
        let temporary_link = staging.path().join("result");
        command[self.index] = temporary_link.as_os_str().into();
        println!("offline builder acceptance: assembling image");

        let status = Command::new(&command[0])
            .args(&command[1..])
            .env(
                "AIRLOCK_MACHINE_SEED_ARCHIVE",
                fs::canonicalize(snapshot.path().join("seed.tar.gz"))?,
            )
            .env(
                "AIRLOCK_MACHINE_OFFLINE_INPUTS",
                fs::canonicalize(snapshot.path().join("inputs.json"))?,
            )
            .status()?;
        ensure!(status.success(), "image assembly failed with {status}");

        capture.recheck(args, "during image assembly")?;
        ensure!(matches()?, "image input snapshot changed during assembly");
        ensure!(
            temporary_link.is_symlink(),
            "image builder returned no result link"
        );

        let result = fs::read_link(&temporary_link)?;
        let result: StorePath = result.to_str().context("non-UTF-8 image result")?.parse()?;
        let manifest = args
            .usb_workspace
            .as_ref()
            .map(|workspace| {
                usb_manifest::capture(args, captured, fingerprint, &result)
                    .map(|record| (workspace.join("manifest.json"), record))
            })
            .transpose()?;

        // Register the final link through Nix itself. Renaming its temporary link
        // would leave the indirect GC root pointing at a now-absent pathname.
        output(
            Command::new("nix-store")
                .arg("--store")
                .arg(&args.source_store_root)
                .arg("--add-root")
                .arg(final_link)
                .arg("--indirect")
                .arg("--realise")
                .arg(result.as_str()),
        )?;
        airlock_fs::sync_published_parent(final_link)?;
        ensure!(
            fs::read_link(final_link)? == Path::new(result.as_str()),
            "Nix published an unexpected image result"
        );

        if let Some((path, record)) = manifest {
            atomic_json(&path, &record)?;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn one_output_is_bound_to_the_staged_argument() -> Result<()> {
        let parse = |args: &str| {
            ImageCommand::parse(
                &args
                    .split_whitespace()
                    .map(OsString::from)
                    .collect::<Vec<_>>(),
            )
        };
        assert!(parse("")?.is_none());
        for invalid in [
            "--",
            "--out-link image",
            "builder --out-link",
            "builder --out-link=a",
            "builder --out-link a --out-link b",
        ] {
            assert!(parse(invalid).is_err(), "{invalid}");
        }
        let command = parse("-- builder --out-link result")?.unwrap();
        assert_eq!(command.command[command.index], "result");
        assert_eq!(command.target, fs::canonicalize(".")?.join("result"));
        Ok(())
    }
}
