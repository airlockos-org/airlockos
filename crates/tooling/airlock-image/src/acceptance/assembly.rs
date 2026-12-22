//! Stage the output link and input copies privately until the builder and final checks agree.
use super::*;

pub(super) struct ImageCommand {
    /// Exact command, excluding the optional CLI argument separator.
    command: Vec<OsString>,
    /// Argument replaced with a staging link during assembly.
    index: usize,
    /// Canonical publication location protected by the output lock.
    target: PathBuf,
    // Exclusive ownership extends through the final report.
    _lock: lock::Lock,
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
                .any(|arg| arg.as_encoded_bytes().starts_with(b"--out-link=")
                    || arg.as_encoded_bytes().starts_with(b"-o")),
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

        let parent = fs::canonicalize(parent)?;
        let target = parent.join(name);
        let key = digest(target.as_os_str().as_encoded_bytes());
        let guard = lock(
            &parent.join(format!(".airlock-image-{key}.lock")),
            &format!("publish checked image at {path}", path = target.display()),
        )?;

        Ok(Some(Self {
            command: command.to_vec(),
            index: positions[0] + 1,
            target,
            _lock: guard,
        }))
    }

    pub(super) fn assemble(&self, args: &Args, accepted: &cache::Accepted<'_>) -> Result<()> {
        let capture = accepted.capture();
        let _workspace_lock = args
            .usb_workspace
            .as_ref()
            .map(|path| -> Result<lock::Lock> {
                fs::create_dir_all(path)?;
                lock(&path.join("build.lock"), "assemble USB image")
            })
            .transpose()?;
        let link_parent = self.target.parent().context("image output parent")?;
        let staging = tempfile::Builder::new()
            .prefix(".airlock-image-")
            .tempdir_in(link_parent)?;
        let temporary_link = staging.path().join("result");
        let result = self.build(args, capture, &temporary_link)?;
        self.publish(args, capture, &result)
    }

    fn build(&self, args: &Args, capture: &Capture, temporary_link: &Path) -> Result<StorePath> {
        let parent = args.cache_dir.join("snapshots");
        fs::create_dir_all(&parent)?;
        let snapshot = tempfile::Builder::new()
            .prefix(&format!("{key}-", key = capture.fingerprint))
            .tempdir_in(parent)?;
        let seed = snapshot.path().join("seed.tar.gz");
        let manifest = snapshot.path().join("inputs.json");
        fs::copy(&args.seed_archive, &seed)?;
        fs::copy(&args.manifest, &manifest)?;
        let check = |when: &str| -> Result<()> {
            ensure!(
                file_digest(&seed)? == capture.identity.hashes.seed_archive
                    && file_digest(&manifest)? == capture.identity.hashes.manifest,
                "image input snapshot changed {when} assembly"
            );
            Ok(())
        };
        check("before")?;
        println!("offline builder acceptance: assembling image");
        crate::support::run(
            Command::new(&self.command[0])
                .args(&self.command[1..self.index])
                .arg(temporary_link)
                .args(&self.command[self.index + 1..])
                .env("AIRLOCK_MACHINE_SEED_ARCHIVE", &seed)
                .env("AIRLOCK_MACHINE_OFFLINE_INPUTS", &manifest),
        )
        .context("image assembly failed")?;

        capture.recheck(args, "during image assembly")?;
        check("during")?;
        let result =
            fs::read_link(temporary_link).context("image builder returned no result link")?;
        Ok(result.to_str().context("non-UTF-8 image result")?.parse()?)
    }

    fn publish(&self, args: &Args, capture: &Capture, result: &StorePath) -> Result<()> {
        let final_link = &self.target;
        let manifest = args
            .usb_workspace
            .as_ref()
            .map(|workspace| {
                usb_manifest::capture(args, &capture.identity, &capture.fingerprint, result)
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
            atomic_json(&path, &record).context(
                "Nix published the image but its workspace inventory could not be confirmed",
            )?;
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
            "builder -o other --out-link a",
        ] {
            assert!(parse(invalid).is_err(), "{invalid}");
        }
        let output = tempfile::tempdir()?;
        let result = output.path().join("result");
        let args = [
            OsString::from("--"),
            "builder".into(),
            "--out-link".into(),
            result.clone().into_os_string(),
        ];
        let command = ImageCommand::parse(&args)?.unwrap();
        assert_eq!(command.command[command.index], result);
        assert_eq!(
            command.target,
            fs::canonicalize(output.path())?.join("result")
        );
        assert!(ImageCommand::parse(&args).is_err());
        drop(command);
        assert!(ImageCommand::parse(&args)?.is_some());
        Ok(())
    }
}
