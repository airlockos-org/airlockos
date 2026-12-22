//! Build exactly one requested flake output and record inspected results, including failures.

use super::super::io::Tool;
use super::*;
use crate::process::Files;

fn single_output(text: &str) -> Result<&str> {
    let mut lines = text.lines().filter(|line| !line.trim().is_empty());
    let output = lines.next().context("build did not print an output path")?;
    ensure!(
        lines.next().is_none() && Path::new(output).is_absolute(),
        "expected exactly one absolute build output"
    );
    Ok(output)
}

impl Resolver<'_> {
    pub(super) fn build(
        &mut self,
        target: &Source<'_>,
        attr: &str,
        subpath: &str,
    ) -> Result<PathBuf> {
        let (kind, owner, schema) = target.identity();
        let family = schema.family();
        let label = match schema {
            SourceBuildSchema::Template => owner.to_owned(),
            SourceBuildSchema::LinuxDomain => format!("{owner}-{kind}"),
            SourceBuildSchema::System => kind.to_owned(),
        };
        let stem = format!("config-apply-{family}-build-{label}", label = safe(&label));
        let log = self.operation.file(&format!("{stem}.log"));
        let output = self.operation.file(&format!("{stem}.stdout"));
        let mut args = [
            "--extra-experimental-features",
            "nix-command",
            "--extra-experimental-features",
            "flakes",
            "build",
            "--impure",
            "--no-write-lock-file",
            "--no-link",
            "--print-out-paths",
            "--show-trace",
        ]
        .map(Into::into)
        .to_vec();
        match io::setting("AIRLOCK_CONFIG_APPLY_NIX_OFFLINE", "1").as_str() {
            "1" | "true" | "yes" => args.push("--offline".into()),
            "0" | "false" | "no" => {}
            _ => bail!("unsupported AIRLOCK_CONFIG_APPLY_NIX_OFFLINE value"),
        }
        args.push(format!("path:{worktree}#{attr}", worktree = self.worktree.display()).into());
        let result = self.operation.transfer(
            Tool::Nix,
            &args,
            Files {
                input: None,
                output: &output,
                errors: &log,
                limit: 16 * 1024 * 1024,
            },
            &[],
        );

        // Never reuse the output from an earlier attempt after a failed launch.
        let selected =
            result.and_then(|()| Ok(single_output(&fs::read_to_string(&output)?)?.to_owned()));
        let output_path = selected.as_deref().unwrap_or_default();
        let mut source = PathBuf::from(output_path);
        if !output_path.is_empty() && !subpath.is_empty() {
            source.push(subpath);
        }
        let (output_path, result) = match selected {
            Ok(path) => (path, target.check(&physical(&source))),
            Err(error) => (String::new(), Err(error)),
        };
        let record = BuildObservation {
            attr: attr.into(),
            subpath: subpath.into(),
            status: if result.is_ok() {
                CheckStatus::Passed
            } else {
                CheckStatus::Failed
            },
            output_path,
            source_path: source.clone(),
            log,
            template: (schema == SourceBuildSchema::Template).then(|| owner.into()),
            domain: (schema == SourceBuildSchema::LinuxDomain).then(|| owner.into()),
            component: (schema != SourceBuildSchema::Template).then(|| kind.into()),
        };

        self.record(schema, record)?;
        result?;
        Ok(source)
    }

    fn record(&mut self, schema: SourceBuildSchema, record: BuildObservation) -> Result<()> {
        let family = schema.family();
        let log = record.log.clone();
        let output_path = record.output_path.clone();
        let receipt = self
            .operation
            .file(&format!("config-apply-{family}-builds.json"));
        let builds = self
            .reports
            .iter_mut()
            .find(|report| report.schema == schema)
            .context("unknown source build family")?;
        builds.builds.push(record);
        io::save(&receipt, builds)?;
        let mut combined = fs::OpenOptions::new().append(true).open(
            self.operation
                .file(&format!("config-apply-{family}-builds.log")),
        )?;
        use std::io::Write;
        combined.write_all(&fs::read(&log)?)?;
        combined.write_all(output_path.as_bytes())?;

        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn never_choose_between_multiple_outputs() {
        assert_eq!(single_output("/one\n").unwrap(), "/one");
        for output in ["", "relative", "/one\n/two", "/one\n/one"] {
            assert!(single_output(output).is_err());
        }
    }
}
