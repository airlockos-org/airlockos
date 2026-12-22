//! Follow installed systemd units and their drop-ins inside the selected store view.
use super::*;
use std::collections::BTreeMap;

const DEPENDENCIES: &[&str] = &["Requires", "Wants", "BindsTo", "Requisite"];
const COMMANDS: &[&str] = &[
    "ExecStart",
    "ExecStartPre",
    "ExecStartPost",
    "ExecCondition",
    "ExecStop",
    "ExecStopPost",
    "ExecReload",
];

/// Merge in load order. A reset discards only earlier values of that directive.
fn settings(files: Vec<PathBuf>) -> Result<BTreeMap<String, Vec<String>>> {
    let mut values: BTreeMap<String, Vec<String>> = Default::default();
    for file in files {
        for line in fs::read_to_string(file)?.lines() {
            let Some((key, value)) = line.split_once('=') else {
                continue;
            };
            let key = key.trim();
            if COMMANDS.contains(&key) || DEPENDENCIES.contains(&key) {
                let values = values.entry(key.into()).or_default();
                if value.trim().is_empty() {
                    values.clear();
                } else {
                    values.push(value.trim().to_owned());
                }
            }
        }
    }
    Ok(values)
}

impl Inspector<'_> {
    /// Apply service drop-in resets before checking commands, then follow actual startup dependencies.
    pub(super) fn unit(&mut self, name: &str, required: bool) -> Result<()> {
        if self.visited_units.contains(name)
            || name.ends_with(".device")
            || name.ends_with(".mount")
        {
            return Ok(());
        }
        let directory = self.view.system.join("etc/systemd/system");
        let mut found = self.view.resolve(&directory.join(name));
        if found.is_err()
            && let Some((prefix, instance)) = name.split_once('@')
            && let Some((_, suffix)) = instance.rsplit_once('.')
        {
            found = self
                .view
                .resolve(&directory.join(format!("{prefix}@.{suffix}")));
        }
        let (logical, physical) = match found {
            Ok(value) => value,
            Err(error)
                if error
                    .downcast_ref::<RuntimePath>()
                    .is_some_and(|path| path.path == Path::new("/dev/null")) =>
            {
                return Ok(());
            }
            Err(error)
                if !required
                    && error
                        .downcast_ref::<std::io::Error>()
                        .is_some_and(|error| error.kind() == std::io::ErrorKind::NotFound) =>
            {
                self.report.deferred.insert(directory.join(name));
                return Ok(());
            }
            Err(error) => return Err(error).with_context(|| format!("startup unit {name}")),
        };
        self.visited_units.insert(name.into());
        ensure!(
            self.visited_units.len() < 10_000,
            "too many startup unit dependencies"
        );
        let files = self.unit_files(name, &logical, physical)?;
        for (key, values) in settings(files)? {
            if DEPENDENCIES.contains(&key.as_str()) {
                for dependency in values.iter().flat_map(|value| value.split_whitespace()) {
                    if dependency.contains('%') {
                        self.report.deferred.insert(directory.join(dependency));
                    } else {
                        self.unit(dependency, key != "Wants")?;
                    }
                }
            } else {
                for value in values {
                    self.unit_program(name, &key, &value)?;
                }
            }
        }
        Ok(())
    }

    fn unit_files(&self, name: &str, logical: &Path, physical: PathBuf) -> Result<Vec<PathBuf>> {
        let mut files = vec![physical];
        let canonical = logical
            .file_name()
            .and_then(|name| name.to_str())
            .context("unit filename")?;
        let mut names = vec![canonical, name];
        names.sort();
        names.dedup();
        for alias in names {
            let directory = self
                .view
                .system
                .join("etc/systemd/system")
                .join(format!("{alias}.d"));
            if let Ok((_, physical)) = self.view.resolve(&directory) {
                let mut entries = fs::read_dir(physical)?.collect::<std::io::Result<Vec<_>>>()?;
                entries.sort_by_key(|entry| entry.file_name());
                for entry in entries {
                    if entry
                        .path()
                        .extension()
                        .is_some_and(|extension| extension == "conf")
                    {
                        files.push(self.view.resolve(&directory.join(entry.file_name()))?.1);
                    }
                }
            }
        }
        Ok(files)
    }

    fn unit_program(&mut self, name: &str, key: &str, value: &str) -> Result<()> {
        let value = value.trim_start_matches(['-', '@', ':', '+', '!']);
        let Some(program) = value
            .split_whitespace()
            .next()
            .filter(|value| !value.is_empty())
        else {
            return Ok(());
        };
        let program = PathBuf::from(program.trim_matches('"'));
        if program.is_absolute() {
            self.executable(&program, &[])
                .with_context(|| format!("{name} {key}"))?;
        } else {
            let mut search = vec![self.view.system.join("sw/bin")];
            for checked in &self.report.checked {
                if checked.ends_with("lib/systemd/systemd") {
                    search.push(checked.parent().context("systemd helper directory")?.into());
                    search.push(
                        checked
                            .ancestors()
                            .nth(3)
                            .context("systemd package")?
                            .join("bin"),
                    );
                }
            }
            let path = search
                .iter()
                .map(|directory| directory.join(&program))
                .find(|path| self.view.resolve(path).is_ok())
                .with_context(|| {
                    format!(
                        "{name} {key}: missing service executable {}",
                        program.display()
                    )
                })?;
            self.executable(&path, &[])?;
        }
        Ok(())
    }
}

/// Later drop-ins can replace startup commands without discarding other phases or dependencies.
#[test]
fn reset_is_specific_to_the_directive() -> Result<()> {
    let temp = tempfile::tempdir()?;
    let main = temp.path().join("main.service");
    let drop_in = temp.path().join("override.conf");
    fs::write(
        &main,
        "ExecStart=/old\nExecStop=/stop\nRequires=other.service\n",
    )?;
    fs::write(
        &drop_in,
        "ExecStart=\nExecStart=/new\nExecStartPost=/check\n",
    )?;
    let result = settings(vec![main, drop_in])?;
    assert_eq!(result["ExecStart"], ["/new"]);
    assert_eq!(result["ExecStartPost"], ["/check"]);
    assert_eq!(result["ExecStop"], ["/stop"]);
    assert_eq!(result["Requires"], ["other.service"]);
    Ok(())
}
