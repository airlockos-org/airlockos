//! Inspect only the loader metadata reported by the selected readelf tool.
//! Do not search the build host's library cache or environment.
use super::*;

#[derive(Default)]
struct Dependencies {
    // Absolute load interpreter, when the file declares one.
    interpreter: Option<PathBuf>,
    // Required libraries in declaration order.
    needed: Vec<String>,
    // Legacy RPATH applies transitively unless RUNPATH overrides it.
    rpath: Vec<PathBuf>,
    // RUNPATH applies only to direct dependencies.
    runpath: Option<Vec<PathBuf>>,
}

impl Dependencies {
    fn parse(logical: &Path, listing: &str) -> Result<Self> {
        let mut dependencies = Self::default();
        let parent = logical
            .parent()
            .context("executable directory")?
            .to_string_lossy();
        for line in listing.lines() {
            if let Some((_, value)) = line.split_once("Requesting program interpreter: ") {
                let interpreter =
                    PathBuf::from(value.trim().strip_suffix(']').context("ELF interpreter")?);
                ensure!(
                    interpreter.is_absolute() && dependencies.interpreter.is_none(),
                    "invalid ELF interpreter"
                );
                dependencies.interpreter = Some(interpreter);
                continue;
            }
            let paths = if line.contains("(RUNPATH)") {
                dependencies.runpath.get_or_insert_with(Vec::new)
            } else if line.contains("(RPATH)") {
                &mut dependencies.rpath
            } else if line.contains("(NEEDED)") {
                let name = bracketed(line)?;
                ensure!(
                    !name.is_empty() && (!name.contains('/') || Path::new(name).is_absolute()),
                    "invalid library name: {name}"
                );
                dependencies.needed.push(name.to_owned());
                continue;
            } else {
                continue;
            };
            // Empty search segments are not a source of guest dependencies.
            // In particular never substitute the build process's working directory.
            for raw in bracketed(line)?.split(':').filter(|path| !path.is_empty()) {
                let directory = raw
                    .replace("${ORIGIN}", &parent)
                    .replace("$ORIGIN", &parent);
                ensure!(
                    directory.starts_with('/') && !directory.contains('$'),
                    "unsupported dynamic library search path: {directory}"
                );
                paths.push(directory.into());
            }
        }
        Ok(dependencies)
    }

    fn search(&self, inherited: &[PathBuf]) -> (Vec<PathBuf>, Vec<PathBuf>) {
        let mut transitive = Vec::new();
        if self.runpath.is_none() {
            transitive.extend_from_slice(&self.rpath);
        }
        transitive.extend_from_slice(inherited);
        if let Some(parent) = self.interpreter.as_deref().and_then(Path::parent) {
            transitive.push(parent.to_owned());
        }
        // Keep the first occurrence and prevent dependency cycles from growing the path list.
        let mut seen = BTreeSet::new();
        transitive.retain(|path| seen.insert(path.clone()));
        let mut direct = self.runpath.clone().unwrap_or_default();
        direct.extend_from_slice(&transitive);
        (direct, transitive)
    }
}

fn bracketed(line: &str) -> Result<&str> {
    line.split_once('[')
        .and_then(|(_, value)| value.split_once(']'))
        .map(|(value, _)| value)
        .context("malformed ELF dependency")
}

impl Inspector<'_> {
    pub(super) fn elf(
        &mut self,
        logical: &Path,
        physical: &Path,
        inherited: &[PathBuf],
    ) -> Result<()> {
        let output = process::run(
            Command::new(self.readelf)
                .args(["--wide", "--program-headers", "--dynamic"])
                .arg(physical)
                .env("LC_ALL", "C"),
            None,
            Some(Duration::from_secs(15)),
        )?
        .checked("inspect executable dependencies")?;
        let dependencies = Dependencies::parse(logical, std::str::from_utf8(&output)?)?;
        if let Some(interpreter) = &dependencies.interpreter {
            self.executable(interpreter)?;
        }
        let (search, transitive) = dependencies.search(inherited);
        for name in dependencies.needed {
            let candidate = if Path::new(&name).is_absolute() {
                PathBuf::from(&name)
            } else {
                self.view
                    .find(&search, Path::new(&name))?
                    .with_context(|| {
                        format!(
                            "{binary}: missing dynamic library {name} in declared search paths",
                            binary = logical.display()
                        )
                    })?
            };
            self.inspect(&candidate, &transitive, false)?;
        }
        Ok(())
    }
}

#[test]
fn loader_paths_keep_order_and_only_rpath_is_inherited() -> Result<()> {
    let program = Path::new("/nix/store/object/bin/program");
    let inherited = vec![PathBuf::from("/parent")];
    let run = Dependencies::parse(
        program,
        r#"
     (RPATH) Library rpath: [/ignored]
     (RUNPATH) Library runpath: [$ORIGIN/../lib:/other]
     (NEEDED) Shared library: [libfirst.so]
"#,
    )?;
    let (direct, children) = run.search(&inherited);
    assert_eq!(
        direct,
        ["/nix/store/object/bin/../lib", "/other", "/parent"].map(PathBuf::from)
    );
    assert_eq!(children, inherited);
    let empty = Dependencies::parse(program, "(RUNPATH) []")?;
    assert_eq!(empty.search(&inherited).0, inherited);
    let legacy = Dependencies::parse(program, "(RPATH) Library rpath: [/first:/second]")?;
    let (direct, children) = legacy.search(&inherited);
    assert_eq!(direct, children);
    assert_eq!(legacy.search(&children).1, children);
    for invalid in [
        "(NEEDED) [bad",
        "(NEEDED) [../relative.so]",
        "(RUNPATH) [relative]",
    ] {
        assert!(Dependencies::parse(program, invalid).is_err());
    }
    Ok(())
}
