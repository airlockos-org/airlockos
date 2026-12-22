//! Discover script interpreters and native command contracts without executing them.
use super::*;
use std::io::Read;

/// Avoid reading every large executable and library into memory to identify its format.
pub(super) fn magic(path: &Path) -> Result<Vec<u8>> {
    let mut header = Vec::with_capacity(4);
    crate::support::regular(path)?
        .take(4)
        .read_to_end(&mut header)?;
    Ok(header)
}

/// Find literal store paths in script text and argv without interpreting shell syntax.
fn references(text: &str) -> BTreeSet<PathBuf> {
    text.match_indices("/nix/store/")
        .map(|(index, _)| {
            let tail = &text[index..];
            let end = tail
                .find(|ch: char| {
                    ch.is_whitespace()
                        || matches!(
                            ch,
                            '\'' | '"' | ':' | ';' | ',' | ')' | '}' | '$' | '`' | '\\'
                        )
                })
                .unwrap_or(tail.len());
            PathBuf::from(&tail[..end])
        })
        .collect()
}

impl Inspector<'_> {
    /// Check argv's immutable objects, recursively inspecting referenced executable files.
    pub(super) fn text(&mut self, text: &str) -> Result<()> {
        for path in references(text) {
            let physical = match self.view.resolve(&path) {
                Ok((_, physical)) => physical,
                Err(error) if missing(&error) => continue,
                Err(error) if error.downcast_ref::<RuntimePath>().is_some() => {
                    self.report.deferred.insert(path);
                    continue;
                }
                Err(error) => return Err(error),
            };
            let metadata = fs::metadata(&physical)?;
            if metadata.is_file() && metadata.permissions().mode() & 0o111 != 0 {
                // An executable script may be passed as data to an explicit Python or
                // shell interpreter; its own shebang is not used in that invocation.
                if magic(&physical)?.starts_with(b"\x7fELF") {
                    self.executable(&path)?;
                }
            }
        }
        Ok(())
    }

    /// Inspect an executable's interpreter, command contract and transitive dynamic dependencies.
    pub(super) fn executable(&mut self, path: &Path) -> Result<()> {
        self.inspect(path, &[], true)
    }

    /// Libraries need readable ELF content; only programs require executable permission bits.
    pub(super) fn inspect(
        &mut self,
        path: &Path,
        inherited: &[PathBuf],
        require_exec: bool,
    ) -> Result<()> {
        if require_exec && path == Path::new("/run/wrappers/bin/sudo") {
            self.report.deferred.insert(path.to_owned());
            return Ok(());
        }
        let (logical, physical) = self.view.resolve(path)?;
        let metadata = fs::metadata(&physical)?;
        ensure!(
            metadata.is_file() && (!require_exec || metadata.permissions().mode() & 0o111 != 0),
            "installed command is not executable: {}",
            logical.display()
        );
        // Only ELF libraries inherit loader paths. Checking an executable in a
        // separate context must still validate its script or launcher contract.
        if require_exec {
            if !self.programs.insert(logical.clone()) {
                return Ok(());
            }
        } else if !self.libraries.insert((logical.clone(), inherited.to_vec())) {
            return Ok(());
        }
        self.report.checked.insert(logical.clone());
        let header = magic(&physical)?;
        if require_exec && header.starts_with(b"#!") {
            return self.script(&fs::read(&physical)?);
        }
        ensure!(
            header == b"\x7fELF",
            "unrecognised executable format: {}",
            logical.display()
        );
        if require_exec
            && metadata.len() == self.launcher_size
            && Sha256::digest(fs::read(&physical)?).as_slice() == self.launcher
        {
            self.launcher_contract(&logical)?;
        }
        self.elf(&logical, &physical, inherited)
    }

    fn script(&mut self, bytes: &[u8]) -> Result<()> {
        let line = bytes
            .split(|byte| *byte == b'\n')
            .next()
            .context("empty shebang")?;
        let line = std::str::from_utf8(line)?;
        let interpreter = line[2..]
            .split_whitespace()
            .next()
            .context("missing script interpreter")?;
        self.executable(Path::new(interpreter))?;
        let script = std::str::from_utf8(bytes)?;
        self.text(script)?;
        for line in script.lines().skip(1) {
            // Nix makeWrapper uses exec -a "$0" PROGRAM. Tokenization handles
            // quoted names without evaluating shell expansions or running code.
            let mut words = shlex::Shlex::new(line.trim());
            let Some(mut program) = words.next() else {
                continue;
            };
            if program == "exec" {
                while let Some(word) = words.next() {
                    match word.as_str() {
                        "-a" => {
                            words.next();
                        }
                        "-c" | "-l" => {}
                        "--" => {
                            program = words.next().unwrap_or_default();
                            break;
                        }
                        _ => {
                            program = word;
                            break;
                        }
                    }
                }
            }
            if program.starts_with("/nix/store/")
                && !program
                    .chars()
                    .any(|ch| matches!(ch, '$' | '*' | '?' | '['))
            {
                self.executable(Path::new(&program))?;
            }
        }
        Ok(())
    }

    fn launcher_contract(&mut self, logical: &Path) -> Result<()> {
        let mut name = logical
            .file_name()
            .context("launcher filename")?
            .to_os_string();
        name.push(".json");
        let (_, contract_path) = self.view.resolve(&logical.with_file_name(name))?;
        let contract = Contract::read_path(&contract_path)?;
        self.report.contracts.insert(logical.to_path_buf());
        ensure!(
            Path::new(&contract.program).is_absolute(),
            "native command program must be absolute: {}",
            logical.display()
        );
        self.executable(Path::new(&contract.program))?;
        for value in &contract.args {
            // A complete immutable argv path is an installed resource, unlike
            // optional PATH directories or partial paths inside shell text.
            let path = value
                .split_once('=')
                .map_or(value.as_str(), |(_, value)| value);
            if path.starts_with("/nix/store/")
                && !path
                    .chars()
                    .any(|ch| ch.is_whitespace() || matches!(ch, '$' | '\'' | '"' | ';'))
            {
                self.view.resolve(Path::new(path))?;
            }
            self.text(value)?;
        }
        for value in contract.env.values().chain(contract.prefix_env.values()) {
            self.text(value)?;
        }
        Ok(())
    }
}
