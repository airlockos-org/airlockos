//! Inspect installed /etc entry points, socket descriptors and enabled units.
use super::*;

/// Directory aliases are revisited when they have a different installed role.
#[derive(Clone, Copy, Eq, PartialEq, Ord, PartialOrd)]
pub(super) enum Role {
    Rpc,
    Hook,
    Unit,
    Other,
}

impl Role {
    fn at(relative: &Path) -> Self {
        if relative.starts_with("qubes-rpc") {
            Self::Rpc
        } else if relative.starts_with("systemd/system") {
            Self::Unit
        } else if ["NetworkManager/dispatcher.d", "X11/xinit", "init.d"]
            .iter()
            .any(|prefix| relative.starts_with(prefix))
        {
            Self::Hook
        } else {
            Self::Other
        }
    }
}

impl Inspector<'_> {
    pub(super) fn etc(&mut self, path: &Path, relative: &Path) -> Result<()> {
        let role = Role::at(relative);
        let (logical, physical) = match self.view.resolve(path) {
            Ok(value) => value,
            Err(error) => {
                if let Some(runtime) = error.downcast_ref::<RuntimePath>()
                    && (matches!(role, Role::Other | Role::Unit)
                        || (role == Role::Rpc
                            && runtime.path.extension().is_some_and(|e| e == "sock")))
                {
                    self.report.deferred.insert(runtime.path.clone());
                    return Ok(());
                }
                return Err(error);
            }
        };
        let metadata = fs::metadata(&physical)?;
        if metadata.is_dir() {
            if !self.directories.insert((logical, role)) {
                return Ok(());
            }
            ensure!(
                self.directories.len() <= 10_000,
                "too many installed /etc directories"
            );
            let mut children = fs::read_dir(&physical)?.collect::<std::io::Result<Vec<_>>>()?;
            children.sort_by_key(|entry| entry.file_name());
            for child in children {
                let key = relative.join(child.file_name());
                if key == Path::new("static") {
                    continue;
                }
                if let Err(error) = self.etc(&path.join(child.file_name()), &key) {
                    ensure!(
                        self.report.errors.len() < 128,
                        "too many boot preflight failures"
                    );
                    self.report
                        .errors
                        .push(format!("/etc/{key}: {error:#}", key = key.display()));
                }
            }
        } else if metadata.is_file()
            && (role == Role::Rpc
                || (role == Role::Hook && metadata.permissions().mode() & 0o111 != 0))
            && path.extension().is_none_or(|extension| {
                !["mode", "uid", "gid"]
                    .iter()
                    .any(|suffix| extension == *suffix)
            })
        {
            self.entrypoint(path, &logical, &physical, role)?;
        } else if role == Role::Unit && metadata.is_file() {
            let unit = fs::read_to_string(&physical)?;
            self.text(&unit)?;
            if let Some(name) = relative.file_name().and_then(|name| name.to_str())
                && name.ends_with(".service")
                && (name.starts_with("airlock-")
                    || relative
                        .parent()
                        .and_then(Path::extension)
                        .is_some_and(|value| value == "wants" || value == "requires"))
            {
                self.units.insert(name.into());
            }
        }
        Ok(())
    }

    fn entrypoint(
        &mut self,
        path: &Path,
        logical: &Path,
        physical: &Path,
        role: Role,
    ) -> Result<()> {
        let bytes = commands::magic(physical)?;
        if !bytes.starts_with(b"#!") && !bytes.starts_with(b"\x7fELF") {
            // Qubes also supports socket service descriptors rather than executables.
            let descriptor = crate::support::read(physical, 4096)?;
            let target = std::str::from_utf8(&descriptor)?.trim();
            ensure!(
                role == Role::Rpc && target.starts_with('/') && target.ends_with(".sock"),
                "unrecognised executable entry point: {}",
                path.display()
            );
            self.report.deferred.insert(PathBuf::from(target));
            return Ok(());
        }
        self.executable(path)?;
        if self.report.contracts.contains(logical) {
            let mode = path.with_file_name(format!(
                "{name}.mode",
                name = path.file_name().context("entry name")?.to_string_lossy()
            ));
            if let Some((_, mode)) = self.view.optional(&mode)? {
                let mode = fs::read_to_string(mode)?;
                ensure!(
                    matches!(mode.trim(), "symlink" | "direct-symlink"),
                    "native launcher would be copied without its adjacent JSON (mode {mode})",
                    mode = mode.trim()
                );
            }
        }

        Ok(())
    }
}
