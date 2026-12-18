//! Let Cargo regenerate the exact projected application workspaces. TOML is
//! decoded/encoded by the existing library; Nix's vendor catalog is a union of
//! locked source identities, not a second dependency resolver.

use crate::support;
use anyhow::{Context, Result, ensure};
use serde::Serialize;
use std::{
    collections::BTreeMap, fs, io::Write, os::unix::fs::PermissionsExt, path::Path,
    process::Command,
};

/// Read a source-owned lock/manifest through the maintained TOML implementation.
fn read(path: &Path) -> Result<toml::Value> {
    Ok(toml::from_str(&fs::read_to_string(path)?)?)
}

/// Patch only an exact reviewed transport source to the same local path as Nix.
fn dependencies(table: &mut toml::Value, revision: &str) -> Result<()> {
    if let Some(dependency) = table.get_mut("xen-transport") {
        ensure!(
            dependency.get("git").and_then(toml::Value::as_str)
                == Some("https://github.com/airlockos-org/hermit-xen")
                && dependency.get("rev").and_then(toml::Value::as_str) == Some(revision),
            "transport differs from the committed integration revision"
        );
        let dependency = dependency
            .as_table_mut()
            .context("transport dependency table")?;
        dependency.remove("git");
        dependency.remove("rev");
        dependency.insert(
            "path".into(),
            "../../../.hermit-xen/crates/xen-transport".into(),
        );
    }
    Ok(())
}

/// Export the same manifest changes used by the production source projection.
fn manifest(path: &Path, revision: &str) -> Result<()> {
    let mut value = read(path)?;
    if let Some(table) = value.get_mut("dependencies") {
        dependencies(table, revision)?;
    }
    if let Some(targets) = value.get_mut("target").and_then(toml::Value::as_table_mut) {
        for (_, target) in targets.iter_mut() {
            if let Some(table) = target.get_mut("dependencies") {
                dependencies(table, revision)?;
            }
        }
    }
    fs::write(path, toml::to_string(&value)?)?;
    Ok(())
}

/// Collect unique registry/Git identities. Cargo owns the actual application
/// graph in lab.lock; this catalog only tells fetchCargoVendor which exact source
/// trees/checksums to retain, including the separately pinned Rust standard library.
fn catalog(kernel: &toml::Value, application: &toml::Value) -> Result<String> {
    let mut packages = BTreeMap::new();
    for lock in [kernel, application] {
        for package in lock
            .get("package")
            .and_then(toml::Value::as_array)
            .context("lock packages")?
        {
            let Some(source) = package.get("source").and_then(toml::Value::as_str) else {
                continue;
            };
            let key = (
                package
                    .get("name")
                    .and_then(toml::Value::as_str)
                    .context("package name")?
                    .to_owned(),
                package
                    .get("version")
                    .and_then(toml::Value::as_str)
                    .context("package version")?
                    .to_owned(),
                source.to_owned(),
            );
            let mut package = package.clone();
            package
                .as_table_mut()
                .context("package record")?
                .remove("dependencies");
            if let Some(previous) = packages.insert(key, package.clone()) {
                ensure!(previous == package, "conflicting locked source checksums");
            }
        }
    }
    #[derive(Serialize)]
    struct Catalog {
        /// Cargo lockfile format used for the vendor catalog.
        version: u8,
        /// Cargo-owned package coordinates, including upstream extension fields.
        #[serde(rename = "package")]
        packages: Vec<toml::Value>,
    }

    Ok(toml::to_string(&Catalog {
        version: 4,
        packages: packages.into_values().collect(),
    })?)
}

/// Regenerate source-owned locks only; no image evaluation, build, test or deployment occurs.
pub(crate) fn run(root: &Path, integration: &Path) -> Result<u8> {
    ensure!(
        support::git(
            integration,
            &["status", "--porcelain", "--untracked-files=no"]
        )?
        .is_empty(),
        "integration must match its committed pins"
    );
    let revision = support::git(integration, &["rev-parse", "HEAD"])?;
    let kernel = read(&integration.join("nix/hermit-deps.lock"))?;
    for source in airlock_build::hermit::APPLICATIONS {
        let temporary = tempfile::tempdir()?;
        let directory = temporary.path();
        for member in source.members {
            let target = directory.join("crates").join(member);
            fs::create_dir_all(target.parent().context("member parent")?)?;
            support::output(
                Command::new("cp")
                    .args(["-a", "--"])
                    .arg(root.join("crates").join(member))
                    .arg(&target),
            )?;
            manifest(&target.join("Cargo.toml"), &revision)?;
        }
        fs::create_dir_all(directory.join(".hermit-xen/crates"))?;
        support::output(
            Command::new("cp")
                .args(["-a", "--"])
                .arg(integration.join("crates/xen-transport"))
                .arg(directory.join(".hermit-xen/crates")),
        )?;
        fs::copy(root.join("crates/Cargo.lock"), directory.join("Cargo.lock"))?;
        #[derive(Serialize)]
        struct ProjectedCargo {
            /// Build profiles retained in the projected manifest.
            profile: Profiles,
            /// Explicit Cargo membership and resolution settings.
            workspace: Workspace,
        }

        #[derive(Serialize)]
        struct Profiles {
            /// Release options matching the production build.
            release: ReleaseProfile,
        }

        #[derive(Serialize)]
        struct ReleaseProfile {
            /// Keep full debug information in the release artifact.
            debug: u8,
            /// Keep debuginfo and symbols in the executable.
            strip: bool,
        }

        #[derive(Serialize)]
        struct Workspace {
            /// Vendored transport lives outside the application workspace membership.
            exclude: [&'static str; 1],
            /// Only the application and its owned build inputs participate.
            members: Vec<String>,
            /// Cargo edition resolver used by the production workspace.
            resolver: &'static str,
        }

        let workspace = ProjectedCargo {
            profile: Profiles {
                release: ReleaseProfile {
                    debug: 2,
                    strip: false,
                },
            },
            workspace: Workspace {
                exclude: [".hermit-xen/crates/xen-transport"],
                members: source
                    .members
                    .iter()
                    .map(|member| format!("crates/{member}"))
                    .collect(),
                resolver: "3",
            },
        };
        fs::write(directory.join("Cargo.toml"), toml::to_string(&workspace)?)?;
        support::output(
            Command::new("cargo")
                .args(["update", "--workspace", "--offline"])
                .current_dir(directory),
        )?;
        let destination = root
            .join("crates/runtime")
            .join(format!("airlock-{binary}", binary = source.binary));
        publish_locks(
            &destination,
            &kernel,
            &fs::read_to_string(directory.join("Cargo.lock"))?,
        )?;
    }
    Ok(0)
}

/// Validate both outputs before publishing either. Each lock replaces a complete file
/// independently, so an interrupted pair can be regenerated from the same inputs.
fn publish_locks(destination: &Path, kernel: &toml::Value, application: &str) -> Result<()> {
    let build = catalog(kernel, &toml::from_str(application)?)?;
    for (name, text) in [("lab.lock", application), ("build.lock", build.as_str())] {
        let path = destination.join(name);
        let mode = match fs::symlink_metadata(&path) {
            Ok(metadata) => {
                ensure!(metadata.is_file(), "expected a regular {name}");
                metadata.permissions().mode() & 0o777
            }
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => 0o644,
            Err(error) => return Err(error.into()),
        };
        airlock_fs::replace(
            &path,
            airlock_fs::ParentSymlinks::Reject,
            fs::Permissions::from_mode(mode),
            |file| file.write_all(text.as_bytes()),
            || Ok(()),
        )?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Read;

    /// Invalid catalogs leave both locks intact and replacement preserves old readers.
    #[test]
    fn hermit_locks_validate_before_replacement() -> Result<()> {
        let root = tempfile::tempdir()?;
        let kernel = toml::from_str("package = []")?;
        let lab = root.path().join("lab.lock");
        let build = root.path().join("build.lock");
        fs::write(&lab, "old application")?;
        fs::write(&build, "old catalog")?;
        fs::set_permissions(&lab, fs::Permissions::from_mode(0o640))?;
        let mut reader = fs::File::open(&lab)?;
        assert!(publish_locks(root.path(), &kernel, "version = 4").is_err());
        assert_eq!(fs::read_to_string(&lab)?, "old application");
        assert_eq!(fs::read_to_string(&build)?, "old catalog");

        publish_locks(root.path(), &kernel, "package = []")?;
        let mut old = String::new();
        reader.read_to_string(&mut old)?;
        assert_eq!(old, "old application");
        assert_eq!(fs::metadata(&lab)?.permissions().mode() & 0o777, 0o640);
        assert_eq!(read(&lab)?, kernel);
        assert_eq!(read(&build)?["package"], kernel["package"]);
        Ok(())
    }
}
