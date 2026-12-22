//! Workstation adapter for Cargo. Reuse compiler inputs while exporting into the fresh snapshot.
use super::{Result, mirror};
use std::{
    fs,
    path::{Path, PathBuf},
    process::{Command, Stdio},
};

/// Compile a machine-owned program against explicitly supplied application sources and vendor tree.
/// Cargo build output stays outside the prepared tree; its resulting program receives the export path.
/// A locked, stable source mirror preserves Cargo fingerprints across Nix-only edits and new snapshots.
/// Cargo still tracks real compiler inputs, including files explicitly embedded by Rust code.
/// Requires absolute `AIRLOCK_CARGO_VENDOR` and `CARGO_TARGET_DIR` paths supplied
/// by the workstation environment; missing configuration never selects checkout output.
pub fn compile(source: &Path, applications: &Path, destination: &Path) -> Result<()> {
    let vendor = std::env::var("AIRLOCK_CARGO_VENDOR")
        .map_err(|_| "set AIRLOCK_CARGO_VENDOR or invoke preparation through make")?;
    let target = PathBuf::from(
        std::env::var_os("CARGO_TARGET_DIR")
            .ok_or("set CARGO_TARGET_DIR or invoke preparation through make")?,
    );
    if !Path::new(&vendor).is_absolute() || !target.is_absolute() {
        return Err("authoring vendor and Cargo output directories must be absolute".into());
    }

    compile_in(source, applications, destination, &target, &vendor)
}

/// Serialize compiler mirror updates and execution while keeping emission tied to the fresh snapshot.
fn compile_in(
    source: &Path,
    applications: &Path,
    destination: &Path,
    target: &Path,
    vendor: &str,
) -> Result<()> {
    fs::create_dir_all(target)?;
    let target = fs::canonicalize(target)?;
    let lock = fs::OpenOptions::new()
        .create(true)
        .truncate(false)
        .read(true)
        .write(true)
        .open(target.join("airlock-machine-source.lock"))?;
    lock.lock()?;
    let compiler_source = target.join("airlock-machine-source");
    if compiler_source.starts_with(fs::canonicalize(source)?) {
        return Err("compiler mirror must be outside the captured source".into());
    }
    mirror(source, &compiler_source)?;

    let status = Command::new("cargo")
        .current_dir(source)
        .env("AIRLOCK_MACHINE_COMPILER_SOURCE", &compiler_source)
        .env(
            "AIRLOCK_PREPARED_APPLICATIONS",
            destination
                .parent()
                .ok_or("machine destination parent")?
                .join("crates"),
        )
        .args([
            "--config",
            &format!(
                "patch.crates-io.airlock-config.path={path:?}",
                path = applications.join("airlock-config")
            ),
            "--config",
            &format!("source.airlock-admitted.directory={vendor:?}"),
            "--config",
            &format!(
                "build.rustflags=[{mapping:?}]",
                mapping = format!(
                    "--remap-path-prefix={apps}/=",
                    apps = applications.display()
                )
            ),
            "run",
            "--manifest-path",
        ])
        .arg(compiler_source.join("Cargo.toml"))
        .args(["--locked", "--offline", "--target-dir"])
        .arg(&target)
        .args(["--", "--emit"])
        .arg(destination)
        .stdout(Stdio::null())
        .status()?;
    if !status.success() {
        return Err("Rust source compilation failed during preparation".into());
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Real Cargo reuses the compiler across snapshot paths while emission sees fresh Nix files.
    #[test]
    #[ignore = "requires explicitly prepared Cargo"]
    fn external_tool_nix_only_snapshots_reuse_rust_compiler() -> Result<()> {
        let temporary = tempfile::tempdir()?;
        let first = temporary.path().join("first");
        let second = temporary.path().join("second");
        let apps = temporary.path().join("apps");
        let target = temporary.path().join("target");
        let vendor = temporary.path().join("vendor");
        fs::create_dir_all(first.join("src"))?;
        fs::create_dir_all(first.join("vms"))?;
        fs::create_dir_all(apps.join("airlock-config/src"))?;
        fs::create_dir(&vendor)?;
        fs::write(
            apps.join("airlock-config/Cargo.toml"),
            r#"
            [package]
            name = "airlock-config"
            version = "0.1.0"
            edition = "2024"
            publish = false
        "#,
        )?;
        fs::write(apps.join("airlock-config/src/lib.rs"), "")?;
        fs::write(
            first.join("Cargo.toml"),
            r#"
            [package]
            name = "compiler-fixture"
            version = "0.1.0"
            edition = "2024"
            publish = false
        "#,
        )?;
        let program = r#"
            /// Export the current snapshot's module, leaving its contents outside compiler inputs.
            fn main() -> std::io::Result<()> {
                let destination = std::env::args_os().nth(2).unwrap();
                std::fs::create_dir_all(&destination)?;

                std::fs::write(
                    std::path::Path::new(&destination).join("result"),
                    std::fs::read("vms/home.nix")?,
                )
            }
        "#;
        fs::write(first.join("src/main.rs"), program)?;
        fs::write(first.join("vms/home.nix"), "first module")?;
        let patch = format!(
            "patch.crates-io.airlock-config.path={path:?}",
            path = apps.join("airlock-config")
        );
        assert!(
            Command::new("cargo")
                .current_dir(&first)
                .args(["--config", &patch, "generate-lockfile", "--offline"])
                .status()?
                .success()
        );
        compile_in(
            &first,
            &apps,
            &temporary.path().join("out-first"),
            &target,
            vendor.to_str().unwrap(),
        )?;
        let executable = target.join("debug/compiler-fixture");
        let modified = fs::metadata(&executable)?.modified()?;
        let bytes = fs::read(&executable)?;

        mirror(&first, &second)?;
        fs::write(second.join("vms/home.nix"), "second module")?;
        compile_in(
            &second,
            &apps,
            &temporary.path().join("out-second"),
            &target,
            vendor.to_str().unwrap(),
        )?;
        assert_eq!(fs::metadata(&executable)?.modified()?, modified);
        assert_eq!(fs::read(&executable)?, bytes);
        assert_eq!(
            fs::read_to_string(temporary.path().join("out-second/result"))?,
            "second module"
        );

        fs::write(
            second.join("src/main.rs"),
            program.replace("\"result\"", "\"changed-result\""),
        )?;
        compile_in(
            &second,
            &apps,
            &temporary.path().join("out-third"),
            &target,
            vendor.to_str().unwrap(),
        )?;
        assert_ne!(fs::read(&executable)?, bytes);
        assert!(temporary.path().join("out-third/changed-result").is_file());
        Ok(())
    }
}
