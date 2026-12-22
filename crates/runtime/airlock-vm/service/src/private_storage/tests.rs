//! Exercise the production initializer against a simulated mount namespace.
use super::*;
use super::{
    linux::{directory, home_initializer, run},
    mounts::parse,
};
use std::{fs, os::unix::fs::MetadataExt};

const PRIVATE: Device = Device {
    major: 202,
    minor: 16,
};

/// An unrelated root mount remains in every observation, including before private initialization.
const ROOT: &str = "1 0 253:0 / / rw - ext4 /dev/mapper/dmroot rw\n";

/// Realistic kernel spelling of one private mount; bind sources are intentionally not path names.
fn row(location: Location) -> &'static str {
    match location {
        Location::Private => "2 1 202:16 / /rw rw,nosuid,nodev - ext4 /dev/xvdb rw\n",
        Location::Home => "3 1 202:16 /home /home rw,nosuid,nodev - ext4 /dev/xvdb rw\n",
        Location::Local => "4 1 202:16 /usrlocal /usr/local rw,nosuid,nodev - ext4 /dev/xvdb rw\n",
    }
}

/// Compose a full mount namespace without deduplicating or normalizing conflicting records.
fn table() -> String {
    [
        ROOT,
        row(Location::Private),
        row(Location::Home),
        row(Location::Local),
    ]
    .concat()
}

/// Route fixture text through the same parser and opaque verified constructors as production.
fn checked(text: &str) -> Result<ReadyStorage> {
    PrivateMount::check(PRIVATE, parse(text)?)
        .context("private")?
        .ready()
        .context("binds")
}

/// Wrong roots/devices/flags, omitted anchors and stacked targets cannot become readiness.
#[test]
fn readiness_requires_exact_private_mounts() -> Result<()> {
    let original = table();
    assert_eq!(checked(&original)?.device(), PRIVATE);
    let mut reordered: Vec<_> = original.lines().collect();
    reordered.reverse();
    assert!(checked(&reordered.join("\n")).is_ok());
    for changed in [
        original.replace("202:16 /home", "202:32 /home"),
        original.replace("/home /home", "/other /home"),
        original.replace("/ /rw", "/other /rw"),
        original.replace("/usrlocal /usr/local", "/home /usr/local"),
        original.replace("rw,nosuid,nodev", "ro,nosuid,nodev"),
        original.replace("rw,nosuid,nodev", "rw,nodev"),
        original.replace("rw,nosuid,nodev", "rw,nosuid"),
        original.replace("- ext4", "- tmpfs"),
        original.replace("/dev/xvdb rw", "/dev/xvdb ro"),
        original.replace(row(Location::Home), ""),
        original.replace(row(Location::Private), ""),
        original.replace(row(Location::Local), ""),
        format!("{original}5 1 202:16 /home /home rw,nosuid,nodev - ext4 /dev/xvdb rw\n"),
    ] {
        assert!(
            checked(&changed).is_err(),
            "accepted incorrect mount table: {changed}"
        );
    }
    // The source text is only informational; the kernel's device and filesystem root bind identity.
    assert!(checked(&original.replace("/dev/xvdb", "/dev/disk/by-uuid/private")).is_ok());
    Ok(())
}

/// Malformed observations never yield a partial table or hide a source-directory overmount.
#[test]
fn malformed_or_overlaid_mount_observations_fail_closed() {
    for text in [
        "".to_owned(),
        format!("{}malformed\n", table()),
        table().replace("3 1", "2 1"),
        table().replace("rw,nosuid,nodev", "rw,ro,nosuid,nodev"),
        table().replace("/home /home", "/home /ho\\057me"),
        table().replace("/home /home", "/home /x/../home"),
        format!("{}5 2 0:45 / /rw/home rw - tmpfs tmpfs rw\n", table()),
        format!("{}5 2 0:45 / /rw/home/user rw - tmpfs tmpfs rw\n", table()),
        format!("{}5 2 0:45 / /rw/usrlocal rw - tmpfs tmpfs rw\n", table()),
    ] {
        assert!(
            parse(&text).is_err(),
            "accepted malformed observation: {text}"
        );
    }
    let escaped = format!(
        "{}5 1 0:45 / /unrelated\\040name rw - tmpfs tmpfs rw\n",
        table()
    );
    assert!(checked(&escaped).is_ok());
}

/// A real directory must also belong to the expected private filesystem; symlinks are not evidence.
#[test]
fn directory_identity_rejects_aliases_and_other_filesystems() -> Result<()> {
    let temporary = tempfile::tempdir()?;
    let real = fs::canonicalize(temporary.path())?;
    let metadata = fs::metadata(&real)?;
    let device = Device {
        major: rustix::fs::major(metadata.dev()),
        minor: rustix::fs::minor(metadata.dev()),
    };
    directory(real.to_str().unwrap(), device)?;
    assert!(directory(real.to_str().unwrap(), PRIVATE).is_err());
    let alias = real.join("alias");
    std::os::unix::fs::symlink(&real, &alias)?;
    assert!(directory(alias.to_str().unwrap(), device).is_err());

    let missing = real.join("missing");
    linux::check_optional_directory(missing.to_str().unwrap(), device)?;
    let dangling = real.join("dangling");
    std::os::unix::fs::symlink(&missing, &dangling)?;
    assert!(linux::check_optional_directory(dangling.to_str().unwrap(), device).is_err());
    Ok(())
}

/// Inert mount namespace with deterministic failure before or after an external effect.
struct Fixture {
    // Device identity returned by every observation, unless substitution is injected.
    device: Device,
    // Complete current mount observation, updated only by successful simulated mount effects.
    mounts: String,
    // Operations attempted by the production orchestrator.
    calls: Vec<&'static str>,
    // Failing operation and whether its effect happened before the failure was returned.
    failure: Option<(&'static str, bool)>,
    // Simulate replacement of the observed private device after directory setup.
    substitute_device: bool,
    // Simulate a mount helper reporting success after binding the wrong home root.
    misbind_home: bool,
}

impl Fixture {
    /// Begin before the first private mount; no real devices or mount operations are used.
    fn new() -> Self {
        Self {
            device: PRIVATE,
            mounts: ROOT.to_owned(),
            calls: Vec::new(),
            failure: None,
            substitute_device: false,
            misbind_home: false,
        }
    }
}

impl Backend for Fixture {
    fn sample(&mut self) -> Result<(Device, Vec<Mount>)> {
        Ok((self.device, parse(&self.mounts)?))
    }

    fn apply(&mut self, device: Device, effect: Effect) -> Result<()> {
        assert_eq!(device, PRIVATE);
        let name = match effect {
            Effect::InitializeDevice => "device",
            Effect::MountPrivate => "mount",
            Effect::SetupPrivate => "setup",
            Effect::InitializeHome => "home",
            Effect::Bind(Location::Home) => "bind-home",
            Effect::Restrict(Location::Home) => "restrict-home",
            Effect::HomeOwner => "owner",
            Effect::Bind(Location::Local) => "bind-local",
            Effect::Restrict(Location::Local) => "restrict-local",
            _ => bail!("unexpected private bind"),
        };
        self.calls.push(name);
        if self.failure == Some((name, false)) {
            bail!("injected failure before {name}");
        }
        match effect {
            Effect::MountPrivate => self.mounts.push_str(row(Location::Private)),
            Effect::Bind(Location::Home) if self.misbind_home => {
                self.mounts
                    .push_str(&row(Location::Home).replace("/home /home", "/other /home"));
            }
            Effect::Bind(location) => self.mounts.push_str(row(location)),
            Effect::SetupPrivate if self.substitute_device => self.device.minor = 32,
            _ => {}
        }
        if self.failure == Some((name, true)) {
            bail!("injected uncertain outcome after {name}");
        }
        Ok(())
    }
}

/// Retry every interruption point without accepting incomplete state or rechecking a mounted device.
#[test]
fn interrupted_initialization_requires_live_completion_and_recovers() -> Result<()> {
    for operation in [
        "device",
        "mount",
        "setup",
        "home",
        "bind-home",
        "restrict-home",
        "owner",
        "bind-local",
        "restrict-local",
    ] {
        for completed in [false, true] {
            let mut fixture = Fixture::new();
            fixture.failure = Some((operation, completed));
            assert!(
                initialize_with(&mut fixture).is_err(),
                "failure at {operation}"
            );
            assert_eq!(fixture.calls.last().copied(), Some(operation));
            fixture.failure = None;
            fixture.calls.clear();
            let mounted = fixture.mounts.contains(" /rw ");
            assert_eq!(initialize_with(&mut fixture)?.device(), PRIVATE);
            if mounted {
                assert!(!fixture.calls.contains(&"device"));
            }
            fixture.calls.clear();
            initialize_with(&mut fixture)?;
            assert_eq!(fixture.calls, ["setup", "home", "owner"]);
        }
    }
    Ok(())
}

/// A wrong mounted private device blocks helpers; a wrong home blocks all user-directory writes.
#[test]
fn wrong_mounts_never_receive_initialization_writes() -> Result<()> {
    let mut fixture = Fixture::new();
    fixture.mounts = table().replace("202:16 / /rw", "202:32 / /rw");
    assert!(initialize_with(&mut fixture).is_err());
    assert!(fixture.calls.is_empty());
    fixture.mounts = table().replace("/home /home", "/other /home");
    assert!(initialize_with(&mut fixture).is_err());
    assert!(!fixture.calls.contains(&"owner"));
    fixture.calls.clear();
    fixture.mounts = format!("{ROOT}2 1 202:16 / /elsewhere rw - ext4 /dev/xvdb rw\n");
    assert!(initialize_with(&mut fixture).is_err());
    assert!(fixture.calls.is_empty());
    Ok(())
}

/// Reobservations catch a substituted device and a successful command with the wrong outcome.
#[test]
fn changed_device_or_incorrect_external_success_never_becomes_ready() {
    let mut fixture = Fixture::new();
    fixture.substitute_device = true;
    assert!(initialize_with(&mut fixture).is_err());
    assert!(!fixture.calls.contains(&"home"));

    let mut fixture = Fixture::new();
    fixture.misbind_home = true;
    assert!(initialize_with(&mut fixture).is_err());
    assert!(!fixture.calls.contains(&"restrict-home"));
    assert!(!fixture.calls.contains(&"owner"));
}

/// An explicit Bash works without PATH, preserves literal paths and propagates upstream failure.
#[test]
fn private_home_uses_declared_bash_without_path() -> Result<()> {
    let bash = std::env::split_paths(&std::env::var_os("PATH").unwrap_or_default())
        .map(|directory| directory.join("bash"))
        .find(|path| path.is_file())
        .context("prepare Bash before running the home initialization regression")?;
    let bash = fs::canonicalize(bash)?;
    let temporary = tempfile::tempdir()?;
    let functions = temporary.path().join("functions ' literal");
    let home = temporary.path().join("home $(false) ' literal");
    fs::write(
        &functions,
        r#"
initialize_home() {
    printf '%s\n' "$1" "$2" > "$1"
}
"#,
    )?;
    run(home_initializer(&bash, &functions, &home)?
        .env_clear()
        .env("PATH", temporary.path()))?;
    assert_eq!(
        fs::read_to_string(&home)?,
        format!("{home}\nifneeded\n", home = home.display())
    );
    fs::write(&functions, "initialize_home() { return 23; }\n")?;
    assert!(
        run(home_initializer(&bash, &functions, &home)?
            .env_clear()
            .env("PATH", temporary.path()))
        .is_err()
    );
    assert!(home_initializer(Path::new("bash"), &functions, &home).is_err());
    Ok(())
}
