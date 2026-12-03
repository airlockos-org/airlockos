//! Select the exact authoring source after normal controller approval, before compiler reuse.
//! Nix owns Git fetching, recursive hash validation and GC roots. Image metadata is
//! trusted build evidence; it permits reuse only for the same pinned Git tree.

use super::*;
use airlock_machine_planning::application_source::matches_pin;
use airlock_nix_core::flake_lock::{ApplicationBinding, FlakeLock, LockedInput};
use serde::Deserialize;

/// Identity extracted from a locked application input, before any source can be reused.
struct Pin<'a> {
    /// Full Git identity from the machine's locked application input.
    revision: GitRevision,
    /// Recursive source hash interpreted and checked by Nix, not by a custom parser.
    hash: &'a str,
}

impl<'a> Pin<'a> {
    /// Validate the supported application-input shape before delegating source retrieval to Nix.
    fn read(input: &'a LockedInput) -> Result<Self> {
        ensure!(
            input.kind.as_deref() == Some("git") && input.dir.as_deref() == Some("crates"),
            "application source must be a locked Git input with dir=crates"
        );
        let revision = input
            .revision
            .as_deref()
            .context("application input has no locked revision")?
            .parse()?;
        let hash = input
            .nar_hash
            .as_deref()
            .filter(|hash| !hash.is_empty())
            .context("application input has no recursive tree hash")?;
        Ok(Self { revision, hash })
    }
}

/// Observation emitted by the Nix fetch expression before Airlock checks the pin.
#[derive(Deserialize)]
struct Fetched {
    /// Immutable store object containing the fetched tree.
    path: StorePath,
    /// Git commit Nix actually fetched.
    #[serde(rename = "rev")]
    revision: GitRevision,
    /// Recursive tree hash Nix verified.
    #[serde(rename = "narHash")]
    nar_hash: String,
}

/// Source retained until the build helper exits; no source-selection cache grants approval.
pub(super) struct Selected {
    /// Actual compiler/Cargo input, either the image's prepared workspace or the fetched tree.
    pub(super) path: PathBuf,
    /// Exact revision shared by the machine pin, lock and source observation.
    pub(super) revision: GitRevision,
    /// Whether immutable image inputs supplied this operation's source.
    pub(super) image: bool,
    /// Nix's indirect GC root owns newly fetched source through preparation and building.
    _root: Option<tempfile::TempDir>,
}

impl Selected {
    /// Pass the same source to cached-compiler checks, Cargo and generated crate recipes.
    pub(super) fn command(&self, program: impl AsRef<std::ffi::OsStr>) -> Command {
        let mut command = Command::new(program);
        command
            .env("AIRLOCK_APPS", &self.path)
            .env("AIRLOCK_PREPARED_APPLICATIONS", &self.path)
            .env("AIRLOCK_APPLICATION_REVISION", self.revision.as_str())
            .env(
                "AIRLOCK_CARGO_VENDOR",
                std::env::var_os("AIRLOCK_CARGO_VENDOR")
                    .unwrap_or_else(|| "/etc/airlock/authoring/vendor".into()),
            )
            .env(
                "AIRLOCK_PACKER_CARGO_VENDOR",
                std::env::var_os("AIRLOCK_PACKER_CARGO_VENDOR")
                    .unwrap_or_else(|| "/etc/airlock/authoring/packer-vendor".into()),
            );
        command
    }
}

/// Select from the reviewed lock before executing any machine compiler. A missing
/// image binding causes a normal Nix fetch; a failed fetch never falls back to image code.
pub(super) fn select(request: &Request, offline: bool) -> Result<Selected> {
    let mut revision = String::new();
    File::open(request.repo.join("application-revision"))?
        .take(129)
        .read_to_string(&mut revision)?;
    ensure!(
        revision.len() <= 128,
        "application revision file exceeds its size limit"
    );
    let requested: GitRevision = revision.trim().parse()?;
    let lock: FlakeLock = read(&request.repo.join("flake.lock"))?;
    let (_, node) = lock.direct_input(&lock.root, "airlock-apps")?;
    let locked = node
        .locked
        .as_ref()
        .context("application input is unlocked")?;
    let pin = Pin::read(locked)?;
    ensure!(
        matches_pin(
            requested.as_str(),
            pin.revision.as_str(),
            pin.hash,
            pin.revision.as_str(),
            pin.hash
        ),
        "application-revision differs from the locked application source"
    );

    if request.applications_binding.try_exists()? {
        // NixOS installs this trusted configuration through /etc symlinks. Resolve
        // those before the regular-file reader, which still rejects final symlinks
        // for mutable protocol records elsewhere in the worker.
        let binding: ApplicationBinding = read(&fs::canonicalize(&request.applications_binding)?)?;
        let installed = Pin::read(&binding.locked)?;
        if matches_pin(
            requested.as_str(),
            pin.revision.as_str(),
            pin.hash,
            installed.revision.as_str(),
            installed.hash,
        ) {
            let path = binding.applications;
            let path = if Path::new(path.as_str()).is_dir() {
                PathBuf::from(path.as_str())
            } else {
                request.store.join(path.as_str().trim_start_matches('/'))
            };
            ensure!(
                path.is_dir(),
                "matching installed application source is unavailable"
            );
            return Ok(Selected {
                path: fs::canonicalize(path)?,
                revision: requested,
                image: true,
                _root: None,
            });
        }
    }

    // Keep fetcher semantics and hash validation in Nix. The separate JSON input
    // carries URLs as data, including quotes or interpolation-like text.
    let root = tempfile::Builder::new()
        .prefix("application-source-")
        .tempdir_in(&request.state)?;
    let mut fetch_input = locked.clone();
    fetch_input.dir = None;
    fs::write(
        root.path().join("locked.json"),
        serde_json::to_vec(&fetch_input)?,
    )?;
    let expression = root.path().join("fetch.nix");
    // An `outPath` field would make Nix serialize this whole record as a path
    // string. Keep the observation fields available for the binding check.
    fs::write(
        &expression,
        r#"
let
  source = builtins.fetchTree (builtins.fromJSON (builtins.readFile ./locked.json));
in { path = source.outPath; inherit (source) rev narHash; }
"#,
    )?;
    let mut fetch = Command::new("airlock-config-nix");
    fetch.args(["eval", "--json", "--file"]).arg(&expression);
    if offline {
        fetch.arg("--offline");
    }
    let fetched: Fetched = serde_json::from_str(
        &text(&mut fetch)
            .context("selected application source is unavailable; refusing to use image source")?,
    )?;
    ensure!(
        matches_pin(
            requested.as_str(),
            pin.revision.as_str(),
            pin.hash,
            fetched.revision.as_str(),
            &fetched.nar_hash
        ),
        "Nix application source differs from the reviewed pin"
    );
    let source = fetched.path;
    let mut retain = Command::new("airlock-config-nix");
    retain
        .args([
            "build",
            source.as_str(),
            "--no-write-lock-file",
            "--out-link",
        ])
        .arg(root.path().join("source"));
    if offline {
        retain.arg("--offline");
    }
    text(&mut retain)?;
    let store_source =
        fs::canonicalize(request.store.join(source.as_str().trim_start_matches('/')))?;
    let path = fs::canonicalize(store_source.join("crates"))?;
    ensure!(
        path.is_dir() && path.starts_with(&store_source),
        "selected application workspace is missing or escapes its immutable source tree"
    );
    Ok(Selected {
        path,
        revision: requested,
        image: false,
        _root: Some(root),
    })
}
