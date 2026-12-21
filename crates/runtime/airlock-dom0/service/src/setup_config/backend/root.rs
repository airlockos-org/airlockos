//! Reconcile root imports and private capacity while retaining running-VM deferral.

use super::{Effect, NativeConfig, Requests, Session, feature, path, physical, power, resize};
use crate::setup_config::runtime::Tool;
use crate::{setup_config::selection, store::ResolvedRoot};
use airlock_deployment_core::storage as verified;
use airlock_nix_core::identity::GuestName;
use anyhow::{Context, Result, ensure};
use std::path::{Path, PathBuf};
use std::{
    fs::{self, File, OpenOptions},
    os::unix::fs::OpenOptionsExt,
};
use verified::root_import;

/// Root observations retained until shared-store reconciliation and boot metadata publication finish.
pub(super) struct RootState {
    /// Local root image, resolved from the selected generation or direct source.
    pub(super) image: PathBuf,
    /// Admitted root digest, empty when the legacy direct source supplies no digest.
    pub(super) hash: String,
    /// Present only after this attempt received a successful import reply.
    pub(super) installed: Option<root_import::Installed>,
    /// A running VM must keep its old root and boot identity until it stops.
    pub(super) deferred: bool,
}

/// Serialize backend writers from the metadata check through publication and release.
pub(super) fn writer(name: &GuestName) -> Result<File> {
    let directory =
        path("AIRLOCK_SYSTEM_STATE_DIR", "/var/lib/airlock/system").join("root-import-locks");
    fs::create_dir_all(&directory)?;
    let file = OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .mode(0o600)
        .custom_flags(rustix::fs::OFlags::NOFOLLOW.bits() as i32)
        .open(directory.join(name.as_str()))?;
    let metadata = file.metadata()?;
    ensure!(
        metadata.is_file() && metadata.len() == 0,
        "invalid root import lock for {name}"
    );
    file.try_lock()
        .with_context(|| format!("root disk reconciliation already active for {name}"))?;
    Ok(file)
}

impl root_import::RootIo for Session {
    type Error = anyhow::Error;

    fn prohibit(&mut self, domain: &str, attempt: &str) -> Result<()> {
        // Repeat the save on retry. A lost reply can leave qubesd's in-memory value ahead of disk.
        self.backend(Effect::new(
            "qvm-features",
            &[domain, root_import::BEGIN, attempt],
        ))?;
        ensure!(
            self.start_prohibition(domain)? == root_import::PENDING,
            "Qubes did not acknowledge the root import prohibition for {domain}"
        );
        ensure!(
            !self.running(domain)?,
            "{domain} must be halted before root import"
        );
        Ok(())
    }

    fn import(&mut self, _domain: &str, args: &[String]) -> Result<()> {
        self.backend(Effect::new(
            "qvm-volume",
            &args.iter().map(String::as_str).collect::<Vec<_>>(),
        ))?;
        Ok(())
    }
}

/// Resolve and import only this VM's root, preserving the checked request at dispatch.
pub(super) fn reconcile(
    session: &mut Session,
    config: &NativeConfig<'_>,
    generation: Option<&str>,
    requests: &Requests<'_>,
) -> Result<RootState> {
    let domain = config.domain;
    let root = config.root;
    let authority = requests.deployment.as_ref().map(|(backend, _)| *backend);
    let checked = requests.boot.as_ref().map(|(_, request)| request);

    let mut root_image = PathBuf::new();
    let mut root_hash = String::new();
    if generation.is_some() || !Path::new(root).exists() {
        let namespace = crate::store::runtime_namespace(domain);
        let selected_args = checked.map(|request| selection::arguments(request.root_arguments()));
        let mut args = vec![
            "storage",
            "pool",
            "resolve-root",
            "--domain",
            &namespace,
            "--root-source",
            root,
        ];
        if let Some(generation) = generation {
            args.extend(["--generation", generation]);
        }
        let record: ResolvedRoot = airlock_nix_core::state::parse_json(
            {
                let selected;
                if let Some(values) = selected_args {
                    selected = values;
                    args = selected.iter().map(String::as_str).collect();
                }
                if let Some((_, request)) = &requests.deployment {
                    session.backend(Effect::new(request.program(), &args))?
                } else {
                    session.service(&args)?
                }
            }
            .as_bytes(),
            Path::new("<resolved-root>"),
        )?;
        ensure!(
            record.domain.as_str() == namespace && record.root_source == root,
            "resolved root differs from requested namespace or source"
        );
        ensure!(
            record.image.is_absolute()
                && !record
                    .image
                    .components()
                    .any(|c| matches!(c, std::path::Component::ParentDir)),
            "invalid resolved root image path"
        );
        record.artifact.validate()?;
        root_image = record.image.clone();
        root_hash = record.artifact.sha256.clone();
    }

    let reason = session.start_prohibition(domain)?;
    let metadata_matches = feature(session, domain, "airlock-root-source")?.as_deref()
        == Some(root)
        && (root_hash.is_empty()
            || feature(session, domain, "airlock-root-artifact")?.as_deref() == Some(&root_hash));
    let root_current = root_import::reusable(&reason, metadata_matches);
    let mut installed = None;
    let root_deferred = !root_current && session.running(domain)?;
    if root_deferred {
        ensure!(
            reason != root_import::PENDING,
            "{domain} must be halted to recover its pending root disk"
        );
        session.defer(domain, "domain-root", "source", root)?;
    } else if !root_current {
        if root_hash.is_empty() {
            root_image = physical(root);
            if root_image.is_dir() {
                root_image = root_image.join("root.img");
            }
            ensure!(
                root_image.is_file(),
                "Nix-native root image source is not a file: {root}"
            );
        }
        let verify = ["storage", "domain", "verify-native-volumes", domain];
        if let Some((_, request)) = &requests.deployment {
            session.backend(Effect::new(request.program(), &verify))?;
        } else {
            session.change(Tool::Service, &verify)?;
        }
        let image = root_image.to_str().context("root image path")?;
        let artifact = verified::RootArtifact {
            name: domain.into(),
            source: root.into(),
            image: image.into(),
            hash: root_hash.clone(),
        };
        let args = if let Some(authority) = authority {
            authority
                .root(&artifact, &power(session, domain)?)
                .context("root import differs from checked source or halted target")?
                .arguments()
        } else if let Some(request) = checked {
            request
                .root(&artifact, &power(session, domain)?)
                .context("root import differs from selected generation or halted VM")?
                .arguments()
        } else {
            vec!["import".into(), format!("{domain}:root"), image.into()]
        };
        if session.apply {
            ensure!(
                reason.is_empty() || reason == root_import::PENDING,
                "{domain} already has a Qubes start prohibition: {reason}"
            );
            let nonce: airlock_nix_core::identity::BootId =
                fs::read_to_string("/proc/sys/kernel/random/uuid")?
                    .trim()
                    .parse()?;
            let attempt = format!("{boot}/{nonce}", boot = crate::state::boot_id()?);
            let replacement = root_import::Replacement::new(domain, image, args, attempt)
                .context("root import target differs from selected image or VM")?;
            installed = Some(replacement.install(session)?);
        } else {
            session.change(
                Tool::Volume,
                &args.iter().map(String::as_str).collect::<Vec<_>>(),
            )?;
        }
        session.count("root_images_changed")?;
        session.action("domain-root", "import", domain, "source", root)?;
    }

    Ok(RootState {
        image: root_image,
        hash: root_hash,
        deferred: root_deferred,
        installed,
    })
}

/// Enlarge private state only; never shrink it or resize a running VM's volume.
pub(super) fn private(
    session: &mut Session,
    domain: &str,
    desired: Option<u64>,
    authority: Option<&verified::Backend<'_>>,
) -> Result<()> {
    let Some(desired) = desired else {
        return Ok(());
    };
    let mut current_size = None;
    if session.apply {
        let current = session.backend(Effect::new(
            "qvm-volume",
            &["info", &format!("{domain}:private")],
        ));
        current_size = current.as_ref().ok().and_then(|current| {
            current.lines().find_map(|line| {
                let mut words = line.split_whitespace();
                (words.next() == Some("size"))
                    .then(|| words.next().and_then(|value| value.parse::<u64>().ok()))
                    .flatten()
            })
        });
        if current_size.is_some_and(|current| current >= desired) {
            return Ok(());
        }
        if session.running(domain)? {
            return session.defer(
                domain,
                "domain-state-volume",
                "private",
                &desired.to_string(),
            );
        }
        // Missing capacity can justify deferring a known active VM, never resizing it.
        current_size.context("private capacity is missing or invalid")?;
    }
    if let Some(authority) = authority {
        let observed = power(session, domain)?;
        let request = authority
            .resize(&observed, current_size.context("missing private capacity")?)
            .context("private resize differs from checked capacity or halted target")?;
        resize(session, request)?;
    } else {
        session.change(
            Tool::Volume,
            &["resize", &format!("{domain}:private"), &desired.to_string()],
        )?;
    }
    session.count("state_volumes_changed")?;
    session.action(
        "domain-state-volume",
        "resize",
        domain,
        "private",
        &desired.to_string(),
    )?;
    Ok(())
}
