//! Only this adapter can construct commands that inherit the native backend's
//! writer lock and deployment journal. Keep each checked request intact until here.
use super::{Requests, Session, verified};
use crate::{
    setup_config::{runtime::Tool, selection},
    store::ResolvedRoot,
};
use anyhow::{Context, Result, ensure};
use std::path::Path;
use verified::root_import;

/// Only this adapter and its children can seal a native backend command.
pub(in crate::setup_config) struct Effect<'a> {
    // Fixed Qubes program or the service from the verified request.
    program: &'a str,
    // Exact arguments from the checked effect or named observation.
    args: &'a [&'a str],
}

impl<'a> Effect<'a> {
    fn new(program: &'a str, args: &'a [&'a str]) -> Self {
        Self { program, args }
    }

    pub(in crate::setup_config) fn parts(&self) -> (&str, &[&str]) {
        (self.program, self.args)
    }
}

pub(super) fn names(session: &mut Session) -> Result<String> {
    session.backend(Effect::new(
        "qvm-ls",
        &["--raw-data", "--fields", "NAME", "--no-spinner"],
    ))
}

pub(super) fn classes(session: &mut Session) -> Result<String> {
    session.backend(Effect::new(
        "qvm-ls",
        &["--raw-data", "--fields", "NAME,CLASS", "--no-spinner"],
    ))
}

pub(super) fn private_info(session: &mut Session, domain: &str) -> Result<String> {
    session.backend(Effect::new(
        "qvm-volume",
        &["info", &format!("{domain}:private")],
    ))
}

/// Resolve the selected generation using the same storage service that installs it.
pub(super) fn resolve_root(
    session: &mut Session,
    requests: &Requests<'_>,
    namespace: &str,
    root: &str,
    generation: Option<&str>,
) -> Result<ResolvedRoot> {
    let selected;
    let args = if let Some((_, request)) = &requests.boot {
        selected = selection::arguments(request.root_arguments());
        selected.iter().map(String::as_str).collect::<Vec<_>>()
    } else {
        let mut args = vec![
            "storage",
            "pool",
            "resolve-root",
            "--domain",
            namespace,
            "--root-source",
            root,
        ];
        if let Some(generation) = generation {
            args.extend(["--generation", generation]);
        }
        args
    };
    let response = if let Some((_, request)) = &requests.deployment {
        session.backend(Effect::new(request.program(), &args))?
    } else {
        session.service(&args)?
    };
    Ok(airlock_nix_core::state::parse_json(
        response.as_bytes(),
        Path::new("<resolved-root>"),
    )?)
}

pub(super) fn verify_volumes(
    session: &mut Session,
    requests: &Requests<'_>,
    domain: &str,
) -> Result<()> {
    let verify = ["storage", "domain", "verify-native-volumes", domain];
    if let Some((_, request)) = &requests.deployment {
        session.backend(Effect::new(request.program(), &verify))?;
    } else {
        session.change(Tool::Service, &verify)?;
    }

    Ok(())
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

    fn import(&mut self, domain: &str, args: &[String]) -> Result<()> {
        ensure!(
            matches!(args, [action, volume, _] if action == "import" && volume == &format!("{domain}:root")),
            "invalid root import target"
        );
        self.backend(Effect::new(
            "qvm-volume",
            &args.iter().map(String::as_str).collect::<Vec<_>>(),
        ))?;
        Ok(())
    }
}

pub(super) fn finish_import(
    session: &mut Session,
    installed: root_import::Installed,
    published: bool,
) -> Result<()> {
    let reason = session.start_prohibition(installed.domain())?;
    let (domain, attempt) = installed
        .release(published, &reason)
        .context("root import needs its own start prohibition and published boot settings")?;
    session.backend(Effect::new(
        "qvm-features",
        &[&domain, verified::root_import::FINISH, &attempt],
    ))?;
    ensure!(
        session.start_prohibition(&domain)? != verified::root_import::PENDING,
        "Qubes did not release the root import prohibition for {domain}"
    );

    Ok(())
}

/// Restore only qubesd when a validated storage outcome requires it.
pub(super) fn restart_daemon(
    session: &mut Session,
    request: verified::RestartRequest<'_>,
) -> Result<()> {
    let args = request.arguments();
    session
        .backend(Effect::new(
            "systemctl",
            &args.iter().map(String::as_str).collect::<Vec<_>>(),
        ))
        .map(drop)
}

/// Decimal rendering cannot substitute a different capacity or volume selector.
pub(super) fn resize(session: &mut Session, request: verified::ResizeRequest<'_>) -> Result<()> {
    session
        .backend(Effect::new(
            "qvm-volume",
            &["resize", &request.volume(), &request.size().to_string()],
        ))
        .map(drop)
}

/// The storage service retains admission, locking and offline-attachment safeguards.
pub(super) fn install_store(
    session: &mut Session,
    request: &verified::StoreRequest<'_>,
) -> Result<String> {
    let args = selection::arguments(request.dispatch_arguments());
    session.backend(Effect::new(
        request.program(),
        &args.iter().map(String::as_str).collect::<Vec<_>>(),
    ))
}

/// Consume a checked setting without separate VM, feature or value parameters.
pub(super) fn apply_setting(
    session: &mut Session,
    request: verified::BootRequest<'_>,
) -> Result<()> {
    let args = request.arguments();
    session.backend(Effect::new(
        request.program(),
        &[&args[0], &args[1], &args[2]],
    ))?;
    session.setting_evidence(request.program(), &args[0], &args[1], &args[2])
}
