//! Boot and explicit administrative setup. Only a runner outside deployment
//! may issue these local requests, including predictions and scoped helpers.

use super::*;
use crate::setup_config::{
    report::{Adapter, SetupReport},
    selection::BootSetup,
};
use std::{ffi::OsString, time::Duration};

/// Boot classification is closed over the supplied scope. An absent VM is an error.
#[derive(Clone, Copy)]
pub(super) enum Source<'a> {
    /// Retained generations remain in memory until their backend consumes them.
    Boot(&'a BootSetup),
    /// The operator supplied a topology without a boot handoff.
    Administrative,
}

pub(super) struct Local<'a> {
    // Local requests must never inherit a deployment's command permissions.
    runner: &'a Runner,
    // A prediction emits actions without applying mutations.
    apply: bool,
    // Origin of the generation allowed at backend dispatch.
    source: Source<'a>,
    // One identity for all in-process and external work.
    run: &'a TransactionId,
    // Each helper's separate receipt lives under this run's log directory.
    log: &'a Path,
}

impl<'a> Local<'a> {
    pub(super) fn new(
        runner: &'a Runner,
        source: Source<'a>,
        apply: bool,
        run: &'a TransactionId,
        log: &'a Path,
    ) -> Result<Self> {
        runner.require_manual_setup()?;
        Ok(Self {
            runner,
            apply,
            source,
            run,
            log,
        })
    }

    pub(super) fn applying(&self) -> bool {
        self.apply
    }

    pub(super) fn create(&self, definition: &Definition) -> Result<()> {
        self.change("qvm-create", &configuration::create_arguments(definition))
    }

    pub(super) fn setting(
        &self,
        definition: &Definition,
        kind: Kind,
        setting: &Setting,
    ) -> Result<Option<String>> {
        self.change(
            kind.program(),
            &[
                definition.name.clone(),
                setting.name.clone(),
                setting.value.clone(),
            ],
        )?;
        if !self.apply {
            return Ok(None);
        }
        let raw = self.runner.text("qvm-ls", runtime::POWER_QUERY)?;
        let state = runtime::power_row(&raw, &definition.name)?;
        Ok((state != "Halted").then(|| state.to_owned()))
    }

    pub(super) fn backend(&self, definition: &Definition) -> Result<SetupReport> {
        if let Source::Boot(boot) = self.source
            && let Some(selected) = boot.get(&definition.name)?
        {
            return backend::apply_boot(selected, definition, self.log, self.apply, self.run);
        }
        self.helper(definition, Adapter::Backend)
    }

    pub(super) fn devices(&self, definition: &Definition) -> Result<()> {
        self.helper(definition, Adapter::Devices)?;
        Ok(())
    }

    fn change(&self, program: &str, args: &[String]) -> Result<()> {
        if self.apply {
            self.invoke(program, args, &[])
        } else {
            eprintln!("+ {program} {arguments}", arguments = args.join(" "));
            Ok(())
        }
    }

    /// Each child must identify this run and its own phase before the parent continues.
    fn helper(&self, definition: &Definition, kind: Adapter) -> Result<SetupReport> {
        let helper = definition
            .helper
            .as_ref()
            .context("missing local setup helper")?;
        let directory = report::helper_directory_for(self.log, &definition.name, kind, self.run)?;
        let mut env = vec![("AIRLOCK_LOG_DIR".into(), directory.as_os_str().into())];
        if matches!(kind, Adapter::Backend)
            && let Some(staged) = std::env::var_os("AIRLOCK_STAGED_GENERATIONS")
        {
            env.push(("AIRLOCK_STAGED_GENERATIONS".into(), staged));
        }
        let args = [
            if self.apply {
                "--apply".into()
            } else {
                "--plan".into()
            },
            "--topology".into(),
            helper.topology.clone(),
            kind.flag().into(),
            definition.name.clone(),
        ];
        self.invoke(&helper.program, &args, &env)?;
        kind.receipt(&directory, self.run, &definition.name, self.apply)
    }

    fn invoke(&self, program: &str, args: &[String], extra: &[(OsString, OsString)]) -> Result<()> {
        self.runner.require_manual_setup()?;
        let mut env = vec![("AIRLOCK_SETUP_RUN_ID".into(), self.run.as_str().into())];
        env.extend_from_slice(extra);
        self.runner.run(
            program,
            &args.iter().map(OsString::from).collect::<Vec<_>>(),
            Duration::from_secs(600),
            &env,
        )?;
        Ok(())
    }
}
