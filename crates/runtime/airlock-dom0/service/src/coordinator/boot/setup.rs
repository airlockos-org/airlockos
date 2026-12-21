//! Reconcile one partition or run a manual helper against the locked selection.

use super::*;

/// Constructed only after binding boot arguments to the selected release.
pub(crate) struct SetupLaunch<'a> {
    // Program from the same selection as the serialized topology.
    selected: &'a BootSelection,
    // Scope and checked generation handoff.
    args: &'a [OsString],
    // Invocation and log identity.
    environment: Vec<(OsString, OsString)>,
}

impl SetupLaunch<'_> {
    pub(crate) fn program(&self) -> &str {
        self.selected.setup.as_str()
    }
    pub(crate) fn args(&self) -> &[OsString] {
        self.args
    }
    pub(crate) fn environment(&self) -> &[(OsString, OsString)] {
        &self.environment
    }
}

use crate::setup_config::report::{BootConfiguration, BootReport, BootScope};

pub(super) enum Request {
    Manual(Vec<OsString>),
    Scoped(BootScope),
}

impl Request {
    pub(super) fn parse(args: Vec<OsString>, gui: bool, background: bool) -> Result<Self> {
        match (gui, background) {
            (false, false) => Ok(Self::Manual(args)),
            (true, false) if args == [OsString::from("--apply")] => {
                Ok(Self::Scoped(BootScope::Gui))
            }
            (false, true) if args == [OsString::from("--apply")] => {
                Ok(Self::Scoped(BootScope::Background))
            }
            _ => bail!("scoped boot setup accepts only --apply and one scope"),
        }
    }
}

impl Session<'_> {
    fn scoped_topology(&self, names: &[GuestName]) -> Result<Value> {
        crate::coordinator::topology_edit::scoped_boot(
            self.selected.inputs.raw(),
            self.selected.inputs.topology(),
            names,
        )
    }

    /// Bind the process invocation to the published topology and checked selection together.
    /// A helper without the checked-setup protocol must refuse these arguments;
    /// silently retrying without the selection would change the admission policy.
    fn boot_setup_arguments(&self, raw: &Value, topology: &Path) -> Result<Vec<OsString>> {
        if let Some(handoff) = &self.selected.handoff {
            let record = topology.with_extension("selection.json");
            let digest = crate::setup_config::selection::BootSetup::save(handoff, raw, &record)?;
            return Ok(handoff
                .setup_arguments(
                    topology.to_str().context("topology path")?,
                    record.to_str().context("setup selection path")?,
                    digest.as_str(),
                )
                .into_iter()
                .map(OsString::from)
                .collect());
        }
        // Explicit legacy/manual boot with no staged selection retains its existing admission policy.
        Ok(vec!["--topology".into(), topology.as_os_str().to_owned()])
    }

    /// Every boot scope uses the same protocol and starts with an empty receipt slot.
    fn invoke_boot_setup(
        &self,
        args: &[OsString],
        mut env: Vec<(OsString, OsString)>,
        expected: &ExpectedSetup,
        log: &Path,
    ) -> Result<PathBuf> {
        let path = log.join("setup-config.json");
        env.push(("AIRLOCK_SETUP_RUN_ID".into(), expected.run().into()));
        self.coordinator.runner.boot_setup(
            SetupLaunch {
                selected: &self.selected,
                args,
                environment: env,
            },
            &path,
        )?;
        Ok(path)
    }

    pub(super) fn configure(&self, request: Request) -> Result<BootSetupReply> {
        let log = configured_path("AIRLOCK_LOG_DIR", "/var/log/airlock")?;
        match request {
            Request::Manual(args) => self.manual(args, &log),
            Request::Scoped(scope) => self.scoped(scope, &log),
        }
    }

    fn manual(&self, mut args: Vec<OsString>, log: &Path) -> Result<BootSetupReply> {
        let selected = &self.selected;
        let path = runtime()?.join("topology.json");
        public_save(&path, selected.inputs.raw())?;
        args.extend(self.boot_setup_arguments(selected.inputs.raw(), &path)?);
        let invocation =
            crate::setup_config::BootInvocation::parse(selected.setup.as_str(), &args)?;
        let expected = ExpectedSetup::fresh(selected.inputs.raw())?.scoped(invocation.scope);
        let result_path = self.invoke_boot_setup(&args, Vec::new(), &expected, log)?;
        // Prediction and explicit partial helpers do not publish a completion or cache entry.
        if invocation.completes {
            let complete = expected.complete(&result_path)?;
            return Ok(BootSetupReply::Complete(
                complete.into_boot_report(&expected)?.helper_result()?,
            ));
        }
        Ok(BootSetupReply::Helper(state::read(&result_path)?))
    }

    fn apply(
        &self,
        scope: BootScope,
        names: &[GuestName],
        runtime: &Path,
        log: &Path,
    ) -> Result<BootReport> {
        let path = runtime.join(match scope {
            BootScope::Gui => "gui-topology.json",
            BootScope::Background => "background-topology.json",
        });
        let scoped = self.scoped_topology(names)?;
        public_save(&path, &scoped)?;
        let mut arguments = vec![OsString::from("--apply")];
        arguments.extend(self.boot_setup_arguments(&scoped, &path)?);
        let mut env = vec![("AIRLOCK_SETUP_CONFIG_PERSIST_STATE".into(), "0".into())];
        if scope == BootScope::Background {
            env.push(("AIRLOCK_SETUP_CONFIG_STATUS_DEVICE".into(), "".into()));
            env.push((
                "AIRLOCK_GUI_GPU_CHECK_TOPOLOGY".into(),
                runtime.join("topology.json").into_os_string(),
            ));
        }
        let expected = ExpectedSetup::fresh(&scoped)?;
        let result_path = self.invoke_boot_setup(&arguments, env, &expected, log)?;
        expected.complete(&result_path)?.into_boot_report(&expected)
    }

    fn scoped(&self, scope: BootScope, log: &Path) -> Result<BootSetupReply> {
        let started = Instant::now();
        let selected = &self.selected;
        let plan = selected.inputs.foreground_plan()?;
        let configured = plan.configured_guests();
        let runtime = runtime()?;
        let handoff = runtime.join("gui-setup-result.json");
        let (names, gui) = match scope {
            BootScope::Gui => (configured, None),
            BootScope::Background => {
                if let Some(reason) = self.cache_mismatch(&configured)? {
                    bail!("GUI configuration changed after startup: {reason}; repair in recovery");
                }
                let gui = BootReport::read_gui(
                    &handoff,
                    &selected.identity,
                    &self.scoped_topology(&configured)?,
                )?;
                let names = planning::ordered(selected.inputs.topology())?
                    .into_iter()
                    .filter(|n| !configured.contains(n))
                    .collect();
                (names, Some(gui))
            }
        };
        let reused = self.cache_mismatch(&names)?.is_none();
        if scope == BootScope::Gui {
            public_save(&runtime.join("topology.json"), selected.inputs.raw())?;
            self.coordinator.runner.require_boot_services()?;
            if reused && let Ok(device) = std::env::var("AIRLOCK_SETUP_CONFIG_STATUS_DEVICE") {
                let _ = fs::write(
                    device,
                    "\x1b[H\x1b[J\n  Airlock | Startup\n\n  Starting your desktop…\n",
                );
            }
        }
        let result = if reused {
            BootReport::Reused
        } else {
            self.apply(scope, &names, &runtime, log)?
        };
        let outcomes = if let Some(gui) = gui {
            let all = selected
                .inputs
                .topology()
                .domains
                .keys()
                .cloned()
                .collect::<Vec<_>>();
            self.record(&all)?;
            Some((gui, result))
        } else {
            if !reused {
                self.record(&names)?;
            }
            result.save_gui(&handoff, &selected.identity)?;
            self.start_foreground_guests(ReadyPhase::early(&plan))?;
            None
        };
        let report = BootConfiguration {
            schema: "airlock.boot-configuration-result.v1",
            status: CheckStatus::Passed,
            scope,
            reused,
            domains: names,
            elapsed_seconds: started.elapsed().as_secs_f64(),
        };
        if let Some((gui, result)) = outcomes {
            let combined = gui.combined(&result, &report)?;
            let state = system()?;
            let _guard = crate::config::writer(&state)?;
            crate::config::Generation::Setup.advance(&state)?;
            crate::config::current::Setup::Boot {
                topology: selected.inputs.raw(),
                report: &combined,
            }
            .publish(&state)?;
        }
        public_save(&log.join("boot-configuration.json"), &report)?;
        Ok(BootSetupReply::Scoped(report))
    }
}
