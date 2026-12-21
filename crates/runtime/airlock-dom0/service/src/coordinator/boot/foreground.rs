//! Gate foreground starts on live provider checks and the guarded GUI.

use super::*;

impl Session<'_> {
    /// Join an existing readiness job without restarting failures or accepting an unstarted unit.
    pub(super) fn join_boot_guest(&self, name: &GuestName) -> Result<bool> {
        let deadline =
            Instant::now() + Duration::from_secs(airlock_machine_core::boot::GUEST_HELPER_SECONDS);
        loop {
            let properties = self.coordinator.runner.boot_job(name)?;
            let state = properties
                .lines()
                .find_map(|line| line.strip_prefix("ActiveState="))
                .context("startup unit did not report ActiveState")?;
            let job = properties
                .lines()
                .find_map(|line| line.strip_prefix("Job="))
                .context("startup unit did not report Job")?;
            let queued = job.split_whitespace().next().is_some_and(|id| id != "0");
            match state {
                "active" => return Ok(true),
                "inactive" if !queued => return Ok(false),
                "activating" | "inactive" => {}
                state => bail!(
                    "{name} startup unit is {state}; inspect {unit}",
                    unit = crate::process::guest_unit(name)
                ),
            }
            ensure!(Instant::now() < deadline, "{name} startup unit timed out");
            std::thread::sleep(Duration::from_millis(100));
        }
    }

    /// Systemd owns both bounded helpers across the GPU handoff. Only home gates
    /// this phase. Background autostart joins the same assistant job later.
    fn start_parallel(
        &self,
        pair: &ParallelStart,
        topology: &Topology,
        check: impl Fn(&GuestName) -> Result<()>,
    ) -> Result<()> {
        let home = pair.home();
        let assistant = pair.assistant();
        self.coordinator.runner.schedule_guest(home)?;
        if let Err(error) =
            check(assistant).and_then(|()| self.coordinator.runner.schedule_guest(assistant))
        {
            eprintln!("could not schedule early {assistant}: {error:#}");
            crate::boot::guest_checkpoint(
                assistant,
                crate::boot::GuestState::Failed,
                &format!("could not schedule startup: {error:#}"),
            )?;
        }
        ensure!(
            self.join_boot_guest(home)?,
            "{home} startup was not scheduled"
        );
        // RemainAfterExit retains the earlier helper result even after the VM stops.
        self.coordinator.wait_guest(home, &topology.domains[home])?;
        Ok(())
    }

    /// Start an ordered foreground phase, preserving the existing bounded home/assistant overlap.
    pub(super) fn start_foreground_guests(&self, phase: ReadyPhase<'_, '_>) -> Result<()> {
        let selected = &self.selected;
        ensure!(
            phase.plan().inputs().raw() == selected.inputs.raw(),
            "foreground phase belongs to another topology"
        );
        let runtime = runtime()?;
        let providers = verification::Providers::new(selected.inputs.topology(), true)?;
        let check = |name: &GuestName| {
            providers.require(self.coordinator, name)?;
            phase.recheck(&self.coordinator.runner, &selected.identity)
        };
        for name in &phase.guests() {
            if let Some(device) = std::env::var_os("AIRLOCK_SETUP_CONFIG_STATUS_DEVICE")
                .filter(|path| !path.is_empty())
            {
                let _ = fs::write(
                    device,
                    format!(
                        "\x1b[H\x1b[J
  Airlock | Startup

  Starting and checking {name}…

  Your desktop will appear when home and network services are ready.
"
                    ),
                );
            }
            check(name)?;
            if let Some(pair) = phase
                .plan()
                .parallel_start()
                .filter(|pair| pair.home() == name)
            {
                self.start_parallel(pair, selected.inputs.topology(), check)?;
            } else {
                self.coordinator.runner.foreground_guest(name, &runtime)?;
            }
            phase.recheck(&self.coordinator.runner, &selected.identity)?;
        }
        Ok(())
    }

    pub(super) fn foreground(&self) -> Result<ForegroundBoot> {
        let selected = &self.selected;
        ensure!(
            self.coordinator.running()?.contains(&"sys-gui".parse()?),
            "sys-gui must be running before GUI-dependent foreground startup"
        );
        let plan = selected.inputs.foreground_plan()?;
        let configured = plan.configured_guests();
        if let Some(reason) = self.cache_mismatch(&configured)? {
            bail!(
                "foreground configuration changed before GUI handoff: {reason}; repair in recovery"
            );
        }

        let phase = ReadyPhase::deferred(&plan, &self.coordinator.runner, &selected.identity)?;
        let names = phase.guests();
        self.start_foreground_guests(phase)?;
        let report = ForegroundBoot {
            schema: "airlock.foreground-boot.v1",
            status: CheckStatus::Passed,
            started: names,
        };
        public_save(&runtime()?.join("gui-foreground-result.json"), &report)?;
        Ok(report)
    }
}
