//! Journal local settings ownership before writes and verify XSettings convergence.
use super::{Agent, Provider, mapping, notify, remove, retry};
use anyhow::{Context, Result};
use gio::glib;
use std::{
    cell::{Cell, RefCell},
    rc::Rc,
};

impl Agent {
    fn apply_local(&mut self, state: &Rc<RefCell<Self>>) -> Result<Option<gio::Subprocess>> {
        let config = self.config.as_ref().context("no GUI association")?;
        let desired = self.desired.as_ref().context("missing desktop snapshot")?;
        let baseline = self
            .baseline
            .get_or_insert_with(|| self.settings.capture(config.gui_domain.clone()));
        self.settings.refresh_unmanaged(baseline);
        let plan = mapping::plan(desired, baseline, config.window_scale, &self.assets);
        // Recovery has to own both the old fields and all possible partial writes.
        baseline.managed.extend(plan.managed.iter().copied());
        self.paths.save(baseline)?;
        self.limitations = plan.limitations;
        self.limitations
            .extend(self.settings.apply(&plan.settings)?);
        baseline.managed = plan.managed;
        self.paths.save(baseline)?;

        let provider = match &mut self.provider {
            Some(provider) => provider,
            slot @ None => slot.insert(Provider::new(&self.paths.runtime)?),
        };
        let process = provider.apply(&plan.xsettings)?;
        self.provider_events
            .get_or_insert_with(|| watch(state, self.queued.clone(), provider.descriptor()));
        self.applied = Some(desired.clone());
        self.ready = true;
        self.error = None;
        remove(&mut self.retry);
        remove(&mut self.startup);
        self.report();
        Ok(process)
    }
}

fn watch(state: &Rc<RefCell<Agent>>, queued: Rc<Cell<bool>>, fd: i32) -> glib::SourceId {
    let weak = Rc::downgrade(state);
    let wakeup = notify(weak.clone(), queued);

    glib::source::unix_fd_add_local(
        fd,
        glib::IOCondition::IN | glib::IOCondition::HUP | glib::IOCondition::ERR,
        move |_, condition| {
            let Some(state) = weak.upgrade() else {
                return glib::ControlFlow::Break;
            };
            let failed = condition.intersects(glib::IOCondition::HUP | glib::IOCondition::ERR)
                || state
                    .borrow()
                    .provider
                    .as_ref()
                    .is_none_or(|provider| provider.drain().is_err());
            if failed {
                let mut agent = state.borrow_mut();
                agent.provider_events.take();
                agent.provider = None;
                agent.applied = None;
            }
            wakeup();
            if failed {
                glib::ControlFlow::Break
            } else {
                glib::ControlFlow::Continue
            }
        },
    )
}

fn watch_exit(state: &Rc<RefCell<Agent>>, process: gio::Subprocess) {
    let weak = Rc::downgrade(state);
    let finished = process.clone();
    process.wait_async(gio::Cancellable::NONE, move |_| {
        let Some(state) = weak.upgrade() else {
            return;
        };
        let mut agent = state.borrow_mut();
        let Some(provider) = agent
            .provider
            .as_mut()
            .filter(|provider| provider.process.as_ref() == Some(&finished))
        else {
            return;
        };
        provider.exited();
        agent.applied = None;
        agent.error = Some("XSettings provider exited; convergence pending".into());
        agent.report();
        drop(agent);
        retry(&state);
    });
}

pub(super) fn reconcile(state: &Rc<RefCell<Agent>>) {
    if state.borrow().desired.is_none() {
        return;
    }
    let result = state.borrow_mut().apply_local(state);
    match result {
        Ok(Some(process)) => watch_exit(state, process),
        Ok(None) => {}
        Err(error) => {
            let mut agent = state.borrow_mut();
            agent.applied = None;
            agent.error = Some(error.to_string());
            agent.report();
            drop(agent);
            retry(state);
        }
    }
}
