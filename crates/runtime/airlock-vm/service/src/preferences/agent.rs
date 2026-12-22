//! Pushed subscriptions and local convergence share one event loop, with bounded retry timers.

use super::{
    Config,
    assets::Assets,
    mapping,
    settings::{Baseline, Settings},
    state::{Paths, Status},
    xsettings::Provider,
};
mod local;
mod transport;

use airlock_desktop_preferences::Snapshot;
use anyhow::{Context, Result};
use gio::{glib, prelude::*};
use local::reconcile;
use std::cell::{Cell, RefCell};
use std::path::{Path, PathBuf};
use std::rc::{Rc, Weak};
use std::time::Duration;
use transport::{Subscription, connect};

/// Per-session convergence and timers. Remote desired state is intentionally never persisted.
struct Agent {
    /// Machine-owned file watched for disable/reassignment; payloads cannot select it.
    config_path: PathBuf,
    /// Current validated deployment binding, or none after a configuration error.
    config: Option<Config>,
    /// Local recovery journal, status and private provider configuration.
    paths: Paths,
    /// Ordinary guest-session GSettings handles.
    settings: Settings,
    /// Original local settings captured before the first managed write.
    baseline: Option<Baseline>,
    /// Local asset inventory for predictable fallbacks.
    assets: Assets,
    /// Last validated source snapshot, valid only within this session and GUI association.
    desired: Option<Snapshot>,
    /// Last snapshot for which available adapters converged; cleared on partial failure.
    applied: Option<Snapshot>,
    /// Owned upstream XSettings provider; never replaces another manager.
    provider: Option<Provider>,
    /// Property-change observation; no periodic XSettings polling during steady state.
    provider_events: Option<glib::SourceId>,
    /// Current qrexec process and incremental frame decoder.
    subscription: Option<Subscription>,
    /// Cleared only after a full validated snapshot, independently of local retries.
    transport_error: Option<String>,
    /// Retry backoff for unavailable transport, capped at thirty seconds.
    backoff: u64,
    /// Pending reconnect timer, absent while subscribed.
    reconnect: Option<glib::SourceId>,
    /// Maximum five-minute retention after losing the source connection.
    expiry: Option<glib::SourceId>,
    /// Retry only when adapters have not converged, never a preference poll.
    retry: Option<glib::SourceId>,
    /// Initial launch budget, independent of reconnect attempts or partial failures.
    startup: Option<glib::SourceId>,
    /// Whether a converged state or bounded fallback decision is available to launchers.
    ready: bool,
    /// Notify systemd once initial convergence or bounded fallback releases graphical autostart.
    notified: Cell<bool>,
    /// Local asset/capability limitations from the last convergence attempt.
    limitations: Vec<String>,
    /// Last local adapter or configuration failure.
    error: Option<String>,
    /// Coalesces local settings/property drift without borrowing the agent in synchronous callbacks.
    queued: Rc<Cell<bool>>,
}

/// Cancel a timer exactly once; executing one-shot callbacks first take their own handle.
fn remove(timer: &mut Option<glib::SourceId>) {
    if let Some(timer) = timer.take() {
        timer.remove();
    }
}

/// Keep timers from extending the session lifetime after its owner has stopped.
fn later(
    state: &Rc<RefCell<Agent>>,
    seconds: u64,
    action: impl FnOnce(Rc<RefCell<Agent>>) + 'static,
) -> glib::SourceId {
    let weak = Rc::downgrade(state);
    glib::timeout_add_local_once(Duration::from_secs(seconds), move || {
        if let Some(state) = weak.upgrade() {
            action(state);
        }
    })
}

/// Queue convergence after synchronous GSettings notifications have returned to the event loop.
fn notify(weak: Weak<RefCell<Agent>>, queued: Rc<Cell<bool>>) -> Rc<dyn Fn()> {
    Rc::new(move || {
        if queued.replace(true) {
            return;
        }

        let (weak, queued) = (weak.clone(), queued.clone());
        glib::idle_add_local_once(move || {
            queued.set(false);
            if let Some(state) = weak.upgrade() {
                reconcile(&state);
            }
        });
    })
}

impl Agent {
    /// Publish desired/applied/error separately, including retained last-known state during outages.
    fn report(&self) {
        let error = self.error.as_ref().or(self.transport_error.as_ref());
        let phase = if self.config.as_ref().is_some_and(|config| !config.enabled) {
            "disabled"
        } else if self.applied.is_some() && error.is_none() && self.limitations.is_empty() {
            "applied"
        } else if self.ready {
            "degraded"
        } else {
            "waiting"
        };
        let status = Status {
            config: self.config.clone(),
            ready: self.ready,
            phase: phase.into(),
            desired: self.desired.clone(),
            applied: self.applied.clone(),
            limitations: self.limitations.clone(),
            error: error.map(|error| error.chars().take(512).collect()),
        };
        if let Err(error) = self.paths.status(&status) {
            eprintln!("desktop preferences status: {error}");
        }
        if self.ready && !self.notified.get() {
            match super::notify_ready() {
                Ok(()) => self.notified.set(true),
                Err(error) => eprintln!("desktop preferences readiness: {error}"),
            }
        }
    }

    /// Revoke the old source and prevent callbacks from restarting it.
    fn stop(&mut self) {
        self.subscription = None;
        self.transport_error = None;
        remove(&mut self.reconnect);
        remove(&mut self.expiry);
        remove(&mut self.retry);
        remove(&mut self.startup);
    }

    /// Restore owned fields before clearing a source binding or capturing a new baseline.
    fn restore(&mut self) -> Result<()> {
        remove(&mut self.provider_events);
        self.provider = None;
        self.limitations.clear();
        self.desired = None;
        self.applied = None;
        self.settings.restore_saved(&self.paths)?;
        self.baseline = None;
        Ok(())
    }
}

/// Reconfigure only after restoring the former source; a malformed configuration revokes the stream.
fn reload(state: &Rc<RefCell<Agent>>) {
    let restore_failed;
    {
        let mut agent = state.borrow_mut();
        agent.stop();
        agent.config = None;
        agent.ready = false;
        agent.error = None;
        let restored = agent.restore();
        restore_failed = restored.is_err();
        let result = restored.and_then(|()| Config::read(&agent.config_path));
        match result {
            Ok(config) => {
                agent.ready = !config.enabled;
                agent.config = Some(config);
                agent.backoff = 1;
            }
            Err(error) => {
                agent.error = Some(error.to_string());
                agent.ready = true;
            }
        }
        agent.report();
    }

    if restore_failed {
        retry(state);
        return;
    }
    if state
        .borrow()
        .config
        .as_ref()
        .is_some_and(|config| config.enabled)
    {
        let timer = later(state, 10, |state| {
            let mut agent = state.borrow_mut();
            agent.startup.take();
            agent.ready = true;
            if agent.applied.is_none() {
                agent.error =
                    Some("initial convergence unavailable; using bounded fallback".into());
            }
            agent.report();
        });
        state.borrow_mut().startup = Some(timer);
        connect(state);
    }
}

/// Failed adapters retry on a deadline; normal operation uses notifications only.
fn retry(state: &Rc<RefCell<Agent>>) {
    if state.borrow().retry.is_none() {
        let timer = later(state, 2, |state| {
            state.borrow_mut().retry.take();
            if state.borrow().config.is_none() {
                reload(&state);
            } else {
                reconcile(&state);
            }
        });
        state.borrow_mut().retry = Some(timer);
    }
}

/// Own one graphical-session agent and restore state on graceful stop or configuration revocation.
pub(super) fn run(config_path: &Path, paths: Paths) -> Result<()> {
    paths.clear_status()?;
    let settings = Settings::new()?;
    let assets = Assets::discover().unwrap_or_else(|error| {
        eprintln!("desktop preferences assets: {error}");
        Assets::empty()
    });
    let state = Rc::new(RefCell::new(Agent {
        config_path: config_path.to_owned(),
        config: None,
        paths,
        settings,
        baseline: None,
        assets,
        desired: None,
        applied: None,
        provider: None,
        provider_events: None,
        subscription: None,
        transport_error: None,
        backoff: 1,
        reconnect: None,
        expiry: None,
        retry: None,
        startup: None,
        ready: false,
        notified: Cell::new(false),
        limitations: Vec::new(),
        error: None,
        queued: Rc::new(Cell::new(false)),
    }));
    let wakeup = notify(Rc::downgrade(&state), state.borrow().queued.clone());
    state.borrow().settings.observe(wakeup);

    let file = gio::File::for_path(config_path.parent().context("configuration parent")?);
    let monitor = file.monitor_directory(gio::FileMonitorFlags::NONE, gio::Cancellable::NONE)?;
    let weak = Rc::downgrade(&state);
    monitor.connect_changed(move |_, file, other, _| {
        if let Some(state) = weak.upgrade() {
            let path = state.borrow().config_path.clone();
            if (file.path().as_ref() == Some(&path)
                || other.and_then(|file| file.path()).as_ref() == Some(&path))
                && Config::read(&path).ok() != state.borrow().config
            {
                reload(&state);
            }
        }
    });
    let running = glib::MainLoop::new(None, false);
    let mut signals = Vec::new();
    for signal in [signal_hook::consts::SIGTERM, signal_hook::consts::SIGINT] {
        let running = running.clone();
        signals.push(glib::source::unix_signal_add_local(signal, move || {
            running.quit();
            glib::ControlFlow::Continue
        }));
    }

    reload(&state);
    running.run();

    monitor.cancel();
    for signal in signals {
        signal.remove();
    }
    let mut agent = state.borrow_mut();
    agent.stop();
    // Revoke readiness even when restoring a damaged/unwritable backend fails.
    let cleared = agent.paths.clear_status();
    let restored = agent.restore();
    cleared.and(restored)
}
