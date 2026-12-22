//! Own one GUI subscription, its first complete frame deadline and reconnect policy.
use super::{Agent, later, reconcile, reload, remove};
use airlock_desktop_preferences::{FrameDecoder, Snapshot};
use anyhow::{Result, ensure};
use gio::{glib, prelude::*};
use std::{cell::RefCell, rc::Rc};

/// One stream from the configured source; cancelling it never sends a settings request back.
pub(super) struct Subscription {
    /// Existing upstream qrexec client, with stdin closed and stdout read asynchronously.
    process: gio::Subprocess,
    /// Cancels a pending read when the source is reassigned or the session stops.
    cancel: gio::Cancellable,
    /// Validates complete bounded snapshots before any adapter sees them.
    decoder: FrameDecoder,
    // Only a complete validated snapshot releases the initial deadline.
    first_frame: Option<glib::SourceId>,
}

impl Drop for Subscription {
    fn drop(&mut self) {
        remove(&mut self.first_frame);
        self.cancel.cancel();
        self.process.force_exit();
    }
}

/// Coalesce complete snapshots without applying a partial or corrupt tail.
fn decode(decoder: &mut FrameDecoder, mut input: &[u8]) -> Result<Option<Snapshot>> {
    ensure!(!input.is_empty(), "preferences stream ended");
    let mut latest = None;
    while !input.is_empty() {
        if let Some(snapshot) = decoder.decode(&mut input)? {
            latest = Some(snapshot);
        }
    }
    Ok(latest)
}

/// Back off transport failures while retaining at most five minutes of last-known desired state.
fn lost(state: &Rc<RefCell<Agent>>, reason: String) {
    let delay;
    let needs_expiry;
    {
        let mut agent = state.borrow_mut();
        agent.subscription = None;
        agent.transport_error = Some(reason);
        delay = agent.backoff;
        agent.backoff = (agent.backoff * 2).min(30);
        needs_expiry = agent.desired.is_some() && agent.expiry.is_none();
        agent.report();
    }

    if needs_expiry {
        let timer = later(state, 300, |state| {
            state.borrow_mut().expiry.take();
            // Revoke the old snapshot before restoration; a failed restore must
            // never reapply expired state. A new subscription requires recovery.
            reload(&state);
        });
        state.borrow_mut().expiry = Some(timer);
    }

    let timer = later(state, delay, |state| {
        state.borrow_mut().reconnect.take();
        connect(&state);
    });
    state.borrow_mut().reconnect = Some(timer);
}

/// Start exactly one fixed qrexec service against the machine-owned GUI association.
pub(super) fn connect(state: &Rc<RefCell<Agent>>) {
    let result = {
        let agent = state.borrow();
        let Some(config) = agent.config.as_ref().filter(|config| config.enabled) else {
            return;
        };
        let client =
            std::env::var_os("AIRLOCK_QREXEC_CLIENT").unwrap_or_else(|| "qrexec-client-vm".into());
        gio::Subprocess::newv(
            &[
                client.as_os_str(),
                "--".as_ref(),
                config.gui_domain.as_str().as_ref(),
                "airlock.DesktopPreferences".as_ref(),
            ],
            gio::SubprocessFlags::STDOUT_PIPE,
        )
    };

    match result {
        Err(error) => lost(state, error.to_string()),
        Ok(process) => {
            let timer = later(state, 10, |state| {
                if let Some(active) = state.borrow_mut().subscription.as_mut() {
                    active.first_frame.take();
                }
                lost(&state, "publisher supplied no initial snapshot".into());
            });
            state.borrow_mut().subscription = Some(Subscription {
                process,
                cancel: gio::Cancellable::new(),
                decoder: FrameDecoder::default(),
                first_frame: Some(timer),
            });
            read_next(state);
        }
    }
}

impl Agent {
    // Only a full frame can end an outage or extend the retention deadline.
    fn accept_snapshot(&mut self, snapshot: Snapshot) {
        remove(&mut self.expiry);
        self.backoff = 1;
        self.transport_error = None;
        if self.desired.as_ref() != Some(&snapshot) {
            self.desired = Some(snapshot);
            self.applied = None;
        }
    }
}

/// Issue one asynchronous bounded read. The cancellation handle identifies the originating connection.
fn read_next(state: &Rc<RefCell<Agent>>) {
    let (input, cancel) = {
        let agent = state.borrow();
        let Some(subscription) = &agent.subscription else {
            return;
        };
        (
            subscription.process.stdout_pipe().unwrap(),
            subscription.cancel.clone(),
        )
    };
    let connection = cancel.clone();
    let weak = Rc::downgrade(state);
    input.read_bytes_async(
        4096,
        glib::Priority::DEFAULT,
        Some(&cancel),
        move |result| {
            let Some(state) = weak.upgrade() else {
                return;
            };
            let result = {
                let mut agent = state.borrow_mut();
                let Some(active) = agent
                    .subscription
                    .as_mut()
                    .filter(|active| active.cancel == connection)
                else {
                    return;
                };
                result.map_err(anyhow::Error::from).and_then(|bytes| {
                    let latest = decode(&mut active.decoder, bytes.as_ref())?;
                    if latest.is_some() {
                        remove(&mut active.first_frame);
                    }
                    Ok(latest)
                })
            };
            match result {
                Ok(snapshot) => {
                    if let Some(snapshot) = snapshot {
                        state.borrow_mut().accept_snapshot(snapshot);
                        reconcile(&state);
                    }
                    read_next(&state);
                }
                Err(error) => lost(&state, error.to_string()),
            }
        },
    );
}

#[cfg(test)]
mod tests {
    use super::*;
    use airlock_desktop_preferences::{Setting, encode_frame};

    #[test]
    fn partial_reads_wait_and_coalesced_frames_select_only_the_latest() -> Result<()> {
        let first = Snapshot::default();
        let last = Snapshot {
            high_contrast: Setting::Supported(true),
            ..Snapshot::default()
        };
        let mut both = encode_frame(&first)?;
        both.extend(encode_frame(&last)?);
        let mut decoder = FrameDecoder::default();
        assert!(decode(&mut decoder, &both[..1])?.is_none());
        assert_eq!(decode(&mut decoder, &both[1..])?, Some(last));
        assert!(decode(&mut decoder, &[]).is_err());
        Ok(())
    }
}
