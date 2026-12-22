//! X selection adapter for the existing Qubes graphical sessions and GUI Xwayland.
//! Ownership notifications publish local changes; owning our proxy selection never
//! republishes it. INCR transfers preserve large binary formats without file paths.

mod paste;
mod publish;
mod receive;

use paste::Sending;

use super::{Client, Reply, Request};
use airlock_clipboard_core::shared::{
    self, DEFAULT_CAPACITY, Format, Generation, MAX_FORMATS, Offer,
};
use anyhow::{Context, Result, bail, ensure};
use std::{
    collections::{BTreeMap, VecDeque},
    time::{Duration, Instant},
};
use x11rb::{
    CURRENT_TIME, NONE,
    connection::Connection,
    protocol::{
        Event,
        xfixes::{ConnectionExt as _, SelectionEventMask},
        xproto::{
            self, Atom, AtomEnum, ConnectionExt as _, CreateWindowAux, EventMask, PropMode,
            Property, SelectionNotifyEvent, SelectionRequestEvent, Window, WindowClass,
        },
    },
    rust_connection::RustConnection,
    wrapper::ConnectionExt as _,
};

/// The local owner is never echoed through the proxy. An empty generation
/// can become a pasteable remote offer without a generation change.
enum Ownership {
    Unknown,
    Local(
        // Reservation held on behalf of the local X owner.
        Generation,
    ),
    Empty(
        // Observed remote clear or incomplete publication.
        Generation,
    ),
    Remote {
        // Immutable formats and generation selected by Hermit.
        offer: Offer,
        // X atoms in the same order as the verified formats.
        atoms: Vec<Atom>,
    },
}

impl Ownership {
    fn observed(&self, generation: Generation, available: bool) -> bool {
        match self {
            Self::Unknown => false,
            Self::Local(id) => *id == generation,
            Self::Empty(id) => *id == generation && !available,
            Self::Remote { offer, .. } => offer.generation == generation && available,
        }
    }
}

/// Desktop state owned by one graphical user and one authenticated Hermit connection.
struct Desktop {
    /// Qubes X server or GUI Xwayland connection, never a replacement display server.
    x: RustConnection,
    /// Hidden selection-owner window with no user interface.
    window: Window,
    /// Standard desktop CLIPBOARD selection.
    clipboard: Atom,
    /// Standard selection format-discovery target.
    targets: Atom,
    /// Standard selection ownership timestamp target.
    timestamp: Atom,
    /// Standard incremental transfer marker.
    incr: Atom,
    /// Private property used while reading a source's selection.
    property: Atom,
    /// Direct authenticated connection to Hermit.
    client: Client,
    /// Current local reservation or last observed Hermit generation.
    ownership: Ownership,
    /// Selection acquisition timestamp returned to ordinary X clients.
    acquired: u32,
    /// Events deferred during bounded source format conversion.
    deferred: VecDeque<Event>,
    /// Bounded outgoing incremental transfers, independently timed out.
    sending: BTreeMap<(Window, Atom), Sending>,
}

impl Desktop {
    /// Intern one X target without interpreting clipboard content as an identifier.
    fn atom(&self, name: &str) -> Result<Atom> {
        Ok(self.x.intern_atom(false, name.as_bytes())?.reply()?.atom)
    }

    /// Check that asynchronous conversion still belongs to the same local owner.
    fn still_owner(&self, owner: Window) -> Result<bool> {
        Ok(self.x.get_selection_owner(self.clipboard)?.reply()?.owner == owner)
    }

    /// Reflect shared changes without publishing our proxy selection back to Hermit.
    fn synchronize(&mut self) -> Result<()> {
        let Reply::Offer(generation, offer) = self.client.request(Request::Offer)? else {
            bail!("invalid clipboard offer reply");
        };
        if self.ownership.observed(generation, offer.is_some()) {
            return Ok(());
        }
        let next = if let Some(offer) = offer {
            ensure!(
                offer.generation == generation,
                "clipboard generation mismatch"
            );
            shared::validate_formats(&offer.formats, DEFAULT_CAPACITY)
                .map_err(|_| anyhow::anyhow!("invalid clipboard offer"))?;
            let atoms = offer
                .formats
                .iter()
                .map(|format| self.atom(&format.name))
                .collect::<Result<Vec<_>>>()?;
            Ownership::Remote { offer, atoms }
        } else {
            Ownership::Empty(generation)
        };
        self.x
            .set_selection_owner(self.window, self.clipboard, CURRENT_TIME)?
            .check()?;
        self.x.flush()?;
        self.ownership = next;
        Ok(())
    }

    /// Process clipboard events without treating ordinary application reads as copies.
    fn event(&mut self, event: Event) -> Result<()> {
        match event {
            Event::XfixesSelectionNotify(event) if event.selection == self.clipboard => {
                if event.owner == self.window {
                    self.acquired = event.selection_timestamp;
                } else if event.owner == NONE && self.still_owner(NONE)? {
                    if event.subtype == x11rb::protocol::xfixes::SelectionEvent::SET_SELECTION_OWNER
                    {
                        let generation = self.reserve()?;
                        return self.clear(generation);
                    }
                    // A copied offer survives the source process exiting, like a
                    // desktop clipboard manager. Hermit already owns its bytes.
                    self.ownership = Ownership::Unknown;
                } else if self.still_owner(event.owner)? && self.publish(event.owner).is_err() {
                    eprintln!("clipboard copy failed or was replaced");
                }
            }
            Event::SelectionRequest(request) => {
                if self.selection(request).is_err() {
                    let _ = self.notify(request, NONE);
                }
            }
            Event::PropertyNotify(event) if event.state == Property::DELETE => {
                let _ = self.advance(event.window, event.atom);
            }
            _ => (),
        }
        Ok(())
    }
}

/// Open the existing graphical session using its DISPLAY and XAUTHORITY.
fn connect(client: Client) -> Result<Desktop> {
    let (x, screen) = x11rb::connect(None)?;
    x.xfixes_query_version(5, 0)?.reply()?;
    let window = x.generate_id()?;
    x.create_window(
        x11rb::COPY_DEPTH_FROM_PARENT,
        window,
        x.setup().roots[screen].root,
        0,
        0,
        1,
        1,
        0,
        WindowClass::INPUT_OUTPUT,
        0,
        &CreateWindowAux::new().event_mask(EventMask::PROPERTY_CHANGE),
    )?
    .check()?;
    let atom = |name: &[u8]| -> Result<Atom> { Ok(x.intern_atom(false, name)?.reply()?.atom) };
    let clipboard = atom(b"CLIPBOARD")?;
    let targets = atom(b"TARGETS")?;
    let timestamp = atom(b"TIMESTAMP")?;
    let incr = atom(b"INCR")?;
    let property = atom(b"_AIRLOCK_CLIPBOARD_TRANSFER")?;
    x.xfixes_select_selection_input(
        window,
        clipboard,
        SelectionEventMask::SET_SELECTION_OWNER
            | SelectionEventMask::SELECTION_WINDOW_DESTROY
            | SelectionEventMask::SELECTION_CLIENT_CLOSE,
    )?
    .check()?;
    Ok(Desktop {
        x,
        window,
        clipboard,
        targets,
        timestamp,
        incr,
        property,
        client,
        ownership: Ownership::Unknown,
        acquired: CURRENT_TIME,
        deferred: VecDeque::new(),
        sending: BTreeMap::new(),
    })
}

/// Run inside the existing graphical session with its DISPLAY and XAUTHORITY.
pub(super) fn run(client: Client) -> Result<()> {
    let mut desktop = connect(client)?;
    let owner = desktop
        .x
        .get_selection_owner(desktop.clipboard)?
        .reply()?
        .owner;
    if owner != NONE {
        desktop.publish(owner)?;
    }
    let mut synchronize = Instant::now();
    loop {
        for _ in 0..64 {
            let event = match desktop.deferred.pop_front() {
                Some(event) => Some(event),
                None => desktop.x.poll_for_event()?,
            };
            let Some(event) = event else {
                break;
            };
            desktop.event(event)?;
        }
        if synchronize.elapsed() >= Duration::from_millis(200) {
            desktop.synchronize()?;
            let now = Instant::now();
            desktop.sending.retain(|_, s| now < s.deadline);
            synchronize = Instant::now();
        }
        desktop.x.flush()?;
        std::thread::sleep(Duration::from_millis(10));
    }
}

#[test]
fn local_generations_never_echo_and_pending_remote_offers_can_complete() {
    let id = Generation::from_wire(8);
    for ready in [true, false] {
        assert!(Ownership::Local(id).observed(id, ready));
        assert!(!Ownership::Local(id).observed(Generation::from_wire(9), ready));
        assert!(!Ownership::Unknown.observed(id, ready));
        assert_eq!(Ownership::Empty(id).observed(id, ready), !ready);
    }
}
