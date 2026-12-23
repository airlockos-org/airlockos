//! Hermit service with an authenticated authority and independent data connections.
//! Only the boot-provisioned GUI authority can attach peers. Clipboard bytes flow
//! directly between each Linux participant and Hermit, never through dom0.
//!
//! Verification exception: this module owns the foreign Pending/Endpoint/VBD
//! effects and their event-loop scheduling. Pinned vstd has no model of these
//! kernel handles, asynchronous revocation or event waits. Their identity, owned
//! snapshot and completion contracts are trusted here; this is not a proof of
//! runtime I/O correspondence. Policy, codec, storage transformations and owned
//! connection accounting remain in verified production core bodies. Typed connections
//! and transport variants carry capabilities and handles by Rust moves; data messages
//! cannot construct provisioners. Constructor uncertainty terminates the service,
//! failed close retains ownership, and bounded per-peer polls prevent one input
//! queue from consuming a whole pass. Progress still requires truthful driver
//! outcomes, kernel scheduling and returning I/O/waits.

use crate::shared::{self, Incoming, Reply, Request};
use airlock_clipboard_core::boot::{Challenge, Domain, Mode};
use airlock_clipboard_core::connections::{Connections, InsertError};
use airlock_clipboard_core::shared::{
    Caller, Clipboard, DEFAULT_CAPACITY, Error, Participant, Provisioner, Time,
};
use std::collections::VecDeque;
use xen_transport::hermit::endpoint::{self, Endpoint, Pending};
use xen_transport::hermit::poweroff::Poweroff;
use xen_transport::{Channel, Error as TransportError, Kind, Message, Peer};

use airlock_clipboard_core::shared::storage::{RAM_LIMIT, Spool, Storage};

/// Exclusive transport ownership through handshake, operation and completed cleanup.
enum Transport {
    /// Grant offer exists but the peer has not completed the handshake.
    Pending(
        /// Offered resources whose cleanup can still require peer cooperation.
        Pending,
    ),
    /// Authenticated endpoint ready to send and receive framed messages.
    Connected(
        /// Sole channel owning its live endpoint and grant mappings.
        Channel<Endpoint>,
    ),
    /// Cleanup succeeded; no mappings or grants remain owned by this connection.
    Closed,
}

/// One provisioned peer, bounded independently from other participants.
struct Connection<P> {
    /// Authority cannot be selected by a data-plane message.
    permission: P,
    /// Exactly one resource-owning lifecycle stage.
    transport: Transport,
    /// Partial request, bounded by the shared packet codec.
    incoming: Incoming,
    /// Unsent response frames; only one response may be outstanding.
    outgoing: VecDeque<Message>,
    /// Greatest completed request ID, preventing replay on a connection.
    sequence: u64,
    /// Last completed frame activity, bounding partial packets and dead peers.
    activity: u64,
}

impl<P> Connection<P> {
    /// Own an already-created endpoint and its independently established permission.
    fn new(permission: P, pending: Pending) -> Self {
        Self {
            permission,
            transport: Transport::Pending(pending),
            incoming: Incoming::default(),
            outgoing: VecDeque::new(),
            sequence: 0,
            activity: endpoint::now_ns(),
        }
    }

    /// Progress one peer fairly without waiting for queue space or a handshake.
    fn poll(&mut self) -> Result<Option<Request>, TransportError> {
        let now = endpoint::now_ns();
        if now.saturating_sub(self.activity) > 30_000_000_000 {
            return Err(TransportError::Timeout);
        }
        if let Transport::Pending(pending) = &mut self.transport {
            if let Some(channel) = pending.accept()? {
                self.transport = Transport::Connected(channel);
                self.activity = now;
            }
        }
        if !self.flush()? {
            return Ok(None);
        }
        let Transport::Connected(channel) = &mut self.transport else {
            return Ok(None);
        };
        for _ in 0..xen_transport::CAPACITY {
            let frame = match channel.try_recv() {
                Ok(frame) => frame,
                Err(TransportError::Empty) => return Ok(None),
                Err(error) => return Err(error),
            };
            self.activity = now;
            if let Some(bytes) = self.incoming.push(&frame)? {
                self.sequence = self.incoming.completed_id();
                return Request::decode(&bytes)
                    .map(Some)
                    .map_err(shared::packet_error);
            }
        }
        Ok(None)
    }

    /// Send available response frames immediately, sleeping only for actual backpressure.
    fn flush(&mut self) -> Result<bool, TransportError> {
        let Transport::Connected(channel) = &mut self.transport else {
            return Ok(false);
        };
        for _ in 0..xen_transport::CAPACITY {
            let Some(frame) = self.outgoing.front() else {
                break;
            };
            match channel.try_send(frame) {
                Ok(()) => {
                    self.outgoing.pop_front();
                    self.activity = endpoint::now_ns();
                }
                Err(TransportError::Full) => return Ok(false),
                Err(error) => return Err(error),
            }
        }
        Ok(self.outgoing.is_empty())
    }

    /// Retry cleanup while retaining mappings that a peer has not released yet.
    fn close(&mut self, now: u64, closed: impl FnOnce(&P)) -> Result<(), TransportError> {
        match &mut self.transport {
            Transport::Pending(pending) => pending.close()?,
            Transport::Connected(channel) => channel.close(now)?,
            Transport::Closed => return Ok(()),
        }
        self.transport = Transport::Closed;
        closed(&self.permission);
        Ok(())
    }

    /// Queue one bounded response; the main loop drains it without blocking.
    fn reply(&mut self, reply: Reply) -> Result<(), TransportError> {
        self.outgoing = shared::frames(
            Kind::Response,
            self.sequence,
            &reply.try_encode().map_err(shared::packet_error)?,
        )?
        .into();
        self.flush()?;
        Ok(())
    }
}

/// Bind one fresh core capability to the actual Xen peer chosen by the GUI authority.
/// Endpoint creation failure revokes membership before returning capacity to the ledger.
fn provision<S: airlock_clipboard_core::shared::storage::Storage>(
    clipboard: &mut Clipboard<S>,
    authority: &Provisioner,
    principal: u64,
    domain: Domain,
    epoch: u64,
) -> Result<(Connection<Caller>, xen_transport::Offer), TransportError> {
    let identity = Participant::from_binding(principal, epoch).ok_or(TransportError::Malformed)?;
    let caller = clipboard
        .admit(authority, identity)
        .map_err(|_| TransportError::Malformed)?;
    let pending = match Pending::new(
        Peer {
            domain: domain.get(),
        },
        caller.identity().epoch(),
    ) {
        Ok(pending) => pending,
        Err(error) => {
            clipboard.disconnect(&caller);
            return Err(error);
        }
    };
    let offer = pending.offer();
    Ok((Connection::new(caller, pending), offer))
}

/// Adapt the sole admitted ephemeral VBD to the OS-independent clipboard spool.
// Verification exception: these four calls cross the external Hermit VBD ABI.
// Exact scope: geometry and owned read/write/flush effects; no range, offset,
// publication or error decisions are delegated to the adapter. The driver must
// preserve device geometry, transfer the supplied private byte window on success,
// and return uncertain I/O failures truthfully. Spool invalidates and poisons on
// failure, never publishes it, and never offers retired sectors. Its verified
// Storage/BlockDevice contracts state these dependency assumptions explicitly.
struct Disk {
    /// Exclusive device; its kernel driver owns bounded grants and I/O timeouts.
    device: xen_transport::hermit::block::Device,
}

impl airlock_clipboard_core::shared::storage::BlockDevice for Disk {
    fn sectors(&self) -> u64 {
        self.device.sectors()
    }

    fn read(&mut self, sector: u64, bytes: &mut [u8]) -> Result<(), Error> {
        self.device.read(sector, bytes).map_err(|_| Error::Io)
    }

    fn write(&mut self, sector: u64, bytes: &[u8]) -> Result<(), Error> {
        self.device.write(sector, bytes).map_err(|_| Error::Io)
    }

    fn flush(&mut self) -> Result<(), Error> {
        self.device.flush().map_err(|_| Error::Io)
    }
}

/// The verified peer ledger can only hold data callers. The single control
/// connection is never a candidate for retirement or replacement by a peer.
struct Service {
    /// Boot-bound channel holding the only admission capability.
    control: Connection<Provisioner>,
    /// Bounded live and retiring data channels.
    peers: Connections<Connection<Caller>>,
    /// Volatile shared storage and its revocable memberships.
    clipboard: Clipboard<Spool<Disk>>,
    /// Last issued connection identity, never reused during this boot.
    epoch: u64,
}

impl Service {
    /// Always revoke access before transferring a handle to quarantine.
    fn retire(&mut self, index: usize) -> Result<(), TransportError> {
        let peer = self.peers.live_mut(index).ok_or(TransportError::Corrupt)?;
        let caller = &peer.permission;
        self.clipboard.disconnect(caller);
        println!(
            "AIRLOCK_CLIPBOARD_PEER event=revoked principal={principal} epoch={epoch}",
            principal = caller.identity().principal(),
            epoch = caller.identity().epoch()
        );
        if !self.peers.retire(index) {
            return Err(TransportError::Corrupt);
        }
        Ok(())
    }

    /// A failed close retains both its endpoint and its credit until another pass.
    fn reclaim(&mut self, now: u64) {
        let mut index = 0;
        while index < self.peers.retiring_len() {
            if !self.peers.reclaim_with(index, |peer| {
                peer.close(now, |caller| {
                    println!(
                        "AIRLOCK_CLIPBOARD_PEER event=closed principal={principal} epoch={epoch}",
                        principal = caller.identity().principal(),
                        epoch = caller.identity().epoch()
                    )
                })
                .is_ok()
            }) {
                index += 1;
            }
        }
    }

    fn connect(&mut self, principal: u64, domain: Domain) -> Result<Reply, TransportError> {
        for index in 0..self.peers.live_len() {
            let peer = self.peers.live_mut(index).ok_or(TransportError::Corrupt)?;
            if peer.permission.identity().principal() == principal {
                self.retire(index)?;
                break;
            }
        }
        self.epoch = self.epoch.checked_add(1).ok_or(TransportError::Corrupt)?;
        let epoch = self.epoch;
        let result = self.peers.insert_with(|| {
            provision(
                &mut self.clipboard,
                &self.control.permission,
                principal,
                domain,
                epoch,
            )
        });
        Ok(match result {
            Ok(offer) => {
                println!(
                    "AIRLOCK_CLIPBOARD_PEER event=admitted principal={principal} domain={domain} epoch={epoch}",
                    domain = domain.get()
                );
                Reply::Connected {
                    epoch,
                    port: offer.port,
                    grant: offer.grant,
                }
            }
            Err(InsertError::Capacity) => {
                let (live_bytes, peak_bytes) = crate::heap::APPLICATION_HEAP.usage();
                println!(
                    "AIRLOCK_CLIPBOARD_CAPACITY live={live} retiring={retiring} heap_live={live_bytes} heap_peak={peak_bytes}",
                    live = self.peers.live_len(),
                    retiring = self.peers.retiring_len()
                );
                Reply::Error(Error::Capacity)
            }
            // The dependency may retain uncertain partial construction in
            // its bounded kernel quarantine. Terminate this service life;
            // never recycle admission and continue creating endpoints.
            Err(InsertError::Build(error)) => return Err(error),
        })
    }

    /// Process at most one control request before polling data channels.
    fn control_turn(&mut self) -> Result<bool, TransportError> {
        let Some(request) = self.control.poll()? else {
            return Ok(false);
        };
        let reply = match request {
            Request::Offer => Reply::Ok,
            Request::Connect { principal, domain } if principal > 0 => {
                match Domain::from_raw(domain) {
                    Some(domain) => self.connect(principal, domain)?,
                    None => Reply::Error(Error::Unauthorized),
                }
            }
            _ => Reply::Error(Error::Unauthorized),
        };
        self.control.reply(reply)?;
        Ok(true)
    }

    /// A failed data channel cannot terminate the authority's service lifetime.
    fn data_turn(&mut self) -> Result<(), TransportError> {
        let mut index = 0;
        while index < self.peers.live_len() {
            let peer = self.peers.live_mut(index).ok_or(TransportError::Corrupt)?;
            let outcome = match peer.poll() {
                Ok(Some(request)) => {
                    let reply = shared::execute_with_clock(
                        &mut self.clipboard,
                        Time::observe(endpoint::now_ns()),
                        &peer.permission,
                        request,
                        || Time::observe(endpoint::now_ns()),
                    );
                    peer.reply(reply)
                }
                Ok(None) => Ok(()),
                Err(error) => Err(error),
            };
            if outcome.is_err() {
                self.retire(index)?;
            } else {
                index += 1;
            }
        }
        Ok(())
    }

    fn serve(&mut self, nonce: &str, poweroff: &mut Poweroff) -> Result<(), TransportError> {
        let mut ready = false;
        let mut usage = self.clipboard.storage().usage();
        loop {
            let observed = endpoint::generation();
            if poweroff.requested(poweroff_deadline())? {
                // Return through shutdown before accepting another control or data request.
                return Ok(());
            }
            self.clipboard.tick(Time::observe(endpoint::now_ns()));
            if self.control_turn()? && !ready {
                println!(
                    "AIRLOCK_CLIPBOARD_EXECUTING authority=normal readiness=connected boot={nonce}"
                );
                ready = true;
            }
            self.data_turn()?;
            let now = endpoint::now_ns();
            self.clipboard.tick(Time::observe(now));
            let current = self.clipboard.storage().usage();
            if current != usage {
                println!(
                    "AIRLOCK_CLIPBOARD_STORAGE boot={nonce} ram_bytes={ram} disk_bytes={disk}",
                    ram = current.ram_bytes,
                    disk = current.disk_bytes
                );
                let (live, peak) = crate::heap::APPLICATION_HEAP.usage();
                println!(
                    "AIRLOCK_CLIPBOARD_HEAP cap={cap} live={live} peak={peak}",
                    cap = crate::heap::APP_HEAP_BYTES
                );
                usage = current;
            }
            self.reclaim(now);
            // Event-driven waits also wake for bounded liveness and unfinished-copy cleanup.
            let interval = if self.peers.retiring_len() == 0 {
                1_000_000_000
            } else {
                10_000_000
            };
            match endpoint::wait(observed, now.saturating_add(interval)) {
                Ok(()) | Err(TransportError::Timeout) => (),
                Err(error) => return Err(error),
            }
        }
    }

    fn shutdown(mut self, nonce: &str) -> Result<(), TransportError> {
        println!(
            "AIRLOCK_CLIPBOARD_SHUTDOWN boot={nonce} live={live} retiring={retiring}",
            live = self.peers.live_len(),
            retiring = self.peers.retiring_len()
        );

        while self.peers.live_len() > 0 {
            self.retire(0)?;
        }
        // The authority owns this guest lifetime. Do not admit new work during cleanup.
        // Device bytes remain volatile and inaccessible; boot after failure starts empty.
        let shutdown_deadline = endpoint::now_ns().saturating_add(2_000_000_000);
        let mut attempts = 0;
        loop {
            let now = endpoint::now_ns();

            self.reclaim(now);
            let control_closed = self
                .control
                .close(now, |_| {
                    println!("AIRLOCK_CLIPBOARD_AUTHORITY event=closed")
                })
                .is_ok();
            if self.peers.retiring_len() == 0 && control_closed {
                return Ok(());
            }
            if now >= shutdown_deadline || attempts >= 200 {
                // Guest termination delegates outstanding grant teardown to Xen/toolstack.
                // Never resume admission or reuse quarantined handles after this outcome.
                return Err(TransportError::Timeout);
            }
            attempts += 1;
            let observed = endpoint::generation();
            let _wake = endpoint::wait(
                observed,
                now.saturating_add(10_000_000).min(shutdown_deadline),
            );
        }
    }
}

/// Bound each XenStore operation independently of the service's maintenance timer.
fn poweroff_deadline() -> u64 {
    endpoint::now_ns().saturating_add(2_000_000_000)
}

/// Subscribe to the guest's own toolstack shutdown before publishing readiness.
/// A failed or uncertain acknowledgement must end the service, never restart admission.
pub fn run(mode: Mode, challenge: &Challenge) -> Result<(), TransportError> {
    let nonce =
        core::str::from_utf8(challenge.as_bytes()).map_err(|_| TransportError::Malformed)?;
    let mut poweroff = Poweroff::new(poweroff_deadline())?;
    let Mode::Connected {
        authority,
        scratch_bytes,
    } = mode
    else {
        // No storage, clipboard channels or provisioning capabilities in isolated mode.
        println!(
            "AIRLOCK_CLIPBOARD_EXECUTING authority=disconnected readiness=isolated boot={nonce}"
        );
        loop {
            let observed = endpoint::generation();
            if poweroff.requested(poweroff_deadline())? {
                return Ok(());
            }
            match endpoint::wait(observed, endpoint::now_ns().saturating_add(1_000_000_000)) {
                Ok(()) | Err(TransportError::Timeout) => (),
                Err(error) => return Err(error),
            }
        }
    };

    let mut device = xen_transport::hermit::block::Device::open()?;
    if scratch_bytes < DEFAULT_CAPACITY as u64
        || device.sectors().checked_mul(512) != Some(scratch_bytes)
    {
        return Err(TransportError::Malformed);
    }
    device.flush()?;
    let storage = Spool::new(Disk { device }, RAM_LIMIT);
    println!(
        "AIRLOCK_CLIPBOARD_STORAGE_READY boot={nonce} capacity={scratch_bytes} ram_limit={RAM_LIMIT}"
    );
    let epoch = endpoint::now_ns().max(1);
    let (clipboard, provisioner) = Clipboard::with_storage(DEFAULT_CAPACITY, storage);
    let authority = authority.get();
    let peers = Connections::new().map_err(|_| TransportError::TooLarge)?;
    let pending = Pending::new(Peer { domain: authority }, epoch)?;
    let offer = pending.offer();
    let control = Connection::new(provisioner, pending);
    println!(
        "AIRLOCK_CLIPBOARD_OFFER boot={nonce} authority={authority} port={port} grant={grant} session={session}",
        port = offer.port,
        grant = offer.grant,
        session = offer.session
    );

    let mut service = Service {
        control,
        peers,
        clipboard,
        epoch,
    };
    let outcome = service.serve(nonce, &mut poweroff);
    service.shutdown(nonce)?;
    outcome
}
