//! Single-task native scheduling. Each turn services a bounded number of control
//! events, four client owners and upstream frames, then returns to a timed wait.
//! No Linux processes, lab transport, qrexec service or deployment role is added.

use crate::console::Reports;
use airlock_boot_core::Challenge;
use airlock_firewall_core::{Engine, MAX_CLIENTS, Output, Owner, Target};
use airlock_hermit_control::xen::{Certificate, Event, Pending, Session};
use xen_transport::hermit::{
    endpoint,
    netback::{Netback, Status},
    netfront::Netfront,
    poweroff::Poweroff,
    store,
};

/// Match the native network driver's bounded XenStore exchange budget. Watch
/// polling can issue an actual round trip to drain queued events; its deadline
/// must allow daemon scheduling independently of the maintenance wake interval.
const CONTROL_TIMEOUT_NS: u64 = 500_000_000;

/// Shared failures stop forwarding; downstream failures quarantine only their
/// owner. Uncertain native resources remain charged until VM teardown. No
/// failure path fabricates a replacement connection or retries ambiguous closes.
/// The host's Qubes lifecycle adapter recovers an upstream incarnation change
/// with a fresh firewall VM. Existing connections are lost. Fresh boot supplies
/// new mappings, boot authority and policy; this guest never reopens uncertain
/// upstream resources or changes client uplinks.
#[derive(Debug)]
pub enum Error {
    /// Existing native control adapter rejected the original session.
    Control(
        /// Original error code, without policy data.
        airlock_hermit_control::xen::Error,
    ),
    /// Native networking or XenStore operation failed.
    Transport {
        /// Application operation whose native resource became uncertain.
        operation: &'static str,
        /// Original error code, without packet contents.
        source: xen_transport::Error,
    },
    /// A downstream operation failed; only that client's resources are uncertain.
    Client {
        /// Fixed native operation, never supplied by the client.
        operation: &'static str,
        /// Original interface failure; no packet data is logged.
        source: xen_transport::Error,
    },
    /// Native directory/backend metadata was malformed or outside capacity.
    Discovery,
    /// The core rejected a clock/control transition or ownership reservation.
    State,
    /// A present startup tuning document was malformed or outside compiled bounds.
    Parameters(
        /// Fixed failure category, without echoing the received document.
        airlock_firewall_core::parameters::DecodeError,
    ),
}

impl From<airlock_hermit_control::xen::Error> for Error {
    /// Preserve the control failure without treating it as a recoverable packet drop.
    fn from(error: airlock_hermit_control::xen::Error) -> Self {
        Self::Control(error)
    }
}

/// Admission cannot represent independent ready/pending flags.
enum Admission {
    /// Terminal local failure. The native reservation stays charged until VM teardown.
    Quarantined,
    /// Native interface exists but no current complete barrier has succeeded.
    Waiting,
    /// Exactly one native barrier is outstanding for this owner.
    Barrier(
        /// Original consuming request, not a copied serial.
        Pending,
    ),
    /// Exact completed barrier associated with this native interface.
    Ready(
        /// Non-cloneable original certificate.
        Certificate,
    ),
}

/// Actual owned backend and its inseparable admission state.
struct Client {
    /// Sole native handle for this original peer/interface incarnation.
    interface: Option<Netback>,
    /// Retained even when a consuming close/failed attach leaves no Rust handle.
    peer: u16,
    /// Barrier state; packet processing requires Ready plus a current Permit.
    admission: Admission,
    /// Original admitted labels retained until explicit retirement or quarantine.
    owner: Option<Owner>,
    /// View revision at admission; only relevant changes require a new assignment barrier.
    revision: u64,
}

impl Client {
    /// Stop this owner permanently without releasing or reopening uncertain native
    /// resources. Only explicitly interface-scoped failures can take this path;
    /// control-stream loss, upstream failure and core invariant failures stay fatal.
    fn contain(&mut self, error: Error, engine: &mut Engine, now: u64) -> Result<(), Error> {
        match error {
            Error::Client { .. }
            | Error::Control(airlock_hermit_control::xen::Error::Interface { .. }) => (),
            _ => return Err(error),
        }
        log::warn!(
            "operation=client.quarantine peer={peer} error={error:?}",
            peer = self.peer
        );
        self.admission = Admission::Quarantined;
        if let Some(owner) = self.owner.take() {
            engine.retire(owner, now);
        }
        Ok(())
    }
}

/// Start the existing dom0 QubesDB session and the toolstack-owned upstream vif.
/// Progress requires cooperative native scheduling, reciprocal XenStore records,
/// grant revocation and a monotonic clock. No dynamic service authority is added.
pub fn run(challenge: Challenge, seed: [u8; 32]) -> Result<(), Error> {
    let boot = core::str::from_utf8(challenge.as_bytes())
        .map_err(|_| Error::State)?
        .to_owned();
    log::debug!("operation=control.open peer=0 port=111");
    let mut control = Session::open(challenge)?;
    let mut poweroff = Poweroff::new(endpoint::now_ns().saturating_add(CONTROL_TIMEOUT_NS))
        .map_err(|source| Error::Transport {
            operation: "subscribe_poweroff",
            source,
        })?;
    let mut scratch = [0; 4096];
    let mut upstream = open_upstream(&mut scratch)?;
    let mut watch = store::Watch::new(
        "backend/vif",
        endpoint::now_ns().saturating_add(5_000_000_000),
    )
    .map_err(|source| Error::Transport {
        operation: "watch_clients",
        source,
    })?;
    let parameters = startup_parameters(&mut control)?;
    let mut clients: Vec<Client> = Vec::new();
    let mut engine = Engine::with_parameters(seed, parameters);
    let mut discovery_at = 0;
    let mut announced = false;
    let mut reports = Reports::new(&boot);
    loop {
        // Capture the event generation before work to avoid a lost wakeup.
        let observed = endpoint::generation();
        if poweroff
            .requested(endpoint::now_ns().saturating_add(CONTROL_TIMEOUT_NS))
            .map_err(|source| Error::Transport {
                operation: "poll_poweroff",
                source,
            })?
        {
            // All firewall state is volatile. Stop admitting packets now; Xen
            // owns final grant/device teardown when the application exits.
            println!("AIRLOCK_FIREWALL_STOP reason=ToolstackPoweroff boot={boot}");
            return Ok(());
        }

        poll_control(&mut control, &mut clients, &mut engine)?;
        let now = endpoint::now_ns();
        if let Some(answer) = engine.tick(control.projection(), now) {
            control.resolve(answer)?;
            observe(&control, &mut engine)?;
        }
        if !announced && control.projection().config().is_some() {
            println!(
                "AIRLOCK_FIREWALL_EXECUTING scope=dual-stack-experiment forwarding=per-client-gated"
            );
            announced = true;
        }
        // Watch hints are not peer identities. Periodic rereads cover coalescing
        // and failed client startup without spinning on absent native records.
        let hint = watch
            .changed(endpoint::now_ns().saturating_add(CONTROL_TIMEOUT_NS))
            .map_err(|source| Error::Transport {
                operation: "poll_client_watch",
                source,
            })?;
        if hint || now >= discovery_at {
            discover(&mut clients, &mut engine, &mut scratch)?;
            let completed = endpoint::now_ns();
            discovery_at = completed.saturating_add(1_000_000_000);
            // After a stall, service shutdown and pending policy updates before
            // packet work. Per-packet permits still require a live, drained view.
            if completed.saturating_sub(now) >= CONTROL_TIMEOUT_NS {
                continue;
            }
        }
        service_clients(
            &mut clients,
            &mut control,
            &mut engine,
            &mut scratch,
            endpoint::now_ns(),
        )?;
        service_upstream(
            &mut upstream,
            &mut control,
            &mut clients,
            &mut engine,
            &mut scratch,
        )?;
        let status = network_status(&mut control, &mut clients, &mut engine)?;
        if status.state == airlock_qubes_network::status::State::Fault {
            return Err(Error::State);
        }
        let now = endpoint::now_ns();
        reports
            .publish(
                now,
                &engine,
                status,
                || crate::HEAP.usage(),
                |prefix, json| {
                    println!("{prefix} {json}");
                },
            )
            .map_err(|_| Error::State)?;
        // Maintenance wakeups also drive grant revocation and deadlines when a
        // peer stops producing events. The event counter makes this race safe.
        match endpoint::wait(observed, endpoint::now_ns().saturating_add(1_000_000)) {
            Ok(()) | Err(xen_transport::Error::Timeout) => (),
            Err(source) => {
                return Err(Error::Transport {
                    operation: "wait_for_event",
                    source,
                });
            }
        }
    }
}

/// Each source yields after a finite batch, even under continuous load.
const CONTROL_BATCH: usize = 16;
const UPSTREAM_BATCH: usize = 16;
const CLIENT_BATCH: usize = 8;

fn open_upstream(scratch: &mut [u8; 4096]) -> Result<Netfront, Error> {
    let deadline = endpoint::now_ns().saturating_add(5_000_000_000);
    let length = store::value("device/vif/0/backend-id", scratch, deadline).map_err(|source| {
        Error::Transport {
            operation: "read_upstream_peer",
            source,
        }
    })?;
    let upstream_peer = core::str::from_utf8(&scratch[..length])
        .ok()
        .and_then(|text| text.parse::<u16>().ok())
        // Xen permits dom0 as a network backend. This toolstack-owned upstream
        // identity is separate from admission of untrusted downstream clients.
        .filter(|peer| *peer < 0x7ff0)
        .ok_or(Error::Discovery)?;
    log::debug!("operation=upstream.discovered peer={upstream_peer} interface=0");
    let upstream = Netfront::open(upstream_peer).map_err(|source| Error::Transport {
        operation: "attach_upstream",
        source,
    })?;
    Ok(upstream)
}

/// Reconcile each new observation before authorizing further network effects.
fn observe(control: &Session, engine: &mut Engine) -> Result<(), Error> {
    if engine.observe(control.projection(), endpoint::now_ns()) {
        Ok(())
    } else {
        Err(Error::State)
    }
}

fn poll_control(
    control: &mut Session,
    clients: &mut [Client],
    engine: &mut Engine,
) -> Result<(), Error> {
    for _ in 0..CONTROL_BATCH {
        let event = control.poll()?;
        observe(control, engine)?;
        let idle = matches!(event, Event::Idle);
        if matches!(
            event,
            Event::Synchronized | Event::Changed | Event::Barrier { .. }
        ) {
            log::debug!(
                "operation=control.poll event={event:?} revision={revision}",
                revision = control.projection().generation()
            );
        }
        if let Event::Barrier { serial } = event {
            for client in clients.iter_mut() {
                if matches!(&client.admission, Admission::Barrier(pending) if pending.serial() == serial)
                {
                    if let Err(error) = admit_client(client, control, engine) {
                        client.contain(error, engine, endpoint::now_ns())?;
                    }
                }
            }
        }
        if idle {
            break;
        }
    }
    Ok(())
}

fn service_clients(
    clients: &mut Vec<Client>,
    control: &mut Session,
    engine: &mut Engine,
    scratch: &mut [u8; 4096],
    now: u64,
) -> Result<(), Error> {
    retire_closed(clients, engine, now)?;
    for client in clients {
        if matches!(client.admission, Admission::Quarantined) {
            continue;
        }
        if let Err(error) = service_client(client, control, engine, scratch) {
            client.contain(error, engine, endpoint::now_ns())?;
        }
    }
    Ok(())
}

fn service_upstream(
    upstream: &mut Netfront,
    control: &mut Session,
    clients: &mut [Client],
    engine: &mut Engine,
    scratch: &mut [u8; 4096],
) -> Result<(), Error> {
    for _ in 0..UPSTREAM_BATCH {
        let Some(length) = upstream.poll(scratch).map_err(|source| Error::Transport {
            operation: "receive_upstream",
            source,
        })?
        else {
            break;
        };
        let Some(observation) = control.observation()? else {
            break;
        };
        engine.upstream(
            observation.projection(),
            &scratch[..length],
            endpoint::now_ns(),
        );
    }
    observe(control, engine)?;
    for _ in 0..UPSTREAM_BATCH {
        let Some(output) = engine.next_upstream(control.projection(), endpoint::now_ns()) else {
            break;
        };
        if !send_upstream(control, upstream, clients, engine, &output)? {
            engine.retry(output);
            break;
        }
        observe(control, engine)?;
    }
    Ok(())
}

/// Select once after the complete initial QubesDB dump and boot notice ACK.
/// No client admission or packet processing occurs during this bounded wait.
/// Subsequent control updates cannot replace the selected initial document.
fn startup_parameters(
    control: &mut Session,
) -> Result<airlock_firewall_core::parameters::Limits, Error> {
    let deadline = endpoint::now_ns().saturating_add(10_000_000_000);
    loop {
        let observed = endpoint::generation();
        let now = endpoint::now_ns();
        if now >= deadline {
            return Err(Error::Control(airlock_hermit_control::xen::Error::Protocol));
        }

        let event = control.poll()?;
        if let Some(document) = control.firewall_parameters() {
            return airlock_firewall_core::parameters::decode(document).map_err(Error::Parameters);
        }
        if matches!(event, Event::Idle) {
            match endpoint::wait(observed, deadline.min(now.saturating_add(1_000_000))) {
                Ok(()) | Err(xen_transport::Error::Timeout) => (),
                Err(source) => {
                    return Err(Error::Transport {
                        operation: "wait_parameters",
                        source,
                    });
                }
            }
        }
    }
}

/// Consume one completed barrier before this client can use its native lease.
fn admit_client(
    client: &mut Client,
    control: &mut Session,
    engine: &mut Engine,
) -> Result<(), Error> {
    let admission = core::mem::replace(&mut client.admission, Admission::Waiting);
    if let Admission::Barrier(pending) = admission {
        let interface = client.interface.as_mut().ok_or(Error::State)?;
        if let Some(certificate) = control.admit(interface, pending)? {
            if !engine.attach(certificate.binding()) {
                return Err(Error::State);
            }
            log::debug!(
                "operation=client.admit peer={peer} handle={handle:?} revision={revision}",
                peer = client.peer,
                handle = interface.handle(),
                revision = control.projection().generation()
            );
            client.owner = Some(Owner::from_binding(certificate.binding()));
            client.admission = Admission::Ready(certificate);
            client.revision = control.projection().generation();
        }
    }
    Ok(())
}

/// Run a bounded turn on one active owner. Certificates retain the original
/// interface binding; each Permit rechecks current policy. Relevant updates
/// reobserve assignment through a barrier; unrelated DNS refreshes do not. Errors escape all borrows before quarantine.
fn service_client(
    client: &mut Client,
    control: &mut Session,
    engine: &mut Engine,
    scratch: &mut [u8; 4096],
) -> Result<(), Error> {
    let interface = client.interface.as_mut().ok_or(Error::State)?;
    let status = interface.progress().map_err(|source| Error::Client {
        operation: "progress_client",
        source,
    })?;
    if status != Status::Ready {
        return Ok(());
    }
    if let Admission::Ready(certificate) = &client.admission {
        let view = control.projection();
        if !certificate
            .binding()
            .assigned()
            .all()
            .iter()
            .all(|source| view.source_unchanged(source, client.revision))
        {
            // Reobserve the native assignment when this client's policy or the
            // shared network changes, including address reassignment. Another
            // client's DNS refresh does not invalidate this barrier.
            client.admission = Admission::Waiting;
        }
    }
    if matches!(client.admission, Admission::Waiting) {
        if let Some(pending) = control.prepare(interface)? {
            log::debug!(
                "operation=client.barrier peer={peer} serial={serial} revision={revision}",
                peer = client.peer,
                serial = pending.serial(),
                revision = control.projection().generation()
            );
            client.admission = Admission::Barrier(pending);
        }
    }
    let Admission::Ready(certificate) = &client.admission else {
        return Ok(());
    };
    for _ in 0..CLIENT_BATCH {
        let Some(permit) = control.permit(interface, certificate)? else {
            break;
        };
        let Some(received) = permit.receive(scratch)? else {
            break;
        };
        engine.client(
            received.binding(),
            received.projection(),
            received.bytes(),
            endpoint::now_ns(),
        );
    }
    // permit may have retained new control bytes; observe before polling
    // again so a tightening followed by relaxation still revokes flows.
    observe(control, engine)?;
    let owner = Owner::from_binding(certificate.binding());
    for _ in 0..CLIENT_BATCH {
        let Some(output) = engine.next_client(owner) else {
            break;
        };
        let Some(permit) = control.permit(interface, certificate)? else {
            engine.retry(output);
            break;
        };
        if output.authorized(
            permit.projection(),
            Some(permit.binding()),
            endpoint::now_ns(),
        ) && !permit.send(output.bytes())?
        {
            engine.retry(output);
            break;
        }
    }
    observe(control, engine)?;
    Ok(())
}

/// Observe exact native permits and a final drained control view. These facts
/// are diagnostics only; the packet path independently holds its consuming permit.
fn network_status(
    control: &mut Session,
    clients: &mut [Client],
    engine: &mut Engine,
) -> Result<airlock_qubes_network::status::Snapshot, Error> {
    use airlock_qubes_network::status::{Snapshot, classify};
    let revision = control.projection().generation();
    let mut admitted = 0;
    for client in clients.iter_mut() {
        if let Admission::Ready(certificate) = &client.admission {
            let interface = client.interface.as_mut().ok_or(Error::State)?;
            let result = control
                .permit(interface, certificate)
                .map(|permit| permit.is_some());
            match result {
                Ok(ready) => admitted += usize::from(ready),
                Err(error) => client.contain(error.into(), engine, endpoint::now_ns())?,
            }
        }
    }
    let Some(observation) = control.observation()? else {
        return Ok(Snapshot {
            state: classify(false, 0, clients.len(), admitted),
            revision,
            expected: 0,
            interfaces: clients.len(),
            admitted,
            gateway_reachable: false,
        });
    };
    let view = observation.projection();
    // A permit observed before another policy publication cannot count as a
    // current-view admission. The next fair service iteration will retry it.
    if view.generation() != revision {
        admitted = 0;
    }
    let now = endpoint::now_ns();
    let config = view.config();
    let expected = config
        .and_then(|config| config.clients(4))
        .map_or(0, |sources| sources.len());
    // A current Permit already requires complete policy for that exact live
    // interface's assigned sources. Halted VMs need no device or policy before
    // their provider can start; DNS reachability is not isolation authority.
    Ok(Snapshot {
        state: classify(config.is_some(), expected, clients.len(), admitted),
        revision: view.generation(),
        expected,
        interfaces: clients.len(),
        admitted,
        gateway_reachable: engine.gateway_reachable(view, now),
    })
}

/// Transmit only while holding either the exact client Permit or an upstream-only
/// live observation. True includes deliberate stale-owner/policy drops; false is
/// temporary native backpressure or pending control work and may be requeued.
fn send_upstream(
    control: &mut Session,
    upstream: &mut Netfront,
    clients: &mut [Client],
    engine: &mut Engine,
    output: &Output,
) -> Result<bool, Error> {
    if output.target() != Target::Upstream {
        return Err(Error::State);
    }
    if let Some(owner) = output.owner() {
        for client in clients {
            let Admission::Ready(certificate) = &client.admission else {
                continue;
            };
            if Owner::from_binding(certificate.binding()) != owner {
                continue;
            }
            let interface = client.interface.as_mut().ok_or(Error::State)?;
            let permit = match control.permit(interface, certificate) {
                Ok(Some(permit)) => permit,
                Ok(None) => return Ok(false),
                Err(error) => {
                    client.contain(error.into(), engine, endpoint::now_ns())?;
                    return Ok(true);
                }
            };
            if !output.authorized(
                permit.projection(),
                Some(permit.binding()),
                endpoint::now_ns(),
            ) {
                return Ok(true);
            }
            return Ok(upstream
                .try_send(output.bytes())
                .map_err(|source| Error::Transport {
                    operation: "send_upstream",
                    source,
                })?);
        }
        return Ok(true);
    }
    let Some(observation) = control.observation()? else {
        return Ok(false);
    };
    if !output.authorized(observation.projection(), None, endpoint::now_ns()) {
        return Ok(true);
    }
    Ok(upstream
        .try_send(output.bytes())
        .map_err(|source| Error::Transport {
            operation: "send_upstream",
            source,
        })?)
}

/// Reclaim only confirmed native closures. Quarantined slots are never polled,
/// reopened or reused; a faulty client cannot turn cleanup into a global failure.
fn retire_closed(clients: &mut Vec<Client>, engine: &mut Engine, now: u64) -> Result<(), Error> {
    let mut index = 0;
    while index < clients.len() {
        let client = &mut clients[index];
        if matches!(client.admission, Admission::Quarantined) {
            index += 1;
            continue;
        }
        let interface = client.interface.as_mut().ok_or(Error::State)?;
        match interface.progress() {
            Ok(Status::Closed) => {
                let client = clients.remove(index);
                log::debug!("operation=client.retire peer={peer}", peer = client.peer);
                if let Some(owner) = client.owner {
                    engine.retire(owner, now);
                }
            }
            Ok(_) => index += 1,
            Err(source) => {
                client.contain(
                    Error::Client {
                        operation: "retire_client",
                        source,
                    },
                    engine,
                    now,
                )?;
                index += 1;
            }
        }
    }
    Ok(())
}

/// Reconcile the whole bounded native directory. Removing a client retires its
/// queues/leases before consuming close; uncertain close stays charged, never retried.
fn discover(
    clients: &mut Vec<Client>,
    engine: &mut Engine,
    scratch: &mut [u8; 4096],
) -> Result<(), Error> {
    let (length, now) = crate::discovery::read(
        endpoint::now_ns,
        |deadline| match store::directory("backend/vif", scratch, deadline) {
            Err(xen_transport::Error::Platform(-2)) => Ok(0),
            result => result,
        },
        xen_transport::Error::Timeout,
    )
    .map_err(|source| Error::Transport {
        operation: "discover_clients",
        source,
    })?;
    let peers =
        airlock_qubes_network::backend::peers(&scratch[..length]).ok_or(Error::Discovery)?;
    let mut index = 0;
    while index < clients.len() {
        let client = &mut clients[index];
        if matches!(client.admission, Admission::Quarantined) || peers.contains(&client.peer) {
            index += 1;
            continue;
        }
        if let Some(owner) = client.owner.take() {
            engine.retire(owner, now);
        }
        let interface = client.interface.take().ok_or(Error::State)?;
        match interface.close() {
            Ok(()) => {
                clients.remove(index);
            }
            Err(source) => {
                client.contain(
                    Error::Client {
                        operation: "close_client",
                        source,
                    },
                    engine,
                    now,
                )?;
                index += 1;
            }
        }
    }
    for peer in peers {
        if clients.iter().any(|client| client.peer == peer) {
            continue;
        }
        // libxl may retain an empty peer parent after vif/0 is removed. This
        // hint prevents reserving a new native slot for an absent/offline vif;
        // attach still rechecks reciprocal links and establishes the real owner.
        let online = format!("backend/vif/{peer}/0/online");
        match store::value(
            &online,
            scratch,
            endpoint::now_ns().saturating_add(CONTROL_TIMEOUT_NS),
        ) {
            Ok(1) if scratch[0] == b'1' => (),
            Ok(_) | Err(xen_transport::Error::Platform(-2)) => continue,
            Err(source) => {
                return Err(Error::Transport {
                    operation: "read_client_online",
                    source,
                });
            }
        }
        if clients.len() >= MAX_CLIENTS {
            // Retiring/quarantined slots are charged too. Leave additional
            // interfaces unadmitted without disturbing already healthy owners.
            break;
        }
        log::debug!("operation=client.discovered peer={peer} interface=0");
        let attached = Netback::attach(peer);
        let mut client = Client {
            interface: None,
            peer,
            admission: Admission::Waiting,
            owner: None,
            revision: 0,
        };
        match attached {
            Ok(interface) => client.interface = Some(interface),
            Err(source) => client.contain(
                Error::Client {
                    operation: "attach_client",
                    source,
                },
                engine,
                now,
            )?,
        }
        clients.push(client);
    }
    Ok(())
}
