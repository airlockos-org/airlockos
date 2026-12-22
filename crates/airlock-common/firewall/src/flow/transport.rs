//! Pure transport decisions. Only the flow owner may commit the resulting
//! state, refresh a deadline or retire a translated port.

use crate::{SECOND, wire::Tcp};
use vstd::prelude::*;

verus! {

/// TCP states distinguished by the completed handshake and independent FINs.
#[derive(Clone, Copy)]
pub(crate) enum State {
    /// Only the initiating SYN has been accepted.
    Syn { /// Exact initial sequence, also required for SYN retries.
        client: u32 },
    /// Server SYN/ACK accepted, final client ACK still required.
    SynAck { /// Initial client sequence.
        client: u32, /// Initial server sequence.
        server: u32 },
    /// Handshake completed; both directions require ACK for stream traffic.
    Established { /// Client has sent FIN.
        client_fin: bool, /// Remote has sent FIN.
        server_fin: bool },
    /// UDP request/reply or ICMP echo request/reply state.
    Datagram,
    /// No packet can extend or revive this NAT lease.
    Retired,
}

/// SYN admission is independent of arbitrary stream payload and ACK claims.
pub(crate) open spec fn initiating(tcp: Tcp) -> bool { tcp.syn && !tcp.ack && !tcp.fin && !tcp.rst && tcp.payload == 0 }

/// Permitted handshake/control events. This is a router's connection-tracking
/// contract, not an endpoint's sequence-window or stream-reassembly contract.
pub(crate) open spec fn tcp_admissible(state: State, tcp: Tcp, outbound: bool) -> bool {
    match state {
        State::Syn { client } =>
            (outbound && initiating(tcp) && tcp.seq == client)
            || (!outbound && tcp.ack && tcp.acknowledge == client.wrapping_add(1)
                && (tcp.rst || (tcp.syn && !tcp.fin && tcp.payload == 0))),
        State::SynAck { client, server } =>
            (!outbound && tcp.syn && tcp.ack && !tcp.fin && !tcp.rst && tcp.payload == 0
                && tcp.seq == server && tcp.acknowledge == client.wrapping_add(1))
            || (outbound && initiating(tcp) && tcp.seq == client)
            || (outbound && tcp.ack && !tcp.syn && tcp.seq == client.wrapping_add(1) && tcp.acknowledge == server.wrapping_add(1)),
        State::Established { .. } => !tcp.syn && tcp.ack,
        _ => false,
    }
}

/// First outbound TCP segment cannot carry data or acknowledge another stream.
pub(super) fn initial(tcp: Tcp) -> (initial: bool)
    ensures initial == initiating(tcp),
{ tcp.syn && !tcp.ack && !tcp.fin && !tcp.rst && tcp.payload == 0 }


impl State {
    /// No rejected packet can advance a handshake or extend the lease. Both
    /// initial sequence numbers use TCP's wrapping arithmetic.
    pub(super) fn tcp(self, tcp: Tcp, outbound: bool) -> (next: Option<State>)
        ensures
            next.is_some() == tcp_admissible(self, tcp, outbound),
            next.is_some() ==> !(next.unwrap() is Datagram),
            next.is_some() ==> ((next.unwrap() is Retired) == tcp.rst),
            next.is_some() && self is Established && !tcp.rst ==> next.unwrap() is Established,
            next.is_some() && self is Syn ==> !(next.unwrap() is Established),
            next.is_some() && next.unwrap() is Established && self is SynAck ==>
                outbound && tcp.ack && !tcp.syn && tcp.seq == self->SynAck_client.wrapping_add(1)
                    && tcp.acknowledge == self->SynAck_server.wrapping_add(1),
    {
        match self {
            State::Syn { client } => {
                if outbound {
                    return if initial(tcp) && tcp.seq == client { Some(self) } else { None };
                }
                if !tcp.ack || tcp.acknowledge != client.wrapping_add(1) { return None; }
                if tcp.rst { return Some(State::Retired); }
                if !tcp.syn || tcp.fin || tcp.payload != 0 { return None; }
                Some(State::SynAck { client, server: tcp.seq })
            }
            State::SynAck { client, server } => {
                if !outbound {
                    if tcp.syn && tcp.ack && !tcp.fin && !tcp.rst && tcp.payload == 0
                        && tcp.seq == server && tcp.acknowledge == client.wrapping_add(1) {
                        return Some(self);
                    }
                    return None;
                }
                if initial(tcp) && tcp.seq == client { return Some(self); }
                if !tcp.ack || tcp.syn || tcp.seq != client.wrapping_add(1)
                    || tcp.acknowledge != server.wrapping_add(1) { return None; }
                if tcp.rst { return Some(State::Retired); }
                Some(State::Established { client_fin: tcp.fin, server_fin: false })
            }
            State::Established { client_fin, server_fin } => {
                if tcp.syn || !tcp.ack { return None; }
                if tcp.rst { return Some(State::Retired); }
                Some(State::Established {
                    client_fin: client_fin || (outbound && tcp.fin),
                    server_fin: server_fin || (!outbound && tcp.fin),
                })
            }
            State::Datagram | State::Retired => None,
        }
    }

    /// Half-closed TCP streams retain only the short handshake interval.
    pub(super) fn tcp_idle(self) -> (timeout: u64)
        requires self is Syn || self is SynAck || self is Established,
        ensures timeout == if self == (State::Established { client_fin: false, server_fin: false }) {
            300 * SECOND
        } else { 30 * SECOND },
    {
        match self {
            State::Established { client_fin: false, server_fin: false } => 300 * SECOND,
            _ => 30 * SECOND,
        }
    }
}

}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn handshake_wraps_and_retries_cannot_substitute_a_new_server_sequence() {
        let syn = State::Syn { client: u32::MAX };
        let response = Tcp {
            syn: true,
            ack: true,
            fin: false,
            rst: false,
            seq: u32::MAX,
            acknowledge: 0,
            payload: 0,
        };
        let waiting = syn.tcp(response, false).unwrap();
        assert!(waiting.tcp(response, false).is_some());
        assert!(waiting.tcp(Tcp { seq: 1, ..response }, false).is_none());
        let ack = Tcp {
            syn: false,
            seq: 0,
            ..response
        };
        assert!(waiting.tcp(ack, false).is_none());
        let established = waiting.tcp(ack, true).unwrap();
        assert_eq!(established.tcp_idle(), 300 * SECOND);

        let closing = established.tcp(Tcp { fin: true, ..ack }, false).unwrap();
        assert_eq!(closing.tcp_idle(), 30 * SECOND);
        let both = closing.tcp(Tcp { fin: true, ..ack }, true).unwrap();
        assert!(matches!(
            both,
            State::Established {
                client_fin: true,
                server_fin: true
            }
        ));
        let retired = both.tcp(Tcp { rst: true, ..ack }, false).unwrap();
        assert!(matches!(retired, State::Retired));
        assert!(retired.tcp(ack, true).is_none());
    }
}
