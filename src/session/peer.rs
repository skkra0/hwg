use std::{net::{Ipv4Addr, SocketAddr}, sync::{Mutex, RwLock}, time::Instant};
use ip_network::Ipv4Network;
use snow::HandshakeState;
use crate::{conf::PeerConfig, keypair::Keypair};

pub(super) struct Handshake {
    pub(super) hs: HandshakeState,
    pub(super) local_index: u32,
    pub(super) started: Instant,
    /// when to retransmit
    pub(super) retry_at: Instant,
    /// an outbound packet is waiting on this handshake, send it on resp
    pub(super) data_pending: bool,
}

#[derive(Default)]
pub(super) struct PeerState {
    pub(super) handshake: Option<Handshake>,
    /// last time data arrived with nothing sent back
    pub(super) keepalive_since: Option<Instant>,
    /// last time we sent data with nothing authenticated received since: a peer
    /// silent after KEEPALIVE_TIMEOUT + REKEY_TIMEOUT is gone,
    /// because a live one should have sent a keepalive
    pub(super) last_sent_noreply: Option<Instant>,
    /// newest TAI64N timestamp seen in an initiation, to reject replays
    pub(super) last_timestamp: [u8; 12],
    /// old keypair, has been replaced with cur, may be needed for in-flight packets
    pub(super) prev: Option<Keypair>,
    /// current keypair, used to encrypt
    pub(super) cur: Option<Keypair>,
    /// new, unconfirmed keypair from peer's rekey
    pub(super) next: Option<Keypair>,
    /// the timers should start a new handshake on the next tick
    pub(super) needs_rekey: bool,
}

impl PeerState {
    pub(super) fn keys_mut(&mut self) -> Vec<&mut Option<Keypair>> {
        vec![&mut self.prev, &mut self.cur, &mut self.next]
    }

    /// The keypair an inbound packet was encrypted with, which is not always
    /// the current one
    pub(super) fn key_of(&mut self, local_index: u32) -> Option<&mut Keypair> {
        self.keys_mut()
            .into_iter()
            .flatten()
            .find(|kp| kp.local_index() == local_index)
    }
}

pub(crate) struct Peer {
    pub(super) pub_key: [u8; 32],
    allowed_ips: Vec<Ipv4Network>,
    endpoint: RwLock<Option<SocketAddr>>,
    pub(super) state: Mutex<PeerState>,
}

impl Peer {
    /// Where to send this peer's datagrams, if known
    pub(super) fn endpoint(&self) -> Option<SocketAddr> {
        *self.endpoint.read().unwrap()
    }

    pub(super) fn set_endpoint(&self, addr: SocketAddr) {
        // the address rarely changes: check under the cheaper read lock first
        if self.endpoint() != Some(addr) {
            *self.endpoint.write().unwrap() = Some(addr);
        }
    }

    pub(super) fn allows(&self, addr: u32) -> bool {
        let addr = Ipv4Addr::from(addr);
        self.allowed_ips.iter().any(|net| net.contains(addr))
    }
}

impl From<PeerConfig> for Peer {
    fn from(peer: PeerConfig) -> Self {
        Peer {
            pub_key: peer.pub_key,
            allowed_ips: peer.allowed_ips,
            endpoint: peer.endpoint.into(),
            state: Mutex::new(PeerState::default()),
        }
    }
}

#[cfg(test)]
/// Where a peer currently is in the handshake
/// Used for testing because [`HandshakeState`], [`TransportState`] are not comparable
#[derive(Debug, PartialEq, Eq, Clone, Copy)]
pub(super) enum StateKind {
    Idle,
    Initiated,
    Up,
}

#[cfg(test)]
impl PeerState {
    pub(super) fn kind(&self) -> StateKind {
        if self.cur.is_some() || self.next.is_some() {
            StateKind::Up
        } else if self.handshake.is_some() {
            StateKind::Initiated
        } else {
            StateKind::Idle
        }
    }

    /// Pretend every timestamp is `d` older, so the timers can be tested
    /// without sleeping through REKEY_AFTER_TIME
    pub(super) fn rewind(&mut self, d: std::time::Duration) {
        fn back(t: Instant, d: std::time::Duration) -> Instant {
            t.checked_sub(d).expect("monotonic clock too young for this test")
        }
        if let Some(h) = &mut self.handshake {
            h.started = back(h.started, d);
            h.retry_at = back(h.retry_at, d);
        }
        if let Some(t) = self.keepalive_since {
            self.keepalive_since = Some(back(t, d));
        }
        if let Some(t) = self.last_sent_noreply {
            self.last_sent_noreply = Some(back(t, d));
        }
        for kp in self.keys_mut() {
            if let Some(kp) = kp {
                kp.rewind(d);
            }
        }
    }
}
