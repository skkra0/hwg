use anyhow::Result;
use std::{net::SocketAddr, sync::Arc, time::{Duration, Instant}};
use crate::{handshake::{build_initiator, write_handshake_init}, message::{HANDSHAKE_INIT_LEN, TRANSPORT_OVERHEAD}};
use super::{Session, peer::{Handshake, Peer, PeerState}};


/// section 6.1: timers
/// After this much time a sender starts a new handshake
pub(crate) const REKEY_AFTER_TIME: Duration = Duration::from_secs(120);
/// A keypair older than this may not be used
pub(crate) const REJECT_AFTER_TIME: Duration = Duration::from_secs(180);
/// A handshake initiation is re-sent this often until it is answered
pub(crate) const REKEY_TIMEOUT: Duration = Duration::from_secs(5);
/// Give up on a handshake after this long without a response
pub(crate) const REKEY_ATTEMPT_TIME: Duration = Duration::from_secs(90);
/// A peer that received data but has sent nothing for this long sends a keepalive
pub(crate) const KEEPALIVE_TIMEOUT: Duration = Duration::from_secs(10);
/// A receiver starts a new handshake if the session is this old
/// = REJECT_AFTER_TIME - KEEPALIVE_TIMEOUT - REKEY_TIMEOUT
pub(crate) const REKEY_AFTER_TIME_ON_RECEIVE: Duration = Duration::from_secs(180 - 10 - 5);
/// Spec: handshake retransmission waits REKEY_TIMEOUT plus a random jitter of
/// up to this many ms, so peers don't initiate at the same time
pub(crate) const REKEY_TIMEOUT_JITTER_MAX_MS: u64 = 333;
/// Message count at which the initiator starts a new handshake
pub(crate) const REKEY_AFTER_MESSAGES: u64 = 1 << 60;
/// Message count past which keypair may not be used
pub(crate) const REJECT_AFTER_MESSAGES: u64 = u64::MAX - (1 << 13);


impl Session {
    /// REKEY_TIMEOUT + jitter
    fn retry_delay() -> Duration {
        REKEY_TIMEOUT + Duration::from_millis(rand::random_range(0..=REKEY_TIMEOUT_JITTER_MAX_MS))
    }

    pub(super) fn start_handshake(
        &self,
        peer: &Arc<Peer>,
        s: &mut PeerState,
        out: &mut [u8],
        now: Instant,
        data_pending: bool,
    ) -> Result<usize> {
        let mut hs = build_initiator(&self.priv_key, &peer.pub_key)?;
        let local_index = self.set_peer_index(peer.clone());
        let len = match write_handshake_init(local_index, &mut hs, out) {
            Ok(len) => len,
            Err(e) => {
                self.delete_index(local_index);
                return Err(e);
            }
        };

        // fresh index on each attempt
        if let Some(old) = s.handshake.take() {
            self.delete_index(old.local_index);
        }
        s.handshake = Some(Handshake {
            hs,
            local_index,
            started: now,
            retry_at: now + Self::retry_delay(),
            data_pending,
        });
        Ok(len)
    }

    /// Run about once a second. Expire keys,
    /// re-send handshakes, start rekeys, send keepalives.
    /// Returns the datagrams to send.
    pub(crate) fn tick(&self, now: Instant) -> Vec<(Vec<u8>, SocketAddr)> {
        let mut msgs = Vec::new();
        let mut buf = [0u8; HANDSHAKE_INIT_LEN];

        for peer in self.pubkey_table.values() {
            let Some(endpoint) = peer.endpoint() else {
                continue;
            };
            let Ok(mut s) = peer.state.lock() else {
                continue;
            };
            self.expire_keys(&mut s, now);

            if let Some(handshake) = &s.handshake {
                let started = handshake.started;
                let data_pending = handshake.data_pending;
                if now.duration_since(started) >= REKEY_ATTEMPT_TIME {
                    // give up
                    let index = handshake.local_index;
                    s.handshake = None;
                    self.delete_index(index);
                } else if now >= handshake.retry_at
                    && let Ok(len) = self.start_handshake(peer, &mut s, &mut buf, now, data_pending) {
                    // a retransmission is a new initiation but keep deadline
                    if let Some(handshake) = &mut s.handshake {
                        handshake.started = started;
                    }
                    msgs.push((buf[..len].to_vec(), endpoint));
                }
            } else if s.needs_rekey
                && let Ok(len) = self.start_handshake(peer, &mut s, &mut buf, now, false) {
                msgs.push((buf[..len].to_vec(), endpoint));
                s.needs_rekey = false;
            } else if s
                .last_sent_noreply
                .is_some_and(|t| now.duration_since(t) >= KEEPALIVE_TIMEOUT + REKEY_TIMEOUT)
                && let Ok(len) = self.start_handshake(peer, &mut s, &mut buf, now, false) {
                s.last_sent_noreply = None;
                msgs.push((buf[..len].to_vec(), endpoint));
                s.needs_rekey = false;
            }

            // passive keepalive: we owe the peer a packet after receiving data
            let owes_keepalive = s
                .keepalive_since
                .is_some_and(|t| now.duration_since(t) >= KEEPALIVE_TIMEOUT);

            if owes_keepalive {
                let mut ka = [0u8; TRANSPORT_OVERHEAD];
                let written = s.cur.as_mut().and_then(|kp| kp.encrypt(&[], &mut ka).ok());
                if let Some(len) = written {
                    msgs.push((ka[..len].to_vec(), endpoint));
                    s.keepalive_since = None;
                }
            }
        }

        msgs
    }
}

#[cfg(test)]
mod tests {
    use std::{net::{Ipv4Addr, SocketAddr}, str::FromStr};
    use super::*;
    use crate::{message::*, session::Destination, testing::*};

    #[test]
    #[ignore] // fails since queuing not added yet
    fn handshake_tracks_whether_data_is_pending() {
        let pending = |b: &Session| {
            peer_a_of(b).state.lock().unwrap().handshake.as_ref().unwrap().data_pending
        };
        let pkt = ip_packet(Ipv4Addr::new(10, 0, 0, 2), Ipv4Addr::new(10, 0, 0, 1));
        let mut wire = [0u8; 1500];

        // a data packet starts the first handshake
        let (_, b) = create_session_pair();
        b.write_outbound_msg(&pkt, &mut wire).unwrap();
        assert!(pending(&b));

        // and a retransmission is the same handshake
        peer_a_of(&b).state.lock().unwrap()
            .rewind(REKEY_TIMEOUT + Duration::from_millis(REKEY_TIMEOUT_JITTER_MAX_MS));
        assert_eq!(b.tick(Instant::now())[0].0[0], MSG_INIT);
        assert!(pending(&b), "carried over to the retry");

        // a timer starts a re-key while data still goes out under cur
        let (_, b) = established_pair();
        peer_a_of(&b).state.lock().unwrap().needs_rekey = true;
        assert_eq!(b.tick(Instant::now())[0].0[0], MSG_INIT);
        assert!(!pending(&b));

        // until the keys are gone and a packet has to wait
        peer_a_of(&b).state.lock().unwrap().cur = None;
        assert_eq!(b.write_outbound_msg(&pkt, &mut wire).unwrap(), (0, None));
        assert!(pending(&b));
    }

    #[test]
    fn retransmits_handshake_after_rekey_timeout_with_jitter() {
        let (_, b) = create_session_pair();
        let pkt = ip_packet(Ipv4Addr::new(10, 0, 0, 2), Ipv4Addr::new(10, 0, 0, 1));
        let mut wire = [0u8; 1500];
        b.write_outbound_msg(&pkt, &mut wire).unwrap();

        let peer_a = peer_a_of(&b);
        let first = peer_a.state.lock().unwrap().handshake.as_ref().unwrap().local_index;

        // the retry is scheduled REKEY_TIMEOUT plus jitter after the attempt
        {
            let s = peer_a.state.lock().unwrap();
            let h = s.handshake.as_ref().unwrap();
            let delay = h.retry_at.duration_since(h.started);
            assert!(
                delay >= REKEY_TIMEOUT
                    && delay <= REKEY_TIMEOUT + Duration::from_millis(REKEY_TIMEOUT_JITTER_MAX_MS),
                "retry delay {delay:?} outside the jitter window"
            );
        }

        peer_a.state.lock().unwrap().rewind(REKEY_TIMEOUT - Duration::from_secs(1));
        assert!(b.tick(Instant::now()).is_empty(), "not due before REKEY_TIMEOUT");

        peer_a
            .state
            .lock()
            .unwrap()
            .rewind(Duration::from_secs(1) + Duration::from_millis(REKEY_TIMEOUT_JITTER_MAX_MS));
        let msgs = b.tick(Instant::now());
        assert_eq!(msgs.len(), 1);
        assert_eq!(msgs[0].0[0], MSG_INIT);

        let second = peer_a.state.lock().unwrap().handshake.as_ref().unwrap().local_index;
        assert_ne!(first, second, "each attempt uses a fresh index");
        assert!(!b.index_table.read().unwrap().contains_key(&first), "old index released");
    }

    #[test]
    fn gives_up_after_rekey_attempt_time() {
        let (_, b) = create_session_pair();
        let pkt = ip_packet(Ipv4Addr::new(10, 0, 0, 2), Ipv4Addr::new(10, 0, 0, 1));
        let mut wire = [0u8; 1500];
        b.write_outbound_msg(&pkt, &mut wire).unwrap();

        let peer_a = peer_a_of(&b);
        peer_a.state.lock().unwrap().rewind(REKEY_ATTEMPT_TIME);
        assert!(b.tick(Instant::now()).is_empty());
        assert!(peer_a.state.lock().unwrap().handshake.is_none());
        assert!(b.index_table.read().unwrap().is_empty(), "index released");
    }

    #[test]
    fn initiator_rekeys_only_after_traffic() {
        // a session that completed but never carried data must not re-key
        let (_, b) = handshaken_pair();
        let peer_a = peer_a_of(&b);
        peer_a.state.lock().unwrap().rewind(REKEY_AFTER_TIME);
        assert!(b.tick(Instant::now()).is_empty(), "idle sessions expire, not re-key");

        // sending under keys that old does
        let (_, b) = established_pair();
        let peer_a = peer_a_of(&b);
        peer_a.state.lock().unwrap().rewind(REKEY_AFTER_TIME);
        let pkt = ip_packet(Ipv4Addr::new(10, 0, 0, 2), Ipv4Addr::new(10, 0, 0, 1));
        b.write_outbound_msg(&pkt, &mut [0u8; 1500]).unwrap();
        let msgs = b.tick(Instant::now());
        assert_eq!(msgs.len(), 1);
        assert_eq!(msgs[0].0[0], MSG_INIT);
        assert!(peer_a.state.lock().unwrap().cur.is_some(), "old keypair stays usable");
    }

    #[test]
    fn sends_keepalive_after_receiving_data() {
        let (a, b) = established_pair();
        // a received b's packet, so a owes one back once KEEPALIVE_TIMEOUT passes
        let peer_b = a.peer_by_ip(u32::from(Ipv4Addr::new(10, 0, 0, 2))).unwrap().clone();
        assert!(a.tick(Instant::now()).is_empty(), "not yet due");

        peer_b.state.lock().unwrap().rewind(KEEPALIVE_TIMEOUT);
        let msgs = a.tick(Instant::now());
        assert_eq!(msgs.len(), 1, "a keepalive is due");
        assert_eq!(msgs[0].0[0], MSG_TRANSPORT);
        assert_eq!(msgs[0].0.len(), TRANSPORT_OVERHEAD, "empty payload");

        // the peer accepts it and routes nothing to the tun
        let mut plain = [0u8; 1500];
        let a_addr = SocketAddr::from_str("172.16.0.1:51820").unwrap();
        let (len, dst) = b.write_inbound_msg(&msgs[0].0, &mut plain, a_addr).unwrap();
        assert_eq!((len, dst), (0, Destination::Null));

        assert!(a.tick(Instant::now()).is_empty(), "and only one is sent");
    }

    #[test]
    fn silent_peer_triggers_new_handshake() {
        let (_, b) = established_pair();
        let peer_a = peer_a_of(&b);

        // b sent data; a has not answered
        assert!(b.tick(Instant::now()).is_empty(), "not yet given up on the peer");

        peer_a
            .state
            .lock()
            .unwrap()
            .rewind(KEEPALIVE_TIMEOUT + REKEY_TIMEOUT);
        let msgs = b.tick(Instant::now());
        assert_eq!(msgs.len(), 1, "silence past 15s means the session is dead");
        assert_eq!(msgs[0].0[0], MSG_INIT);
        assert!(peer_a.state.lock().unwrap().handshake.is_some());
    }

    #[test]
    fn keepalive_from_peer_prevents_new_handshake() {
        let (a, b) = established_pair();
        let peer_a = peer_a_of(&b);
        let peer_b = a.peer_by_ip(u32::from(Ipv4Addr::new(10, 0, 0, 2))).unwrap().clone();
        let a_addr = SocketAddr::from_str("172.16.0.1:51820").unwrap();

        // a answers with a keepalive once KEEPALIVE_TIMEOUT has passed
        peer_b.state.lock().unwrap().rewind(KEEPALIVE_TIMEOUT);
        let ka = a.tick(Instant::now());
        assert_eq!(ka.len(), 1);
        let mut plain = [0u8; 1500];
        b.write_inbound_msg(&ka[0].0, &mut plain, a_addr).unwrap();

        // so b, even well past the deadline, sees a live peer
        peer_a
            .state
            .lock()
            .unwrap()
            .rewind(KEEPALIVE_TIMEOUT + REKEY_TIMEOUT);
        assert!(
            b.tick(Instant::now()).is_empty(),
            "a keepalive counts as a reply: no handshake needed"
        );
    }

    #[test]
    fn initiator_rekeys_on_receive_near_expiry() {
        let (a, b) = established_pair();
        let peer_a = peer_a_of(&b);
        let pkt = ip_packet(Ipv4Addr::new(10, 0, 0, 1), Ipv4Addr::new(10, 0, 0, 2));
        let is_init = |msgs: &[(Vec<u8>, SocketAddr)]| msgs.iter().any(|(m, _)| m[0] == MSG_INIT);
        let mut wire = [0u8; 1500];

        // traffic only from a: b receives, but never sends
        peer_a.state.lock().unwrap().rewind(REKEY_AFTER_TIME_ON_RECEIVE - Duration::from_secs(1));
        let (len, _) = a.write_outbound_msg(&pkt, &mut wire).unwrap();
        b.write_inbound_msg(&wire[..len], &mut [0u8; 1500], a_addr()).unwrap();
        assert!(!is_init(&b.tick(Instant::now())), "not due before 165s");

        peer_a.state.lock().unwrap().rewind(Duration::from_secs(1));
        let (len, _) = a.write_outbound_msg(&pkt, &mut wire).unwrap();
        b.write_inbound_msg(&wire[..len], &mut [0u8; 1500], a_addr()).unwrap();
        let msgs = b.tick(Instant::now());
        assert!(is_init(&msgs), "receiving at 165s re-keys");
        assert!(!peer_a.state.lock().unwrap().needs_rekey, "the flag is consumed");
    }

    #[test]
    fn responder_never_rekeys_by_age() {
        let (a, b) = established_pair();
        let peer_b = a.peer_by_ip(u32::from(Ipv4Addr::new(10, 0, 0, 2))).unwrap().clone();
        let mut wire = [0u8; 1500];

        // a responded; past both age limits it sends and receives
        peer_b.state.lock().unwrap().rewind(REKEY_AFTER_TIME_ON_RECEIVE);
        let pkt = ip_packet(Ipv4Addr::new(10, 0, 0, 1), Ipv4Addr::new(10, 0, 0, 2));
        a.write_outbound_msg(&pkt, &mut wire).unwrap();
        let pkt = ip_packet(Ipv4Addr::new(10, 0, 0, 2), Ipv4Addr::new(10, 0, 0, 1));
        let (len, _) = b.write_outbound_msg(&pkt, &mut wire).unwrap();
        a.write_inbound_msg(&wire[..len], &mut [0u8; 1500], b_addr()).unwrap();

        assert!(!peer_b.state.lock().unwrap().needs_rekey);
        assert!(a.tick(Instant::now()).iter().all(|(m, _)| m[0] != MSG_INIT));
    }
}
