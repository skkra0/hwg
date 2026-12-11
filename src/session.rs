pub(crate) mod peer;
pub(crate) mod timer;

use anyhow::{anyhow, Result};
use std::{collections::HashMap, net::SocketAddr, sync::{Arc, RwLock}, time::Instant};
use ip_network_table::IpNetworkTable;
use crate::{conf::PeerConfig, handshake::{build_responder, write_handshake_resp}, keypair::Keypair, message::{HANDSHAKE_INIT_LEN, HANDSHAKE_RESP_LEN, MSG_INIT, MSG_RESP, MSG_TRANSPORT, TRANSPORT_OVERHEAD}, packet::{dst_v4, src_v4}};
use peer::{Peer, PeerState};

/// Where [`Session::write_inbound_msg`]'s output should go
#[derive(Debug, PartialEq)]
pub(crate) enum Destination {
    /// back to the sender over UDP (handshake response or keepalive)
    Socket,
    /// to the TUN device (decrypted IP packet)
    Tun,
    /// nothing to send
    Null,
}

pub(crate) struct Session {
    priv_key: [u8; 32],
    /// find the peer that sent a handshake initiation
    pubkey_table: HashMap<[u8; 32], Arc<Peer>>,
    /// find the peer for a receiver index in a response or transport message
    index_table: RwLock<HashMap<u32, Arc<Peer>>>,
    /// find the peer for an outbound packet's destination (AllowedIPs)
    network_table: IpNetworkTable<Arc<Peer>>,
}

impl Session {
    pub(crate) fn new(priv_key: [u8; 32], peers: Vec<PeerConfig>) -> Session {
        let mut pubkey_table = HashMap::new();
        let mut network_table = IpNetworkTable::new();
        for config in peers {
            let allowed_ips = config.allowed_ips.clone();
            let peer = Arc::new(Peer::from(config));
            pubkey_table.insert(peer.pub_key, peer.clone());
            for net in allowed_ips {
                network_table.insert(net, peer.clone());
            }
        }

        Session {
            priv_key,
            pubkey_table,
            index_table: RwLock::new(HashMap::new()),
            network_table,
        }
    }

    /// insert a peer into the index table and return the index
    fn set_peer_index(&self, peer: Arc<Peer>) -> u32 {
        let mut table = self.index_table.write().unwrap();
        loop {
            let index: u32 = rand::random();
            if !table.contains_key(&index) {
                table.insert(index, peer);
                return index;
            }
        }
    }

    /// remove an index from the index table
    fn delete_index(&self, index: u32) {
        self.index_table.write().unwrap().remove(&index);
    }

    /// Make `kp` the session in use and demote the old to prev
    fn install_cur(&self, s: &mut PeerState, kp: Keypair) {
        if let Some(old) = s.prev.take() {
            self.delete_index(old.local_index());
        }
        s.prev = s.cur.take();
        s.cur = Some(kp);
        s.needs_rekey = false;
    }

    /// loop through keys in a PeerState and delete expired sessions
    fn expire_keys(&self, s: &mut PeerState, now: Instant) {
        for key in s.keys_mut() {
            if !key.as_ref().is_some_and(|kp| kp.is_expired(now)) {
                continue;
            }
            if let Some(kp) = key.take() {
                self.delete_index(kp.local_index());
            }
        }
    }

    pub(crate) fn peer_by_ip(&self, ip: u32) -> Option<&Arc<Peer>> {
        let (_, peer) = self.network_table.longest_match_ipv4(ip.into())?;
        Some(peer)
    }

    pub(crate) fn write_outbound_msg(&self, buf: &[u8], out: &mut [u8]) -> Result<(usize, Option<SocketAddr>)> {
        let dst_addr = dst_v4(buf).ok_or_else(|| anyhow!("not ipv4 packet"))?;
        
        if out.is_empty() {
            return Err(anyhow!("output buffer is empty"));
        }

        let peer = self.peer_by_ip(dst_addr).ok_or_else(|| anyhow!("unreachable dst: not a peer"))?;
        let endpoint = peer.endpoint().ok_or_else(|| anyhow!("unreachable dst: endpoint unknown"))?;
        let mut s = peer.state.lock().map_err(|_| anyhow!("cannot obtain lock"))?;

        self.expire_keys(&mut s, Instant::now());
        let s = &mut *s;
        // only cur can encrypt: prev is retired, next is unconfirmed (e.g. responded to init, but peer has not used new key yet)
        if let Some(kp) = s.cur.as_mut() {
            if out.len() < buf.len() + TRANSPORT_OVERHEAD {
               return Err(anyhow!(
                    "output buffer too small: {} bytes for a {} byte packet, need {}",
                    out.len(),
                    buf.len(),
                    buf.len() + TRANSPORT_OVERHEAD,
                ));
            }
            let len = kp.encrypt(buf, out)?;
            // sending data discharges any keepalive we owed, and starts the
            // timer for hearing back from the peer
            s.keepalive_since = None;

            let now = Instant::now();
            s.last_sent_noreply.get_or_insert(now);

            if kp.rekey_after_send_now(now) {
                s.needs_rekey = true;
            }

            return Ok((len, Some(endpoint)))
        }

        /*
        // no keys to send under: this packet would wait for the handshake
        if let Some(handshake) = s.handshake.as_mut() {
            // uncomment when queuing added
            // handshake.data_pending = true;
            return Ok((0, None))
        }
        */

        // replace with commented out if statement when queuing added
        if s.handshake.is_some() {
          return Ok((0, None))
        }

        let len = self.start_handshake(peer, s, out, Instant::now(), false)?; // set true when queuing added
        return Ok((len, Some(endpoint)))
    }

    pub(crate) fn write_inbound_msg(&self, buf: &[u8], out: &mut [u8], src_endpoint: SocketAddr) -> Result<(usize, Destination)> {
        if buf.len() < 8 {
            return Err(anyhow!("buf is empty"));
        }
        if out.is_empty() {
            return Err(anyhow!("msg buffer is empty"));
        }
        let now = Instant::now();
        let t = buf[0];
        let index = u32::from_le_bytes(buf[4..8].try_into().unwrap());
        match t {
            MSG_INIT => {
                if buf.len() != HANDSHAKE_INIT_LEN {
                    return Err(anyhow!("invalid init"));
                }
                let mut hs = build_responder(&self.priv_key)?;
                let peer: Arc<Peer>;
                let mut timestamp = [0u8; 12];
                match hs.read_message(&buf[8..HANDSHAKE_INIT_LEN - 32], &mut timestamp) {
                    Err(e) => {
                        return Err(anyhow!("failed to read init message: {e:?}"));
                    },
                    Ok(_) => {
                        let remote_key = hs.get_remote_static().ok_or_else(|| anyhow!("missing remote public key"))?;
                        peer = self.pubkey_table.get(remote_key).ok_or_else(|| anyhow!("not a peer"))?.clone();
                    }
                };

                let mut s = peer.state.lock().map_err(|e| anyhow!("cannot obtain lock: {e}"))?;

                // check for increasing timestamp
                // timestamp is big-endian
                if timestamp <= s.last_timestamp {
                  return Err(anyhow!("invalid timestamp"));
                }

                let remote_index = index;
                let local_index = self.set_peer_index(peer.clone());
                let res = write_handshake_resp(remote_index, local_index, &mut hs, out).and_then(|len| Ok((len, hs.into_transport_mode()?)));
                let (len, ts) = match res {
                  Ok(r) => r,
                  Err(e) => {
                    self.delete_index(local_index);
                    return Err(e);
                  }
                };
                let kp = Keypair::new(ts, local_index, remote_index, now, false);

                // put keys in next: they may decrypt, but not encrypt, until
                // the initiator sends data under them
                if let Some(old) = s.next.replace(kp) {
                    self.delete_index(old.local_index());
                }
                peer.set_endpoint(src_endpoint);

                s.last_timestamp = timestamp;
                s.last_sent_noreply = None;

                return Ok((len, Destination::Socket));
            },
            MSG_RESP => {
                if buf.len() != HANDSHAKE_RESP_LEN {
                    return Err(anyhow!("invalid resp"));
                }

                let remote_index = index;
                let local_index = u32::from_le_bytes(buf[8..12].try_into().unwrap());
                let peer = self.index_table.read().unwrap()
                    .get(&local_index).cloned()
                    .ok_or_else(|| anyhow!("invalid index"))?;
                let mut s = peer.state.lock().map_err(|e| anyhow!("cannot obtain lock: {e}"))?;

                // read through a borrow: a malformed or forged response must not
                // cancel a handshake that is still legitimately in flight
                let Some(handshake) = s.handshake.as_mut() else {
                    return Ok((0, Destination::Null));
                };
                if handshake.local_index != local_index {
                    return Ok((0, Destination::Null));
                }
                handshake.hs.read_message(&buf[12..HANDSHAKE_RESP_LEN - 32], &mut [])?;

                // the response is genuine, so take ownership of hs
                let Some(handshake) = s.handshake.take() else {
                    unreachable!("matched above and the lock is held throughout")
                };
                let data_pending = handshake.data_pending;
                let kp = Keypair::new(handshake.hs.into_transport_mode()?, local_index, remote_index, now, true);
                s.last_sent_noreply = None;

                // a handshake in the other direction left the peer's keys in next, and peer
                // already sends under them: keep them in prev so that traffic
                // still decrypts until the peer switches to ours
                if let Some(crossed) = s.next.take() {
                    for old in [s.prev.take(), s.cur.take()].into_iter().flatten() {
                        self.delete_index(old.local_index());
                    }
                    s.prev = Some(crossed);
                    s.cur = Some(kp);
                    s.needs_rekey = false;
                } else {
                    self.install_cur(&mut s, kp);
                }

                // the response is authenticated: follow the peer if it moved
                peer.set_endpoint(src_endpoint);

                // the responder cannot send until a packet arrives under these
                // keys. If no packets queued, send empty keepalive message
                if !data_pending {
                    let Some(kp) = s.cur.as_mut() else {
                        unreachable!("installed above and the lock is held throughout")
                    };
                    let len = kp.encrypt(&[], out)?;
                    s.keepalive_since = None;
                    return Ok((len, Destination::Socket));
                } else {
                    // send queued packets in here
                }

                Ok((0, Destination::Null))
            },
            MSG_TRANSPORT => {
                if buf.len() < TRANSPORT_OVERHEAD {
                    return Err(anyhow!("invalid msg"));
                }

                let (nonce, msg) = buf[8..].split_at(8);
                let nonce = u64::from_le_bytes(nonce.try_into().unwrap());
                let local_index = index;
                let peer = self.index_table.read().unwrap()
                    .get(&local_index).cloned()
                    .ok_or_else(|| anyhow!("invalid index"))?;
                let mut s = peer.state.lock().map_err(|_| anyhow!("cannot obtain lock"))?;
                self.expire_keys(&mut s, now);

                // packets under prev arrive after a re-key already happened
                let is_cur = s.cur.as_ref().is_some_and(|kp| kp.local_index() == local_index);
                let Some(key) = s.key_of(local_index) else {
                    return Ok((0, Destination::Null));
                };

                let Some(len) = key.decrypt(nonce, msg, out)? else {
                    return Ok((0, Destination::Null));
                };

                let rekey = is_cur && key.rekey_on_receive(now);

                // peer is alive
                s.last_sent_noreply = None;

                if rekey {
                  s.needs_rekey = true;
                }

                // peer sent a message under the new keypair: promote it to cur
                if s.next.as_ref().is_some_and(|kp| kp.local_index() == local_index)
                    && let Some(kp) = s.next.take() {
                    self.install_cur(&mut s, kp);
                }

                // the packet is authenticated: follow the peer if it moved
                peer.set_endpoint(src_endpoint);

                // a keepalive is an empty transport message: nothing to do
                if len == 0 {
                    return Ok((0, Destination::Null));
                }

                let src_addr = src_v4(&out[..len]).ok_or_else(|| anyhow!("bad ipv4 packet"))?;

                // cryptokey routing: the peer may only send from its AllowedIPs
                let routes = self.peer_by_ip(src_addr).is_some_and(|arc| Arc::ptr_eq(arc, &peer));
                if !routes {
                    return Err(anyhow!("source ip does not match"));
                }

                // validated data means we owe the peer a packet within
                // KEEPALIVE_TIMEOUT, unless we send one of our own first
                s.keepalive_since.get_or_insert(now);

                return Ok((len, Destination::Tun));
            },
            _ => Err(anyhow!("unknown message type")),
        }
    }
}

#[cfg(test)]
mod tests {
    use std::{net::Ipv4Addr, str::FromStr};
    use ip_network::Ipv4Network;
    use super::*;
    use super::{peer::StateKind, timer::*};
    use crate::{conf::parse_key, message::*, testing::*};

    
    #[test]
    fn idle_first_packet_emits_init() {
        let (_, session) = create_session_pair();
        let to = Ipv4Addr::new(10, 0, 0, 1);
        let peer = session.peer_by_ip(to.into()).unwrap();
        assert_eq!(peer.state.lock().unwrap().kind(), StateKind::Idle);

        let mut first_packet = [0u8; 1420];
        write_valid_ip_packet(&mut first_packet, to);

        let mut out = [0u8; 1420 + TRANSPORT_OVERHEAD];
        let (_, addr) = session.write_outbound_msg(&first_packet, &mut out).unwrap();
        let addr = addr.unwrap();
        assert_eq!(Some(addr), peer.endpoint());
        assert!(out[0] == MSG_INIT);
        
        assert!(peer.state.lock().unwrap().kind().eq(&StateKind::Initiated));
    }

    #[test]
    fn outbound_rejects_non_ip_packet() {
        let packet = [0u8; 1420];
        let mut out = [0u8; 1420 + TRANSPORT_OVERHEAD];
        let (session, _) = create_session_pair();
        let err = session.write_outbound_msg(&packet[..20], &mut out).unwrap_err();
        assert!(err.to_string().contains("not ipv4"));
    }

    #[test]
    fn outbound_unknown_destination_errors() {
        let (session, _) = create_session_pair();
        let mut packet = [0u8; 1420];
        write_valid_ip_packet(&mut packet, Ipv4Addr::new(10, 0, 0, 3));
        let mut out = [0u8; 1420 + TRANSPORT_OVERHEAD];
        let err = session.write_outbound_msg(&packet[..20], &mut out).unwrap_err();
        assert!(err.to_string().contains("unreachable"));
        assert!(err.to_string().contains("not a peer"));
    }

    #[test]
    fn outbound_peer_without_endpoint_errors() {
        let (session, _) = create_session_pair();
        let mut packet = [0u8; 1420];
        write_valid_ip_packet(&mut packet, Ipv4Addr::new(10, 0, 0, 2));
        let mut out = [0u8; 1420 + TRANSPORT_OVERHEAD];
        let err = session.write_outbound_msg(&packet[..20], &mut out).unwrap_err();
        assert!(err.to_string().contains("unreachable"));
        assert!(err.to_string().contains("endpoint unknown"));
    }

    #[test]
    fn outbound_full_mtu_packet_succeeds() {
        let (_, session) = create_session_pair();
        let mut packet = [0u8; 1420];
        write_valid_ip_packet(&mut packet, Ipv4Addr::new(10, 0, 0, 1));
        let mut out = [0u8; 1420 + TRANSPORT_OVERHEAD];
        session.write_outbound_msg(&packet, &mut out).unwrap();
    }

    #[test]
    fn responder_accepts_init_replies() {
        let (session_resp, session_init) = create_session_pair();
        let mut packet = [0u8; 1420];
        write_ip_header(&mut packet, Ipv4Addr::new(10, 0, 0, 2), Ipv4Addr::new(10, 0, 0, 1));
        let mut out = [0u8; 1420 + TRANSPORT_OVERHEAD];
        let (len, _) = session_init.write_outbound_msg(&packet[..20], &mut out).unwrap();
        let (_, dst) = session_resp.write_inbound_msg(&out[..len], &mut packet, SocketAddr::from_str("123.0.0.2:20").unwrap()).unwrap();
        assert_eq!(dst, Destination::Socket);
        assert_eq!(packet[0], MSG_RESP);
        assert_eq!(session_resp.peer_by_ip(Ipv4Addr::new(10, 0, 0, 2).into()).unwrap().state.lock().unwrap().kind(), StateKind::Up);
    }

    #[test]
    fn responder_rejects_unknown_peer() {
        let (_, session_init) = create_session_pair();
        let session_resp = Session::new(parse_key(PRIV_1).unwrap(), Vec::new());
        let mut packet = [0u8; 1420];
        write_valid_ip_packet(&mut packet, Ipv4Addr::new(10, 0, 0, 1));
        let mut out = [0u8; 1420 + TRANSPORT_OVERHEAD];
        let (len, _) = session_init.write_outbound_msg(&packet[..20], &mut out).unwrap();
        let err = session_resp.write_inbound_msg(&out[..len], &mut packet, SocketAddr::from_str("172.16.0.1:51820").unwrap()).unwrap_err();
        assert!(err.to_string().contains("not a peer"));
    }

    #[test]
    fn responder_keypair_waits_in_next() {
        let (a, b) = handshaken_pair();
        let peer_b = a.peer_by_ip(u32::from(Ipv4Addr::new(10, 0, 0, 2))).unwrap();
        let peer_a = b.peer_by_ip(u32::from(Ipv4Addr::new(10, 0, 0, 1))).unwrap();

        let sa = peer_b.state.lock().unwrap();
        assert!(sa.next.is_some(), "responder holds unconfirmed keys in next");
        assert!(sa.cur.is_none());
        drop(sa);

        let sb = peer_a.state.lock().unwrap();
        assert!(sb.cur.is_some(), "initiator installs its keypair as cur");
        drop(sb);

        // the responder may not encrypt yet: it starts its own handshake instead
        let pkt = ip_packet(Ipv4Addr::new(10, 0, 0, 1), Ipv4Addr::new(10, 0, 0, 2));
        let mut wire = [0u8; 1500];
        let (len, _) = a.write_outbound_msg(&pkt, &mut wire).unwrap();
        assert!(len == 0 || wire[0] == MSG_INIT, "responder must not send under next");
    }

    #[test]
    fn initiator_keepalive_confirms_responder_keys() {
        let (a, b) = create_session_pair();
        let pkt = ip_packet(Ipv4Addr::new(10, 0, 0, 2), Ipv4Addr::new(10, 0, 0, 1));
        let mut wire = [0u8; 1500];
        let mut scratch = [0u8; 1500];

        let (len, _) = b.write_outbound_msg(&pkt, &mut wire).unwrap();
        let (len, _) = a.write_inbound_msg(&wire[..len], &mut scratch, b_addr()).unwrap();

        // the keepalive is for a handshake with nothing waiting on it
        peer_a_of(&b).state.lock().unwrap().handshake.as_mut().unwrap().data_pending = false;

        // completing the handshake answers with an empty transport message
        let (len, dst) = b.write_inbound_msg(&scratch[..len], &mut wire, a_addr()).unwrap();
        assert_eq!(dst, Destination::Socket);
        assert_eq!(wire[0], MSG_TRANSPORT);
        assert_eq!(len, TRANSPORT_OVERHEAD, "empty payload");
        assert!(peer_a_of(&b).state.lock().unwrap().last_sent_noreply.is_none(), "a keepalive is not data");

        // which confirms the responder's keys, and its new address, with no data sent
        let roamed = SocketAddr::from_str("172.16.0.9:51820").unwrap();
        let (len, dst) = a.write_inbound_msg(&wire[..len], &mut scratch, roamed).unwrap();
        assert_eq!((len, dst), (0, Destination::Null));
        let peer_b = a.peer_by_ip(u32::from(Ipv4Addr::new(10, 0, 0, 2))).unwrap();
        {
            let s = peer_b.state.lock().unwrap();
            assert!(s.next.is_none() && s.cur.is_some(), "next promoted by the keepalive");
        }
        assert_eq!(peer_b.endpoint(), Some(roamed));

        // so the responder can send straight away
        let reply = ip_packet(Ipv4Addr::new(10, 0, 0, 1), Ipv4Addr::new(10, 0, 0, 2));
        let (len, _) = a.write_outbound_msg(&reply, &mut wire).unwrap();
        assert_eq!(wire[0], MSG_TRANSPORT);
        let (_, dst) = b.write_inbound_msg(&wire[..len], &mut scratch, a_addr()).unwrap();
        assert_eq!(dst, Destination::Tun);
    }

    #[test]
    fn first_data_promotes_next_to_cur() {
        let (a, b) = handshaken_pair();
        let pkt = ip_packet(Ipv4Addr::new(10, 0, 0, 2), Ipv4Addr::new(10, 0, 0, 1));
        let mut wire = [0u8; 1500];
        let mut plain = [0u8; 1500];
        let b_addr = SocketAddr::from_str("172.16.0.2:51820").unwrap();

        let (len, _) = b.write_outbound_msg(&pkt, &mut wire).unwrap();
        assert_eq!(wire[0], MSG_TRANSPORT);
        let (len, dst) = a.write_inbound_msg(&wire[..len], &mut plain, b_addr).unwrap();
        assert_eq!(dst, Destination::Tun);
        assert_eq!(&plain[..len], &pkt[..]);

        let peer_b = a.peer_by_ip(u32::from(Ipv4Addr::new(10, 0, 0, 2))).unwrap();
        let s = peer_b.state.lock().unwrap();
        assert!(s.next.is_none(), "next is none");
        assert!(s.cur.is_some(), "and is now the session in use");
        drop(s);

        // now the responder can encrypt
        let reply = ip_packet(Ipv4Addr::new(10, 0, 0, 1), Ipv4Addr::new(10, 0, 0, 2));
        let (len, _) = a.write_outbound_msg(&reply, &mut wire).unwrap();
        assert_eq!(wire[0], MSG_TRANSPORT, "responder sends under the promoted keypair");
        let a_addr = SocketAddr::from_str("172.16.0.1:51820").unwrap();
        let (_, dst) = b.write_inbound_msg(&wire[..len], &mut plain, a_addr).unwrap();
        assert_eq!(dst, Destination::Tun, "and the initiator decrypts it");
    }

    /// bogus response must not cancel a handshake in flight
    #[test]
    fn bogus_resp_does_not_abort_pending_handshake() {
        let (a, b) = create_session_pair();
        let pkt = ip_packet(Ipv4Addr::new(10, 0, 0, 2), Ipv4Addr::new(10, 0, 0, 1));
        let mut wire = [0u8; 1500];
        let mut scratch = [0u8; 1500];
        let b_addr = SocketAddr::from_str("172.16.0.2:51820").unwrap();
        let a_addr = SocketAddr::from_str("172.16.0.1:51820").unwrap();

        // b initiates
        let (init_len, _) = b.write_outbound_msg(&pkt, &mut wire).unwrap();
        let peer_a = b.peer_by_ip(u32::from(Ipv4Addr::new(10, 0, 0, 1))).unwrap();
        let local_index = peer_a.state.lock().unwrap().handshake.as_ref().unwrap().local_index;

        // a responds
        let mut resp = [0u8; 1500];
        let (resp_len, _) = a.write_inbound_msg(&wire[..init_len], &mut resp, b_addr).unwrap();

        // junk arrives first
        let mut junk = [0u8; HANDSHAKE_RESP_LEN];
        junk[0] = MSG_RESP;
        junk[8..12].copy_from_slice(&local_index.to_le_bytes());
        assert!(b.write_inbound_msg(&junk, &mut scratch, a_addr).is_err());
        assert!(
            peer_a.state.lock().unwrap().handshake.is_some(),
            "the pending handshake must survive a forged response"
        );

        // a response for an index we never used is ignored
        let mut stale = resp[..resp_len].to_vec();
        stale[8..12].copy_from_slice(&local_index.wrapping_add(1).to_le_bytes());
        let (_, dst) = b.write_inbound_msg(&stale, &mut scratch, a_addr).unwrap_or((0, Destination::Null));
        assert_eq!(dst, Destination::Null);

        // actual response works
        b.write_inbound_msg(&resp[..resp_len], &mut scratch, a_addr).unwrap();
        let s = peer_a.state.lock().unwrap();
        assert!(s.handshake.is_none() && s.cur.is_some(), "handshake completes");
    }

    #[test]
    fn responder_rejects_too_high_nonce() {
        let (a, b) = established_pair();
        let mut pkt = [0u8; 20];
        let mut wire = [0u8; 1500];
        write_valid_ip_packet(&mut pkt, Ipv4Addr::new(10, 0, 0, 1));
        let (len, addr ) = b.write_outbound_msg(&pkt, &mut wire).unwrap();
        let addr = addr.unwrap();
        wire[8..16].copy_from_slice(&u64::to_le_bytes(REJECT_AFTER_MESSAGES));
        let (len, dst) = a.write_inbound_msg(&wire[..len], &mut [0; 1500], addr).unwrap();
        assert_eq!(len, 0);
        assert_eq!(dst, Destination::Null)
    }

    #[test]
    fn crossing_handshakes_lose_no_data() {
        let (a, b) = established_pair();
        let peer_a = peer_a_of(&b);
        let peer_b = a.peer_by_ip(u32::from(Ipv4Addr::new(10, 0, 0, 2))).unwrap().clone();

        // both sides decide to re-key on the same tick
        peer_a.state.lock().unwrap().needs_rekey = true;
        peer_b.state.lock().unwrap().needs_rekey = true;
        let init = |msgs: Vec<(Vec<u8>, SocketAddr)>| {
            msgs.into_iter().map(|(m, _)| m).find(|m| m[0] == MSG_INIT).unwrap()
        };
        let init_a = init(a.tick(Instant::now()));
        let init_b = init(b.tick(Instant::now()));

        // inits cross, each side responds to the other
        let mut resp_a = [0u8; 1500];
        let mut resp_b = [0u8; 1500];
        let (len_a, _) = a.write_inbound_msg(&init_b, &mut resp_a, b_addr()).unwrap();
        let (len_b, _) = b.write_inbound_msg(&init_a, &mut resp_b, a_addr()).unwrap();

        // both handshakes complete
        let mut scratch = [0u8; 1500];
        a.write_inbound_msg(&resp_b[..len_b], &mut scratch, b_addr()).unwrap();
        b.write_inbound_msg(&resp_a[..len_a], &mut scratch, a_addr()).unwrap();

        // each side sends under its own new keypair, which the other side only
        // holds as its peer's unconfirmed keys: both must still decrypt
        let mut wire = [0u8; 1500];
        let mut plain = [0u8; 1500];
        let pkt = ip_packet(Ipv4Addr::new(10, 0, 0, 2), Ipv4Addr::new(10, 0, 0, 1));
        let (len, _) = b.write_outbound_msg(&pkt, &mut wire).unwrap();
        assert_eq!(wire[0], MSG_TRANSPORT);
        let (_, dst) = a.write_inbound_msg(&wire[..len], &mut plain, b_addr()).unwrap();
        assert_eq!(dst, Destination::Tun, "b to a");

        let pkt = ip_packet(Ipv4Addr::new(10, 0, 0, 1), Ipv4Addr::new(10, 0, 0, 2));
        let (len, _) = a.write_outbound_msg(&pkt, &mut wire).unwrap();
        assert_eq!(wire[0], MSG_TRANSPORT);
        let (_, dst) = b.write_inbound_msg(&wire[..len], &mut plain, a_addr()).unwrap();
        assert_eq!(dst, Destination::Tun, "a to b");
    }

    #[test]
    fn outbound_while_initiated_is_dropped() {
        let (_, b) = create_session_pair();
        let pkt = ip_packet(Ipv4Addr::new(10, 0, 0, 2), Ipv4Addr::new(10, 0, 0, 1));
        let mut wire = [0u8; 1500];

        let (len, addr) = b.write_outbound_msg(&pkt, &mut wire).unwrap();
        assert!(len > 0 && addr.is_some(), "the first packet starts a handshake");
        let peer_a = peer_a_of(&b);
        let index = peer_a.state.lock().unwrap().handshake.as_ref().unwrap().local_index;

        // a second packet while waiting is dropped, and does not restart anything
        let (len, addr) = b.write_outbound_msg(&pkt, &mut wire).unwrap();
        assert_eq!((len, addr), (0, None));
        let s = peer_a.state.lock().unwrap();
        assert_eq!(s.handshake.as_ref().unwrap().local_index, index);
        assert_eq!(s.kind(), StateKind::Initiated);
    }

    #[test]
    fn outbound_undersized_buffer_errors_not_panics() {
        let (_, b) = established_pair();
        let mut pkt = [0u8; 1420];
        write_ip_header(&mut pkt, Ipv4Addr::new(10, 0, 0, 2), Ipv4Addr::new(10, 0, 0, 1));

        // an MTU-sized buffer has no room for the transport header and tag
        let mut out = [0u8; 1420];
        let err = b.write_outbound_msg(&pkt, &mut out).unwrap_err();
        assert!(err.to_string().contains("too small"), "got: {err}");
    }

    #[test]
    fn responder_rejects_malformed_init() {
        let (a, _) = create_session_pair();
        let mut junk = [7u8; HANDSHAKE_INIT_LEN];
        junk[0] = MSG_INIT;

        let err = a.write_inbound_msg(&junk, &mut [0u8; 1500], b_addr()).unwrap_err();
        assert!(err.to_string().contains("failed to read init"), "got: {err}");

        let peer_b = a.peer_by_ip(u32::from(Ipv4Addr::new(10, 0, 0, 2))).unwrap();
        assert_eq!(peer_b.state.lock().unwrap().kind(), StateKind::Idle);
        assert!(a.index_table.read().unwrap().is_empty(), "no index claimed");
    }

    #[test]
    fn stray_resp_does_not_tear_down_up_session() {
        let (a, b) = established_pair();
        let peer_a = peer_a_of(&b);
        let index = peer_a.state.lock().unwrap().cur.as_ref().unwrap().local_index();

        // a response arriving with no handshake pending is ignored
        let mut junk = [0u8; HANDSHAKE_RESP_LEN];
        junk[0] = MSG_RESP;
        junk[8..12].copy_from_slice(&index.to_le_bytes());
        let (len, dst) = b.write_inbound_msg(&junk, &mut [0u8; 1500], a_addr()).unwrap();
        assert_eq!((len, dst), (0, Destination::Null));

        // and the session still works
        assert_eq!(peer_a.state.lock().unwrap().kind(), StateKind::Up);
        let pkt = ip_packet(Ipv4Addr::new(10, 0, 0, 2), Ipv4Addr::new(10, 0, 0, 1));
        let mut wire = [0u8; 1500];
        let (len, _) = b.write_outbound_msg(&pkt, &mut wire).unwrap();
        let (_, dst) = a.write_inbound_msg(&wire[..len], &mut [0u8; 1500], b_addr()).unwrap();
        assert_eq!(dst, Destination::Tun);
    }

    #[test]
    fn empty_datagram_is_rejected() {
        let (a, _) = established_pair();
        assert!(a.write_inbound_msg(&[], &mut [0u8; 1500], b_addr()).is_err());
        assert!(a.write_inbound_msg(&[MSG_TRANSPORT; 7], &mut [0u8; 1500], b_addr()).is_err());
    }

    #[test]
    fn unknown_message_type_errors() {
        let (a, _) = established_pair();
        let mut msg = [0u8; 32];
        msg[0] = 3; // 1, 2 and 4 are the defined types
        let err = a.write_inbound_msg(&msg, &mut [0u8; 1500], b_addr()).unwrap_err();
        assert!(err.to_string().contains("unknown message type"), "got: {err}");
    }

    #[test]
    fn transport_sequence_of_packets() {
        let (a, b) = established_pair();
        let mut wire = [0u8; 1500];
        let mut plain = [0u8; 1500];

        for i in 0..10u8 {
            // vary the ttl so the packets differ
            let mut pkt = ip_packet(Ipv4Addr::new(10, 0, 0, 2), Ipv4Addr::new(10, 0, 0, 1));
            pkt[8] = 64 - i;
            let (len, _) = b.write_outbound_msg(&pkt, &mut wire).unwrap();
            let (len, dst) = a.write_inbound_msg(&wire[..len], &mut plain, b_addr()).unwrap();
            assert_eq!(dst, Destination::Tun, "packet {i}");
            assert_eq!(&plain[..len], &pkt[..], "packet {i} round-trips unchanged");
        }
    }

    #[test]
    fn tampered_ciphertext_rejected_session_survives() {
        let (a, b) = established_pair();
        let pkt = ip_packet(Ipv4Addr::new(10, 0, 0, 2), Ipv4Addr::new(10, 0, 0, 1));
        let mut wire = [0u8; 1500];
        let mut plain = [0u8; 1500];

        let (len, _) = b.write_outbound_msg(&pkt, &mut wire).unwrap();
        wire[TRANSPORT_HEADER_LEN] ^= 1; // first byte of ciphertext
        assert!(a.write_inbound_msg(&wire[..len], &mut plain, b_addr()).is_err());

        // the nonce is not advanced on a failed decrypt, so the next packet is fine
        let (len, _) = b.write_outbound_msg(&pkt, &mut wire).unwrap();
        let (len, dst) = a.write_inbound_msg(&wire[..len], &mut plain, b_addr()).unwrap();
        assert_eq!(dst, Destination::Tun);
        assert_eq!(&plain[..len], &pkt[..]);
    }

    #[test]
    fn handshake_messages_count_as_hearing_from_the_peer() {
        let pending = |peer: &Peer| peer.state.lock().unwrap().last_sent_noreply.is_some();
        let (a, b) = established_pair();
        let peer_a = peer_a_of(&b);
        let peer_b = a.peer_by_ip(u32::from(Ipv4Addr::new(10, 0, 0, 2))).unwrap().clone();
        let pkt = ip_packet(Ipv4Addr::new(10, 0, 0, 1), Ipv4Addr::new(10, 0, 0, 2));
        a.write_outbound_msg(&pkt, &mut [0u8; 1500]).unwrap();
        assert!(pending(&peer_a) && pending(&peer_b), "both sides sent data with no reply");

        peer_a.state.lock().unwrap().needs_rekey = true;
        let init = b.tick(Instant::now()).into_iter().map(|(m, _)| m).find(|m| m[0] == MSG_INIT).unwrap();
        let mut resp = [0u8; 1500];
        let (len, _) = a.write_inbound_msg(&init, &mut resp, b_addr()).unwrap();
        assert!(!pending(&peer_b), "an initiation clears the responder's timer");

        b.write_inbound_msg(&resp[..len], &mut [0u8; 1500], a_addr()).unwrap();
        assert!(!pending(&peer_a), "a response clears the initiator's timer");
    }

    #[test]
    fn source_must_route_back_to_the_sending_peer() {
        let peer_config = |pub_key: [u8; 32], net: &str, endpoint: Option<SocketAddr>| PeerConfig {
            pub_key,
            allowed_ips: vec![Ipv4Network::from_str(net).unwrap()],
            endpoint,
        };
        // b's /24 overlaps c's /32: traffic for 10.0.0.5 belongs to c
        let a = Session::new(parse_key(PRIV_1).unwrap(), vec![
            peer_config(parse_key(PUB_2).unwrap(), "10.0.0.0/24", None),
            peer_config([9u8; 32], "10.0.0.5/32", None),
        ]);
        let b = Session::new(parse_key(PRIV_2).unwrap(), vec![
            peer_config(parse_key(PUB_1).unwrap(), "10.0.0.1/32", Some(a_addr())),
        ]);

        let mut wire = [0u8; 1500];
        let mut scratch = [0u8; 1500];
        let (len, _) = b.write_outbound_msg(&ip_packet(Ipv4Addr::new(10, 0, 0, 2), Ipv4Addr::new(10, 0, 0, 1)), &mut wire).unwrap();
        let (len, _) = a.write_inbound_msg(&wire[..len], &mut scratch, b_addr()).unwrap();
        let (len, _) = b.write_inbound_msg(&scratch[..len], &mut wire, a_addr()).unwrap();
        a.write_inbound_msg(&wire[..len], &mut scratch, b_addr()).unwrap();

        let own = ip_packet(Ipv4Addr::new(10, 0, 0, 2), Ipv4Addr::new(10, 0, 0, 1));
        let (len, _) = b.write_outbound_msg(&own, &mut wire).unwrap();
        let (_, dst) = a.write_inbound_msg(&wire[..len], &mut scratch, b_addr()).unwrap();
        assert_eq!(dst, Destination::Tun, "b may send from its own range");

        let spoofed = ip_packet(Ipv4Addr::new(10, 0, 0, 5), Ipv4Addr::new(10, 0, 0, 1));
        let (len, _) = b.write_outbound_msg(&spoofed, &mut wire).unwrap();
        let err = a.write_inbound_msg(&wire[..len], &mut scratch, b_addr()).unwrap_err();
        assert!(err.to_string().contains("source ip"), "got: {err}");
    }
}
