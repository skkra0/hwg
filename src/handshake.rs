use std::{collections::HashMap, net::SocketAddr, sync::{Arc, Mutex, RwLock}, time::{Duration, Instant}};

use anyhow::{anyhow, Result};
use blake2::{Blake2s256, Blake2sMac, Digest, digest::{KeyInit, Mac}};
use chacha20poly1305::consts::U16;
use ip_network::Ipv4Network;
use ip_network_table::IpNetworkTable;
use snow::{Builder, HandshakeState, params::NoiseParams, TransportState};
use tai64::Tai64N;

use crate::{conf::PeerConfig, ipv4::Ipv4Header};

/// section 6.1: timers
/// After this much time a sender starts a new handshake
pub const REKEY_AFTER_TIME: Duration = Duration::from_secs(120);
/// A keypair older than this may not be used
pub const REJECT_AFTER_TIME: Duration = Duration::from_secs(180);
/// A handshake initiation is re-sent this often until it is answered
pub const REKEY_TIMEOUT: Duration = Duration::from_secs(5);
/// Give up on a handshake after this long without a response
pub const REKEY_ATTEMPT_TIME: Duration = Duration::from_secs(90);
/// A peer that received data but has sent nothing for this long sends a keepalive
pub const KEEPALIVE_TIMEOUT: Duration = Duration::from_secs(10);
/// A receiver starts a new handshake if the session is this old
/// = REJECT_AFTER_TIME - KEEPALIVE_TIMEOUT - REKEY_TIMEOUT
pub const REKEY_AFTER_TIME_ON_RECEIVE: Duration = Duration::from_secs(180 - 10 - 5);
/// Spec: handshake retransmission waits REKEY_TIMEOUT plus a random jitter of
/// up to this many ms, so peers don't initiate at the same time
pub const REKEY_TIMEOUT_JITTER_MAX_MS: u64 = 333;
/// Message count at which the initiator starts a new handshake
pub const REKEY_AFTER_MESSAGES: u64 = 1 << 60;
/// Message count past which keypair may not be used
pub const REJECT_AFTER_MESSAGES: u64 = u64::MAX - (1 << 13);

pub struct Session {
    pub priv_key: [u8;32],
    pub pubkey_table: HashMap<[u8;32],Arc<Peer>>,
    pub index_table: RwLock<HashMap<u32, Arc<Peer>>>,
    pub network_table: IpNetworkTable<Arc<Peer>>,
}

struct Keypair {
    ts: TransportState,
    local_index: u32,
    remote_index: u32,
    created: Instant,
    initiated: bool,
}

impl Keypair {
    fn is_expired_at(&self, now: Instant, nonce: u64) -> bool {
        now.duration_since(self.created) >= REJECT_AFTER_TIME || nonce >= REJECT_AFTER_MESSAGES
    }

    fn is_expired(&self, now: Instant) -> bool {
        self.is_expired_at(now, self.ts.sending_nonce())
    }

    /// section 6.2: after sending, if these conditions met, trigger a handshake
    fn rekey_after_send(&self, now: Instant, nonce: u64) -> bool {
        nonce >= REKEY_AFTER_MESSAGES
            || (self.initiated && now.duration_since(self.created) >= REKEY_AFTER_TIME)
    }
}

struct Handshake {
    hs: HandshakeState,
    local_index: u32,
    started: Instant,
    /// after REKEY_TIMEOUT + some jitter
    retry_at: Instant,
    /// an outbound packet is waiting on this handshake, send it on resp
    data_pending: bool,
}

#[derive(Default)]
pub struct PeerState {
    handshake: Option<Handshake>,
    /// last time data arrived with nothing sent back
    keepalive_since: Option<Instant>,
    /// last time we sent data with nothing authenticated received since: a peer
    /// silent after KEEPALIVE_TIMEOUT + REKEY_TIMEOUT is gone,
    /// because a live one should have sent a keepalive
    last_sent_noreply: Option<Instant>,
    /// last timestamp seen
    last_timestamp: [u8;12],
    /// old keypair, has been replaced with cur, may be needed for in flight packets
    prev: Option<Keypair>,
    /// current keypair
    cur: Option<Keypair>,
    /// new, unconfirmed keypair from peer's rekey
    next: Option<Keypair>,
    needs_rekey: bool,
}

impl PeerState {
    fn keys_mut(&mut self) -> Vec<&mut Option<Keypair>> {
        let mut vec = Vec::new();
        vec.push(&mut self.prev);
        vec.push(&mut self.cur);
        vec.push(&mut self.next);
        vec
    }

    /// The keypair an inbound packet was encrypted with, which is not always
    /// the current one
    fn key_of(&mut self, local_index: u32) -> Option<&mut Keypair> {
        self.keys_mut()
            .into_iter()
            .flatten()
            .find(|kp| kp.local_index == local_index)
    }
}

pub struct Peer {
    pub pub_key: [u8;32],
    pub allowed_ips: Vec<Ipv4Network>,
    pub endpoint: RwLock<Option<SocketAddr>>,
    state: Mutex<PeerState>,
}

#[derive(Debug, PartialEq)]
pub enum Destination {
    Socket,
    Tun,
    Null,
}

pub const MSG_INIT: u8 = 1;
pub const MSG_RESP: u8 = 2;
pub const MSG_TRANSPORT: u8 = 4;
const HANDSHAKE_INIT_LEN: usize = 148;
const HANDSHAKE_RESP_LEN: usize = 92;
const TRANSPORT_HEADER_LEN: usize = 16;

pub const TAG_LEN: usize = 16;

/// Output buffer passed to [`Session::handle_outbound_msg`] must be at least this much larger than the MTU
pub const TRANSPORT_OVERHEAD: usize = TRANSPORT_HEADER_LEN + TAG_LEN;

fn params() -> NoiseParams {
    "Noise_IKpsk2_25519_ChaChaPoly_BLAKE2s".parse().unwrap()
}

pub fn build_initiator(local_private_key: &[u8], remote_public_key: &[u8]) -> Result<HandshakeState> {
    let init = Builder::new(params())
        .prologue(b"WireGuard v1 zx2c4 Jason@zx2c4.com")?
        .local_private_key(&local_private_key)?
        .remote_public_key(&remote_public_key)?
        .psk(2, &[0u8; 32])?
        .build_initiator()?;
    Ok(init)
}

pub fn build_responder(local_private_key: &[u8]) -> Result<HandshakeState> {
    let resp = Builder::new(params())
        .prologue(b"WireGuard v1 zx2c4 Jason@zx2c4.com")?
        .local_private_key(&local_private_key)?
        .psk(2, &[0u8; 32])?
        .build_responder()?;
    Ok(resp) 
}


fn write_handshake_init(sender_index: u32, hs: &mut HandshakeState, out: &mut [u8]) -> Result<usize> {
    if out.len() < HANDSHAKE_INIT_LEN {
        return Err(anyhow!("buffer is too small for handshake init"));
    }

    out[0] = MSG_INIT;

    // out[1..4] is reserved
    out[1..4].fill(0);

    out[4..8].copy_from_slice(&sender_index.to_le_bytes());

    let mut offset = 8;

    let timestamp = Tai64N::now().to_bytes();
    // writes ephemeral, static, timestamp
    let len = hs.write_message(&timestamp, &mut out[8..HANDSHAKE_INIT_LEN - 32])?;
    offset += len;

    let mut hasher = Blake2s256::new();
    hasher.update(b"mac1----");
    hasher.update(hs.get_remote_static().expect("should have remote static key")); 
    let res = hasher.finalize();
    let mut mac = <Blake2sMac<U16> as KeyInit>::new(&res);
    mac.update(&out[..offset]);

    // write mac1
    out[offset..offset+16].copy_from_slice(&mac.finalize().into_bytes());

    offset += 16;
    // skipping mac2: cookie not implemented yet
    out[offset..offset+16].fill(0);

    Ok(offset+16)
}

fn write_handshake_resp(init_index: u32, resp_index: u32, hs: &mut HandshakeState, out: &mut [u8]) -> Result<usize> {
    if out.len() < HANDSHAKE_RESP_LEN {
        return Err(anyhow!("buffer is too small for handshake resp"));
    }

    out[0] = MSG_RESP;
    out[1..4].fill(0);
    out[4..8].copy_from_slice(&resp_index.to_le_bytes());
    out[8..12].copy_from_slice(&init_index.to_le_bytes());

    let mut offset = 12;
    // writes ephemeral
    let enc_len = hs.write_message(&[],&mut out[12..])?;
    offset += enc_len;

    let mut hasher = Blake2s256::new();
    hasher.update(b"mac1----");
    hasher.update(hs.get_remote_static().expect("should have remote static key")); 
    let res = hasher.finalize();
    let mut mac = <Blake2sMac<U16> as KeyInit>::new(&res);
    mac.update(&out[..offset]);

    // write mac1
    out[offset..offset+16].copy_from_slice(&mac.finalize().into_bytes());
    offset += 16;

    // skipping mac2: cookie not implemented yet
    out[offset..offset+16].fill(0);
    
    Ok(offset+16)
}

fn write_transport_msg(ts: &mut TransportState, buf: &[u8], index: u32, out: &mut [u8]) -> Result<usize> {
    if out.len() < TRANSPORT_OVERHEAD + buf.len() {
        return Err(anyhow!("buffer is too small"));
    }

    out[0] = MSG_TRANSPORT;
    out[1..4].fill(0);
    out[4..8].copy_from_slice(&index.to_le_bytes());
    out[8..16].copy_from_slice(&ts.sending_nonce().to_le_bytes());
    let len = ts.write_message(buf, &mut out[16..])?;
    Ok(TRANSPORT_HEADER_LEN + len)
}

impl Session {
    pub fn new(priv_key: [u8;32], peers: Vec<PeerConfig>) -> Session {
        let mut pubkey_table: HashMap<[u8; 32], Arc<Peer>> = HashMap::new();
        let mut network_table = IpNetworkTable::new();
        for peer in peers {
            let peer: Arc<Peer> = Arc::new(peer.into());
            pubkey_table.insert(peer.pub_key, peer.clone());
            for allowed_ip in &peer.allowed_ips {
                network_table.insert(*allowed_ip, peer.clone()); 
            }
        }

        return Session {
            priv_key,
            pubkey_table,
            index_table: HashMap::new().into(),
            network_table,
        }
    }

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

    fn delete_index(&self, index: u32) {
        self.index_table.write().unwrap().remove(&index);
    }

    /// Make `kp` the session in use and demote the old to prev
    fn install_cur(&self, s: &mut PeerState, kp: Keypair) {
        if let Some(old) = s.prev.take() {
            self.delete_index(old.local_index);
        }
        s.prev = s.cur.take();
        s.cur = Some(kp);
        s.needs_rekey = false;
    }

    fn expire_keys(&self, s: &mut PeerState, now: Instant) {
        for key in s.keys_mut() {
            if !key.as_ref().is_some_and(|kp| kp.is_expired(now)) {
                continue;
            }
            if let Some(kp) = key.take() {
                self.delete_index(kp.local_index);
            }
        }
    }

    /// REKEY_TIMEOUT + jitter
    fn retry_delay() -> Duration {
        REKEY_TIMEOUT + Duration::from_millis(rand::random_range(0..=REKEY_TIMEOUT_JITTER_MAX_MS))
    }

    fn start_handshake(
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
    pub fn tick(&self, now: Instant) -> Vec<(Vec<u8>, SocketAddr)> {
        let mut msgs = Vec::new();
        let mut buf = [0u8; HANDSHAKE_INIT_LEN];

        for peer in self.pubkey_table.values() {
            let Some(endpoint) = *peer.endpoint.read().unwrap() else {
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
                let written = s.cur.as_mut().and_then(|kp| {
                    let remote_index = kp.remote_index;
                    write_transport_msg(&mut kp.ts, &[], remote_index, &mut ka).ok()
                });
                if let Some(len) = written {
                    msgs.push((ka[..len].to_vec(), endpoint));
                    s.keepalive_since = None;
                }
            }
        }

        msgs
    }

    fn peer_by_ip(&self, ip: u32) -> Option<&Arc<Peer>> {
        let (_, peer) = self.network_table.longest_match_ipv4(ip.into())?;
        Some(peer)
    }

    pub fn write_outbound_msg (&self, buf: &[u8], out: &mut [u8]) -> Result<(usize, Option<SocketAddr>)> {
        let dst_addr = Ipv4Header::try_from(buf).map_err(|e| anyhow!(e))?.dst_addr;

        if out.is_empty() {
            return Err(anyhow!("output buffer is empty"));
        }

        let peer = self.peer_by_ip(dst_addr).ok_or_else(|| anyhow!("unreachable dst: not a peer"))?;
        let endpoint = (*peer.endpoint.read().unwrap()).ok_or_else(|| anyhow!("unreachable dst: endpoint unknown"))?;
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
            let remote_index = kp.remote_index;
            let len = write_transport_msg(&mut kp.ts, buf, remote_index, out)?;
            // sending data discharges any keepalive we owed, and starts the
            // timer for hearing back from the peer
            s.keepalive_since = None;

            let now = Instant::now();
            s.last_sent_noreply.get_or_insert(now);

            if kp.rekey_after_send(now, kp.ts.sending_nonce()) {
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

    pub fn write_inbound_msg(&self, buf: &[u8], out: &mut [u8], src_endpoint: SocketAddr) -> Result<(usize, Destination)> {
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
                if buf.len() < HANDSHAKE_INIT_LEN {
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
                let kp = Keypair { ts, local_index, remote_index, created: now, initiated: false };

                // put keys in next: they may decrypt, but not encrypt, until
                // the initiator sends data under them
                if let Some(old) = s.next.replace(kp) {
                    self.delete_index(old.local_index);
                }
                *peer.endpoint.write().unwrap() = Some(src_endpoint);

                s.last_timestamp = timestamp;

                return Ok((len, Destination::Socket));
            },
            MSG_RESP => {
                if buf.len() < HANDSHAKE_RESP_LEN {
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
                let kp = Keypair { ts: handshake.hs.into_transport_mode()?, local_index, remote_index, created: now, initiated: true };

                // a handshake in the other direction left the peer's keys in next, and peer
                // already sends under them: keep them in prev so that traffic
                // still decrypts until the peer switches to ours
                if let Some(crossed) = s.next.take() {
                    for old in [s.prev.take(), s.cur.take()].into_iter().flatten() {
                        self.delete_index(old.local_index);
                    }
                    s.prev = Some(crossed);
                    s.cur = Some(kp);
                    s.needs_rekey = false;
                } else {
                    self.install_cur(&mut s, kp);
                }

                // update endpoint
                if *peer.endpoint.read().unwrap() != Some(src_endpoint) {
                    let mut endpoint = peer.endpoint.write().unwrap();
                    *endpoint = Some(src_endpoint);
                }

                // the responder cannot send until a packet arrives under these
                // keys. If no packets queued, send empty keepalive message
                if !data_pending {
                    let Some(kp) = s.cur.as_mut() else {
                        unreachable!("installed above and the lock is held throughout")
                    };
                    let len = write_transport_msg(&mut kp.ts, &[], kp.remote_index, out)?;
                    s.keepalive_since = None;
                    return Ok((len, Destination::Socket));
                } else {
                    // send queued packets in here
                }

                return Ok((0, Destination::Null));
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
                let is_cur = s.cur.as_ref().is_some_and(|kp| kp.local_index == local_index);
                let Some(key) = s.key_of(local_index) else {
                    return Ok((0, Destination::Null));
                };

                key.ts.set_receiving_nonce(nonce);
                if nonce >= REJECT_AFTER_MESSAGES {
                    return Ok((0, Destination::Null));
                }
                let len = key.ts.read_message(msg, out)?;

                let rekey = is_cur
                    && key.initiated
                    && now.duration_since(key.created) >= REKEY_AFTER_TIME_ON_RECEIVE;

                // peer is alive
                s.last_sent_noreply = None;

                if rekey {
                  s.needs_rekey = true;
                }

                // peer sent a message under the new keypair: promote it to cur
                if s.next.as_ref().is_some_and(|kp| kp.local_index == local_index)
                    && let Some(kp) = s.next.take() {
                    self.install_cur(&mut s, kp);
                }

                if *peer.endpoint.read().unwrap() != Some(src_endpoint) {
                    let mut endpoint = peer.endpoint.write().unwrap();
                    *endpoint = Some(src_endpoint);
                }

                // a keepalive is an empty transport message: nothing to do
                if len == 0 {
                    return Ok((0, Destination::Null));
                }

                let src_addr = Ipv4Header::try_from(&out[..len]).map_err(|e| anyhow!(e))?.src_addr;
                let mut matches = false;
                for net in &peer.allowed_ips {
                    if net.contains(src_addr.into()) {
                        matches = true;
                        break;
                    }
                }

                if !matches {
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
mod tests {
    use std::{net::Ipv4Addr, str::FromStr};
    use ip_network::Ipv4Network;
    use crate::conf::parse_key;
    use super::*;

    #[derive(Debug, PartialEq, Eq, Clone, Copy)]

    /// Where a peer currently is in the handshake
    /// Used for testing because [`HandshakeState`], [`TransportState`] are not comparable
    pub enum StateKind {
        Idle,
        Initiated,
        Up,
    }

    impl PeerState {
        fn kind(&self) -> StateKind {
            if self.cur.is_some() || self.next.is_some() {
                StateKind::Up
            } else if self.handshake.is_some() {
                StateKind::Initiated
            } else {
                StateKind::Idle
            }
        }
    }

    fn create_session_pair() -> (Session, Session) {
        let priv_1 = parse_key("SIm73P9zPRQJVycqSUPILXnu31/6ibqVBPMav5T6AEM=").unwrap();
        let pub_1 = parse_key("GH6hfnjenlKWi8JoE6ZEXzWu8swOl4Dj7WDGvLuz9Dw=").unwrap();
        let priv_2 = parse_key("mMcC/Y+AwItTNFkHuzH2/daB8N0RWCMK905P88noW0A=").unwrap();
        let pub_2 = parse_key("qlt0qDYtzz0zMgYbrQlZ0JJn9k/8osGbjT42hU/HMjA=").unwrap();

        let addr1 = Ipv4Network::from_str("10.0.0.1/32").unwrap();
        let addr2 = Ipv4Network::from_str("10.0.0.2/32").unwrap();
        let endpoint1 = Some(SocketAddr::from_str("172.16.0.1:51820").unwrap());
        let endpoint2 = None;

        let mut ip1 = Vec::new();
        ip1.push(addr1);
        let mut ip2 = Vec::new();
        ip2.push(addr2);

        let peer1 = PeerConfig {
            pub_key: pub_1,
            allowed_ips: ip1,
            endpoint: endpoint1,
        };
        
        let peer2 = PeerConfig {
            pub_key: pub_2,
            allowed_ips: ip2,
            endpoint: endpoint2,
        };

        let mut peers1 = Vec::new();
        peers1.push(peer2);
        let mut peers2 = Vec::new();
        peers2.push(peer1);

        return (Session::new(priv_1, peers1), Session::new(priv_2, peers2))
    }

    fn write_valid_ip_packet(out: &mut [u8], dst_addr: Ipv4Addr) {
        let header = Ipv4Header::new(
            6,
            64, 
            u32::from(Ipv4Addr::new(127, 0, 0, 1)),
            u32::from(dst_addr),
            0
        );

        header.write_to(out).unwrap();
    }

    
    #[test]
    pub fn idle_first_packet_emits_init() {
        let (_, session) = create_session_pair();
        let to = Ipv4Addr::new(10, 0, 0, 1);
        let peer = session.peer_by_ip(to.into()).unwrap();
        assert_eq!(peer.state.lock().unwrap().kind(), StateKind::Idle);

        let mut first_packet = [0u8; 1420];
        write_valid_ip_packet(&mut first_packet, to);

        let mut out = [0u8; 1420 + TRANSPORT_OVERHEAD];
        let (_, addr) = session.write_outbound_msg(&first_packet, &mut out).unwrap();
        let addr = addr.unwrap();
        let to_endpoint = peer.endpoint.read().unwrap();
        assert!(addr.eq(to_endpoint.as_ref().unwrap()));
        assert!(out[0] == MSG_INIT);
        
        assert!(peer.state.lock().unwrap().kind().eq(&StateKind::Initiated));
    }

    #[test]
    pub fn outbound_rejects_non_ip_packet() {
        let packet = [0u8; 1420];
        let mut out = [0u8; 1420 + TRANSPORT_OVERHEAD];
        let (session, _) = create_session_pair();
        let err = session.write_outbound_msg(&packet[..20], &mut out).unwrap_err();
        assert!(err.to_string().contains("ipv4:"));
    }

    #[test]
    pub fn outbound_unknown_destination_errors() {
        let (session, _) = create_session_pair();
        let mut packet = [0u8; 1420];
        write_valid_ip_packet(&mut packet, Ipv4Addr::new(10, 0, 0, 3));
        let mut out = [0u8; 1420 + TRANSPORT_OVERHEAD];
        let err = session.write_outbound_msg(&packet[..20], &mut out).unwrap_err();
        assert!(err.to_string().contains("unreachable"));
        assert!(err.to_string().contains("not a peer"));
    }

    #[test]
    pub fn outbound_peer_without_endpoint_errors() {
        let (session, _) = create_session_pair();
        let mut packet = [0u8; 1420];
        write_valid_ip_packet(&mut packet, Ipv4Addr::new(10, 0, 0, 2));
        let mut out = [0u8; 1420 + TRANSPORT_OVERHEAD];
        let err = session.write_outbound_msg(&packet[..20], &mut out).unwrap_err();
        assert!(err.to_string().contains("unreachable"));
        assert!(err.to_string().contains("endpoint unknown"));
    }

    #[test]
    pub fn outbound_full_mtu_packet_succeeds() {
        let (_, session) = create_session_pair();
        let mut packet = [0u8; 1420];
        let header = Ipv4Header::new(
            6,
            64, 
            u32::from(Ipv4Addr::new(127, 0, 0, 1)),
            u32::from(Ipv4Addr::new(10, 0, 0, 1)),
            1420 - 20 // MTU - header length
        );
        let len = header.write_to(&mut packet).unwrap();
        assert_eq!(len, 20);
        let mut out = [0u8; 1420 + TRANSPORT_OVERHEAD];
        session.write_outbound_msg(&packet, &mut out).unwrap();
    }

    #[test]
    pub fn responder_accepts_init_replies() {
        let (session_resp, session_init) = create_session_pair();
        let mut packet = [0u8; 1420];
        let header = Ipv4Header::new(
            6,
            64, 
            u32::from(Ipv4Addr::new(10, 0, 0, 2)),
            u32::from(Ipv4Addr::new(10, 0, 0, 1)),
            0
        );
        header.write_to(&mut packet).unwrap();
        let mut out = [0u8; 1420 + TRANSPORT_OVERHEAD];
        let (len, _) = session_init.write_outbound_msg(&packet[..20], &mut out).unwrap();
        let (_, dst) = session_resp.write_inbound_msg(&out[..len], &mut packet, SocketAddr::from_str("123.0.0.2:20").unwrap()).unwrap();
        assert_eq!(dst, Destination::Socket);
        assert_eq!(packet[0], MSG_RESP);
        assert_eq!(session_resp.peer_by_ip(Ipv4Addr::new(10, 0, 0, 2).into()).unwrap().state.lock().unwrap().kind(), StateKind::Up);
    }

    #[test]
    pub fn responder_rejects_unknown_peer() {
        let (_, session_init) = create_session_pair();
        let session_resp = Session::new(parse_key("SIm73P9zPRQJVycqSUPILXnu31/6ibqVBPMav5T6AEM=").unwrap(), Vec::new());
        let mut packet = [0u8; 1420];
        let header = Ipv4Header::new(
            6,
            64, 
            u32::from(Ipv4Addr::new(127, 0, 0, 1)),
            u32::from(Ipv4Addr::new(10, 0, 0, 1)),
            0
        );
        header.write_to(&mut packet).unwrap();
        let mut out = [0u8; 1420 + TRANSPORT_OVERHEAD];
        let (len, _) = session_init.write_outbound_msg(&packet[..20], &mut out).unwrap();
        let err = session_resp.write_inbound_msg(&out[..len], &mut packet, SocketAddr::from_str("172.16.0.1:51820").unwrap()).unwrap_err();
        assert!(err.to_string().contains("not a peer"));
    }

    fn ip_packet(from: Ipv4Addr, to: Ipv4Addr) -> [u8; 20] {
        let mut pkt = [0u8; 20];
        Ipv4Header::new(6, 64, u32::from(from), u32::from(to), 0)
            .write_to(&mut pkt)
            .unwrap();
        pkt
    }

    /// b initiates, a responds. Returns (a, b) after the handshake completes
    fn handshaken_pair() -> (Session, Session) {
        let (a, b) = create_session_pair();
        let pkt = ip_packet(Ipv4Addr::new(10, 0, 0, 2), Ipv4Addr::new(10, 0, 0, 1));
        let mut wire = [0u8; 1500];
        let mut scratch = [0u8; 1500];
        let b_addr = SocketAddr::from_str("172.16.0.2:51820").unwrap();
        let a_addr = SocketAddr::from_str("172.16.0.1:51820").unwrap();

        let (len, _) = b.write_outbound_msg(&pkt, &mut wire).unwrap();
        let (len, _) = a.write_inbound_msg(&wire[..len], &mut scratch, b_addr).unwrap();
        b.write_inbound_msg(&scratch[..len], &mut wire, a_addr).unwrap();
        (a, b)
    }

    #[test]
    pub fn responder_keypair_waits_in_next() {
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
    #[ignore] // fails since queuing not added yet
    pub fn handshake_tracks_whether_data_is_pending() {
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
    pub fn initiator_keepalive_confirms_responder_keys() {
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
        assert_eq!(*peer_b.endpoint.read().unwrap(), Some(roamed));

        // so the responder can send straight away
        let reply = ip_packet(Ipv4Addr::new(10, 0, 0, 1), Ipv4Addr::new(10, 0, 0, 2));
        let (len, _) = a.write_outbound_msg(&reply, &mut wire).unwrap();
        assert_eq!(wire[0], MSG_TRANSPORT);
        let (_, dst) = b.write_inbound_msg(&wire[..len], &mut scratch, a_addr()).unwrap();
        assert_eq!(dst, Destination::Tun);
    }

    #[test]
    pub fn first_data_promotes_next_to_cur() {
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
    pub fn bogus_resp_does_not_abort_pending_handshake() {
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


    impl PeerState {
        /// Pretend every timestamp is `d` older, so the timers can be tested
        /// without sleeping through REKEY_AFTER_TIME
        fn rewind(&mut self, d: Duration) {
            fn back(t: Instant, d: Duration) -> Instant {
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
                    kp.created = back(kp.created, d);
                }
            }
        }
    }

    /// b initiates, a responds, b sends one packet so both sides are confirmed
    fn established_pair() -> (Session, Session) {
        let (a, b) = handshaken_pair();
        let pkt = ip_packet(Ipv4Addr::new(10, 0, 0, 2), Ipv4Addr::new(10, 0, 0, 1));
        let mut wire = [0u8; 1500];
        let mut plain = [0u8; 1500];
        let b_addr = SocketAddr::from_str("172.16.0.2:51820").unwrap();
        let (len, _) = b.write_outbound_msg(&pkt, &mut wire).unwrap();
        a.write_inbound_msg(&wire[..len], &mut plain, b_addr).unwrap();
        (a, b)
    }

    fn peer_a_of(b: &Session) -> Arc<Peer> {
        b.peer_by_ip(u32::from(Ipv4Addr::new(10, 0, 0, 1))).unwrap().clone()
    }

    #[test]
    pub fn retransmits_handshake_after_rekey_timeout_with_jitter() {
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
    pub fn gives_up_after_rekey_attempt_time() {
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
    pub fn initiator_rekeys_only_after_traffic() {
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
    pub fn sends_keepalive_after_receiving_data() {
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
    pub fn silent_peer_triggers_new_handshake() {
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
    pub fn keepalive_from_peer_prevents_new_handshake() {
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
    pub fn message_limits_are_checked_at_the_boundary() {
        // the counters cannot be driven this high by sending, so check the
        // comparisons directly against the real constants
        let (a, b) = established_pair();
        let peer_a = peer_a_of(&b);
        let peer_b = a.peer_by_ip(u32::from(Ipv4Addr::new(10, 0, 0, 2))).unwrap().clone();
        let s = peer_a.state.lock().unwrap();
        let kp = s.cur.as_ref().unwrap();
        let now = Instant::now();

        assert!(!kp.is_expired_at(now, REJECT_AFTER_MESSAGES - 1));
        assert!(kp.is_expired_at(now, REJECT_AFTER_MESSAGES));
        assert!(kp.is_expired_at(now, u64::MAX));

        // b initiated these keys
        assert!(!kp.rekey_after_send(now, REKEY_AFTER_MESSAGES - 1));
        assert!(kp.rekey_after_send(now, REKEY_AFTER_MESSAGES));
        assert!(!kp.rekey_after_send(now, 0), "fresh keys are not re-keyed");
        assert!(kp.rekey_after_send(now + REKEY_AFTER_TIME, 0));

        // a responded: the message limit applies, the age limit does not
        let s = peer_b.state.lock().unwrap();
        let kp = s.cur.as_ref().unwrap();
        assert!(kp.rekey_after_send(now, REKEY_AFTER_MESSAGES));
        assert!(!kp.rekey_after_send(now + REKEY_AFTER_TIME, 0), "a responder never re-keys by age");
    }

    #[test]
    pub fn initiator_rekeys_on_receive_near_expiry() {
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
    pub fn responder_never_rekeys_by_age() {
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

    #[test]
    pub fn responder_rejects_too_high_nonce() {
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
    pub fn crossing_handshakes_lose_no_data() {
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

    fn b_addr() -> SocketAddr {
        SocketAddr::from_str("172.16.0.2:51820").unwrap()
    }

    fn a_addr() -> SocketAddr {
        SocketAddr::from_str("172.16.0.1:51820").unwrap()
    }

    #[test]
    pub fn outbound_while_initiated_is_dropped() {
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
    pub fn outbound_undersized_buffer_errors_not_panics() {
        let (_, b) = established_pair();
        let mut pkt = [0u8; 1420];
        Ipv4Header::new(
            6,
            64,
            u32::from(Ipv4Addr::new(10, 0, 0, 2)),
            u32::from(Ipv4Addr::new(10, 0, 0, 1)),
            1420 - 20,
        )
        .write_to(&mut pkt)
        .unwrap();

        // an MTU-sized buffer has no room for the transport header and tag
        let mut out = [0u8; 1420];
        let err = b.write_outbound_msg(&pkt, &mut out).unwrap_err();
        assert!(err.to_string().contains("too small"), "got: {err}");
    }

    #[test]
    pub fn responder_rejects_malformed_init() {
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
    pub fn stray_resp_does_not_tear_down_up_session() {
        let (a, b) = established_pair();
        let peer_a = peer_a_of(&b);
        let index = peer_a.state.lock().unwrap().cur.as_ref().unwrap().local_index;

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
    pub fn empty_datagram_is_rejected() {
        let (a, _) = established_pair();
        assert!(a.write_inbound_msg(&[], &mut [0u8; 1500], b_addr()).is_err());
        assert!(a.write_inbound_msg(&[MSG_TRANSPORT; 7], &mut [0u8; 1500], b_addr()).is_err());
    }

    #[test]
    pub fn unknown_message_type_errors() {
        let (a, _) = established_pair();
        let mut msg = [0u8; 32];
        msg[0] = 3; // 1, 2 and 4 are the defined types
        let err = a.write_inbound_msg(&msg, &mut [0u8; 1500], b_addr()).unwrap_err();
        assert!(err.to_string().contains("unknown message type"), "got: {err}");
    }

    #[test]
    pub fn transport_sequence_of_packets() {
        let (a, b) = established_pair();
        let mut wire = [0u8; 1500];
        let mut plain = [0u8; 1500];

        for i in 0..10u8 {
            // vary the ttl so the packets differ, letting write_to recompute the checksum
            let mut pkt = [0u8; 20];
            Ipv4Header::new(
                6,
                64 - i,
                u32::from(Ipv4Addr::new(10, 0, 0, 2)),
                u32::from(Ipv4Addr::new(10, 0, 0, 1)),
                0,
            )
            .write_to(&mut pkt)
            .unwrap();
            let (len, _) = b.write_outbound_msg(&pkt, &mut wire).unwrap();
            let (len, dst) = a.write_inbound_msg(&wire[..len], &mut plain, b_addr()).unwrap();
            assert_eq!(dst, Destination::Tun, "packet {i}");
            assert_eq!(&plain[..len], &pkt[..], "packet {i} round-trips unchanged");
        }
    }

    #[test]
    pub fn tampered_ciphertext_rejected_session_survives() {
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
}
