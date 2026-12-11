use std::time::Instant;
use anyhow::Result;
use snow::TransportState;

use crate::{message::write_transport_msg, session::timer::{REJECT_AFTER_MESSAGES, REJECT_AFTER_TIME, REKEY_AFTER_MESSAGES, REKEY_AFTER_TIME, REKEY_AFTER_TIME_ON_RECEIVE}};

pub(crate) struct Keypair {
    ts: TransportState,
    local_index: u32,
    remote_index: u32,
    created: Instant,
    initiated: bool,
}

impl Keypair {
    pub(crate) fn new(ts: TransportState, local_index: u32, remote_index: u32, created: Instant, initiated: bool) -> Keypair {
        Keypair {
            ts,
            local_index,
            remote_index,
            created,
            initiated,
        }
    }

    pub(crate) fn local_index(&self) -> u32 {
        self.local_index
    }

    /// Write a transport message carrying `buf` (empty for a keepalive)
    pub(crate) fn encrypt(&mut self, buf: &[u8], out: &mut [u8]) -> Result<usize> {
        write_transport_msg(&mut self.ts, buf, self.remote_index, out)
    }

    /// Decrypt a transport payload. `Ok(None)`: the counter is past the limit
    pub(crate) fn decrypt(&mut self, nonce: u64, msg: &[u8], out: &mut [u8]) -> Result<Option<usize>> {
        if nonce >= REJECT_AFTER_MESSAGES {
            return Ok(None);
        }
        self.ts.set_receiving_nonce(nonce);
        Ok(Some(self.ts.read_message(msg, out)?))
    }

    pub(crate) fn is_expired_at(&self, now: Instant, nonce: u64) -> bool {
        now.duration_since(self.created) >= REJECT_AFTER_TIME || nonce >= REJECT_AFTER_MESSAGES
    }

    pub(crate) fn is_expired(&self, now: Instant) -> bool {
        self.is_expired_at(now, self.ts.sending_nonce())
    }

    /// section 6.2: after sending, if these conditions met, trigger a handshake
    pub(crate) fn rekey_after_send(&self, now: Instant, nonce: u64) -> bool {
        nonce >= REKEY_AFTER_MESSAGES
            || (self.initiated && now.duration_since(self.created) >= REKEY_AFTER_TIME)
    }

    pub(crate) fn rekey_after_send_now(&self, now: Instant) -> bool {
        self.rekey_after_send(now, self.ts.sending_nonce())
    }

    /// section 6.2: the initiator re-keys when receiving under keys this old
    pub(crate) fn rekey_on_receive(&self, now: Instant) -> bool {
        self.initiated && now.duration_since(self.created) >= REKEY_AFTER_TIME_ON_RECEIVE
    }

    /// Pretend the keypair is `d` older
    #[cfg(test)]
    pub(crate) fn rewind(&mut self, d: std::time::Duration) {
        self.created = self.created.checked_sub(d).expect("monotonic clock too young for this test");
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{conf::parse_key, handshake::{build_initiator, build_responder}, testing::*};

    /// Run a Noise handshake in memory, without the WireGuard framing, and
    /// return the (initiator, responder) keypairs it produces
    fn keypairs() -> (Keypair, Keypair) {
        let mut initiator = build_initiator(&parse_key(PRIV_1).unwrap(), &parse_key(PUB_2).unwrap()).unwrap();
        let mut responder = build_responder(&parse_key(PRIV_2).unwrap()).unwrap();
        let mut msg = [0u8; 256];
        let mut payload = [0u8; 256];

        let len = initiator.write_message(&[], &mut msg).unwrap();
        responder.read_message(&msg[..len], &mut payload).unwrap();
        let len = responder.write_message(&[], &mut msg).unwrap();
        initiator.read_message(&msg[..len], &mut payload).unwrap();

        let now = Instant::now();
        (
            Keypair::new(initiator.into_transport_mode().unwrap(), 1, 2, now, true),
            Keypair::new(responder.into_transport_mode().unwrap(), 2, 1, now, false),
        )
    }

    #[test]
    fn message_limits_are_checked_at_the_boundary() {
        // the counters cannot be driven this high by sending, so check the
        // comparisons directly against the real constants
        let (initiator, responder) = keypairs();
        let now = Instant::now();

        assert!(!initiator.is_expired_at(now, REJECT_AFTER_MESSAGES - 1));
        assert!(initiator.is_expired_at(now, REJECT_AFTER_MESSAGES));
        assert!(initiator.is_expired_at(now, u64::MAX));

        // the initiator re-keys on both message count and age
        assert!(!initiator.rekey_after_send(now, REKEY_AFTER_MESSAGES - 1));
        assert!(initiator.rekey_after_send(now, REKEY_AFTER_MESSAGES));
        assert!(!initiator.rekey_after_send(now, 0), "fresh keys are not re-keyed");
        assert!(initiator.rekey_after_send(now + REKEY_AFTER_TIME, 0));

        // the responder re-keys on message count only
        assert!(responder.rekey_after_send(now, REKEY_AFTER_MESSAGES));
        assert!(!responder.rekey_after_send(now + REKEY_AFTER_TIME, 0), "a responder never re-keys by age");
    }
}
