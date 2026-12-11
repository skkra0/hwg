use anyhow::{anyhow, Result};
use snow::TransportState;

pub(crate) const MSG_INIT: u8 = 1;
pub(crate) const MSG_RESP: u8 = 2;
pub(crate) const MSG_TRANSPORT: u8 = 4;
pub(crate) const HANDSHAKE_INIT_LEN: usize = 148;
pub(crate) const HANDSHAKE_RESP_LEN: usize = 92;
pub(crate) const TRANSPORT_HEADER_LEN: usize = 16;

pub(crate) const TAG_LEN: usize = 16;

/// Output buffer passed to [`Session::handle_outbound_msg`] must be at least this much larger than the MTU
pub(crate) const TRANSPORT_OVERHEAD: usize = TRANSPORT_HEADER_LEN + TAG_LEN;

pub(crate) fn write_transport_msg(ts: &mut TransportState, buf: &[u8], index: u32, out: &mut [u8]) -> Result<usize> {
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

