use anyhow::{anyhow, Result};
use blake2::{Blake2s256, Blake2sMac, Digest, digest::{KeyInit, Mac}};
use chacha20poly1305::consts::U16;
use snow::{Builder, HandshakeState, params::NoiseParams};
use tai64::Tai64N;

use crate::message::{HANDSHAKE_INIT_LEN, HANDSHAKE_RESP_LEN, MSG_INIT, MSG_RESP};

fn params() -> NoiseParams {
    "Noise_IKpsk2_25519_ChaChaPoly_BLAKE2s".parse().unwrap()
}

pub(crate) fn build_initiator(local_private_key: &[u8], remote_public_key: &[u8]) -> Result<HandshakeState> {
    let init = Builder::new(params())
        .prologue(b"WireGuard v1 zx2c4 Jason@zx2c4.com")?
        .local_private_key(&local_private_key)?
        .remote_public_key(&remote_public_key)?
        .psk(2, &[0u8; 32])?
        .build_initiator()?;
    Ok(init)
}

pub(crate) fn build_responder(local_private_key: &[u8]) -> Result<HandshakeState> {
    let resp = Builder::new(params())
        .prologue(b"WireGuard v1 zx2c4 Jason@zx2c4.com")?
        .local_private_key(&local_private_key)?
        .psk(2, &[0u8; 32])?
        .build_responder()?;
    Ok(resp) 
}


pub(crate) fn write_handshake_init(sender_index: u32, hs: &mut HandshakeState, out: &mut [u8]) -> Result<usize> {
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

pub(crate) fn write_handshake_resp(init_index: u32, resp_index: u32, hs: &mut HandshakeState, out: &mut [u8]) -> Result<usize> {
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
