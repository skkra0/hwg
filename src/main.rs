use std::{env, net::{Ipv4Addr, SocketAddrV4}, str::FromStr, sync::Arc, time::{Duration, Instant}};

use anyhow::Result;
use tokio::{net::UdpSocket};
use tun_rs::DeviceBuilder;

use crate::{message::TRANSPORT_OVERHEAD, session::{Destination, Session}};

mod conf;
mod handshake;
mod keypair;
mod message;
mod packet;
mod session;
#[cfg(test)]
mod testing;

// Largest plaintext accepted by the tun
const MTU: u16 = 1420;
// Largest datagram sent or received from the UDP socket
const MAX_DATAGRAM_LEN: usize = MTU as usize + TRANSPORT_OVERHEAD;

#[tokio::main]
async fn main() -> Result<()> {
    let conf_file = match env::var("CONFIG_FILE") {
        Ok(file) => file,
        Err(_) => String::from_str("/etc/wireguard/wg0.conf").unwrap(),
    };

    let conf = conf::read_from_file(conf_file.as_str())?;
    let peers = conf.peers;
    let interface = conf.interface;
    println!("addr: {}", interface.addr);

    let session = Arc::new(Session::new(interface.priv_key, peers));

    let dev = DeviceBuilder::new()
        .name("utun7")
        .ipv4(interface.addr.addr(), interface.addr.netmask(), None)
        .mtu(MTU)
        .build_async()
        .unwrap();
    let listen_port = interface.listen_port;
    let listen_addr = SocketAddrV4::new(Ipv4Addr::new(0, 0, 0, 0), listen_port);
    let sock = UdpSocket::bind(listen_addr).await?;

    let dev = Arc::new(dev);
    let sock = Arc::new(sock);

    let dev_out = dev.clone();
    let sock_out = sock.clone();

    let session_out = session.clone();

    // TUN to UDP: initiator
    let out_handle = tokio::spawn(async move {
        // plaintext in, [type | ciphertext | tag] out
        let mut buf = [0u8; MTU as usize];
        let mut ct = [0u8; MAX_DATAGRAM_LEN];
        loop {
            // read the IP packet in place
            let n = match dev_out.recv(&mut buf).await {
                Ok(n) => n,
                Err(e) => return e,
            };
            match session_out.write_outbound_msg(&buf[..n], &mut ct) {
                Ok((len, Some(addr))) if len > 0 => {
                    if let Err(e) = sock_out.send_to(&ct[..len], addr).await {
                        eprintln!("send to {addr}: {e}");
                    }
                }
                Ok(_) => {}
                Err(e) => {
                    eprintln!("{e}");
                    continue;
                }
            };
        }
    });

    // Timers: expire spent keypairs, re-send unanswered handshakes,
    // re-key before the session ages out, send keepalives
    let session_timer = session.clone();
    let sock_timer = sock.clone();
    let timer_handle = tokio::spawn(async move {
        let mut ticker = tokio::time::interval(Duration::from_secs(1));
        loop {
            ticker.tick().await;
            for (msg, addr) in session_timer.tick(Instant::now()) {
                if let Err(e) = sock_timer.send_to(&msg, addr).await {
                    eprintln!("{e}");
                }
            }
        }
    });

    // UDP to TUN: responder
    let in_handle = tokio::spawn(async move {
        let mut buf = [0u8; MAX_DATAGRAM_LEN];
        let mut out= [0u8; MTU as usize];
        loop {
            let (n, src_addr) = match sock.recv_from(&mut buf).await {
                Ok(r) => r,
                Err(e) => { eprintln!("recv from sock: {e}"); continue; },
            };

            if n == 0 { continue; }

            match session.write_inbound_msg(&buf[..n], &mut out, src_addr) {
                Ok((len, dst)) => {
                    if len == 0 {
                        continue;
                    }

                    match dst {
                        Destination::Socket => {
                            if let Err(e) = sock.send_to(&out[..len], src_addr).await {
                                eprintln!("send to {src_addr}: {e}");
                            }
                        },
                        Destination::Tun => {
                            if let Err(e) = dev.send(&out[..len]).await {
                                eprintln!("send to tun: {e}");
                            }
                        },
                        Destination::Null => {},
                    };
                },
                Err(e) => eprintln!("{e}"),
            }
        }
    });

    let result = tokio::select! {
        r = out_handle => r,
        r = in_handle => r,
        r = timer_handle => r,
    };
    result?;
  Ok(())
}

