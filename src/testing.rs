//! Fixtures shared by the unit tests

use std::{net::{Ipv4Addr, SocketAddr}, str::FromStr, sync::Arc};
use ip_network::Ipv4Network;
use crate::{conf::{parse_key, PeerConfig}, session::{Session, peer::Peer}};

/// Fixed test keys (base64, as in a config file). Peer 1 is 10.0.0.1, peer 2 is 10.0.0.2
pub(crate) const PRIV_1: &str = "SIm73P9zPRQJVycqSUPILXnu31/6ibqVBPMav5T6AEM=";
pub(crate) const PUB_1: &str = "GH6hfnjenlKWi8JoE6ZEXzWu8swOl4Dj7WDGvLuz9Dw=";
pub(crate) const PRIV_2: &str = "mMcC/Y+AwItTNFkHuzH2/daB8N0RWCMK905P88noW0A=";
pub(crate) const PUB_2: &str = "qlt0qDYtzz0zMgYbrQlZ0JJn9k/8osGbjT42hU/HMjA=";

pub(crate) fn create_session_pair() -> (Session, Session) {
    let priv_1 = parse_key(PRIV_1).unwrap();
    let pub_1 = parse_key(PUB_1).unwrap();
    let priv_2 = parse_key(PRIV_2).unwrap();
    let pub_2 = parse_key(PUB_2).unwrap();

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

/// Write the parts of an IPv4 header the session reads: version, src, dst
pub(crate) fn write_ip_header(out: &mut [u8], src_addr: Ipv4Addr, dst_addr: Ipv4Addr) {
    out[..20].fill(0);
    out[0] = 0x45; // version 4, ihl 5
    out[12..16].copy_from_slice(&src_addr.octets());
    out[16..20].copy_from_slice(&dst_addr.octets());
}

pub(crate) fn write_valid_ip_packet(out: &mut [u8], dst_addr: Ipv4Addr) {
    write_ip_header(out, Ipv4Addr::new(127, 0, 0, 1), dst_addr);
}

pub(crate) fn ip_packet(from: Ipv4Addr, to: Ipv4Addr) -> [u8; 20] {
    let mut pkt = [0u8; 20];
    write_ip_header(&mut pkt, from, to);
    pkt
}

/// b initiates, a responds. Returns (a, b) after the handshake completes
pub(crate) fn handshaken_pair() -> (Session, Session) {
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

/// b initiates, a responds, b sends one packet so both sides are confirmed
pub(crate) fn established_pair() -> (Session, Session) {
    let (a, b) = handshaken_pair();
    let pkt = ip_packet(Ipv4Addr::new(10, 0, 0, 2), Ipv4Addr::new(10, 0, 0, 1));
    let mut wire = [0u8; 1500];
    let mut plain = [0u8; 1500];
    let b_addr = SocketAddr::from_str("172.16.0.2:51820").unwrap();
    let (len, _) = b.write_outbound_msg(&pkt, &mut wire).unwrap();
    a.write_inbound_msg(&wire[..len], &mut plain, b_addr).unwrap();
    (a, b)
}

pub(crate) fn peer_a_of(b: &Session) -> Arc<Peer> {
    b.peer_by_ip(u32::from(Ipv4Addr::new(10, 0, 0, 1))).unwrap().clone()
}

pub(crate) fn b_addr() -> SocketAddr {
    SocketAddr::from_str("172.16.0.2:51820").unwrap()
}

pub(crate) fn a_addr() -> SocketAddr {
    SocketAddr::from_str("172.16.0.1:51820").unwrap()
}
