pub(crate) fn src_v4(pkt: &[u8]) -> Option<u32> {
  let pkt = as_ipv4(pkt)?;
  Some(u32::from_be_bytes(<[u8;4]>::try_from(&pkt[12..16]).unwrap()))
}

pub(crate) fn dst_v4(pkt: &[u8]) -> Option<u32> {
  let pkt = as_ipv4(pkt)?;
  Some(u32::from_be_bytes(<[u8;4]>::try_from(&pkt[16..20]).unwrap()))
}

fn as_ipv4(pkt: &[u8]) -> Option<&[u8]> {
  // check length and version 4
  (pkt.len() >= 20 && pkt[0] >> 4 == 4).then_some(pkt)
}
