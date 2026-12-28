///|
/// Decoded metadata for a single packet. None means unknown, never zero.
/// Upstream decoders can supply additional or reconstructed buffers.
#derive(Debug)
pub(all) struct Event {
  packet : Packet
  buffers : Map[String, Bytes]
  app_protocol : String?
  to_server : Bool?
  established : Bool?
  ttl : Int32?
  flags : Int32?
  icmp_type : Int32?
  icmp_code : Int32?
  icmp_id : Int32?
  icmp_seq : Int32?
}

///|
pub fn Event::buffer(self : Event, name : String) -> Bytes? {
  if name == "payload" {
    Some(self.packet.payload)
  } else {
    self.buffers.get(name)
  }
}

///|
pub fn Packet::decode(self : Packet) -> Event {
  let buffers = Map([])
  let (app_protocol, to_server) = if self.protocol == Tcp &&
    self.payload.length() >= 12 &&
    self.payload[0] is (b'A'..<=b'Z') {
    match decode_http(self.payload, buffers) {
      Some(request) => (Some("http"), Some(request))
      None => (None, None)
    }
  } else {
    (None, None)
  }
  {
    packet: self,
    buffers,
    app_protocol,
    to_server,
    established: None,
    ttl: None,
    flags: None,
    icmp_type: None,
    icmp_code: None,
    icmp_id: None,
    icmp_seq: None,
  }
}

///|
fn ascii_lower(data : BytesView) -> Bytes {
  Bytes::makei(data.length(), i => {
    let b = data[i]
    if b is (b'A'..<=b'Z') {
      (b.to_int() + 32).to_byte()
    } else {
      b
    }
  })
}
