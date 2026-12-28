///|
/// Decoded metadata for a single packet. None means unknown, never zero.
/// Upstream decoders can supply additional or reconstructed buffers.
#derive(Debug)
pub(all) struct Event {
  packet : Packet
  buffers : Map[String, Bytes]
  alternatives : Map[String, Array[Bytes]]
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
  let alternatives = Map([])
  let (app_protocol, to_server) = if self.protocol is (Tcp | Udp) &&
    (self.src_port == Some(53) || self.dest_port == Some(53)) {
    match decode_dns(self.payload, self.protocol == Tcp) {
      Some((request, names)) => {
        if request && !names.is_empty() {
          buffers["dns.query"] = names[0]
          if names.length() > 1 {
            alternatives["dns.query"] = names[1:].to_owned()
          }
        }
        (Some("dns"), Some(request))
      }
      None => (None, None)
    }
  } else if self.protocol == Tcp && self.payload.has_prefix(b"\x16\x03") {
    match decode_tls(self.payload, buffers, alternatives) {
      Some(client) => (Some("tls"), Some(client))
      None => (None, None)
    }
  } else if self.protocol == Tcp &&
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
    alternatives,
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

///|
pub fn Event::values(self : Event, name : String) -> Array[Bytes] {
  let result = []
  if !self.buffers.contains(name) &&
    name.split_once("|") is Some((base, transforms)) {
    let values = self.values(base.to_owned())
    for op in transforms.split("|") {
      let key = op.to_owned()
      if !is_transform(key) {
        return []
      }
      for i, bytes in values {
        values[i] = transform(bytes, key)
      }
    }
    return values
  }
  if self.buffer(name) is Some(b) {
    result.push(b)
  }
  if self.alternatives.get(name) is Some(others) {
    result.append(others)
  }
  result
}

///|
/// Big-endian network fields. Check the enclosing slice before each group.
fn be16(bytes : BytesView, pos : Int32) -> Int32 {
  bytes[pos].to_int() * 256 + bytes[pos + 1].to_int()
}
