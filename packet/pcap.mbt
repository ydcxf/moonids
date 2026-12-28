///|
/// File structure errors include a zero-based file offset. Unsupported or
/// incomplete individual frames are counted separately in Capture.skipped.
#derive(Debug)
pub(all) suberror CaptureError {
  BadCapture(Int32, String)
}

///|
#derive(Debug)
pub(all) struct Capture {
  events : Array[Event]
  skipped : Int32
}

///|
fn field32(d : BytesView, i : Int32, le : Bool) -> Int64 {
  let mut n = 0L
  for j in 0..<4 {
    n = n * 256L + d[i + (if le { 3 - j } else { j })].to_int().to_int64()
  }
  n
}

///|
fn calendar(seconds : Int64, fraction : Int64, nano : Bool) -> String {
  let mut days = (seconds / 86400L).to_int()
  let time = (seconds % 86400L).to_int()
  let mut year = 1970
  fn leap(y : Int32) -> Bool {
    y % 4 == 0 && (y % 100 != 0 || y % 400 == 0)
  }
  while true {
    let length = if leap(year) { 366 } else { 365 }
    if days < length {
      break
    }
    days -= length
    year += 1
  }
  let lengths = [
    31,
    if leap(year) {
      29
    } else {
      28
    },
    31,
    30,
    31,
    30,
    31,
    31,
    30,
    31,
    30,
    31,
  ]
  let mut month = 0
  while days >= lengths[month] {
    days -= lengths[month]
    month += 1
  }
  fn two(n : Int32) -> String {
    n.to_string().pad_start(2, '0')
  }
  let date = "\{year}-\{two(month+1)}-\{two(days+1)}"
  let clock = "\{two(time/3600)}:\{two(time/60%60)}:\{two(time%60)}"
  date +
  "T" +
  clock +
  "." +
  fraction.to_string().pad_start(if nano { 9 } else { 6 }, '0') +
  "Z"
}

///|
/// Read classic PCAP, v2.4, in file order. Only complete unfragmented
/// IPv4 datagrams are passed to the transport decoders.
pub fn read_pcap(data : Bytes) -> Capture raise CaptureError {
  guard data.length() >= 24 else {
    raise BadCapture(0, "truncated global header")
  }
  let (le, nano) = match data[:4] {
    b"\xd4\xc3\xb2\xa1" => (true, false)
    b"\xa1\xb2\xc3\xd4" => (false, false)
    b"\x4d\x3c\xb2\xa1" => (true, true)
    b"\xa1\xb2\x3c\x4d" => (false, true)
    _ => raise BadCapture(0, "expected classic PCAP, not pcapng")
  }
  guard field32(data, 4, le) == (if le { 0x00040002L } else { 0x00020004L }) else {
    raise BadCapture(4, "expected PCAP version 2.4")
  }
  let snaplen = field32(data, 16, le)
  let link = field32(data, 20, le).to_int() & 65535
  guard link is (1 | 101 | 113 | 228 | 276) else {
    raise BadCapture(20, "unsupported link type \{link}")
  }
  let events = []
  let mut skipped = 0
  let mut i = 24
  while i < data.length() {
    guard data.length() - i >= 16 else {
      raise BadCapture(i, "truncated record header")
    }
    let seconds = field32(data, i, le)
    let fraction = field32(data, i + 4, le)
    let size = field32(data, i + 8, le)
    let original = field32(data, i + 12, le)
    guard fraction < (if nano { 1000000000L } else { 1000000L }) else {
      raise BadCapture(i + 4, "timestamp fraction out of range")
    }
    guard size <= original &&
      size <= snaplen &&
      size <= (data.length() - i - 16).to_int64() else {
      raise BadCapture(i + 8, "invalid or truncated record")
    }
    i += 16
    let frame = data[i:i + size.to_int()]
    let timestamp = calendar(seconds, fraction, nano)
    match frame_payload(frame, link) {
      Some(ip) =>
        match decode_ipv4(ip, timestamp) {
          Some(event) => events.push(event)
          None => skipped += 1
        }
      None => skipped += 1
    }
    i += size.to_int()
  }
  { events, skipped, }
}

///|
fn frame_payload(frame : BytesView, link : Int32) -> BytesView? {
  if link is (101 | 228) {
    return Some(frame)
  }
  let mut i = match link {
    113 => 16
    276 => 20
    _ => 14
  }
  guard frame.length() >= i else { return None }
  let mut proto = be16(frame, if link == 276 { 0 } else { i - 2 })
  while proto is (0x8100 | 0x88a8) {
    guard frame.length() - i >= 4 else { return None }
    proto = be16(frame, i + 2)
    i += 4
  }
  if proto == 0x0800 {
    Some(frame[i:])
  } else {
    None
  }
}

///|
fn ip_address(data : BytesView, i : Int32) -> String {
  "\{data[i].to_int()}.\{data[i+1].to_int()}.\{data[i+2].to_int()}.\{data[i+3].to_int()}"
}

///|
fn decode_ipv4(ip : BytesView, timestamp : String) -> Event? {
  guard ip.length() >= 20 && ip[0].to_int() / 16 == 4 else { return None }
  let ihl = ip[0].to_int() % 16 * 4
  let total = be16(ip, 2)
  guard ihl >= 20 &&
    ihl <= total &&
    total <= ip.length() &&
    (be16(ip, 6) & 0x3fff) == 0 else {
    return None
  }
  let segment = ip[ihl:total]
  let (protocol, start, end) : (Protocol, Int32, Int32) = match ip[9] {
    b'\x06' => {
      guard segment.length() >= 20 else { return None }
      let header = segment[12].to_int() / 16 * 4
      guard header >= 20 && header <= segment.length() else { return None }
      (Tcp, header, segment.length())
    }
    b'\x11' => {
      guard segment.length() >= 8 else { return None }
      let length = be16(segment, 4)
      guard length >= 8 && length <= segment.length() else { return None }
      (Udp, 8, length)
    }
    b'\x01' => {
      guard segment.length() >= 8 else { return None }
      (Icmp, 8, segment.length())
    }
    _ => return None
  }
  let has_ports = protocol != Icmp
  let packet : Packet = {
    timestamp,
    protocol,
    src_ip: ip_address(ip, 12),
    dest_ip: ip_address(ip, 16),
    src_port: if has_ports {
      Some(be16(segment, 0))
    } else {
      None
    },
    dest_port: if has_ports {
      Some(be16(segment, 2))
    } else {
      None
    },
    payload: segment[start:end].to_owned(),
  }
  let echo = protocol == Icmp && segment[0] is (b'\x00' | b'\x08')
  Some({
    ..packet.decode(),
    ttl: Some(ip[8].to_int()),
    flags: if protocol == Tcp {
      Some(segment[13].to_int())
    } else {
      None
    },
    icmp_type: if has_ports {
      None
    } else {
      Some(segment[0].to_int())
    },
    icmp_code: if has_ports {
      None
    } else {
      Some(segment[1].to_int())
    },
    icmp_id: if echo {
      Some(be16(segment, 4))
    } else {
      None
    },
    icmp_seq: if echo {
      Some(be16(segment, 6))
    } else {
      None
    },
  })
}
