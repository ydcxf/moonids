///|
fn capture(frame : Bytes, link~ : UInt32 = 1, incl~ : UInt32? = None) -> Bytes {
  let b = Buffer()
  b.write_bytesview(
    b"\xd4\xc3\xb2\xa1\x02\x00\x04\x00\x00\x00\x00\x00\x00\x00\x00\x00\xff\xff\x00\x00",
  )
  b.write_uint_le(link)
  b.write_uint_le(951782400)
  b.write_uint_le(5)
  b.write_uint_le(incl.unwrap_or(frame.length().reinterpret_as_uint()))
  b.write_uint_le(frame.length().reinterpret_as_uint())
  b.write_bytesview(frame)
  b.to_bytes()
}

///|
fn frame(
  proto : Byte,
  segment : Bytes,
  net~ : Bytes = b"\x08\x00",
  fragment~ : Int32 = 0,
) -> Bytes {
  let b = Buffer()
  b.write_bytesview(Bytes::make(12, b'\x00'))
  b.write_bytesview(net)
  b.write_bytesview(b"\x45\x00")
  b.write_uint16_be((20 + segment.length()).to_uint16())
  b.write_uint16_be(0)
  b.write_uint16_be(fragment.to_uint16())
  b.write_byte(b'\x40')
  b.write_byte(proto)
  b.write_bytesview(b"\x00\x00\xc0\x00\x02\x01\xc0\x00\x02\x02")
  b.write_bytesview(segment)
  b.to_bytes()
}

///|
fn example_tcp() -> Bytes {
  frame(
    b'\x06', b"\xc0\x01\x00\x50\x00\x00\x00\x00\x00\x00\x00\x00\x50\x18\x10\x00\x00\x00\x00\x00GET / HTTP/1.1\r\n\r\n",
  )
}

///|
fn is_bad(data : Bytes) -> Bool {
  ignore(@packet.read_pcap(data)) catch {
    _ => return true
  }
  false
}

///|
test "pcap maps Ethernet, IPv4 and TCP fields to HTTP events" {
  let c = @packet.read_pcap(capture(example_tcp()))
  assert_eq(c.skipped, 0)
  assert_eq(c.events.length(), 1)
  let e = c.events[0]
  assert_eq(e.packet.timestamp, "2000-02-29T00:00:00.000005Z")
  assert_eq(e.packet.src_ip, "192.0.2.1")
  assert_eq(e.packet.src_port, Some(49153))
  assert_eq(e.packet.dest_port, Some(80))
  assert_eq(e.ttl, Some(64))
  assert_eq(e.flags, Some(24))
  assert_eq(e.buffer("http.method"), Some(b"GET"))
}

///|
test "double VLAN UDP with frame padding" {
  let f = frame(
    b'\x11',
    b"\x00\x07\x00\x09\x00\x0a\x00\x00OKpad",
    net=b"\x88\xa8\x00\x01\x81\x00\x00\x05\x08\x00",
  )
  let e = @packet.read_pcap(capture(f)).events[0]
  assert_eq(e.packet.payload, b"OK")
  assert_eq(e.packet.protocol.name(), "UDP")
}

///|
test "raw IP link type and ICMP echo identifiers" {
  let raw = frame(b'\x01', b"\x08\x00\x00\x00\x12\x34\x00\x01ok")[14:].to_owned()
  let e = @packet.read_pcap(capture(raw, link=101)).events[0]
  assert_eq(e.packet.src_port, None)
  assert_eq(e.icmp_type, Some(8))
  assert_eq(e.icmp_code, Some(0))
  assert_eq(e.icmp_id, Some(4660))
  assert_eq(e.icmp_seq, Some(1))
  assert_eq(e.packet.payload, b"ok")
}

///|
test "big endian, nanosecond timestamp and IPv4 link type" {
  let b = Buffer()
  b.write_bytesview(
    b"\xa1\xb2\x3c\x4d\x00\x02\x00\x04\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\xff\xff",
  )
  b.write_uint_be(228)
  b.write_uint_be(4294967295)
  b.write_uint_be(123456789)
  let raw = example_tcp()[14:]
  b.write_uint_be(raw.length().reinterpret_as_uint())
  b.write_uint_be(raw.length().reinterpret_as_uint())
  b.write_bytesview(raw)
  assert_eq(
    @packet.read_pcap(b.to_bytes()).events[0].packet.timestamp,
    "2106-02-07T06:28:15.123456789Z",
  )
}

///|
test "pcap does not decode non-IP, fragmented or malformed transport packets" {
  for
    f in [
      b"tiny",
      frame(b'\x06', Bytes::make(16, b'\x00')),
      frame(b'\x11', b"\x01\x02\x03\x04\x00\x12\x00\x00"),
      frame(b'\x11', Bytes::make(8, b'\x00'), fragment=8192),
      frame(b'\x06', Bytes::make(24, b'\x00'), net=b"\x86\xdd"),
    ] {
    let c = @packet.read_pcap(capture(f))
    assert_eq(c.skipped, 1)
    assert_eq(c.events.length(), 0)
  }
}

///|
test "bad magic or unsupported link format yields an error" {
  assert_true(is_bad(Bytes::make(24, b'\x00')))
  assert_true(is_bad(capture(b"", link=999)))
  assert_true(is_bad(b"\x0a\x0d\x0d\x0a"))
}

///|
test "file and record truncation checks include unsigned lengths" {
  let data = capture(example_tcp())
  for i in 0..<data.length() {
    if i != 24 {
      assert_true(is_bad(data[:i].to_owned()))
    }
  }
  assert_true(is_bad(capture(b"tiny", incl=Some(4294967295))))
}

///|
test "empty classic pcap is a valid replay with zero events" {
  let data = capture(b"")
  let c = @packet.read_pcap(data[:24].to_owned())
  assert_eq(c.events.length(), 0)
  assert_eq(c.skipped, 0)
}
