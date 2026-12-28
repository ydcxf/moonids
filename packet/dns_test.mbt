///|
fn dns(data : Bytes) -> @packet.Event {
  let p = tcp(data)
  { ..p, protocol: Udp, dest_port: Some(53), }.decode()
}

///|
test "DNS request preserves case, skips length octets, no trailing dot" {
  let e = dns(
    b"\x00\x01\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00\x03www\x07Example\x04test\x00\x00\x01\x00\x01",
  )
  assert_eq(e.app_protocol, Some("dns"))
  assert_eq(e.to_server, Some(true))
  assert_eq(e.buffer("dns.query"), Some(b"www.Example.test"))
}

///|
test "DNS query on TCP requires a complete length prefix" {
  let p = tcp(
    b"\x00\x16\x00\x01\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00\x04test\x00\x00\x01\x00\x01",
  )
  let e = { ..p, dest_port: Some(53), }.decode()
  assert_eq(e.buffer("dns.query"), Some(b"test"))
  assert_eq(
    { ..p, dest_port: Some(53), payload: p.payload[:23].to_owned(), }.decode().app_protocol,
    None,
  )
}

///|
test "DNS requests can contain compressed additional questions" {
  let e = dns(
    b"\x00\x02\x01\x00\x00\x02\x00\x00\x00\x00\x00\x00\x04test\x00\x00\x01\x00\x01\x01a\xc0\x0c\x00\x1c\x00\x01",
  )
  let questions = e.values("dns.query")
  assert_eq(questions.length(), 2)
  assert_eq(questions[1], b"a.test")
}

///|
test "DNS response is directional and has no query sticky buffer" {
  let e = dns(
    b"\x00\x02\x81\x80\x00\x01\x00\x00\x00\x00\x00\x00\x04test\x00\x00\x01\x00\x01",
  )
  assert_eq(e.app_protocol, Some("dns"))
  assert_eq(e.to_server, Some(false))
  assert_eq(e.buffer("dns.query"), None)
}

///|
test "reject cyclic, reserved and incomplete DNS labels" {
  for
    data in [
      b"\x00\x02\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00\xc0\x0c\x00\x01\x00\x01",
      b"\x00\x02\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00\x40\x00\x00\x01\x00\x01",
      b"\x00\x02\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00\x04a\x00\x00\x01\x00\x01",
      b"\x00\x02\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00\x01a\x00\x00\x01\x00",
    ] {
    assert_eq(dns(data).app_protocol, None)
  }
}

///|
test "every prefix of a valid question fails cleanly" {
  let data = b"\x00\x02\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00\x04test\x00\x00\x01\x00\x01"
  for i in 0..<data.length() {
    assert_eq(dns(data[:i].to_owned()).app_protocol, None)
  }
}

///|
test "port 53 does not make empty datagrams valid DNS" {
  assert_eq(dns(Bytes::make(20, b'\x00')).app_protocol, None)
}
