///|
fn tls_record(kind : Byte, data : Bytes) -> Bytes {
  let b = Buffer()
  b.write_bytesview(b"\x16\x03\x03")
  b.write_uint16_be((data.length() + 4).to_uint16())
  b.write_byte(kind)
  b.write_byte(b'\x00')
  b.write_uint16_be(data.length().to_uint16())
  b.write_bytesview(data)
  b.to_bytes()
}

///|
fn hello(extra : Bytes) -> Bytes {
  let b = Buffer()
  b.write_bytesview(b"\x03\x03")
  b.write_bytesview(Bytes::make(32, b'\x00'))
  b.write_bytesview(b"\x00\x00\x06\x0a\x0a\x13\x01\x13\x02\x01\x00")
  b.write_uint16_be(extra.length().to_uint16())
  b.write_bytesview(extra)
  tls_record(b'\x01', b.to_bytes())
}

///|
fn extensions() -> Bytes {
  let b = Buffer()
  b.write_bytesview(b"\x00\x00\x00\x0b\x00\x09\x00\x00\x06a.test")
  b.write_bytesview(b"\x0a\x0a\x00\x00")
  b.write_bytesview(b"\x00\x2b\x00\x05\x04\x03\x04\x03\x03")
  b.write_bytesview(b"\x00\x0a\x00\x06\x00\x04\x1a\x1a\x00\x1d")
  b.write_bytesview(b"\x00\x0b\x00\x02\x01\x00")
  b.write_bytesview(b"\x00\x0d\x00\x06\x00\x04\x04\x03\x08\x04")
  b.write_bytesview(b"\x00\x10\x00\x05\x00\x03\x02h2")
  b.to_bytes()
}

///|
test "TLS client hello provides SNI and negotiated options" {
  let e = tcp(hello(extensions())).decode()
  assert_eq(e.app_protocol, Some("tls"))
  assert_eq(e.to_server, Some(true))
  assert_eq(e.buffer("tls.sni"), Some(b"a.test"))
  assert_eq(e.buffer("tls.alpn"), Some(b"h2"))
}

///|
test "JA3 filters reserved GREASE values in cipher, extension and group lists" {
  let e = tcp(hello(extensions())).decode()
  assert_eq(
    e.buffer("ja3.string"),
    Some(b"771,4865-4866,0-43-10-11-13-16,29,0"),
  )
  assert_eq(e.buffer("ja3.hash"), Some(b"64176022806d76f65088a0d43eff01b9"))
}

///|
test "JA4 client fingerprint uses extension order independent hash and signature order" {
  let e = tcp(hello(extensions())).decode()
  assert_eq(e.buffer("ja4.hash"), Some(b"t13d0206h2_62ed6f6ca7ad_fb71836bce29"))
}

///|
test "TLS without extensions is recognized without guessing SNI" {
  let e = tcp(hello(b"")).decode()
  assert_eq(e.buffer("tls.sni"), None)
  assert_eq(e.buffer("ja4.hash"), Some(b"t12i020000_62ed6f6ca7ad_000000000000"))
}

///|
test "all truncated prefixes of a TLS handshake are ignored" {
  let bytes = hello(extensions())
  for i in 0..<bytes.length() {
    assert_eq(tcp(bytes[:i].to_owned()).decode().app_protocol, None)
  }
}

///|
test "bad TLS lengths cannot expose partial fields" {
  for
    ext in [
      b"\x00\x00\x00\x0b", b"\x00\x00\x00\x03\x00\x09\x00", b"\x00\x0a\x00\x03\x00\x01\x00",
    ] {
    let e = tcp(hello(ext)).decode()
    assert_eq(e.buffer("tls.sni"), None)
    assert_eq(e.buffer("ja3.hash"), None)
  }
}

///|
fn server_hello(ext : Bytes) -> Bytes {
  let b = Buffer()
  b.write_bytesview(b"\x03\x03")
  b.write_bytesview(Bytes::make(32, b'\x00'))
  b.write_bytesview(b"\x00\xc0\x2f\x00")
  b.write_bytesview(ext)
  tls_record(b'\x02', b.to_bytes())
}

///|
test "JA3S uses the selected cipher and extensions in wire order" {
  let e = tcp(
    server_hello(b"\x00\x0c\x00\x17\x00\x00\x1a\x1a\x00\x00\x00\x23\x00\x00"),
  ).decode()
  assert_eq(e.buffer("ja3s.string"), Some(b"771,49199,23-35"))
  assert_eq(e.buffer("ja3s.hash"), Some(b"16cbdce5febc050c1a04fe40bc2e53f8"))
  assert_eq(e.buffer("ja3.hash"), None)
  assert_eq(
    tcp(server_hello(b"")).decode().buffer("ja3s.string"),
    Some(b"771,49199,"),
  )
}

///|
test "ServerHello extension list must be complete" {
  let e = tcp(server_hello(b"\x00\x04\x00\x17\x00\x02")).decode()
  assert_eq(e.app_protocol, None)
}
