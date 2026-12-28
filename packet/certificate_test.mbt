///|
/// Handwritten TLV skeleton for metadata tests, not a valid signed certificate.
fn cert_body() -> Bytes {
  b"\x00\x00D\x00\x00A0?08\xa0\x03\x02\x01\x02\x02\x01\x030\x000\x151\x130\x11\x06\x03U\x04\x03\x0c\x0aExample CA0\x000\x111\x0f0\x0d\x06\x03U\x04\x03\x0c\x06a.test0\x000\x00\x03\x01\x00"
}

///|
test "TLS 1.2 leaf metadata and SHA-1 representation" {
  let e = tcp(tls_record(b'\x0b', cert_body())).decode()
  assert_eq(e.buffer("tls.cert_subject"), Some(b"CN=a.test"))
  assert_eq(e.buffer("tls.cert_issuer"), Some(b"CN=Example CA"))
  assert_eq(
    e.buffer("tls.cert_fingerprint"),
    Some(b"63:2a:99:d8:50:48:f1:9c:c4:0a:90:f4:e3:bf:78:71:3d:5a:6d:a7"),
  )
}

///|
test "DER container lengths are checked within their parent sequence" {
  let original = cert_body()
  for size in [0x80, 0x84, 0xff, 0x00] {
    let data = Bytes::makei(original.length(), i => {
      if i == 7 {
        size.to_byte()
      } else {
        original[i]
      }
    })
    assert_eq(
      tcp(tls_record(b'\x0b', data)).decode().buffer("tls.cert_subject"),
      None,
    )
  }
}

///|
test "no invented certificate fields if only a ServerHello is available" {
  let e = tcp(tls_record(b'\x02', Bytes::make(38, b'\x00'))).decode()
  assert_eq(e.to_server, Some(false))
  assert_eq(e.buffer("tls.cert_issuer"), None)
}

///|
fn two_certs() -> Bytes {
  let b = Buffer()
  b.write_bytesview(b"\x00\x00\x88")
  b.write_bytesview(cert_body()[3:])
  b.write_bytesview(cert_body()[3:17])
  b.write_byte(b'\x7f')
  b.write_bytesview(cert_body()[18:])
  b.to_bytes()
}

///|
test "tls.certs keeps the chain in wire order and serial uses uppercase octets" {
  let e = tcp(tls_record(b'\x0b', two_certs())).decode()
  let values = e.values("tls.certs")
  assert_eq(values.length(), 2)
  assert_eq(values[0], cert_body()[6:].to_owned())
  assert_eq(values[1][11], b'\x7f')
  assert_eq(e.buffer("tls.cert_serial"), Some(b"03"))
  let original = cert_body()
  let extended = Buffer()
  extended.write_bytesview(b"\x00\x00E\x00\x00B0@09")
  extended.write_bytesview(original[10:16])
  extended.write_bytesview(b"\x02\x1a\xbc")
  extended.write_bytesview(original[18:])
  let e = tcp(tls_record(b'\x0b', extended.to_bytes())).decode()
  assert_eq(e.buffer("tls.cert_serial"), Some(b"1A:BC"))
}

///|
test "truncated second certificate invalidates the whole TLS observation" {
  let chain = two_certs()
  let malformed = Bytes::makei(chain.length(), i => {
    if i == 73 {
      b'\xff'
    } else {
      chain[i]
    }
  })
  let e = tcp(tls_record(b'\x0b', malformed)).decode()
  assert_eq(e.buffer("tls.cert_issuer"), None)
  assert_true(e.values("tls.certs").is_empty())
}
