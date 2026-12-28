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
