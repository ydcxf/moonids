///|
/// Limited to the definite-length, one-octet DER tags needed to read a
/// distinguished name. Never verifies a certificate or processes key material.
fn Reader::element(self : Reader, tag : Int32) -> Reader raise BadRecord {
  guard self.number(1) == tag else { raise Incomplete }
  let n = self.number(1)
  let length = if n < 128 {
    n
  } else {
    guard n > 128 && n <= 131 else { raise Incomplete }
    let len = self.number(n - 128)
    guard len >= 128 else { raise Incomplete }
    len
  }
  reader(self.take(length))
}

///|
fn distinguished_name(name : Reader) -> Bytes? raise BadRecord {
  let pairs = []
  while !name.done() {
    let attrs = name.element(49)
    while !attrs.done() {
      let pair = attrs.element(48)
      let oid = pair.element(6).data
      let label = match oid {
        b"\x55\x04\x03" => "CN"
        b"\x55\x04\x06" => "C"
        b"\x55\x04\x07" => "L"
        b"\x55\x04\x08" => "ST"
        b"\x55\x04\x0a" => "O"
        b"\x55\x04\x0b" => "OU"
        b"\x55\x04\x05" => "serialNumber"
        _ => return None
      }
      guard pair.data.get(pair.at) is Some(tag) &&
        tag is (b'\x0c' | b'\x13' | b'\x16') else {
        return None
      }
      let value = @utf8.decode(pair.element(tag.to_int()).data) catch {
        _ => return None
      }
      if !pair.done() {
        return None
      }
      pairs.push(label + "=" + value)
    }
  }
  if pairs.is_empty() {
    None
  } else {
    Some(@utf8.encode(pairs.join(", ")))
  }
}

///|
/// TLS 1.2 sends the leaf first. The SHA-1 string is the wire-format identifier
/// used in Suricata's tls.cert_fingerprint buffer, never a trust decision.
fn leaf_certificate(
  body : Reader,
  out : Map[String, Bytes],
) -> Unit raise BadRecord {
  let list = body.vector(3)
  let leaf = list.vector(3)
  guard body.done() else { raise Incomplete }
  let cert = leaf.element(48)
  guard leaf.done() else { raise Incomplete }
  let tbs = cert.element(48)
  if tbs.data.get(0) == Some(b'\xa0') {
    ignore(tbs.element(160))
  }
  ignore(tbs.element(2))
  ignore(tbs.element(48))
  let issuer = distinguished_name(tbs.element(48))
  ignore(tbs.element(48))
  let subject = distinguished_name(tbs.element(48))
  if issuer is Some(value) {
    out["tls.cert_issuer"] = value
  }
  if subject is Some(value) {
    out["tls.cert_subject"] = value
  }
  let digest = @sha1.sum(leaf.data)
    .to_array()
    .map(b => b.to_int().to_string(radix=16).pad_start(2, '0'))
    .join(":")
  out["tls.cert_fingerprint"] = @utf8.encode(digest)
}
