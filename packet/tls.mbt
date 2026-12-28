///|
/// A cursor never reads outside the length-delimited field it was given.
priv struct Reader {
  data : BytesView
  mut at : Int32
}

///|
priv suberror BadRecord {
  Incomplete
}

///|
fn reader(data : BytesView) -> Reader {
  { data, at: 0, }
}

///|
fn Reader::take(self : Reader, n : Int32) -> BytesView raise BadRecord {
  guard n >= 0 && n <= self.data.length() - self.at else { raise Incomplete }
  self.at += n
  self.data[self.at - n:self.at]
}

///|
fn Reader::number(self : Reader, width : Int32) -> Int32 raise BadRecord {
  let mut n = 0
  for b in self.take(width) {
    n = n * 256 + b.to_int()
  }
  n
}

///|
fn Reader::vector(self : Reader, width : Int32) -> Reader raise BadRecord {
  reader(self.take(self.number(width)))
}

///|
fn Reader::done(self : Reader) -> Bool {
  self.at == self.data.length()
}

///|
fn is_grease(value : Int32) -> Bool {
  (value & 0x0f0f) == 0x0a0a && value / 256 == value % 256
}

///|
fn Reader::codes(self : Reader, size : Int32) -> Array[Int32] raise BadRecord {
  let codes = []
  while !self.done() {
    let code = self.number(size)
    if !is_grease(code) {
      codes.push(code)
    }
  }
  codes
}

///|
fn decimal_list(codes : Array[Int32]) -> String {
  codes.map(i => i.to_string()).join("-")
}

///|
fn hex_list(codes : Array[Int32]) -> String {
  codes.map(i => i.to_string(radix=16).pad_start(4, '0')).join(",")
}

///|
fn hash12(text : String) -> String {
  if text.is_empty() {
    return "000000000000"
  }
  @hex.encode(@sha256.sum256(@utf8.encode(text)))[:12].to_owned()
}

///|
fn alnum(c : Byte) -> Bool {
  c is (b'a'..<=b'z' | b'A'..<=b'Z' | b'0'..<=b'9')
}

///|
fn alpn_code(protocol : Bytes?) -> String {
  guard protocol is Some(p) && !p.is_empty() else { return "00" }
  let a = p[0]
  let b = p[p.length() - 1]
  if alnum(a) && alnum(b) {
    String::from_array([a.to_char(), b.to_char()])
  } else {
    (a.to_int() / 16).to_string(radix=16) +
    (b.to_int() % 16).to_string(radix=16)
  }
}

///|
fn version_code(v : Int32) -> String {
  match v {
    772 => "13"
    771 => "12"
    770 => "11"
    769 => "10"
    768 => "s3"
    2 => "s2"
    _ => "00"
  }
}

///|
fn count_code(n : Int32) -> String {
  n.min(99).to_string().pad_start(2, '0')
}

///|
/// Client hello only. JA3 keeps wire order. JA4 sorts a filtered copy after
/// JA3 has been computed. These digests are identifiers, not authentication.
fn client_hello(h : Reader, out : Map[String, Bytes]) -> Unit raise BadRecord {
  let legacy_version = h.number(2)
  let mut version = legacy_version
  ignore(h.take(32))
  ignore(h.vector(1))
  let ciphers = h.vector(2).codes(2)
  ignore(h.vector(1))
  let exts = if h.done() { reader(b"") } else { h.vector(2) }
  guard h.done() else { raise Incomplete }
  let ids = []
  let mut groups = []
  let mut points = []
  let mut signatures = []
  while !exts.done() {
    let id = exts.number(2)
    let ext = exts.vector(2)
    if is_grease(id) {
      continue
    }
    ids.push(id)
    match id {
      0 => {
        let names = ext.vector(2)
        while !names.done() {
          let kind = names.number(1)
          let name = names.vector(2).data
          if kind == 0 && !name.is_empty() && !out.contains("tls.sni") {
            out["tls.sni"] = name.to_owned()
          }
        }
      }
      10 => groups = ext.vector(2).codes(2)
      11 => points = ext.vector(1).codes(1)
      13 => signatures = ext.vector(2).codes(2)
      16 => {
        let names = ext.vector(2)
        if !names.done() {
          out["tls.alpn"] = names.vector(1).data.to_owned()
        }
      }
      43 => {
        version = 0
        for v in ext.vector(1).codes(2) {
          version = version.max(v)
        }
      }
      _ => continue
    }
    if !ext.done() {
      raise Incomplete
    }
  }
  let ja3 = @utf8.encode(
    [
      legacy_version.to_string(),
      decimal_list(ciphers),
      decimal_list(ids),
      decimal_list(groups),
      decimal_list(points),
    ].join(","),
  )
  out["ja3.string"] = ja3
  out["ja3.hash"] = @utf8.encode(@hex.encode(@md5.sum(ja3)))
  let domain = if ids.contains(0) { "d" } else { "i" }
  let first = "t" +
    version_code(version) +
    domain +
    count_code(ciphers.length()) +
    count_code(ids.length()) +
    alpn_code(out.get("tls.alpn"))
  ciphers.sort()
  let sorted_ids = ids.filter(id => id != 0 && id != 16)
  sorted_ids.sort()
  let suffix = if signatures.is_empty() || sorted_ids.is_empty() {
    ""
  } else {
    "_" + hex_list(signatures)
  }
  out["ja4.hash"] = @utf8.encode(
    first +
    "_" +
    hash12(hex_list(ciphers)) +
    "_" +
    hash12(hex_list(sorted_ids) + suffix),
  )
}

///|
fn server_hello(h : Reader, out : Map[String, Bytes]) -> Unit raise BadRecord {
  let version = h.number(2)
  ignore(h.take(32))
  ignore(h.vector(1))
  let cipher = h.number(2)
  ignore(h.take(1))
  let ids = []
  if !h.done() {
    let exts = h.vector(2)
    while !exts.done() {
      let id = exts.number(2)
      ignore(exts.vector(2))
      if !is_grease(id) {
        ids.push(id)
      }
    }
    guard h.done() else { raise Incomplete }
  }
  let ja3s = @utf8.encode(
    [version.to_string(), cipher.to_string(), decimal_list(ids)].join(","),
  )
  out["ja3s.string"] = ja3s
  out["ja3s.hash"] = @utf8.encode(@hex.encode(@md5.sum(ja3s)))
}

///|
fn tls_messages(
  records : Reader,
  out : Map[String, Bytes],
  chain : Array[Bytes],
) -> Bool? raise BadRecord {
  let mut direction = None
  while !records.done() {
    if records.number(1) != 22 {
      break
    }
    let version = records.number(2)
    if version < 768 || version > 772 {
      raise Incomplete
    }
    let messages = records.vector(2)
    while !messages.done() {
      let kind = messages.number(1)
      let body = messages.vector(3)
      match kind {
        1 => {
          client_hello(body, out)
          direction = Some(true)
        }
        2 => {
          server_hello(body, out)
          direction = Some(false)
        }
        11 => {
          leaf_certificate(body, out, chain)
          direction = Some(false)
        }
        _ => ()
      }
    }
  }
  direction
}

///|
fn decode_tls(
  payload : Bytes,
  buffers : Map[String, Bytes],
  alternatives : Map[String, Array[Bytes]],
) -> Bool? {
  let out = Map([])
  let chain = []
  let direction = tls_messages(reader(payload), out, chain) catch {
    _ => return None
  }
  if !chain.is_empty() {
    buffers["tls.certs"] = chain[0]
    if chain.length() > 1 {
      alternatives["tls.certs"] = chain[1:].to_owned()
    }
  }
  for key, value in out {
    buffers[key] = value
  }
  direction
}
