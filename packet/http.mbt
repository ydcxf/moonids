///|
fn trim_field(data : BytesView) -> Bytes {
  let mut start = 0
  let mut end = data.length()
  while start < end && data[start] is (b' ' | b'\t') {
    start += 1
  }
  while end > start && data[end - 1] is (b' ' | b'\t') {
    end -= 1
  }
  data[start:end].to_owned()
}

///|
fn hex_digit(b : Byte) -> Int32? {
  match b {
    b'0'..<=b'9' => Some(b.to_int() - 48)
    b'A'..<=b'F' => Some(b.to_int() - 55)
    b'a'..<=b'f' => Some(b.to_int() - 87)
    _ => None
  }
}

///|
fn unescape_uri(raw : BytesView, query : Bool) -> Bytes {
  let out = Buffer()
  let mut i = 0
  while i < raw.length() {
    if raw[i] == b'%' && i + 2 < raw.length() {
      if (hex_digit(raw[i + 1]), hex_digit(raw[i + 2])) is (Some(a), Some(b)) {
        out.write_byte((a * 16 + b).to_byte())
        i += 3
        continue
      }
    }
    out.write_byte(if query && raw[i] == b'+' { b' ' } else { raw[i] })
    i += 1
  }
  out.to_bytes()
}

///|
fn normalize_uri(raw : BytesView) -> Bytes {
  let q = raw.find(b"?").unwrap_or(raw.length())
  let path = unescape_uri(raw[:q], false)
  let pieces : Array[BytesView] = []
  let mut at = 0
  for end in 0..<=path.length() {
    if end == path.length() || path[end] == b'/' {
      let piece = path[at:end]
      if piece == b".." {
        ignore(pieces.pop())
      } else if !piece.is_empty() && piece != b"." {
        pieces.push(piece)
      }
      at = end + 1
    }
  }
  let out = Buffer()
  if path.has_prefix(b"/") {
    out.write_byte(b'/')
  }
  for i, part in pieces {
    if i > 0 {
      out.write_byte(b'/')
    }
    out.write_bytesview(part)
  }
  if !pieces.is_empty() &&
    (path.has_suffix(b"/") || path.has_suffix(b"/.") || path.has_suffix(b"/..")) {
    out.write_byte(b'/')
  }
  if q < raw.length() {
    out.write_byte(b'?')
    out.write_bytesview(unescape_uri(raw[q + 1:], true))
  }
  out.to_bytes()
}

///|
/// Replayed against 7.0.3 and 7.0.15. A port in the Host field preserves
/// case after splitting. Absolute URI authority wins and is normalized in
/// both buffers. The isolated PCAP suite checks both outcomes.
fn set_host(
  out : Map[String, Bytes],
  host : Bytes,
  authority~ : Bool = false,
) -> Unit {
  let end = if host.has_prefix(b"[") {
    match host.find(b"]") {
      Some(i) => i + 1
      None => host.length()
    }
  } else {
    host.find(b":").unwrap_or(host.length())
  }
  let name = if !authority && end < host.length() {
    host[:end].to_owned()
  } else {
    ascii_lower(host[:end])
  }
  out["http.host"] = name
  out["http.host.raw"] = if authority { name } else { host }
}

///|
fn request_target(uri : Bytes, out : Map[String, Bytes]) -> Unit {
  out["http.uri.raw"] = uri
  let start = if uri.has_prefix(b"http://") {
    7
  } else if uri.has_prefix(b"https://") {
    8
  } else {
    0
  }
  if start > 0 {
    let end = start + uri[start:].find(b"/").unwrap_or(uri.length() - start)
    set_host(out, uri[start:end].to_owned(), authority=true)
    out["http.uri"] = normalize_uri(uri[end:])
  } else {
    out["http.uri"] = normalize_uri(uri)
  }
}

///|
fn http_start(line : BytesView, out : Map[String, Bytes]) -> Bool? {
  guard line.find(b" ") is Some(a) && a > 0 else { return None }
  let first = line[:a]
  let rest = line[a + 1:]
  if first is (b"HTTP/1.1" | b"HTTP/1.0") {
    guard rest.length() >= 3 && (rest.length() == 3 || rest[3] == b' ') else {
      return None
    }
    for i in 0..<3 {
      if !(rest[i] is (b'0'..<=b'9')) {
        return None
      }
    }
    out["http.protocol"] = first.to_owned()
    out["http.stat_code"] = rest[:3].to_owned()
    if rest.length() > 3 {
      out["http.stat_msg"] = rest[4:].to_owned()
    }
    out["http.response_line"] = line.to_owned()
    Some(false)
  } else {
    guard rest.find(b" ") is Some(b) &&
      b > 0 &&
      rest[b + 1:] is (b"HTTP/1.0" | b"HTTP/1.1") else {
      return None
    }
    for c in first {
      if !(c is (b'A'..<=b'Z' | b'-')) {
        return None
      }
    }
    out["http.method"] = first.to_owned()
    out["http.protocol"] = rest[b + 1:].to_owned()
    out["http.request_line"] = line.to_owned()
    request_target(rest[:b].to_owned(), out)
    Some(true)
  }
}

///|
fn parse_chunks(data : BytesView) -> Bytes? {
  let out = Buffer()
  let mut i = 0
  while i < data.length() {
    guard data[i:].find(b"\r\n") is Some(n) else { return None }
    let line = data[i:i + n]
    let size = line[:line.find(b";").unwrap_or(n)]
    if size.is_empty() || size.length() > 8 {
      return None
    }
    let mut len = 0
    for b in size {
      guard hex_digit(b) is Some(x) && len <= 0x7ffffff else { return None }
      len = len * 16 + x
    }
    i += n + 2
    guard len <= data.length() - i - 2 && data[i + len:].has_prefix(b"\r\n") else {
      return None
    }
    if len == 0 {
      return Some(out.to_bytes())
    }
    out.write_bytesview(data[i:i + len])
    i += len + 2
  }
  None
}

///|
fn http_body(
  data : BytesView,
  fields : Map[String, Bytes],
  request : Bool,
) -> Bytes? {
  if fields.get("transfer-encoding") is Some(enc) {
    return if ascii_lower(enc) == b"chunked" {
      parse_chunks(data)
    } else {
      None
    }
  }
  if fields.get("content-length") is Some(bytes) {
    let n = @string.parse_int(@utf8.decode_lossy(bytes)) catch {
      _ => return None
    }
    if n <= 0 || n > data.length() {
      return None
    }
    return Some(data[:n].to_owned())
  }
  if !request && !data.is_empty() {
    Some(data.to_owned())
  } else {
    None
  }
}

///|
/// Parse one complete HTTP/1.x head without decoding binary body bytes as text.
fn decode_http(data : Bytes, buffers : Map[String, Bytes]) -> Bool? {
  guard data.find(b"\r\n\r\n") is Some(end) && end <= 65536 else { return None }
  let head = data[:end + 2]
  guard head.find(b"\r\n") is Some(first) else { return None }
  let out = Map([])
  guard http_start(head[:first], out) is Some(request) else { return None }
  let raw = head[first + 2:]
  let fields = Map([])
  let keys = []
  let values : Map[String, Buffer] = Map([])
  let mut i = 0
  while i < raw.length() {
    guard raw[i:].find(b"\r\n") is Some(n) else { return None }
    let line = raw[i:i + n]
    guard line.find(b":") is Some(col) && col > 0 else { return None }
    let key = @utf8.decode_lossy(ascii_lower(line[:col]))
    let value = trim_field(line[col + 1:])
    if values.get(key) is Some(b) {
      b.write_bytesview(b", ")
      b.write_bytesview(value)
    } else {
      keys.push((key, line[:col]))
      let b = Buffer()
      b.write_bytesview(value)
      values[key] = b
    }
    i += n + 2
  }
  let start = Buffer()
  start.write_bytesview(head[:first + 2])
  let header = Buffer()
  let names = Buffer()
  names.write_bytesview(b"\r\n")
  for entry in keys {
    let (key, name) = entry
    let value = values[key].to_bytes()
    fields[key] = value
    names.write_bytesview(name)
    names.write_bytesview(b"\r\n")
    start.write_bytesview(name)
    start.write_bytesview(b": ")
    start.write_bytesview(value)
    start.write_bytesview(b"\r\n")
    if key == (if request { "cookie" } else { "set-cookie" }) {
      out["http.cookie"] = value
      continue
    }
    header.write_bytesview(name)
    header.write_bytesview(b": ")
    header.write_bytesview(value)
    header.write_bytesview(b"\r\n")
    match key {
      "host" => if !out.contains("http.host") { set_host(out, value) }
      "accept-encoding" => out["http.accept_enc"] = value
      "accept-language" => out["http.accept_lang"] = value
      "user-agent" => out["http.user_agent"] = value
      "content-type" => out["http.content_type"] = value
      "content-length" => out["http.content_len"] = value
      "referer" | "accept" | "connection" | "location" | "server" =>
        out["http." + key] = value
      _ => ()
    }
  }
  names.write_bytesview(b"\r\n")
  out["http.header_names"] = names.to_bytes()
  out["http.header"] = header.to_bytes()
  out["http.header.raw"] = data[first + 2:end + 4].to_owned()
  start.write_bytesview(b"\r\n")
  out["http.start"] = start.to_bytes()
  let plain = match fields.get("content-encoding") {
    Some(encoding) => ascii_lower(encoding) == b"identity"
    None => true
  }
  if (request || plain) &&
    http_body(data[end + 4:], fields, request) is Some(body) {
    if request {
      out["http.request_body"] = body
    } else {
      out["http.response_body"] = body
      out["file.data"] = body
    }
  }
  for key, value in out {
    buffers[key] = value
  }
  Some(request)
}
