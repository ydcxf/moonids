///|
/// Decode a question without following untrusted pointers outside this message.
/// A pointer must refer back to a prior label. Keep independent limits on
/// expanded length and pointer hops, including mixed label/pointer cycles.
fn dns_name(data : BytesView, start : Int32) -> (Bytes, Int32)? {
  let mut i = start
  let mut next_label = None
  let mut hops = 0
  let mut expanded = 1
  let out = Buffer()
  while i < data.length() {
    let n = data[i].to_int()
    if n == 0 {
      return Some((out.to_bytes(), next_label.unwrap_or(i + 1)))
    }
    if n >= 192 {
      if i + 1 >= data.length() || hops >= 32 {
        return None
      }
      let offset = (n - 192) * 256 + data[i + 1].to_int()
      if offset < 12 || offset >= i {
        return None
      }
      if next_label is None {
        next_label = Some(i + 2)
      }
      hops += 1
      i = offset
      continue
    }
    if n > 63 || n >= data.length() - i || expanded + n + 1 > 255 {
      return None
    }
    if expanded > 1 {
      out.write_byte(b'.')
    }
    out.write_bytesview(data[i + 1:i + n + 1])
    i += n + 1
    expanded += n + 1
  }
  None
}

///|
fn decode_dns(payload : Bytes, tcp : Bool) -> (Bool, Array[Bytes])? {
  let data = if tcp {
    guard payload.length() >= 2 else { return None }
    let length = be16(payload, 0)
    guard length <= payload.length() - 2 else { return None }
    payload[2:2 + length]
  } else {
    payload[:]
  }
  guard data.length() >= 12 && (data[2].to_int() & 120) == 0 else {
    return None
  }
  let count = be16(data, 4)
  guard count > 0 && count <= (data.length() - 12) / 5 else { return None }
  let names = []
  let mut offset = 12
  for _ in 0..<count {
    guard dns_name(data, offset) is Some((name, end)) &&
      end <= data.length() - 4 else {
      return None
    }
    names.push(name)
    offset = end + 4
  }
  Some((data[2].to_int() < 128, names))
}
