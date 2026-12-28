///|
priv struct MatchPath {
  span : @packet.Span
  previous : MatchPath?
}

///|
fn bytes_match(
  payload : Bytes,
  start : Int32,
  pattern : Bytes,
  nocase : Bool,
) -> Bool {
  for i in 0..<pattern.length() {
    let a = payload[start + i]
    let b = pattern[i]
    if a != b &&
      (!nocase || @prefilter.fold_ascii(a) != @prefilter.fold_ascii(b)) {
      return false
    }
  }
  true
}

///|
fn first_ending_at_or_after(paths : Array[MatchPath], lower : Int64) -> Int32 {
  let mut left = 0
  let mut right = paths.length()
  while left < right {
    let middle = left + (right - left) / 2
    if paths[middle].span.end.to_int64() < lower {
      left = middle + 1
    } else {
      right = middle
    }
  }
  left
}

///|
/// For a fixed match, every predecessor with an end in this interval is equivalent
/// to later contents. Keeping one such predecessor avoids exponential backtracking.
fn Content::predecessor(
  self : Content,
  paths : Array[MatchPath],
  start : Int32,
  end : Int32,
) -> MatchPath? {
  let distance = self.distance.unwrap_or(0).to_int64()
  let lower = match self.within {
    Some(width) => end.to_int64() - distance - width.to_int64()
    None => 0L
  }
  let upper = start.to_int64() - distance
  match paths.get(first_ending_at_or_after(paths, lower)) {
    Some(path) if path.span.end.to_int64() <= upper => Some(path)
    _ => None
  }
}

///|
fn find_paths(rule : CompiledRule, payload : Bytes) -> Array[@packet.Span]? {
  if rule.contents.is_empty() {
    return Some([])
  }
  let mut previous : Array[MatchPath] = []
  for content in rule.contents {
    let relative = content.distance is Some(_) || content.within is Some(_)
    let start = content.offset.unwrap_or(0)
    let limit = match content.depth {
      Some(width) => (start + width).min(payload.length())
      None => payload.length()
    }
    let size = content.bytes.length()
    let next = []
    for at in start..<(limit - size + 1).max(start) {
      let end = at + size
      if bytes_match(payload, at, content.bytes, content.nocase) {
        let path = if relative {
          content.predecessor(previous, at, end)
        } else {
          previous.get(0)
        }
        if !relative || path is Some(_) {
          next.push({ span: { start: at, end, }, previous: path, })
        }
      }
    }
    if next.is_empty() {
      return None
    }
    previous = next
  }
  let matches = []
  let mut link = previous.get(0)
  while link is Some(path) {
    matches.push(path.span)
    link = path.previous
  }

  Some(matches.rev())
}

///|
/// Each match is local to the correspondingly indexed buffer. The action
/// describes the rule only. Inspecting packets never modifies network traffic.
#derive(Debug)
pub(all) struct Finding {
  alert : @packet.Alert
  action : String
  buffers : Array[String]
}

///|
fn CompiledRule::inspect_one(
  self : CompiledRule,
  event : @packet.Event,
  protocol : String,
  src_ip : @rules.Ip,
  dest_ip : @rules.Ip,
) -> Finding? {
  let packet = event.packet
  if self.header.rejection(
      protocol,
      event.app_protocol,
      src_ip,
      packet.src_port,
      dest_ip,
      packet.dest_port,
    )
    is Some(_) {
    return None
  }
  find_paths(self, packet.payload).map(matches => {
    alert: { ..self.alert, matches, },
    action: self.action,
    buffers: Array::make(matches.length(), "payload"),
  })
}

///|
pub fn CompiledRule::inspect_packet(
  self : CompiledRule,
  packet : @packet.Packet,
  protocol : String,
  src_ip : @rules.Ip,
  dest_ip : @rules.Ip,
) -> @packet.Alert? {
  self.inspect_one(packet.decode(), protocol, src_ip, dest_ip).map(f => f.alert)
}
