///|
priv struct Threshold {
  mode : String
  track : String
  count : Int32
  seconds : Int32
}

///|
priv struct Window {
  start : Int64
  mut hits : Int32
}

///|
fn parse_threshold(key : @rules.Keyword) -> Threshold raise @rules.ParseError {
  let v = required_value(key)
  let fields = Map([])
  let filter = key.name == "detection_filter"
  for item in v.text.split(",") {
    guard item.trim().split_once(" ") is Some((k, value)) else {
      raise @rules.Invalid(v.location, "expected threshold key and value")
    }
    let name = k.to_owned()
    if fields.contains(name) ||
      !(name is ("type" | "count" | "track" | "seconds")) ||
      (filter && name == "type") {
      raise @rules.Invalid(v.location, "invalid or duplicate threshold field")
    }
    fields[name] = value.trim().to_owned()
  }
  let mode = if filter { "filter" } else { fields.get("type").unwrap_or("") }
  let track = fields.get("track").unwrap_or("")
  guard (filter || mode is ("threshold" | "both" | "limit")) &&
    track is ("by_src" | "by_dst" | "by_both" | "by_rule") &&
    fields.get("count") is Some(n) &&
    fields.get("seconds") is Some(s) else {
    raise @rules.Invalid(v.location, "invalid threshold mode or missing field")
  }
  let count = unsigned(n, 2147483646, v.location)
  let seconds = unsigned(s, 2147483646, v.location)
  if count == 0 || seconds == 0 {
    raise @rules.Invalid(v.location, "count and seconds must be positive")
  }
  { mode, track, count, seconds, }
}

///|
fn decimal(t : StringView) -> Int32 {
  if t.is_empty() {
    return -1
  }
  let mut n = 0
  for c in t {
    if !(c is ('0'..<='9')) {
      return -1
    }
    n = n * 10 + c.to_int() - 48
  }
  n
}

///|
/// EVE numeric offsets, RFC 3339 offsets, and UTC. Thresholds in Suricata 7
/// use whole seconds and include the final second of the time window.
fn seconds_utc(s : String) -> Int64? {
  if s.length() <= 10 && !s.is_empty() {
    for ch in s {
      if !(ch is ('0'..<='9')) {
        return None
      }
    }
    let value = @string.parse_int64(s) catch { _ => return None }
    return Some(value)
  }
  guard s.length() >= 20 &&
    s[4:5] == "-" &&
    s[7:8] == "-" &&
    s[10:11] == "T" &&
    s[13:14] == ":" &&
    s[16:17] == ":" else {
    return None
  }
  let year = decimal(s[:4])
  let month = decimal(s[5:7])
  let day = decimal(s[8:10])
  let hour = decimal(s[11:13])
  let minute = decimal(s[14:16])
  let second = decimal(s[17:19])
  guard year >= 1 &&
    month >= 1 &&
    month <= 12 &&
    hour >= 0 &&
    hour < 24 &&
    minute >= 0 &&
    minute < 60 &&
    second >= 0 &&
    second < 60 else {
    return None
  }
  let leap = year % 4 == 0 && (year % 100 != 0 || year % 400 == 0)
  let lengths = [
    31,
    if leap {
      29
    } else {
      28
    },
    31,
    30,
    31,
    30,
    31,
    31,
    30,
    31,
    30,
    31,
  ]
  guard day >= 1 && day <= lengths[month - 1] else { return None }
  let y = year - 1
  let mut days = y * 365 + y / 4 - y / 100 + y / 400 - 719162 + day - 1
  for i in 0..<(month - 1) {
    days += lengths[i]
  }
  let mut zone = s[19:]
  if zone.has_prefix(".") {
    zone = zone[1:]
    let rest = zone.trim_start_by(ch => ch is ('0'..<='9'))
    if rest.length() == zone.length() {
      return None
    }
    zone = rest
  }
  let mut offset = 0
  if zone != "Z" {
    guard (zone.has_prefix("+") || zone.has_prefix("-")) &&
      (zone.length() == 5 || (zone.length() == 6 && zone[3:4] == ":")) else {
      return None
    }
    let h = decimal(zone[1:3])
    let m = decimal(zone[zone.length() - 2:])
    guard h >= 0 && h < 24 && m >= 0 && m < 60 else { return None }
    offset = (h * 60 + m) * (if zone.has_prefix("-") { -1 } else { 1 })
  }
  Some(
    days.to_int64() * 86400L +
    ((hour * 60 + minute - offset) * 60 + second).to_int64(),
  )
}

///|
fn Engine::allow_alert(
  self : Engine,
  rule : CompiledRule,
  src : @rules.Ip,
  dest : @rules.Ip,
  time : Int64,
) -> Bool {
  guard rule.threshold is Some(t) else { return true }
  let bucket = match t.track {
    "by_src" => endpoint(src, None)
    "by_dst" => endpoint(dest, None)
    "by_both" => {
      let a = endpoint(src, None)
      let b = endpoint(dest, None)
      if a < b {
        a + "/" + b
      } else {
        b + "/" + a
      }
    }
    _ => ""
  }
  let key = rule.id().to_string() + "/" + bucket
  let window = match self.windows.get(key) {
    Some(w) if time >= w.start && time - w.start <= t.seconds.to_int64() => w
    _ => {
      self.windows.remove(key)
      if self.windows.length() >= self.flow_limit &&
        self.windows.keys().next() is Some(old) {
        self.windows.remove(old)
      }
      let w = { start: time, hits: 0, }
      self.windows[key] = w
      w
    }
  }
  if window.hits <= t.count {
    window.hits += 1
  }
  match t.mode {
    "limit" => window.hits <= t.count
    "both" => window.hits == t.count
    "filter" => window.hits > t.count
    _ =>
      if window.hits == t.count {
        window.hits = 0
        true
      } else {
        false
      }
  }
}
