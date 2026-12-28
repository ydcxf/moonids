///|
priv struct Bound {
  op : String
  n : Int32
  upper : Int32
}

///|
fn Bound::accept(self : Bound, n : Int32) -> Bool {
  match self.op {
    ">" => n > self.n
    "<" => n < self.n
    ">=" => n >= self.n
    "<=" => n <= self.n
    "!" => n != self.n
    "<>" => n > self.n && n < self.upper
    _ => n == self.n
  }
}

///|
fn unsigned(
  text : StringView,
  maximum : Int32,
  location : @rules.Location,
) -> Int32 raise @rules.ParseError {
  let t = text.trim()
  for ch in t {
    if !(ch is ('0'..<='9')) {
      raise @rules.Invalid(location, "expected decimal digits")
    }
  }
  let n = @string.parse_int(t) catch {
    _ => raise @rules.Invalid(location, "invalid integer")
  }
  if n < 0 || n > maximum {
    raise @rules.Invalid(location, "value outside 0..\{maximum}")
  }
  n
}

///|
fn bound(
  text : StringView,
  maximum : Int32,
  location : @rules.Location,
) -> Bound raise @rules.ParseError {
  let t = text.trim()
  if t.split("<>").collect() is [a, b] {
    let n = unsigned(a, maximum, location)
    let upper = unsigned(b, maximum, location)
    if upper <= n {
      raise @rules.Invalid(location, "empty or reversed range")
    }
    return { op: "<>", n, upper, }
  }
  for op in ["<=", ">=", "!", "=", "<", ">"] {
    if t.has_prefix(op) {
      return { op, n: unsigned(t[op.length():], maximum, location), upper: 0, }
    }
  }
  { op: "=", n: unsigned(t, maximum, location), upper: 0, }
}

///|
priv struct Flags {
  mode : String
  wanted : Int32
  ignore_mask : Int32
}

///|
fn parse_flags(
  text : StringView,
  location : @rules.Location,
) -> Int32 raise @rules.ParseError {
  if text.is_empty() {
    raise @rules.Invalid(location, "empty TCP flags")
  }
  if text == "0" {
    return 0
  }
  let mut value = 0
  for ch in text {
    let flag = match ch {
      'F' => 1
      'S' => 2
      'R' => 4
      'P' => 8
      'A' => 16
      'U' => 32
      'E' | '2' => 64
      'C' | '1' => 128
      _ => raise @rules.Invalid(location, "invalid TCP flag")
    }
    value = value | flag
  }
  value
}

///|
fn flags(token : @rules.Token) -> Flags raise @rules.ParseError {
  let (condition, mask) = match token.text.split(",").collect() {
    [condition] => (condition.trim(), 0)
    [condition, skip] =>
      (condition.trim(), parse_flags(skip.trim(), token.location))
    _ => raise @rules.Invalid(token.location, "invalid flags syntax")
  }
  let mode = if condition.has_prefix("+") ||
    condition.has_prefix("!") ||
    condition.has_prefix("*") {
    condition[:1].to_owned()
  } else {
    ""
  }
  let wanted = parse_flags(condition[mode.length():], token.location)
  { mode, wanted, ignore_mask: mask, }
}

///|
fn Flags::accept(self : Flags, bits : Int32) -> Bool {
  let actual = bits & (255 ^ self.ignore_mask)
  match self.mode {
    "+" => (actual & self.wanted) == self.wanted
    "*" => (actual & self.wanted) != 0
    "!" => (actual & self.wanted) == 0
    _ => actual == self.wanted
  }
}

///|
priv enum Field {
  Numeric(String, Bound)
  TcpFlags(Flags)
}

///|
fn is_field(name : String) -> Bool {
  name
  is ("dsize"
  | "ttl"
  | "itype"
  | "icode"
  | "icmp_id"
  | "icmp_seq"
  | "urilen"
  | "flags"
  | "tcp.flags")
}

///|
fn field(keyword : @rules.Keyword) -> Field raise @rules.ParseError {
  let v = required_value(keyword)
  match keyword.name {
    "flags" | "tcp.flags" => TcpFlags(flags(v))
    "urilen" => {
      let (n, name) = match v.text.split(",").collect() {
        [n] => (n, "http.uri.raw")
        [n, mode] if mode.trim() == "raw" => (n, "http.uri.raw")
        [n, mode] if mode.trim() == "norm" => (n, "http.uri")
        _ =>
          raise @rules.Invalid(
            v.location,
            "urilen expects a length and optional raw or norm",
          )
      }
      Numeric(name, bound(n, 65535, v.location))
    }
    name => {
      let max = match name {
        "ttl" | "itype" | "icode" => 255
        _ => 65535
      }
      Numeric(name, bound(v.text, max, v.location))
    }
  }
}

///|
fn Field::matches(self : Field, event : @packet.Event) -> Bool {
  match self {
    TcpFlags(condition) => event.flags is Some(bits) && condition.accept(bits)
    Numeric(name, condition) => {
      let value = match name {
        "ttl" => event.ttl
        "itype" => event.icmp_type
        "icode" => event.icmp_code
        "icmp_id" => event.icmp_id
        "icmp_seq" => event.icmp_seq
        "dsize" => Some(event.packet.payload.length())
        _ => event.buffer(name).map(b => b.length())
      }
      value is Some(n) && condition.accept(n)
    }
  }
}
