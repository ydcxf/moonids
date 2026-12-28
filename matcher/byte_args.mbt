///|
priv enum Operand {
  Number(Int64)
  Local(String)
}

///|
fn identifier(name : String) -> Bool {
  if name.is_empty() {
    return false
  }
  for i, c in name {
    if c is ('a'..<='z' | 'A'..<='Z' | '_') ||
      (i > 0 && c is ('0'..<='9' | '.')) {
      continue
    }
    return false
  }
  true
}

///|
fn integer(
  t : StringView,
  loc : @rules.Location,
) -> Int64 raise @rules.ParseError {
  if t.has_prefix("0x") || t.has_prefix("0X") {
    let n = @string.parse_uint64(t[2:], radix=16) catch {
      _ => raise @rules.Invalid(loc, "invalid hexadecimal integer")
    }
    return n.reinterpret_as_int64()
  }
  if t.has_prefix("-") {
    return @string.parse_int64(t) catch {
      _ => raise @rules.Invalid(loc, "invalid signed number")
    }
  }
  let n = @string.parse_uint64(t) catch {
    _ => raise @rules.Invalid(loc, "expected an integer")
  }
  n.reinterpret_as_int64()
}

///|
fn operand(
  text : String,
  loc : @rules.Location,
) -> Operand raise @rules.ParseError {
  if identifier(text) {
    Local(text)
  } else {
    Number(integer(text, loc))
  }
}

///|
fn Operand::check(
  self : Operand,
  vars : Map[String, Unit],
  loc : @rules.Location,
) -> Unit raise @rules.ParseError {
  if self is Local(name) && !vars.contains(name) {
    raise @rules.Invalid(loc, "unknown byte variable '\{name}' in this buffer")
  }
}

///|
priv enum ByteKind {
  Present(Bool)
  Compare(String, Operand, Bool)
  Jump
  Extract(String)
  Compute(String, String, Operand)
}

///|
priv struct ByteSpec {
  loc : @rules.Location
  kind : ByteKind
  width : Operand
  offset : Operand
  relative : Bool
  signed : Bool
  little : Bool
  radix : Int32
  mask : Int64?
  multiplier : Int32
  align : Int32
  origin : String
  post : Int32
}

///|
fn ByteSpec::validate(
  self : ByteSpec,
  vars : Map[String, Unit],
) -> Bool raise @rules.ParseError {
  self.width.check(vars, self.loc)
  self.offset.check(vars, self.loc)
  match self.kind {
    Compare(_, value, _) => {
      value.check(vars, self.loc)
      false
    }
    Extract(name) | Compute(name, _, _) => {
      if self.kind is Compute(_, _, value) {
        value.check(vars, self.loc)
      }
      if !identifier(name) || vars.contains(name) {
        raise @rules.Invalid(
          self.loc,
          "invalid or duplicate variable '\{name}'",
        )
      }
      vars[name] = ()
      true
    }
    Jump => true
    Present(_) => false
  }
}

///|
fn byte_keyword(name : String) -> Bool {
  name
  is ("byte_math" | "byte_extract" | "byte_jump" | "byte_test" | "isdataat")
}

///|
fn byte_spec(key : @rules.Keyword) -> ByteSpec raise @rules.ParseError {
  let value = required_value(key)
  let loc = value.location
  let args = value.text.split(",").map(v => v.trim().to_owned()).collect()
  if key.name == "byte_math" {
    return byte_math(key, args, loc)
  }
  let (kind, width, offset, after) : (ByteKind, Operand, Operand, Int32) = match
    (key.name, args) {
    ("isdataat", [a, ..]) => {
      let neg = a.has_prefix("!")
      let n = operand(if neg { a[1:].trim().to_owned() } else { a }, loc)
      if n is Number(k) && k < 0 {
        raise @rules.Invalid(loc, "negative isdataat")
      }
      (Present(neg), Number(0), n, 1)
    }
    ("byte_test", [n, op, val, start, ..]) => {
      let neg = op.has_prefix("!")
      let operator = if neg { op[1:].to_owned() } else { op }
      if !(operator is ("=" | "<" | ">" | "<=" | ">=" | "&" | "^")) {
        raise @rules.Invalid(loc, "invalid byte_test comparison")
      }
      (
        Compare(operator, operand(val, loc), neg),
        operand(n, loc),
        operand(start, loc),
        4,
      )
    }
    ("byte_extract", [n, start, name, ..]) =>
      (Extract(name), operand(n, loc), operand(start, loc), 3)
    ("byte_jump", [n, start, ..]) =>
      (Jump, operand(n, loc), operand(start, loc), 2)
    _ => raise @rules.Invalid(loc, "incomplete \{key.name} arguments")
  }
  let mut relative = false
  let mut signed = false
  let mut little = false
  let mut radix = 0
  let mut mask = None
  let mut multiplier = 1
  let mut align = 1
  let mut origin = "field"
  let mut post = 0
  let seen : Map[String, Unit] = Map([])
  for arg in args[after:] {
    let (name, v) = match arg.split_once(" ") {
      Some((k, v)) => (k.to_owned(), v.trim())
      None => (arg, ""[:])
    }
    let group = match name {
      "signed" | "unsigned" => "sign"
      "big" | "little" => "endian"
      "from_beginning" | "from_end" => "origin"
      "dec" | "hex" | "oct" => "base"
      _ => name
    }
    if seen.contains(group) {
      raise @rules.Invalid(loc, "duplicate or conflicting \{group}")
    }
    seen[group] = ()
    if !v.is_empty() &&
      !(name is ("bitmask" | "align" | "post_offset" | "multiplier")) {
      raise @rules.Invalid(loc, "unexpected argument for '\{name}'")
    }
    match name {
      "relative" => relative = true
      "rawbytes" if kind is Present(_) => ()
      _ if kind is Present(_) =>
        raise @rules.Invalid(loc, "unexpected isdataat option")
      "signed" | "unsigned" => signed = name == "signed"
      "little" | "big" => little = name == "little"
      "string" => radix = 10
      "dec" | "hex" | "oct" if seen.contains("string") =>
        radix = if name == "hex" { 16 } else if name == "oct" { 8 } else { 10 }
      "bitmask" => {
        let n = integer(v, loc)
        if n == 0 {
          raise @rules.Invalid(loc, "empty bitmask")
        }
        mask = Some(n)
      }
      "multiplier" if kind is (Jump | Extract(_)) => {
        multiplier = unsigned(v, 65535, loc)
        if multiplier == 0 {
          raise @rules.Invalid(loc, "multiplier must be positive")
        }
      }
      "align" if kind is Jump && v.is_empty() => align = 4
      "align" if kind is Extract(_) => {
        align = unsigned(v, 4, loc)
        if !(align is (2 | 4)) {
          raise @rules.Invalid(loc, "align must be 2 or 4")
        }
      }
      "from_beginning" | "from_end" if kind is Jump => origin = name
      "post_offset" if kind is Jump => {
        let n = integer(v, loc)
        if n < -1048576 || n > 1048576 {
          raise @rules.Invalid(loc, "post_offset out of range")
        }
        post = n.to_int()
      }
      _ => raise @rules.Invalid(loc, "unsupported \{key.name} option '\{arg}'")
    }
  }
  if radix > 0 && seen.contains("endian") && kind is Extract(_) {
    raise @rules.Invalid(loc, "string and endian cannot be combined")
  }
  if width is Number(n) && !(kind is Present(_)) {
    let max = if radix == 0 { 8L } else { 23L }
    if n < 0 ||
      n > max ||
      (n == 0 && !(kind is Jump) && !(radix > 0 && kind is Compare(_, _, _))) {
      raise @rules.Invalid(loc, "byte width outside supported range")
    }
  }
  {
    loc,
    kind,
    width,
    offset,
    relative,
    signed,
    little,
    radix,
    mask,
    multiplier,
    align,
    origin,
    post,
  }
}
