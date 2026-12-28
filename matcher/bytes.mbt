///|
fn Position::value(self : Position, operand : Operand) -> Int64 {
  match operand {
    Number(n) => n
    Local(name) => self.locals[name]
  }
}

///|
fn Position::window(
  self : Position,
  operand : Operand?,
  fallback : Int64,
) -> Int64 {
  match operand {
    None => fallback
    Some(arg) => self.value(arg)
  }
}

///|
/// Return both the number and the count of consumed bytes. Byte jumps measured
/// from a textual number are relative to the digits actually consumed.
fn numeric_string(
  bytes : BytesView,
  radix : Int32,
  signed : Bool,
) -> (Int64, Int32)? {
  let mut i = 0
  while bytes.get(i) is Some(b' ' | b'\t' | b'\n' | b'\r') {
    i += 1
  }
  let negative = bytes.get(i) == Some(b'-')
  if negative && !signed {
    return None
  }
  if negative || bytes.get(i) == Some(b'+') {
    i += 1
  }
  if radix == 16 && (bytes[i:].has_prefix(b"0x") || bytes[i:].has_prefix(b"0X")) {
    i += 2
  }
  let start = i
  let mut n = 0UL
  let base = radix.to_int64().reinterpret_as_uint64()
  let limit = if negative {
    0x8000000000000000UL
  } else if signed {
    0x7fffffffffffffffUL
  } else {
    0xffffffffffffffffUL
  }
  while i < bytes.length() {
    let digit = match bytes[i] {
      b'0'..<=b'9' => bytes[i].to_int() - 48
      b'a'..<=b'f' => bytes[i].to_int() - 87
      b'A'..<=b'F' => bytes[i].to_int() - 55
      _ => break
    }
    if digit >= radix {
      break
    }
    let d = digit.to_int64().reinterpret_as_uint64()
    if n > (limit - d) / base {
      return None
    }
    n = n * base + d
    i += 1
  }
  if i == start {
    return None
  }
  Some(
    (
      if negative {
        -n.reinterpret_as_int64()
      } else {
        n.reinterpret_as_int64()
      },
      i,
    ),
  )
}

///|
fn ByteSpec::read(
  self : ByteSpec,
  data : Bytes,
  at : Int32,
  width : Int32,
) -> (Int64, Int32)? {
  if self.radix > 0 {
    return numeric_string(data[at:at + width], self.radix, self.signed)
  }
  let mut n = 0L
  for i in 0..<width {
    let offset = if self.little { width - i - 1 } else { i }
    n = (n << 8) | data[at + offset].to_int().to_int64()
  }
  if self.signed && width > 0 && width < 8 {
    let sign = 1L << (width * 8 - 1)
    n = (n ^ sign) - sign
  }
  Some((n, width))
}

///|
fn byte_compare(x : Int64, op : String, y : Int64, signed : Bool) -> Bool {
  let order = if signed {
    x.compare(y)
  } else {
    x.reinterpret_as_uint64().compare(y.reinterpret_as_uint64())
  }
  match op {
    "=" => order == 0
    "<" => order < 0
    ">" => order > 0
    "<=" => order <= 0
    ">=" => order >= 0
    "&" => (x & y) != 0
    _ => (x ^ y) != 0
  }
}

///|
fn Position::assign(
  self : Position,
  name : String,
  n : Int64,
  cursor : Int32,
) -> Choice {
  let locals = self.locals.copy()
  locals[name] = n
  advance({ ..self, locals, cursor, })
}

///|
fn ByteSpec::apply(self : ByteSpec, data : Bytes, state : Position) -> Choice? {
  let offset = state.value(self.offset)
  let base = if self.relative { state.cursor } else { 0 }
  if self.kind is Present(neg) {
    let available = (data.length() - base).to_int64()
    let exists = offset >= 0 &&
      (if self.relative { offset <= available } else { offset < available })
    return if exists != neg { Some(advance(state)) } else { None }
  }
  guard offset >= -base.to_int64() &&
    offset <= (data.length() - base).to_int64() else {
    return None
  }
  let at = base + offset.to_int()
  let requested = state.value(self.width)
  let width = if requested == 0 &&
    self.radix > 0 &&
    self.kind is Compare(_, _, _) {
    (data.length() - at).min(23).to_int64()
  } else {
    requested
  }
  let max = if self.radix == 0 { 8L } else { 23L }
  if width < 0 ||
    width > max ||
    (width == 0 && !(self.kind is Jump)) ||
    width > (data.length() - at).to_int64() {
    return None
  }
  guard self.read(data, at, width.to_int()) is Some((raw, used)) else {
    return None
  }
  let mut n = match self.mask {
    Some(mask) =>
      ((raw & mask).reinterpret_as_uint64() >> mask.ctz()).reinterpret_as_int64()
    None => raw
  }
  if self.multiplier != 1 || self.align != 1 {
    let m = self.multiplier.to_int64()
    if n < 0 || n > 0x7ffffffffffffffcL / m {
      return None
    }
    let a = self.align.to_int64()
    n = (n * m + a - 1) / a * a
  }
  match self.kind {
    Compare(op, right, neg) =>
      if byte_compare(n, op, state.value(right), self.signed) != neg {
        Some(advance(state))
      } else {
        None
      }
    Jump => {
      let anchor = match self.origin {
        "from_end" => data.length()
        "from_beginning" => 0
        _ => at + used
      }
      if n > 2147483647 || n < -2147483648 || (!self.signed && n < 0) {
        return None
      }
      let next = anchor.to_int64() + n + self.post.to_int64()
      if next < 0 || next > data.length().to_int64() {
        return None
      }
      Some(advance({ ..state, cursor: next.to_int(), }))
    }
    Compute(name, op, right) => {
      guard calculate(n, op, state.value(right), self.signed) is Some(result) else {
        return None
      }
      Some(state.assign(name, result, state.cursor))
    }
    Extract(name) => Some(state.assign(name, n, at + used))
    Present(_) => None
  }
}
