///|
/// The VM reports byte offsets even when a pattern consumes code points.
/// UTF validation is done once at entry, before exploring alternatives.
fn Machine::previous(self : Machine, at : Int32) -> Int32 {
  let mut pos = at - 1
  if self.utf {
    while pos > 0 && (self.data[pos].to_int() & 0xc0) == 0x80 {
      pos -= 1
    }
  }
  pos
}

///|
/// Walk the available prefix once. A failed long lookbehind must not
/// rescan every shorter prefix or escape the caller's work budget.
fn Machine::back(
  self : Machine,
  at : Int32,
  count : Int32,
) -> (Int32, Int32) raise RegexError {
  let max_width = count.min(at)
  if !self.utf {
    return (at - max_width, max_width)
  }
  let mut pos = at
  let mut width = 0
  while width < max_width && pos > 0 {
    self.tick()
    pos = self.previous(pos)
    width += 1
  }
  (pos, width)
}

///|
fn next_boundary(data : BytesView, at : Int32, utf : Bool) -> Int32 {
  let mut pos = at + 1
  if utf {
    while pos < data.length() && (data[pos].to_int() & 0xc0) == 0x80 {
      pos += 1
    }
  }
  pos
}

///|
/// Return the next possible search offset for overlapping matches. Byte
/// mode advances one byte. UTF mode skips all remaining continuation bytes.
pub fn Pattern::next_start(
  self : Pattern,
  data : BytesView,
  at : Int32,
) -> Int32? {
  if at < 0 || at >= data.length() {
    None
  } else {
    Some(next_boundary(data, at, self.utf))
  }
}

///|
fn Machine::point(
  self : Machine,
  at : Int32,
  original~ : Bool = false,
) -> (Int32, Int32) {
  // A substring assertion can refer to a capture outside the clipped view.
  let bytes = if original { self.original } else { self.data }
  guard bytes.get(at) is Some(byte) else { return (-1, at) }
  let code = byte.to_int()
  // Only \C can leave a validated subject inside a multi-byte code point.
  // Character predicates at that position inspect one code unit.
  if !self.utf || code < 192 {
    return (code, at + 1)
  }
  let length = if code < 224 { 2 } else if code < 240 { 3 } else { 4 }
  let mut cp = code & (127 >> length)
  for j in 1..<length {
    guard bytes.get(at + j) is Some(b) else { return (-1, at + 1) }
    cp = (cp << 6) | (b.to_int() & 63)
  }
  (cp, at + length)
}

///|
fn Machine::is_word(self : Machine, at : Int32, flags : Int32) -> Bool {
  let cp = self.point(at).0
  cp >= 0 && char_word(cp, flags)
}

///|
fn same_scalar(x : Int32, y : Int32, flags : Int32) -> Bool {
  if x == y {
    return true
  }
  if (flags & (UTF | UCP)) == 0 {
    return fold(x) == fold(y)
  }
  guard unicode_data.folding.get(x) is Some(set) else { return false }
  set.contains(y) && caseless_allowed(x, y, flags)
}

///|
/// A caseless UTF backreference can consume a different number of bytes
/// from the original capture (for example Kelvin sign and ASCII k).
fn Machine::same(
  self : Machine,
  at : Int32,
  a : Int32,
  b : Int32,
  flags : Int32,
) -> Int32? raise RegexError {
  let mut dst = at
  if (flags & 1) == 0 {
    if b - a > self.data.length() - at {
      return None
    }
    for i in 0..<(b - a) {
      self.tick()
      if self.original[a + i] != self.data[at + i] {
        return None
      }
    }
    return Some(at + b - a)
  }
  let mut src = a
  while src < b {
    self.tick()
    let (x, next) = self.point(src, original=true)
    let (y, end) = self.point(dst)
    if x < 0 || y < 0 || next > b || !same_scalar(x, y, flags) {
      return None
    }
    src = next
    dst = end
  }
  Some(dst)
}
