///|
/// Parse the Perl-style set expression in (?[...]). Intersection binds
/// tighter than union, subtraction and symmetric difference.
fn Parser::set_expr(
  self : Parser,
  depth : Int32,
  precedence : Int32,
) -> CharSet raise RegexError {
  if depth > 64 {
    raise Unsupported(self.pos, "set expression too deep")
  }
  self.gap()
  let mut left = match self.take() {
    '!' => {
      let s = self.set_expr(depth + 1, 3)
      { ..s, neg: !s.neg, }
    }
    '(' => {
      let s = self.set_expr(depth + 1, 0)
      self.expect(')')
      s
    }
    '[' => {
      let e = if self.posix() is Some((name, neg)) {
        Atom({
          parts: [self.named_class(name, neg)],
          neg: false,
          flags: self.flags,
        })
      } else {
        self.char_set()
      }
      guard e is Atom(s) else {
        raise Syntax(self.pos, "invalid class operand")
      }
      s
    }
    '\\' => {
      let part = self.escaped_part(self.take())
      { parts: [part], neg: false, flags: self.flags, }
    }
    _ => raise Syntax(self.pos, "expected a class operand")
  }
  let mut count = 0
  self.gap()
  while self.peek() is Some(op) && op is ('+' | '-' | '&' | '^' | '|') {
    let rank = if op == '&' { 2 } else { 1 }
    if rank <= precedence {
      break
    }
    self.pos += 1
    count += 1
    if count > 128 {
      raise Unsupported(self.pos, "too many set operations")
    }
    let right = self.set_expr(depth + 1, rank)
    left = { parts: [Combine(op, left, right)], neg: false, flags: 0, }
    self.gap()
  }
  left
}

///|
fn Parser::gap(self : Parser) -> Unit {
  while self.peek() is Some(' ' | '\t') {
    self.pos += 1
  }
}

///|
fn Parser::class_gap(self : Parser) -> Unit {
  if (self.flags & EXTENDED_MORE) != 0 {
    self.gap()
  }
}

///|
fn Parser::interval_count(self : Parser) -> (Int32, Int32)? raise RegexError {
  let start = self.pos
  self.pos += 1
  self.gap()
  let low = if self.peek() is Some('0'..<='9') {
    Some(self.number())
  } else {
    None
  }
  self.gap()
  let comma = self.eat(',')
  self.gap()
  let high = if comma && self.peek() is Some('0'..<='9') {
    Some(self.number())
  } else {
    None
  }
  self.gap()
  if (low is None && high is None) || !self.eat('}') {
    self.pos = start
    return None
  }
  let a = low.unwrap_or(0)
  let b = if comma { high.unwrap_or(2147483647) } else { a }
  if b < a {
    raise Syntax(start, "reversed repeat interval")
  }
  Some((a, b))
}

///|
fn Parser::octal(
  self : Parser,
  first : Char,
  braced : Bool,
) -> Int32 raise RegexError {
  guard first is ('0'..<='7') else {
    raise Syntax(self.pos, "expected octal digit")
  }
  let mut value = first.to_int() - 48
  let mut digits = 1
  while self.peek() is Some('0'..<='7') && (braced || digits < 3) {
    value = value * 8 + self.take().to_int() - 48
    if value > 0x10ffff || (value > 255 && (self.flags & UTF) == 0) {
      raise Syntax(self.pos, "octal code point out of range")
    }
    digits += 1
  }
  if braced {
    self.gap()
    self.expect('}')
  }
  if value is (0xd800..<=0xdfff) {
    raise Syntax(self.pos, "surrogate code point")
  }
  value
}
