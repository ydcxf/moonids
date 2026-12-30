///|
priv enum Part {
  Interval(Int32, Int32)
  Special(Char)
  Combine(Char, CharSet, CharSet)
  Posix(PosixClass, Bool)
  Property(Array[Int32], Bool)
}

///|
priv struct CharSet {
  parts : Array[Part]
  neg : Bool
  flags : Int32
}

///|
fn word(b : Int32) -> Bool {
  b is (48..<=57 | 65..<=90 | 97..<=122 | 95)
}

///|
fn fold(b : Int32) -> Int32 {
  if b is (65..<=90) {
    b + 32
  } else {
    b
  }
}

///|
fn Part::accept(self : Part, b : Int32, flags : Int32) -> Bool {
  match self {
    Interval(lo, hi) => b >= lo && b <= hi
    Property(spans, neg) => in_set(spans, b) != neg
    Posix(kind, neg) => unicode_posix(kind, b, flags) != neg
    Combine(op, left, right) =>
      match op {
        '&' => left.matches(b) && right.matches(b)
        '-' => left.matches(b) && !right.matches(b)
        '^' => left.matches(b) != right.matches(b)
        _ => left.matches(b) || right.matches(b)
      }
    Special(ch) => {
      let lower = fold(ch.to_int())
      let yes = match lower {
        119 => char_word(b, flags)
        100 =>
          if (flags & (UCP | ASCII_DIGIT)) == UCP {
            ucd("nd", b)
          } else {
            b is (48..<=57)
          }
        104 => horizontal(b)
        118 => vertical(b)
        _ =>
          if (flags & (UCP | ASCII_SPACE)) == UCP {
            ucd("xsp", b)
          } else {
            b is (9..<=13 | 32)
          }
      }
      if lower != ch.to_int() {
        !yes
      } else {
        yes
      }
    }
  }
}

///|
fn CharSet::matches(self : CharSet, b : Int32) -> Bool {
  for part in self.parts {
    if part.accept(b, self.flags) {
      return !self.neg
    }
    if (self.flags & 1) != 0 && part is Interval(lo, hi) {
      if (self.flags & (UTF | UCP)) != 0 {
        if unicode_data.folding.get(b) is Some(group) {
          for other in group {
            if other >= lo &&
              other <= hi &&
              caseless_allowed(other, b, self.flags) {
              return !self.neg
            }
          }
        }
      } else if b is (65..<=90 | 97..<=122) && part.accept(b ^ 32, self.flags) {
        return !self.neg
      }
    }
  }
  self.neg
}

///|
fn Parser::literal(self : Parser, c : Char) -> Expr {
  Atom({
    parts: [Interval(c.to_int(), c.to_int())],
    neg: false,
    flags: self.flags,
  })
}

///|
fn Parser::hex(self : Parser) -> Int32 raise RegexError {
  let ch = self.take()
  match ch {
    '0'..<='9' => ch.to_int() - 48
    'A'..<='F' => ch.to_int() - 55
    'a'..<='f' => ch.to_int() - 87
    _ => raise Syntax(self.pos, "expected hex digit")
  }
}

///|
fn Parser::escaped_part(self : Parser, c : Char) -> Part raise RegexError {
  let n = match c {
    'p' | 'P' => return self.property(c == 'P')
    's' | 'S' | 'd' | 'D' | 'w' | 'W' | 'h' | 'H' | 'v' | 'V' =>
      return Special(c)
    'x' | 'N' =>
      if self.eat('{') {
        if c == 'N' {
          if (self.flags & UTF) == 0 {
            raise Syntax(self.pos, "Unicode escape needs UTF mode")
          }
          self.expect('U')
          self.expect('+')
        }
        self.gap()
        let mut value = self.hex()
        while self.peek() is Some('0'..<='9' | 'A'..<='F' | 'a'..<='f') {
          value = value * 16 + self.hex()
          if value > 0x10ffff || (value > 255 && (self.flags & UTF) == 0) {
            raise Syntax(self.pos, "code point out of range")
          }
        }
        self.gap()
        self.expect('}')
        if value is (0xd800..<=0xdfff) {
          raise Syntax(self.pos, "surrogate code point")
        }
        value
      } else {
        if c == 'N' {
          raise Syntax(self.pos, "expected Unicode code point")
        }
        let first = self.hex()
        if self.peek() is Some('0'..<='9' | 'A'..<='F' | 'a'..<='f') {
          first * 16 + self.hex()
        } else {
          first
        }
      }
    '0'..<='7' => self.octal(c, false)
    '8' | '9' => c.to_int()
    'o' => {
      self.expect('{')
      self.gap()
      self.octal(self.take(), true)
    }
    'c' => {
      let value = self.take().to_int()
      if value < 32 || value > 126 {
        raise Syntax(self.pos, "expected printable ASCII")
      }
      (if value is (97..<=122) { value - 32 } else { value }) ^ 64
    }
    'a' => 7
    'b' => 8
    'e' => 27
    'f' => 12
    't' => 9
    'r' => 13
    'n' => 10
    'a'..<='z' | 'A'..<='Z' =>
      raise Unsupported(self.pos, "unknown escape '\\\{c}'")
    _ => c.to_int()
  }
  Interval(n, n)
}

///|
/// Consume quote boundaries without losing the previous range endpoint.
/// Space and horizontal tabs in xx mode stay literal inside \Q...\E.
fn Parser::class_quote(self : Parser, quoted : Bool) -> Bool {
  let mut active = quoted
  while true {
    if !active {
      self.class_gap()
    }
    if self.peek() != Some('\\') {
      break
    }
    match self.chars.get(self.pos + 1) {
      Some('E') => active = false
      Some('Q') if !active => active = true
      _ => break
    }
    self.pos += 2
  }
  active
}

///|
fn Parser::class_item(self : Parser, quoted : Bool) -> Part raise RegexError {
  let c = self.take()
  if quoted {
    return Interval(c.to_int(), c.to_int())
  }
  if c == '\\' {
    self.escaped_part(self.take())
  } else if c == '[' && self.posix() is Some((name, neg)) {
    self.named_class(name, neg)
  } else {
    Interval(c.to_int(), c.to_int())
  }
}

///|
fn Parser::char_set(self : Parser) -> Expr raise RegexError {
  if self.posix() is Some(_) {
    raise Syntax(self.pos, "POSIX class requires an enclosing bracket pair")
  }
  let begin = self.pos
  if self.eat('[') &&
    self.posix() is Some((name, false)) &&
    (name == "<" || name == ">") &&
    self.eat(']') {
    return Anchor(if name == "<" { '<' } else { '>' }, self.flags)
  }
  self.pos = begin
  let parts = []
  self.class_gap()
  let neg = self.eat('^')
  let mut quoted = false
  while true {
    quoted = self.class_quote(quoted)
    guard self.peek() is Some(c) else { break }
    if !quoted && c == ']' && !parts.is_empty() {
      self.pos += 1
      // Complementary pairs such as [\s\S] are full wildcards.
      if !neg && (self.flags & UTF) != 0 {
        let mut lower = 0
        let mut upper = 0
        for part in parts {
          if part is Special(k) {
            let bit = 1 << (k.to_int() & 31)
            if k is ('a'..<='z') {
              lower = lower | bit
            } else {
              upper = upper | bit
            }
          }
        }
        if (upper & lower) != 0 {
          return Atom({ parts: [Interval(0, 0x10ffff)], neg: false, flags: 0, })
        }
      }
      return Atom({ parts, neg, flags: self.flags, })
    }
    let item = self.class_item(quoted)
    quoted = self.class_quote(quoted)
    if !quoted && self.eat('-') {
      quoted = self.class_quote(false)
      if !quoted && self.peek() == Some(']') {
        parts.push(item)
        parts.push(Interval(45, 45))
        continue
      }
      let last = self.class_item(quoted)
      guard item is Interval(a, _) && last is Interval(b, _) && a <= b else {
        raise Syntax(self.pos, "invalid class range")
      }
      parts.push(Interval(a, b))
    } else {
      parts.push(item)
    }
  }
  raise Syntax(self.pos, "unterminated class")
}
