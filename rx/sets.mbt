///|
priv enum Part {
  Interval(Int32, Int32)
  Special(Char)
  Posix(PosixClass, Bool)
}

///|
priv struct CharSet {
  parts : Array[Part]
  neg : Bool
  caseless : Bool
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
fn Part::accept(self : Part, b : Int32) -> Bool {
  match self {
    Interval(lo, hi) => b >= lo && b <= hi
    Posix(kind, neg) => kind.accept(b) != neg
    Special(ch) => {
      let lower = fold(ch.to_int())
      let yes = match lower {
        119 => word(b)
        100 => b is (48..<=57)
        104 => b is (9 | 32 | 160)
        118 => b is (10..<=13 | 133)
        _ => b is (9..<=13 | 32)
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
    if part.accept(b) ||
      (self.caseless && b is (65..<=90 | 97..<=122) && part.accept(b ^ 32)) {
      return !self.neg
    }
  }
  self.neg
}

///|
fn Parser::literal(self : Parser, c : Char) -> Expr {
  Atom({
    parts: [Interval(c.to_int(), c.to_int())],
    neg: false,
    caseless: self.on('i'),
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
    's' | 'S' | 'd' | 'D' | 'w' | 'W' | 'h' | 'H' | 'v' | 'V' =>
      return Special(c)
    'x' =>
      if self.eat('{') {
        let mut value = self.hex()
        while !self.eat('}') {
          value = value * 16 + self.hex()
          if value > 255 {
            raise Unsupported(self.pos, "only byte escapes are supported")
          }
        }
        value
      } else {
        let first = self.hex()
        if self.peek() is Some('0'..<='9' | 'A'..<='F' | 'a'..<='f') {
          first * 16 + self.hex()
        } else {
          first
        }
      }
    '0' => {
      let mut value = 0
      for _ in 0..<2 {
        if self.peek() is Some('0'..<='7') {
          value = value * 8 + self.take().to_int() - 48
        } else {
          break
        }
      }
      value
    }
    'a' => 7
    'b' => 8
    'e' => 27
    'f' => 12
    't' => 9
    'r' => 13
    'n' => 10
    'a'..<='z' | 'A'..<='Z' | '0'..<='9' =>
      raise Unsupported(self.pos, "unknown escape '\\\{c}'")
    _ => c.to_int()
  }
  Interval(n, n)
}

///|
fn Parser::class_item(self : Parser) -> Part raise RegexError {
  let c = self.take()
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
  let neg = self.eat('^')
  while self.peek() is Some(c) {
    if c == ']' && !parts.is_empty() {
      self.pos += 1
      return Atom({ parts, neg, caseless: self.on('i'), })
    }
    let item = self.class_item()
    if self.peek() == Some('-') && self.chars.get(self.pos + 1) != Some(']') {
      self.pos += 1
      let last = self.class_item()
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
