///|
/// A byte-oriented subset of PCRE, compiled without host regex libraries.
#derive(Debug)
pub(all) suberror RegexError {
  Syntax(Int32, String)
  Unsupported(Int32, String)
  Limit
  CalloutAborted(Int32)
}

///|
priv enum Expr {
  Atom(CharSet)
  Control(String, String)
  Invoke(Int32, String?, Int32)
  Scan(Array[String], Expr)
  Script(Expr)
  UnitByte
  Dot
  LineBreak
  Grapheme
  ResetStart
  Anchor(Char, Int32)
  Sequence(Array[Expr])
  Branch(Array[Expr])
  Repeat(Expr, Int32, Int32, Bool)
  Capture(Int32, Expr)
  Reference(String, Int32)
  Look(Expr, Bool, Array[(Expr, Int32, Int32)], Bool)
  EndAt(Int32)
  Atomic(Expr)
  Conditional(Condition, Expr, Expr?)
  Call(String)
}

///|
struct Pattern {
  root : Expr
  names : Map[String, Array[Int32]]
  groups : Map[String, Expr]
  slots : Int32
  modes : Modes
  anchored : Bool
  utf : Bool
}

///|
priv struct Parser {
  modes : Modes
  mut chars : Array[Char]
  byte_positions : Array[Int32]
  labels : Map[Int32, String]
  names : Map[String, Array[Int32]]
  groups : Map[String, Expr]
  calls : Map[String, Int32]
  lookbehinds : Array[(Expr, Array[(Expr, Int32, Int32)], Int32)]
  mut has_branch_reset : Bool
  mut sizing_left : Int32
  mut assertions : Int32
  mut slots : Int32
  mut pos : Int32
  mut flags : Int32
}

///|
fn Parser::peek(self : Parser) -> Char? {
  self.chars.get(self.pos)
}

///|
fn Parser::eat(self : Parser, ch : Char) -> Bool {
  if self.peek() == Some(ch) {
    self.pos += 1
    true
  } else {
    false
  }
}

///|
fn Parser::take(self : Parser) -> Char raise RegexError {
  guard self.peek() is Some(c) else {
    raise Syntax(self.pos, "unexpected end of pattern")
  }
  self.pos += 1
  c
}

///|
fn Parser::expect(self : Parser, ch : Char) -> Unit raise RegexError {
  if !self.eat(ch) {
    raise Syntax(self.pos, "expected '\{ch}'")
  }
}

///|
fn Parser::number(self : Parser) -> Int32 raise RegexError {
  let start = self.pos
  let mut n = 0
  while self.peek() is Some('0'..<='9') {
    n = n * 10 + self.take().to_int() - 48
    if n > 65535 {
      raise Unsupported(start, "number exceeds 65535")
    }
  }
  if self.pos == start {
    raise Syntax(start, "expected number")
  }
  n
}

///|
fn flag(c : Char) -> Int32 {
  match c {
    'i' => 1
    's' => 2
    'm' => 4
    'x' => 8
    'G' => 16
    'E' => 32
    'A' => 64
    _ => 0
  }
}

///|
fn Parser::on(self : Parser, c : Char) -> Bool {
  (self.flags & flag(c)) != 0
}

///|
fn Parser::space(self : Parser) -> Unit raise RegexError {
  while self.peek() is Some(c) {
    if c == '(' &&
      self.chars.get(self.pos + 1) == Some('?') &&
      self.chars.get(self.pos + 2) == Some('#') {
      self.pos += 3
      while self.take() != ')' {
        ()
      }
      continue
    }
    // Stray \E and an empty quoted string are ignored, even between
    // an atom and its quantifier.
    if c == '\\' {
      if self.chars.get(self.pos + 1) == Some('E') {
        self.pos += 2
        continue
      }
      if self.chars.get(self.pos + 1) == Some('Q') &&
        self.chars.get(self.pos + 2) == Some('\\') &&
        self.chars.get(self.pos + 3) == Some('E') {
        self.pos += 4
        continue
      }
    }
    if !self.on('x') {
      break
    }
    if c == '#' {
      while self.peek() is Some(k) {
        let width = self.modes.newline.width(
          k.to_int(),
          k == '\r' && self.chars.get(self.pos + 1) == Some('\n'),
        )
        if width > 0 {
          self.pos += width
          break
        }
        self.pos += 1
      }
    } else if c.to_int()
      is (9..<=13 | 32 | 0x85 | 0x200e | 0x200f | 0x2028 | 0x2029) {
      self.pos += 1
    } else {
      break
    }
  }
}

///|
fn Parser::until(self : Parser, end : Char) -> String raise RegexError {
  let start = self.pos
  while self.peek() is Some(c) && c != end {
    self.pos += 1
  }
  if self.pos == start {
    raise Syntax(start, "empty group name")
  }
  let name = String::from_array(self.chars[start:self.pos])
  self.expect(end)
  name
}

///|
fn Parser::escape(self : Parser) -> Expr raise RegexError {
  let c = self.take()
  match c {
    'C' => UnitByte
    'K' =>
      if self.assertions > 0 {
        raise Syntax(self.pos, "reset in assertion")
      } else {
        ResetStart
      }
    'X' => Grapheme
    'R' => LineBreak
    'N' if self.peek() != Some('{') || self.chars.get(self.pos + 1) != Some('U') =>
      Dot
    'A' | 'z' | 'Z' | 'b' | 'B' | 'G' => Anchor(c, self.flags)
    '1'..<='9' => {
      self.pos -= 1
      let start = self.pos
      let n = self.number()
      if n >= 10 && n > self.slots && c <= '7' {
        self.pos = start + 1
        let code = self.octal(c, false)
        Atom({ parts: [Interval(code, code)], neg: false, flags: self.flags, })
      } else {
        self.link(n.to_string())
      }
    }
    'k' | 'g' => self.group_escape(c)
    'E' => Sequence([])
    _ => Atom({ parts: [self.escaped_part(c)], neg: false, flags: self.flags, })
  }
}

///|
fn Parser::atom(self : Parser, depth : Int32) -> Expr raise RegexError {
  let c = self.take()
  match c {
    '(' => self.group(depth + 1)
    '[' => self.char_set()
    '^' | '$' => Anchor(c, self.flags)
    '.' =>
      if self.on('s') {
        Atom({ parts: [Interval(0, 0x10ffff)], neg: false, flags: 0, })
      } else {
        Dot
      }
    '\\' => self.escape()
    '{' => {
      self.pos -= 1
      if self.interval_count() is Some(_) {
        raise Syntax(self.pos, "quantifier without an atom")
      }
      self.pos += 1
      self.literal(c)
    }
    '*' | '+' | '?' => raise Syntax(self.pos, "quantifier without an atom")
    _ => self.literal(c)
  }
}

///|
fn Parser::quantify(self : Parser, expr : Expr) -> Expr raise RegexError {
  self.space()
  let (min, max) = match self.peek() {
    Some('*') => {
      self.pos += 1
      (0, 2147483647)
    }
    Some('+') => {
      self.pos += 1
      (1, 2147483647)
    }
    Some('?') => {
      self.pos += 1
      (0, 1)
    }
    Some('{') => {
      guard self.interval_count() is Some(bounds) else { return expr }
      bounds
    }
    _ => return expr
  }
  if expr is (Anchor(_, _) | ResetStart | Invoke(_, _, _)) ||
    (expr is Control(verb, _) && verb != "ACCEPT") {
    raise Syntax(self.pos, "quantified anchor")
  }
  self.space()
  let possessive = self.eat('+')
  let shortest = !possessive && self.eat('?') != self.on('G')
  let result = Repeat(expr, min, max, shortest)
  if possessive {
    Atomic(result)
  } else {
    result
  }
}

///|
fn Parser::sequence(self : Parser, depth : Int32) -> Expr raise RegexError {
  let terms = []
  self.space()
  while self.peek() is Some(ch) && !(ch is (')' | '|')) {
    if ch == '\\' && self.chars.get(self.pos + 1) == Some('Q') {
      self.pos += 2
      let start = terms.length()
      while self.peek() is Some(_) {
        let k = self.take()
        if k == '\\' && self.eat('E') {
          break
        }
        terms.push(self.literal(k))
      }
      if terms.length() > start && terms.pop() is Some(last) {
        terms.push(self.quantify(last))
      }
    } else {
      let atom = self.atom(depth)
      terms.push(self.quantify(atom))
    }
    self.space()
  }
  match terms {
    [expr] => expr
    _ => Sequence(terms)
  }
}

///|
fn Parser::expression(self : Parser, depth : Int32) -> Expr raise RegexError {
  let first = self.sequence(depth)
  if self.peek() != Some('|') {
    return first
  }
  let branches = [first]
  while self.eat('|') {
    branches.push(self.sequence(depth))
  }
  Branch(branches)
}

///|
pub fn compile(
  source : String,
  flags~ : String = "",
) -> Pattern raise RegexError {
  let bytes = @utf8.encode(source)
  if bytes.length() > 16384 {
    raise Unsupported(0, "expression too long")
  }
  let p : Parser = {
    chars: [
      for b in bytes => b.to_char()
    ],
    modes: modes(),
    byte_positions: [],
    lookbehinds: [],
    has_branch_reset: false,
    sizing_left: 65536,
    assertions: 0,
    pos: 0,
    names: Map([]),
    labels: Map([]),
    groups: Map([]),
    calls: Map([]),
    slots: 0,
    flags: 0,
  }
  for ch in flags {
    if flag(ch) == 0 {
      raise Unsupported(0, "unknown option '\{ch}'")
    }
    p.flags = p.flags | flag(ch)
  }
  p.directives()
  let utf = (p.flags & UTF) != 0
  if utf {
    p.chars = [ for ch in source => ch ]
    for i, b in bytes {
      if (b.to_int() & 0xc0) != 0x80 {
        p.byte_positions.push(i)
      }
    }
    p.byte_positions.push(bytes.length())
  }
  let root = p.expression(0)
  if p.peek() is Some(_) {
    raise Syntax(p.pos, "unmatched parenthesis")
  }
  // Resolve calls after parsing so forward references work without cyclic ASTs.
  p.groups["0"] = root
  for name, pos in p.calls {
    if !p.groups.contains(name) {
      raise Syntax(pos, "unknown subroutine '\{name}'")
    }
  }
  p.resolve_lookbehinds()
  {
    root,
    modes: p.modes,
    groups: p.groups,
    names: p.names,
    slots: p.slots,
    anchored: p.on('A'),
    utf,
  }
}
