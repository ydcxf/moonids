///|
/// A byte-oriented subset of PCRE, compiled without host regex libraries.
#derive(Debug)
pub(all) suberror RegexError {
  Syntax(Int32, String)
  Unsupported(Int32, String)
  Limit
}

///|
priv enum Expr {
  Atom(CharSet)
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
  Reference(Int32, Int32)
  Look(Expr, Bool, Array[(Expr, Int32, Int32)], Bool)
  EndAt(Int32)
  Atomic(Expr)
  Conditional(Int32, Expr, Expr)
  Call(String)
}

///|
struct Pattern {
  root : Expr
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
  names : Map[String, Int32]
  groups : Map[String, Expr]
  calls : Map[String, Int32]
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
fn Parser::space(self : Parser) -> Unit {
  if !self.on('x') {
    return
  }
  while self.peek() is Some(c) {
    if c == '#' {
      while self.peek() is Some(k) && k != '\n' {
        self.pos += 1
      }
    } else if c is (' ' | '\n' | '\r' | '\t' | '\u000c') {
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
fn Parser::lookup(self : Parser, name : String) -> Int32 raise RegexError {
  guard self.names.get(name) is Some(slot) else {
    raise Syntax(self.pos, "unknown capture '\{name}'")
  }
  slot
}

///|
fn Parser::reference(self : Parser, id : Int32) -> Expr raise RegexError {
  if id < 1 || id > self.slots {
    raise Syntax(self.pos, "unknown backreference")
  }
  Reference(id, self.flags)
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
      self.reference(self.number())
    }
    'k' | 'g' => {
      let end = match self.take() {
        '<' => '>'
        '\'' => '\''
        '{' => '}'
        _ => raise Syntax(self.pos, "invalid backreference")
      }
      let name = self.until(end)
      self.reference(self.lookup(name))
    }
    'Q' => {
      let terms = []
      while self.peek() is Some(_) {
        let ch = self.take()
        if ch == '\\' && self.eat('E') {
          break
        }
        terms.push(self.literal(ch))
      }
      Sequence(terms)
    }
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
    Some('{') if self.chars.get(self.pos + 1) is Some('0'..<='9') => {
      self.pos += 1
      let low = self.number()
      let high = if self.eat(',') {
        if self.peek() == Some('}') {
          2147483647
        } else {
          self.number()
        }
      } else {
        low
      }
      self.expect('}')
      if high < low {
        raise Syntax(self.pos, "reversed repeat interval")
      }
      (low, high)
    }
    _ => return expr
  }
  if expr is (Anchor(_, _) | ResetStart) {
    raise Syntax(self.pos, "quantified anchor")
  }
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
    let atom = self.atom(depth)
    terms.push(self.quantify(atom))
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
    sizing_left: 65536,
    assertions: 0,
    pos: 0,
    names: Map([]),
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
  {
    root,
    modes: p.modes,
    groups: p.groups,
    slots: p.slots,
    anchored: p.on('A'),
    utf,
  }
}
