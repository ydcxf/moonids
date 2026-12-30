///|
const NO_CAPTURE = 512

///|
const DUP_NAMES = 1024

///|
const EXTENDED_MORE = 4096

///|
priv enum Condition {
  Participates(String)
  Asserts(Expr)
  InCall(String)
  Definition
  Constant(Bool)
}

///|
fn Parser::options(self : Parser) -> Unit raise RegexError {
  let reset = self.eat('^')
  if reset {
    self.flags = self.flags &
      (1 | 2 | 4 | 8 | NO_CAPTURE | RESTRICT_CASE | EXTENDED_MORE).lnot()
  }
  let mut clear = false
  while self.peek() is Some(c) && !(c is (')' | ':')) {
    self.pos += 1
    if c == '-' {
      if clear || reset {
        raise Syntax(self.pos, "invalid flag reset")
      }
      clear = true
      continue
    }
    let bit = match c {
      'i' | 'm' | 's' => flag(c)
      'x' => if self.eat('x') || clear { 8 | EXTENDED_MORE } else { 8 }
      'r' => RESTRICT_CASE
      'U' => 16
      'n' => NO_CAPTURE
      'J' => DUP_NAMES
      'a' =>
        match self.peek() {
          Some('D') => {
            self.pos += 1
            ASCII_DIGIT
          }
          Some('W') => {
            self.pos += 1
            ASCII_WORD
          }
          Some('S') => {
            self.pos += 1
            ASCII_SPACE
          }
          Some('T') => {
            self.pos += 1
            ASCII_POSIX_DIGITS
          }
          Some('P') => {
            self.pos += 1
            ASCII_POSIX | ASCII_POSIX_DIGITS
          }
          _ =>
            ASCII_DIGIT |
            ASCII_WORD |
            ASCII_SPACE |
            ASCII_POSIX |
            ASCII_POSIX_DIGITS
        }
      _ => raise Syntax(self.pos, "unknown inline option")
    }
    self.flags = if clear { self.flags & bit.lnot() } else { self.flags | bit }
  }
}

///|
fn Parser::checked_name(
  self : Parser,
  name : String,
) -> String raise RegexError {
  let mut i = 0
  for ch in name {
    let c = ch.to_int()
    let digit = if (self.flags & UTF) != 0 {
      ucd("nd", c)
    } else {
      c is (48..<=57)
    }
    let alpha = if (self.flags & UTF) != 0 {
      ucd("l", c)
    } else {
      c is (65..<=90 | 97..<=122)
    }
    if !(alpha || ch == '_' || (digit && i > 0)) {
      raise Syntax(self.pos, "invalid capture name")
    }
    i += 1
  }
  if i == 0 || i > 128 {
    raise Syntax(self.pos, "invalid capture name length")
  }
  name
}

///|
fn Parser::capture_name(self : Parser, name : String) -> Unit raise RegexError {
  ignore(self.checked_name(name))
  if self.labels.get(self.slots) is Some(prev) && prev != name {
    raise Syntax(self.pos, "different names for the same number")
  }
  self.labels[self.slots] = name
  if self.names.get(name) is Some(ids) {
    if !ids.contains(self.slots) {
      if (self.flags & DUP_NAMES) == 0 {
        raise Syntax(self.pos, "duplicate capture name")
      }
      ids.push(self.slots)
    }
  } else {
    self.names[name] = [self.slots]
  }
}

///|
fn Parser::resolve(self : Parser, key : String) -> String raise RegexError {
  if !key.has_prefix("-") && !key.has_prefix("+") {
    return decimal_key(key)
  }
  let mut n = 0
  for c in key[1:] {
    if !(c is ('0'..<='9')) || n > 65535 {
      raise Syntax(self.pos, "invalid relative group number")
    }
    n = 10 * n + c.to_int() - 48
  }
  if n == 0 {
    raise Syntax(self.pos, "zero relative group number")
  }
  let target = if key.has_prefix("-") {
    self.slots + 1 - n
  } else {
    self.slots + n
  }
  if target <= 0 {
    raise Syntax(self.pos, "no such group")
  }
  target.to_string()
}

///|
fn Parser::link(self : Parser, key : String) -> Expr raise RegexError {
  let name = self.resolve(key)
  if name == "0" {
    raise Syntax(self.pos, "invalid backreference")
  }
  self.calls[name] = self.pos
  Reference(name, self.flags)
}

///|
fn Parser::group_escape(self : Parser, c : Char) -> Expr raise RegexError {
  if c == 'g' && self.peek() is Some('+' | '-' | '0'..<='9') {
    let start = self.pos
    if self.peek() is Some('+' | '-') {
      self.pos += 1
    }
    ignore(self.number())
    return self.link(String::from_array(self.chars[start:self.pos]))
  }
  let open = self.take()
  let end = match open {
    '<' => '>'
    '\'' => '\''
    '{' => '}'
    _ => raise Syntax(self.pos, "invalid reference")
  }
  // Spaces and tabs are permitted around braced keys, but never inside
  // a name or a number, nor with the angle-bracket and quote syntaxes.
  let key = if open == '{' {
    self.gap()
    let first = self.pos
    while self.peek() is Some(ch) && !(ch is (' ' | '\t' | '}')) {
      self.pos += 1
    }
    let key = String::from_array(self.chars[first:self.pos])
    self.gap()
    self.expect('}')
    key
  } else {
    self.until(end)
  }
  if c == 'k' {
    return self.link(self.checked_name(key))
  }
  if open != '{' {
    self.call(self.resolve(key))
  } else {
    self.link(key)
  }
}

///|
/// Captures are stored by their decimal number without leading zeros.
fn decimal_key(key : String) -> String {
  if !key.has_prefix("0") {
    return key
  }
  for c in key {
    if !(c is ('0'..<='9')) {
      return key
    }
  }
  let mut begin = 0
  while begin + 1 < key.length() && key[begin].to_int() == 48 {
    begin += 1
  }
  key[begin:].to_owned()
}

///|
fn Parser::condition(
  self : Parser,
  depth : Int32,
) -> Condition raise RegexError {
  if self.peek() == Some('?') || self.peek() == Some('*') {
    // A single callout may precede the assertion. There is no host callback.
    if self.peek() == Some('?') && self.chars.get(self.pos + 1) == Some('C') {
      ignore(self.group(depth + 1))
      self.expect('(')
    }
    if self.peek() != Some('*') &&
      !(self.peek() == Some('?') &&
      self.chars.get(self.pos + 1) is Some('=' | '!' | '<')) {
      raise Syntax(self.pos, "expected an assertion condition")
    }
    let e = self.group(depth + 1)
    guard e is Look(_, _, _, false) else {
      raise Syntax(self.pos, "expected an atomic assertion condition")
    }
    return Asserts(e)
  }
  let key = self.until(')')
  if key == "DEFINE" {
    return Definition
  }
  if key != "VERSION" && key.has_prefix("VERSION") {
    let ge = key.has_prefix("VERSION>=")
    let from = if ge { 9 } else { 8 }
    if (!ge && !key.has_prefix("VERSION=")) || key.length() <= from {
      raise Syntax(self.pos, "invalid version condition")
    }
    let (major, minor) = match key[from:].split_once(".") {
      Some(parts) => parts
      None => (key[from:], "00"[:])
    }
    if major.is_empty() || minor.is_empty() || minor.length() > 2 {
      raise Syntax(self.pos, "invalid version number")
    }
    let mut n = 0
    for c in major {
      if !(c is ('0'..<='9')) || n > 100 || (n == 100 && c > '0') {
        raise Syntax(self.pos, "bad version")
      }
      n = n * 10 + c.to_int() - 48
    }
    for c in minor {
      if !(c is ('0'..<='9')) {
        raise Syntax(self.pos, "bad version")
      }
      n = n * 10 + c.to_int() - 48
    }
    if minor.length() == 1 {
      n *= 10
    }
    return Constant(if ge { 1045 >= n } else { 1045 == n })
  }
  if key.has_prefix("R") && !self.names.contains(key) {
    if key == "R" {
      return InCall("")
    }
    if key.has_prefix("R&") ||
      (key.length() > 1 && key[1].to_int() is (48..<=57)) {
      let name = if key.has_prefix("R&") {
        if key.length() == 2 || key[2].to_int() is (48..<=57) {
          raise Syntax(self.pos, "expected a subroutine name")
        }
        key[2:].to_owned()
      } else {
        decimal_key(key[1:].to_owned())
      }
      self.calls[name] = self.pos
      return InCall(name)
    }
  }
  let name = if key.length() > 2 &&
    (
      (key.has_prefix("<") && key.has_suffix(">")) ||
      (key.has_prefix("'") && key.has_suffix("'"))
    ) {
    if key[1].to_int() is (48..<=57) {
      raise Syntax(self.pos, "expected a capture name")
    }
    key[1:key.length() - 1].to_owned()
  } else {
    self.resolve(key)
  }
  if name == "0" {
    raise Syntax(self.pos, "invalid condition")
  }
  self.calls[name] = self.pos
  Participates(name)
}

///|
fn Parser::branch_reset(self : Parser, depth : Int32) -> Expr raise RegexError {
  let first = self.slots
  let branches = []
  let mut high = first
  while true {
    self.slots = first
    branches.push(self.sequence(depth))
    high = high.max(self.slots)
    if !self.eat('|') {
      break
    }
  }
  self.slots = high
  Branch(branches)
}

///|
fn Machine::participating(
  self : Machine,
  name : String,
  captures : Array[(Int32, Int32)?],
) -> (Int32, Int32)? {
  if self.names.get(name) is Some(slots) {
    for i in slots {
      if captures[i] is Some(pair) {
        return Some(pair)
      }
    }
  }
  None
}
