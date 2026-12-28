///|
priv enum PosixClass {
  Alnum
  Alpha
  Ascii
  Blank
  Control
  Decimal
  Graph
  Lower
  Print
  Punct
  Space
  Upper
  Word
  Hex
}

///|
fn PosixClass::accept(self : PosixClass, b : Int32) -> Bool {
  let letter = b is (65..<=90 | 97..<=122)
  match self {
    Alnum => letter || b is (48..<=57)
    Alpha => letter
    Ascii => b < 128
    Blank => b == 9 || b == 32
    Control => b < 32 || b == 127
    Decimal => b is (48..<=57)
    Graph => b is (33..<=126)
    Lower => b is (97..<=122)
    Print => b is (32..<=126)
    Punct => b is (33..<=47 | 58..<=64 | 91..<=96 | 123..<=126)
    Space => b is (9..<=13 | 32)
    Upper => b is (65..<=90)
    Word => word(b)
    Hex => b is (48..<=57 | 65..<=70 | 97..<=102)
  }
}

///|
/// The leading '[' has been consumed. Only a complete marker is special.
/// A literal '[' stays a literal in classes such as "[[]".
fn Parser::posix(self : Parser) -> (String, Bool)? raise RegexError {
  guard self.peek() is Some(mark) && mark is (':' | '.' | '=') else {
    return None
  }
  let start = self.pos
  let neg = self.chars.get(start + 1) == Some('^')
  let from = start + (if neg { 2 } else { 1 })
  let mut end = from
  while self.chars.get(end) is Some(ch) && ch != ']' {
    if ch == mark && self.chars.get(end + 1) == Some(']') {
      if mark != ':' {
        raise Unsupported(start, "POSIX collation and equivalence classes")
      }
      self.pos = end + 2
      return Some((String::from_array(self.chars[from:end]), neg))
    }
    end += 1
  }
  None
}

///|
fn Parser::named_class(
  self : Parser,
  name : String,
  neg : Bool,
) -> Part raise RegexError {
  let kind : PosixClass = match name {
    "alnum" => Alnum
    "alpha" => Alpha
    "ascii" => Ascii
    "blank" => Blank
    "cntrl" => Control
    "digit" => Decimal
    "graph" => Graph
    "lower" => if self.on('i') { Alpha } else { Lower }
    "print" => Print
    "punct" => Punct
    "space" => Space
    "upper" => if self.on('i') { Alpha } else { Upper }
    "word" => Word
    "xdigit" => Hex
    _ => raise Syntax(self.pos, "unknown POSIX class '\{name}'")
  }
  Posix(kind, neg)
}
