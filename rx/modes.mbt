///|
/// Newline matching for anchors and dot is independent of the BSR option.
priv enum Newlines {
  Lf
  Cr
  Pair
  AnyCRLF
  AnyLine
  Null
}

///|
priv struct Modes {
  mut newline : Newlines
  mut crlf_only : Bool
  mut nonempty : Bool
  mut nonempty_at_start : Bool
  mut steps : Int32
  mut depth : Int32
  mut heap : Int32
}

///|
fn modes() -> Modes {
  {
    newline: Lf,
    crlf_only: false,
    nonempty: false,
    nonempty_at_start: false,
    steps: 2147483647,
    depth: 2147483647,
    heap: 2147483647,
  }
}

///|
fn Parser::directives(self : Parser) -> Unit raise RegexError {
  while self.peek() == Some('(') && self.chars.get(self.pos + 1) == Some('*') {
    let begin = self.pos
    self.pos += 2
    let tag = self.until(')')
    match tag {
      "UTF" | "UTF8" => self.flags = self.flags | UTF
      "UCP" => self.flags = self.flags | UCP
      "CASELESS_RESTRICT" => self.flags = self.flags | RESTRICT_CASE
      "NOTEMPTY" => self.modes.nonempty = true
      "NOTEMPTY_ATSTART" => self.modes.nonempty_at_start = true
      "BSR_ANYCRLF" => self.modes.crlf_only = true
      "BSR_UNICODE" => self.modes.crlf_only = false
      "CR" => self.modes.newline = Cr
      "LF" => self.modes.newline = Lf
      "NUL" => self.modes.newline = Null
      "ANY" => self.modes.newline = AnyLine
      "ANYCRLF" => self.modes.newline = AnyCRLF
      "CRLF" => self.modes.newline = Pair
      // This interpreter has neither a JIT nor compile-time possessification.
      "NO_JIT" | "NO_AUTO_POSSESS" | "NO_START_OPT" | "NO_DOTSTAR_ANCHOR" => ()
      _ if tag.has_prefix("LIMIT_") && tag.split_once("=") is Some((key, value)) => {
        let mut limit = 0
        if value.is_empty() {
          raise Syntax(begin, "missing limit")
        }
        for c in value {
          if !(c is ('0'..<='9')) ||
            limit > 214748364 ||
            (limit == 214748364 && c > '7') {
            raise Syntax(begin, "invalid limit")
          }
          limit = limit * 10 + (c.to_int() - 48)
        }
        match key {
          "LIMIT_MATCH" => self.modes.steps = self.modes.steps.min(limit)
          "LIMIT_DEPTH" | "LIMIT_RECURSION" =>
            self.modes.depth = self.modes.depth.min(limit)
          "LIMIT_HEAP" => self.modes.heap = self.modes.heap.min(limit)
          _ => raise Syntax(begin, "unknown pattern limit")
        }
      }
      _ => {
        self.pos = begin
        break
      }
    }
  }
}

///|
fn Machine::newline(self : Machine, at : Int32, bsr~ : Bool = false) -> Int32 {
  let (c, next) = self.point(at)
  if c < 0 {
    return 0
  }
  let mode = if bsr {
    if self.modes.crlf_only {
      AnyCRLF
    } else {
      AnyLine
    }
  } else {
    self.modes.newline
  }
  let width = mode.width(c, c == 13 && self.data.get(next) == Some(b'\n'))
  if width == 1 {
    next - at
  } else {
    width
  }
}

///|
/// Return the number of code points in the newline. Pattern comments
/// advance in parser units, whereas the matcher needs a byte count.
fn Newlines::width(self : Newlines, c : Int32, crlf : Bool) -> Int32 {
  match self {
    Lf => if c == 10 { 1 } else { 0 }
    Cr => if c == 13 { 1 } else { 0 }
    Null => if c == 0 { 1 } else { 0 }
    Pair => if crlf { 2 } else { 0 }
    AnyCRLF | AnyLine =>
      if crlf {
        2
      } else if c == 10 || c == 13 || (self is AnyLine && vertical(c)) {
        1
      } else {
        0
      }
  }
}

///|
fn Machine::anchor(
  self : Machine,
  at : Int32,
  ch : Char,
  flags : Int32,
) -> Bool {
  let n = self.data.length()
  let multiline = (flags & 4) != 0
  let prev = self.previous(at)
  let inside = self.modes.newline is (AnyCRLF | AnyLine | Pair) &&
    self.data.get(prev) == Some(b'\r') &&
    self.data.get(at) == Some(b'\n')
  match ch {
    'A' => at == 0
    'G' => at == self.start
    '^' =>
      at == 0 ||
      (
        multiline &&
        at < n &&
        !inside &&
        (
          self.newline(prev) > 0 ||
          (self.modes.newline is Pair && self.newline(at - 2) == 2)
        )
      )
    '$' | 'Z' => {
      if at == n {
        return true
      }
      let size = self.newline(at)
      !inside &&
      size > 0 &&
      (
        (ch == '$' && multiline) ||
        ((ch == 'Z' || (flags & 32) == 0) && at + size == n)
      )
    }
    'z' => at == n
    '<' => !self.is_word(prev, flags) && self.is_word(at, flags)
    '>' => self.is_word(prev, flags) && !self.is_word(at, flags)
    _ => (self.is_word(prev, flags) != self.is_word(at, flags)) == (ch == 'b')
  }
}

///|
fn grapheme_type(cp : Int32) -> String {
  for
    key in [
      "gcb:extend", "gcb:zwj", "gcb:cr", "gcb:lf", "gcb:control", "gcb:regionalindicator",
      "gcb:spacingmark", "gcb:prepend", "gcb:l", "gcb:v", "gcb:t", "gcb:lv", "gcb:lvt",
    ] {
    if ucd(key, cp) {
      return key
    }
  }
  "other"
}

///|
/// Unicode extended grapheme boundaries. Keep regional-indicator parity,
/// conjunct state and pictographic ZWJ context without rescanning prefixes.
fn Machine::cluster(self : Machine, at : Int32) -> Int32 raise RegexError {
  let (first, n) = self.point(at)
  if first < 0 {
    return at
  }
  let mut end = n
  let mut a = grapheme_type(first)
  let mut odd = a == "gcb:regionalindicator"
  let mut pic = ucd("extendedpictographic", first)
  let mut after_join = false
  let mut consonant = ucd("incb:consonant", first)
  let mut linker = false
  while end < self.data.length() {
    self.tick()
    let (cp, next) = self.point(end)
    let b = grapheme_type(cp)
    let pict = ucd("extendedpictographic", cp)
    let is_consonant = ucd("incb:consonant", cp)
    let join = match (a, b) {
      ("gcb:cr", "gcb:lf") => true
      ("gcb:cr" | "gcb:lf" | "gcb:control", _)
      | (_, "gcb:cr" | "gcb:lf" | "gcb:control") => false
      ("gcb:l", "gcb:l" | "gcb:v" | "gcb:lv" | "gcb:lvt") => true
      ("gcb:lv" | "gcb:v", "gcb:v" | "gcb:t")
      | ("gcb:lvt" | "gcb:t", "gcb:t") => true
      (_, "gcb:extend" | "gcb:zwj" | "gcb:spacingmark") | ("gcb:prepend", _) =>
        true
      ("gcb:regionalindicator", "gcb:regionalindicator") => odd
      _ => (after_join && pict) || (consonant && linker && is_consonant)
    }
    if !join {
      break
    }
    odd = b == "gcb:regionalindicator" && !odd
    after_join = pic && b == "gcb:zwj"
    pic = pict || (b == "gcb:extend" && pic)
    if ucd("incb:linker", cp) {
      linker = true
    } else if !ucd("incb:extend", cp) {
      linker = false
      consonant = is_consonant
    }
    end = next
    a = b
  }
  end
}
