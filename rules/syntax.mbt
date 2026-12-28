///|
/// One-based physical line and Unicode character column.
#derive(Eq, Debug)
pub(all) struct Location {
  line : Int32
  column : Int32
}

///|
#derive(Debug)
pub(all) suberror ParseError {
  Invalid(Location, String)
}

///|
#derive(Debug)
pub(all) struct Token {
  text : String
  location : Location
}

///|
#derive(Eq, Debug)
pub(all) enum Direction {
  Forward
  Both
}

///|
#derive(Debug)
pub(all) struct Header {
  action : Token
  protocol : Token
  src_ip : Token
  src_port : Token
  direction : Direction
  dest_ip : Token
  dest_port : Token
}

///|
#derive(Debug)
pub(all) struct Keyword {
  name : String
  value : Token?
  location : Location
}

///|
/// A syntactically parsed rule. Keywords are retained even when the matcher cannot evaluate them.
#derive(Debug)
pub(all) struct Rule {
  header : Header
  keywords : Array[Keyword]
}

///|
#derive(Debug)
pub(all) struct Diagnostic {
  location : Location
  message : String
}

///|
#derive(Debug)
pub(all) struct ParseReport {
  rules : Array[Rule]
  diagnostics : Array[Diagnostic]
}

///|
priv struct Character {
  value : Char
  location : Location
}

///|
priv struct Cursor {
  chars : Array[Character]
  eof : Location
  mut index : Int32
}

///|
fn Cursor::peek(self : Cursor) -> Char? {
  self.chars.get(self.index).map(c => c.value)
}

///|
fn Cursor::location(self : Cursor) -> Location {
  self.chars.get(self.index).map(c => c.location).unwrap_or(self.eof)
}

///|
fn Cursor::skip_spaces(self : Cursor) -> Unit {
  while self.peek() is Some(' ' | '\t' | '\r' | '\u{feff}') {
    self.index += 1
  }
}

///|
fn Cursor::token(
  self : Cursor,
  start : Int32,
  end : Int32,
  location : Location,
) -> Token {
  let text = StringBuilder()
  for i in start..<end {
    text.write_char(self.chars[i].value)
  }
  { text: text.to_string(), location, }
}

///|
fn Cursor::header_token(self : Cursor) -> Token raise ParseError {
  self.skip_spaces()
  let start = self.index
  let location = self.location()
  let mut depth = 0
  while self.peek() is Some(c) {
    match c {
      '[' => depth += 1
      ']' => {
        if depth == 0 {
          raise Invalid(self.location(), "unexpected closing bracket")
        }
        depth -= 1
      }
      '(' | ' ' | '\t' | '\r' if depth == 0 => break
      '(' | ')' | ';' | '#' =>
        raise Invalid(self.location(), "invalid rule header")
      _ => ()
    }
    self.index += 1
  }
  if depth != 0 {
    raise Invalid(self.location(), "unterminated header list")
  }
  if start == self.index {
    raise Invalid(location, "expected a rule header field")
  }
  self.token(start, self.index, location)
}

///|
fn keyword_char(c : Char) -> Bool {
  c is ('a'..<='z' | 'A'..<='Z' | '0'..<='9' | '_' | '.' | '-')
}

///|
fn Cursor::read_value(
  self : Cursor,
  reference~ : Bool = false,
) -> Token raise ParseError {
  self.skip_spaces()
  let start = self.index
  let location = self.location()
  let mut in_quote = false
  let mut nesting = 0
  let mut escaped = false
  let mut end = start
  while self.peek() is Some(c) {
    if !in_quote && (c == ';' || (!reference && c == ')' && nesting == 0)) {
      break
    }
    if escaped {
      escaped = false
    } else if in_quote && c == '\\' {
      escaped = true
    } else if c == '"' {
      in_quote = !in_quote
    } else if !reference && !in_quote && c == '(' {
      nesting += 1
    } else if !reference && !in_quote && c == ')' {
      nesting -= 1
    }
    self.index += 1
    if in_quote || !(c is (' ' | '\t' | '\r')) {
      end = self.index
    }
  }
  if in_quote {
    raise Invalid(location, "unterminated quoted value")
  }
  if nesting != 0 {
    raise Invalid(location, "unbalanced parentheses in keyword value")
  }
  if start == end {
    raise Invalid(location, "expected a keyword value")
  }
  self.token(start, end, location)
}

///|
/// Locate the quoted slash-delimited value without interpreting any regex operators.
fn Cursor::pcre_value(self : Cursor) -> Token? raise ParseError {
  let start = self.index
  let location = self.location()
  if self.peek() == Some('!') {
    self.index += 1
    self.skip_spaces()
  }
  if self.peek() != Some('"') ||
    self.chars.get(self.index + 1).map(c => c.value) != Some('/') {
    self.index = start
    return None
  }
  self.index += 2
  while self.peek() is Some(ch) {
    self.index += 1
    match ch {
      '\\' if self.peek() is Some(_) => self.index += 1
      '/' => {
        while self.peek() is Some('a'..<='z' | 'A'..<='Z') {
          self.index += 1
        }
        if self.peek() == Some('"') {
          self.index += 1
          let end = self.index
          self.skip_spaces()
          if self.peek() == Some(';') {
            return Some(self.token(start, end, location))
          }
        }
      }
      _ => ()
    }
  }
  raise Invalid(location, "unterminated slash-delimited regex")
}

///|
fn Cursor::keyword(self : Cursor) -> Keyword raise ParseError {
  let start = self.index
  let location = self.location()
  while self.peek() is Some(c) && keyword_char(c) {
    self.index += 1
  }
  if start == self.index {
    raise Invalid(location, "expected a keyword name")
  }
  let name = self.token(start, self.index, location).text
  self.skip_spaces()
  let value = if self.peek() == Some(':') {
    self.index += 1
    self.skip_spaces()
    if name == "pcre" {
      match self.pcre_value() {
        Some(value) => Some(value)
        None => Some(self.read_value())
      }
    } else {
      // A URL is delimited by its semicolon, not by balanced punctuation.
      Some(self.read_value(reference=name == "reference"))
    }
  } else {
    None
  }
  if self.peek() != Some(';') {
    raise Invalid(self.location(), "expected ';' after keyword")
  }
  self.index += 1
  { name, value, location, }
}

///|
fn parse_record(cursor : Cursor) -> Rule raise ParseError {
  let action = cursor.header_token()
  let protocol = cursor.header_token()
  let src_ip = cursor.header_token()
  let src_port = cursor.header_token()
  let arrow = cursor.header_token()
  let direction = match arrow.text {
    "->" => Forward
    "<>" => Both
    _ => raise Invalid(arrow.location, "expected '->' or '<>'")
  }
  let dest_ip = cursor.header_token()
  let dest_port = cursor.header_token()
  cursor.skip_spaces()
  if cursor.peek() != Some('(') {
    raise Invalid(cursor.location(), "expected '(' after rule header")
  }
  cursor.index += 1
  let keywords = []
  cursor.skip_spaces()
  while cursor.peek() != Some(')') {
    keywords.push(cursor.keyword())
    cursor.skip_spaces()
  }
  cursor.index += 1
  cursor.skip_spaces()
  match cursor.peek() {
    None | Some('#') => ()
    _ => raise Invalid(cursor.location(), "unexpected text after rule")
  }
  {
    header: {
      action,
      protocol,
      src_ip,
      src_port,
      direction,
      dest_ip,
      dest_port,
    },
    keywords,
  }
}

///|
/// Parse active Suricata rules and recover at the next logical line after a syntax error.
pub fn parse(source : String) -> ParseReport {
  let rules = []
  let diagnostics = []
  let mut logical = []
  let mut line = 0
  for physical in source.split("\n") {
    line += 1
    let preview = physical.trim()
    if preview.is_empty() || preview.has_prefix("#") {
      continue
    }
    let mut column = 0
    for ch in physical {
      column += 1
      logical.push({ value: ch, location: { line, column, }, })
    }
    while logical.last() is Some(last) && last.value is (' ' | '\t' | '\r') {
      ignore(logical.pop())
    }
    if logical.last() is Some(last) && last.value == '\\' {
      ignore(logical.pop())
      continue
    }
    try
      parse_record({
        chars: logical,
        eof: { line, column: column + 1, },
        index: 0,
      })
    catch {
      Invalid(location, message) => diagnostics.push({ location, message, })
    } noraise {
      rule => rules.push(rule)
    }
    logical = []
  }
  if logical.get(0) is Some(first) {
    diagnostics.push({
      location: first.location,
      message: "unterminated rule continuation",
    })
  }
  { rules, diagnostics, }
}
