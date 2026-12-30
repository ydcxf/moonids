///|
/// A snapshot at an explicit (?C...) in the pattern. Positions count bytes.
/// Group zero is not complete during a callback. The capture snapshot keeps
/// its values when matching proceeds or retries another alternative.
pub struct Callout {
  number : Int32
  text : String?
  pattern_position : Int32
  start_match : Int32
  current_position : Int32
  captures : Captures
}

///|
/// Byte-mode patterns are parsed as bytes, but callback and mark labels
/// originate in the caller's UTF-8 pattern string.
fn Parser::label_text(self : Parser, raw : String) -> String raise RegexError {
  if (self.flags & UTF) != 0 {
    return raw
  }
  let bytes = Bytes::from_array([ for c in raw => c.to_int().to_byte() ])
  @utf8.decode(bytes, ignore_bom=false) catch {
    _ => raise Syntax(self.pos, "invalid UTF-8 label")
  }
}

///|
fn Parser::callout(self : Parser, conditional : Bool) -> Expr raise RegexError {
  let mut number = 0
  let mut text = None
  if self.peek() is Some('0'..<='9') {
    number = self.number()
    if number > 255 {
      raise Syntax(self.pos, "callout number too large")
    }
  } else if self.peek() is Some(delim) && delim != ')' {
    if !(delim is ('\'' | '"' | '^' | '%' | '#' | '$' | '{' | '\u0060')) {
      raise Syntax(self.pos, "invalid callout delimiter")
    }
    self.pos += 1
    let close = if delim == '{' { '}' } else { delim }
    let chars = []
    while true {
      let c = self.take()
      if c == close && !self.eat(close) {
        break
      }
      chars.push(c)
    }
    text = Some(self.label_text(String::from_array(chars)))
  }
  self.expect(')')
  let position = self.byte_positions.get(self.pos).unwrap_or(self.pos)
  if conditional {
    self.expect('(')
  }
  Invoke(number, text, position)
}
