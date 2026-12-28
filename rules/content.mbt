///|
fn hex_digit(c : Char) -> Int32? {
  match c {
    '0'..<='9' => Some(c.to_int() - '0'.to_int())
    'a'..<='f' => Some(c.to_int() - 'a'.to_int() + 10)
    'A'..<='F' => Some(c.to_int() - 'A'.to_int() + 10)
    _ => None
  }
}

///|
fn value_chars(token : Token) -> Array[Char] {
  [
    for ch in token.text => ch
  ]
}

///|
fn position(token : Token, index : Int32) -> Location {
  { line: token.location.line, column: token.location.column + index, }
}

///|
fn escaped_char(
  token : Token,
  chars : Array[Char],
  index : Int32,
) -> Char raise ParseError {
  match chars.get(index + 1) {
    Some(ch) if ch is ('\\' | '"' | ';' | ':' | '|') => ch
    _ => raise Invalid(position(token, index), "invalid quoted escape")
  }
}

///|
pub fn decode_quoted(token : Token) -> String raise ParseError {
  let chars = value_chars(token)
  if chars.get(0) != Some('"') || chars.length() < 2 {
    raise Invalid(token.location, "expected a quoted string")
  }
  let text = StringBuilder()
  let mut i = 1
  while i < chars.length() {
    match chars[i] {
      '"' if i == chars.length() - 1 => return text.to_string()
      '"' =>
        raise Invalid(
          position(token, i + 1),
          "unexpected text after quoted string",
        )
      '\\' => {
        // msg uses a quoting backslash. Content has a separate, stricter grammar.
        guard chars.get(i + 1) is Some(ch) else {
          raise Invalid(
            position(token, i),
            "trailing backslash in quoted string",
          )
        }
        text.write_char(ch)
        i += 2
      }
      ch => {
        text.write_char(ch)
        i += 1
      }
    }
  }
  raise Invalid(token.location, "unterminated quoted string")
}

///|
fn flush_text(text : StringBuilder, bytes : Array[Byte]) -> Unit {
  for byte in @utf8.encode(text.to_string()) {
    bytes.push(byte)
  }
  text.reset()
}

///|
fn hex_block(
  token : Token,
  chars : Array[Char],
  start : Int32,
  bytes : Array[Byte],
) -> Int32 raise ParseError {
  let mut i = start
  let mut count = 0
  while i < chars.length() {
    match chars[i] {
      ' ' | '\t' => i += 1
      '|' if count > 0 => return i + 1
      '|' => raise Invalid(position(token, i), "empty hexadecimal block")
      _ =>
        match (chars.get(i).bind(hex_digit), chars.get(i + 1).bind(hex_digit)) {
          (Some(hi), Some(lo)) => {
            bytes.push((hi * 16 + lo).to_byte())
            count += 1
            i += 2
          }
          _ =>
            raise Invalid(
              position(token, i),
              "expected a two-digit hexadecimal byte",
            )
        }
    }
  }
  raise Invalid(position(token, start - 1), "unterminated hexadecimal block")
}

///|
/// Decode a quoted payload pattern to bytes, including inline hexadecimal blocks.
pub fn decode_content(token : Token) -> Bytes raise ParseError {
  let chars = value_chars(token)
  if chars.get(0) != Some('"') {
    raise Invalid(token.location, "expected quoted content")
  }
  let bytes : Array[Byte] = []
  let text = StringBuilder()
  let mut i = 1
  while i < chars.length() {
    match chars[i] {
      '"' if i == chars.length() - 1 => {
        flush_text(text, bytes)
        if bytes.is_empty() {
          raise Invalid(token.location, "empty content")
        }
        return Bytes::from_array(bytes)
      }
      '"' =>
        raise Invalid(position(token, i + 1), "unexpected text after content")
      '\\' => {
        text.write_char(escaped_char(token, chars, i))
        i += 2
      }
      '|' => {
        flush_text(text, bytes)
        i = hex_block(token, chars, i + 1, bytes)
      }
      ch => {
        text.write_char(ch)
        i += 1
      }
    }
  }
  raise Invalid(token.location, "unterminated content")
}
