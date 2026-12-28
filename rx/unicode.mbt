///|
/// Half-open intervals encoded by tools/unicode_tables.py. Aliases point at
/// the same sorted boundary array; no regexp library or process locale needed.
priv struct Tables {
  properties : Map[String, Array[Int32]]
  folding : Map[Int32, Array[Int32]]
}

///|
priv struct Reader {
  bytes : Bytes
  mut pos : Int32
}

///|
fn Reader::number(self : Reader) -> Int32 {
  let mut n = 0
  let mut shift = 0
  while true {
    let b = self.bytes[self.pos].to_int()
    self.pos += 1
    n = n | ((b & 127) << shift)
    if b < 128 {
      break
    }
    shift += 7
  }
  n
}

///|
fn read_unicode(raw : String) -> Tables {
  let reader : Reader = {
    bytes: @base64.decode(raw, ignore_whitespace=true) catch {
      _ => abort("invalid Unicode data")
    },
    pos: 0,
  }
  let properties : Map[String, Array[Int32]] = Map([])
  let folding : Map[Int32, Array[Int32]] = Map([])
  let count = reader.number()
  for _ in 0..<count {
    let runs = []
    let aliases = reader.number()
    for _ in 0..<aliases {
      let length = reader.number()
      let name = @utf8.decode_lossy(
        reader.bytes[reader.pos:reader.pos + length],
      )
      reader.pos += length
      properties[name] = runs
    }
    let intervals = reader.number()
    let mut last = 0
    for _ in 0..<intervals {
      let begin = last + reader.number()
      last = begin + reader.number()
      runs.push(begin)
      runs.push(last)
    }
  }
  let groups = reader.number()
  for _ in 0..<groups {
    let group = []
    let n = reader.number()
    for _ in 0..<n {
      let c = reader.number()
      group.push(c)
      folding[c] = group
    }
  }
  { properties, folding, }
}

///|
let unicode_data : Tables = read_unicode(packed_unicode)

///|
fn in_set(runs : Array[Int32], value : Int32) -> Bool {
  let mut lo = 0
  let mut hi = runs.length()
  while lo < hi {
    let mid = (lo + hi) >> 1
    if runs[mid] <= value {
      lo = mid + 1
    } else {
      hi = mid
    }
  }
  (lo & 1) == 1
}

///|
fn ucd(name : String, value : Int32) -> Bool {
  in_set(unicode_data.properties[name], value)
}

///|
const UTF = 128

///|
const UCP = 256

///|
const RESTRICT_CASE = 2048

///|
const ASCII_DIGIT = 8192

///|
const ASCII_SPACE = 16384

///|
const ASCII_WORD = 32768

///|
const ASCII_POSIX = 65536

///|
const ASCII_POSIX_DIGITS = 131072

///|
fn property_name(s : String) -> String {
  let result = StringBuilder()
  for ch in s {
    match ch {
      ' ' | '_' | '-' | '\t' | '\r' | '\n' | '\u000b' | '\u000c' => ()
      '=' => result.write_char(':')
      _ => result.write_char(ch)
    }
  }
  let name = result.to_string().to_lower()
  if name.split_once(":") is Some((kind, value)) {
    let prefix = match kind {
      "script" | "sc" => "sc:"
      "scriptextensions" | "scx" => "scx:"
      "bidiclass" | "bc" => "bc:"
      _ => return ""
    }
    return prefix + value.to_owned()
  }
  name
}

///|
fn Parser::property(self : Parser, inverse : Bool) -> Part raise RegexError {
  let in_braces = self.eat('{')
  let neg = in_braces && self.eat('^')
  let text = if in_braces { self.until('}') } else { self.take().to_string() }
  let name = property_name(text)
  let name = if self.on('i') && name is ("lu" | "ll" | "lt") {
    "lc"
  } else {
    name
  }
  guard unicode_data.properties.get(name) is Some(spans) else {
    raise Syntax(self.pos, "unknown Unicode property '\{text}'")
  }
  Property(spans, neg != inverse)
}

///|
fn char_word(b : Int32, flags : Int32) -> Bool {
  if (flags & (UCP | ASCII_WORD)) == UCP {
    ucd("xwd", b)
  } else {
    word(b)
  }
}

///|
fn horizontal(b : Int32) -> Bool {
  b
  is (9
  | 32
  | 160
  | 0x1680
  | 0x180e
  | 0x2000..<=0x200a
  | 0x202f
  | 0x205f
  | 0x3000)
}

///|
fn vertical(b : Int32) -> Bool {
  b is (10..<=13 | 133 | 0x2028 | 0x2029)
}

///|
fn unicode_posix(kind : PosixClass, b : Int32, flags : Int32) -> Bool {
  if (flags & (UCP | ASCII_POSIX)) != UCP ||
    (kind is (Hex | Decimal) && (flags & ASCII_POSIX_DIGITS) != 0) {
    return kind.accept(b)
  }
  match kind {
    Alnum => ucd("xan", b)
    Alpha => ucd("l", b)
    Ascii => b < 128
    Blank => horizontal(b)
    Control => ucd("cc", b)
    Decimal => ucd("nd", b)
    Lower => ucd("ll", b)
    Upper => ucd("lu", b)
    Print | Graph => {
      if kind is Print && ucd("zs", b) {
        return true
      }
      (!ucd("c", b) && !ucd("z", b)) ||
      (ucd("cf", b) && !(b is (0x061c | 0x180e | 0x2066..<=0x2069)))
    }
    Punct => ucd("p", b) || (b < 128 && ucd("s", b))
    Space => ucd("xps", b)
    Word => ucd("xwd", b)
    Hex =>
      kind.accept(b) ||
      b is (0xff10..<=0xff19 | 0xff21..<=0xff26 | 0xff41..<=0xff46)
  }
}

///|
fn caseless_allowed(a : Int32, b : Int32, flags : Int32) -> Bool {
  (flags & RESTRICT_CASE) == 0 || (a < 128) == (b < 128)
}
