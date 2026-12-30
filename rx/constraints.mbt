///|
fn Parser::scan_keys(self : Parser) -> Array[String] raise RegexError {
  self.expect('(')
  let keys = []
  while true {
    self.space()
    let name = if self.eat('<') {
      self.until('>')
    } else if self.eat('\'') {
      self.until('\'')
    } else {
      let start = self.pos
      if self.peek() is Some('+' | '-') {
        self.pos += 1
      }
      ignore(self.number())
      self.resolve(String::from_array(self.chars[start:self.pos]))
    }
    if name == "0" {
      raise Syntax(self.pos, "cannot scan the whole pattern")
    }
    self.calls[name] = self.pos
    keys.push(name)
    self.space()
    if !self.eat(',') {
      break
    }
  }
  self.expect(')')
  keys
}

///|
/// An assertion runs at the original byte positions with the end clipped to
/// the captured string. Preserve offsets, captures and the common work budget.
fn Machine::scan(
  self : Machine,
  keys : Array[String],
  expr : Expr,
  captures : Array[(Int32, Int32)?],
  depth : Int32,
  caller : String?,
  marks : Marks,
) -> RunResult raise RegexError {
  for key in keys {
    if self.participating(key, captures) is Some((a, b)) {
      let child = { ..self, data: self.data[:b], start: a, }
      let result = child.run(expr, a, captures, depth + 1, caller, marks)
      self.remaining = child.remaining
      return result
    }
  }
  Miss
}

///|
let scripts : Array[(String, Array[Int32])] = {
  let items = []
  for name, spans in unicode_data.properties {
    if name.has_prefix("scx:") &&
      name.length() == 8 &&
      name != "scx:zyyy" &&
      name != "scx:zinh" &&
      name != "scx:zzzz" &&
      name != "scx:qaai" {
      items.push((name, spans))
    }
  }
  items
}

///|
/// Han can also participate in three multi-script writing systems. Track
/// them alongside the usual intersection of Script_Extensions.
fn Machine::script_run(
  self : Machine,
  begin : Int32,
  end : Int32,
) -> Bool raise RegexError {
  if begin >= end || self.point(begin).1 >= end {
    return true
  }
  let mut at = begin
  let mut zero = -1
  let mut shared : Array[String]? = None
  let mut prev = -1
  while at < end {
    self.tick()
    let (c, next) = self.point(at)
    if c < 0 || next <= at || next > end || ucd("sc:zzzz", c) {
      return false
    }
    at = next
    if c == prev {
      continue
    }
    prev = c
    if ucd("nd", c) {
      let mut base = c
      while base > 0 && ucd("nd", base - 1) {
        base -= 1
      }
      base = c - (c - base) % 10
      if zero >= 0 && zero != base {
        return false
      }
      zero = base
    }
    let current = []
    for s in scripts {
      if in_set(s.1, c) {
        current.push(s.0)
        match s.0 {
          "scx:hani" => {
            current.push("ja")
            current.push("ko")
            current.push("zh")
          }
          "scx:hira" | "scx:kana" => current.push("ja")
          "scx:hang" => current.push("ko")
          "scx:bopo" => current.push("zh")
          _ => ()
        }
      }
    }
    if !current.is_empty() {
      if shared is Some(old) {
        let keep = [ for name in old if current.contains(name) => name ]
        if keep.is_empty() {
          return false
        }
        shared = Some(keep)
      } else {
        shared = Some(current)
      }
    }
  }
  true
}
