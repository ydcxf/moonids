///|
fn width(expr : Expr) -> Int32? {
  match expr {
    Atom(_) | Dot => Some(1)
    Anchor(_, _) | Look(_, _, _) => Some(0)
    Capture(_, e) | Atomic(e) => width(e)
    Sequence(terms) => {
      let mut n = 0
      for term in terms {
        guard width(term) is Some(k) && k <= 65535 - n else { return None }
        n += k
      }
      Some(n)
    }
    Branch(terms) => {
      let first = width(terms[0])
      for term in terms[1:] {
        if width(term) != first {
          return None
        }
      }
      first
    }
    Repeat(e, min, max, _) if min == max => {
      guard width(e) is Some(len) && len.to_int64() * min.to_int64() <= 65535 else {
        return None
      }
      Some(min * len)
    }
    _ => None
  }
}

///|
fn Parser::call(self : Parser, name : String) -> Expr {
  self.calls[name] = self.pos
  Call(name)
}

///|
fn Parser::group(self : Parser, depth : Int32) -> Expr raise RegexError {
  if depth > 64 {
    raise Unsupported(self.pos, "groups nested too deeply")
  }
  let saved = self.flags
  let mut capture = true
  let mut name = None
  let mut commit_group = false
  let mut assertion = None
  let mut behind = false
  if self.eat('?') {
    capture = false
    match self.take() {
      ':' => ()
      '>' => commit_group = true
      '=' => assertion = Some(true)
      '!' => assertion = Some(false)
      '<' =>
        if self.peek() is Some('=' | '!') {
          behind = true
          assertion = Some(self.take() == '=')
        } else {
          capture = true
          name = Some(self.until('>'))
        }
      '\'' => {
        capture = true
        name = Some(self.until('\''))
      }
      'P' => {
        if self.eat('=') {
          return self.reference(self.lookup(self.until(')')))
        }
        if self.eat('>') {
          return self.call(self.until(')'))
        }
        self.expect('<')
        name = Some(self.until('>'))
        capture = true
      }
      'R' | '0' => {
        self.expect(')')
        return self.call("0")
      }
      '&' => return self.call(self.until(')'))
      '1'..<='9' => {
        self.pos -= 1
        let index = self.number()
        self.expect(')')
        return self.call(index.to_string())
      }
      '(' => {
        let id = self.lookup(self.until(')'))
        let yes = self.sequence(depth)
        let no = if self.eat('|') { self.sequence(depth) } else { Sequence([]) }
        self.expect(')')
        self.flags = saved
        return Conditional(id, yes, no)
      }
      'i' | 'm' | 's' | 'x' | '-' => {
        self.pos -= 1
        let mut clear = false
        while self.peek() is Some(ch) && ch is ('i' | 's' | 'm' | 'x' | '-') {
          self.pos += 1
          if ch == '-' {
            clear = true
          } else if clear {
            self.flags = self.flags & (127 ^ flag(ch))
          } else {
            self.flags = self.flags | flag(ch)
          }
        }
        if self.eat(')') {
          return Sequence([])
        }
        self.expect(':')
      }
      _ => raise Unsupported(self.pos, "unsupported group type")
    }
  }
  if capture {
    self.slots += 1
    if self.slots > 64 {
      raise Unsupported(self.pos, "more than 64 captures")
    }
    self.names[self.slots.to_string()] = self.slots
    if name is Some(k) {
      if self.names.contains(k) {
        raise Syntax(self.pos, "duplicate capture name")
      }
      self.names[k] = self.slots
    }
  }
  let slot = self.slots
  let body = self.expression(depth)
  self.expect(')')
  self.flags = saved
  if assertion is Some(positive) {
    let n = if behind {
      guard width(body) is Some(size) else {
        raise Unsupported(self.pos, "lookbehind requires fixed width")
      }
      size
    } else {
      0
    }
    return Look(body, positive, n)
  }
  if capture {
    self.groups[slot.to_string()] = body
    if name is Some(key) {
      self.groups[key] = body
    }
    Capture(slot, body)
  } else if commit_group {
    Atomic(body)
  } else {
    body
  }
}
