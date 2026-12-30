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
  let mut capture = (self.flags & NO_CAPTURE) == 0
  let mut reset = false
  let mut name = None
  let mut commit_group = false
  let mut assertion = None
  let mut behind = false
  let mut reenter = false
  if self.eat('*') {
    capture = false
    let begin = self.pos
    while self.peek() is Some(k) && !(k is (':' | ')')) {
      self.pos += 1
    }
    let name = String::from_array(self.chars[begin:self.pos])
    match name {
      "PRUNE"
      | "SKIP"
      | "THEN"
      | "COMMIT"
      | "ACCEPT"
      | "F"
      | "FAIL"
      | "MARK"
      | "" => {
        let label = if self.eat(':') {
          self.label_text(self.until(')'))
        } else {
          self.expect(')')
          ""
        }
        if (name == "" || name == "MARK") && label == "" {
          raise Syntax(self.pos, "mark needs a name")
        }
        return Control(name, label)
      }
      _ => self.expect(':')
    }
    match name {
      "scs" | "scan_substring" => {
        let keys = self.scan_keys()
        self.assertions += 1
        let body = self.expression(depth)
        self.assertions -= 1
        self.expect(')')
        self.flags = saved
        return Scan(keys, body)
      }
      "sr" | "script_run" | "asr" | "atomic_script_run" => {
        let body = Script(self.expression(depth))
        self.expect(')')
        self.flags = saved
        return if name == "sr" || name == "script_run" {
          body
        } else {
          Atomic(body)
        }
      }
      "atomic" => commit_group = true
      "pla" | "positive_lookahead" => assertion = Some(true)
      "nla" | "negative_lookahead" => assertion = Some(false)
      "plb" | "positive_lookbehind" => {
        assertion = Some(true)
        behind = true
      }
      "nlb" | "negative_lookbehind" => {
        assertion = Some(false)
        behind = true
      }
      "napla" | "non_atomic_positive_lookahead" => {
        assertion = Some(true)
        reenter = true
      }
      "naplb" | "non_atomic_positive_lookbehind" => {
        assertion = Some(true)
        reenter = true
        behind = true
      }
      _ => raise Unsupported(self.pos, "unknown assertion")
    }
  } else if self.eat('?') {
    capture = false
    match self.take() {
      ':' => ()
      '[' => {
        self.flags = self.flags | EXTENDED_MORE
        let set = self.set_expr(depth, 0)
        self.expect(']')
        self.expect(')')
        self.flags = saved
        return Atom(set)
      }
      '|' => {
        reset = true
        self.has_branch_reset = true
      }
      'C' => return self.callout(false)
      '+' | '-' if self.peek() is Some('0'..<='9') => {
        self.pos -= 1
        return self.call(self.resolve(self.until(')')))
      }
      '>' => commit_group = true
      '*' => {
        reenter = true
        assertion = Some(true)
      }
      '=' => assertion = Some(true)
      '!' => assertion = Some(false)
      '<' =>
        if self.eat('*') {
          reenter = true
          assertion = Some(true)
          behind = true
        } else if self.peek() is Some('=' | '!') {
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
          return self.link(self.checked_name(self.until(')')))
        }
        if self.eat('>') {
          return self.call(self.checked_name(self.until(')')))
        }
        self.expect('<')
        name = Some(self.until('>'))
        capture = true
      }
      'R' => {
        self.expect(')')
        return self.call("0")
      }
      '&' => return self.call(self.checked_name(self.until(')')))
      '0'..<='9' => {
        self.pos -= 1
        let index = self.number()
        self.expect(')')
        return self.call(index.to_string())
      }
      '(' => {
        // The optional callout belongs to the enclosing branch. Rejecting
        // it skips the entire conditional, including its false arm.
        let before = if self.peek() == Some('?') &&
          self.chars.get(self.pos + 1) == Some('C') {
          self.pos += 2
          Some(self.callout(true))
        } else {
          None
        }
        let id = self.condition(depth)
        if before is Some(_) && !(id is Asserts(_)) {
          raise Syntax(self.pos, "expected assertion after callout")
        }
        let yes = self.sequence(depth)
        let no = if self.eat('|') {
          if id is Definition {
            raise Syntax(self.pos - 1, "DEFINE accepts a single branch")
          }
          Some(self.sequence(depth))
        } else {
          None
        }
        self.expect(')')
        self.flags = saved
        let condition = Conditional(id, yes, no)
        return if before is Some(visit) {
          Sequence([visit, condition])
        } else {
          condition
        }
      }
      'i' | 'm' | 's' | 'x' | 'n' | 'J' | 'U' | 'r' | 'a' | '^' | '-' => {
        self.pos -= 1
        self.options()
        if self.eat(')') {
          self.space()
          if self.peek() is Some('?' | '+' | '*') ||
            (self.peek() == Some('{') && self.interval_count() is Some(_)) {
            raise Syntax(self.pos, "cannot repeat an option setting")
          }
          return Sequence([])
        }
        self.expect(':')
      }
      _ => raise Unsupported(self.pos, "unsupported group type")
    }
  }
  if capture {
    self.slots += 1
    if self.slots > 256 {
      raise Unsupported(self.pos, "more than 256 captures")
    }
    self.names[self.slots.to_string()] = [self.slots]
    if name is Some(k) {
      self.capture_name(k)
    }
  }
  let slot = self.slots
  if assertion is Some(_) {
    self.assertions += 1
  }
  let body = if reset {
    self.branch_reset(depth)
  } else {
    self.expression(depth)
  }
  self.expect(')')
  self.flags = saved
  if assertion is Some(positive) {
    self.assertions -= 1
    return self.look(body, positive, behind, reenter)
  }
  if capture {
    if !self.groups.contains(slot.to_string()) {
      self.groups[slot.to_string()] = body
    }
    if name is Some(key) && !self.groups.contains(key) {
      self.groups[key] = body
    }
    Capture(slot, body)
  } else if commit_group {
    Atomic(body)
  } else if body
    is (Anchor(_, _) | Control(_, _) | ResetStart | Invoke(_, _, _)) {
    // These atoms are not repeatable on their own. Keep the explicit
    // enclosing group so its quantifier can still apply.
    Sequence([body])
  } else {
    body
  }
}
