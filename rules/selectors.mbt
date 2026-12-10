///|
pub(all) struct Variables {
  ips : Map[String, String]
  ports : Map[String, String]
}

///|
pub fn Variables::empty() -> Variables {
  { ips: {}, ports: {}, }
}

///|
priv enum Selector[T] {
  Any
  Value(T)
  Exclude(Selector[T])
  Group(Array[Selector[T]])
}

///|
priv struct SelectorParser[T] {
  chars : Array[Char]
  index : Ref[Int32]
  location : Location
  bindings : Map[String, String]
  active : Array[String]
  read_literal : (Token) -> T raise ParseError
}

///|
fn[T] SelectorParser::peek(self : SelectorParser[T]) -> Char? {
  self.chars.get(self.index.val)
}

///|
fn[T] SelectorParser::skip_spaces(self : SelectorParser[T]) -> Unit {
  while self.peek() is Some(' ' | '\t' | '\r') {
    self.index.val += 1
  }
}

///|
fn[T] SelectorParser::position(self : SelectorParser[T]) -> Location {
  { line: self.location.line, column: self.location.column + self.index.val, }
}

///|
fn[T] SelectorParser::read(
  self : SelectorParser[T],
  depth : Int32,
) -> Selector[T] raise ParseError {
  self.skip_spaces()
  let location = self.position()
  if depth > 64 {
    raise Invalid(location, "selector nesting exceeds 64 levels")
  }
  match self.peek() {
    Some('!') => {
      self.index.val += 1
      let inner = self.read(depth + 1)
      if inner is Any {
        raise Invalid(location, "'!any' is invalid")
      }
      Exclude(inner)
    }
    Some('[') => {
      self.index.val += 1
      let items = []
      for ;; {
        items.push(self.read(depth + 1))
        self.skip_spaces()
        match self.peek() {
          Some(',') => self.index.val += 1
          Some(']') => {
            self.index.val += 1
            break
          }
          _ => raise Invalid(self.position(), "expected ',' or ']' in list")
        }
      }
      Group(items)
    }
    _ => {
      let start = self.index.val
      while self.peek() is Some(ch) && !(ch is ('[' | ']' | ',' | '!')) {
        self.index.val += 1
      }
      if start == self.index.val {
        raise Invalid(location, "expected an address, port, variable or list")
      }
      let text = String::from_array(self.chars[start:self.index.val])
        .trim()
        .to_owned()
      if text == "any" {
        Any
      } else if text.has_prefix("$") {
        let name = text[1:].to_owned()
        if self.active.contains(name) {
          raise Invalid(location, "cyclic variable $\{name}")
        }
        guard self.bindings.get(name) is Some(value) else {
          raise Invalid(location, "undefined variable $\{name}")
        }
        self.active.push(name)
        let expanded = read_selector(
          { text: value, location, },
          self.bindings,
          self.active,
          self.read_literal,
          depth + 1,
        )
        ignore(self.active.pop())
        expanded
      } else {
        Value((self.read_literal)({ text, location, }))
      }
    }
  }
}

///|
fn[T] read_selector(
  token : Token,
  bindings : Map[String, String],
  active : Array[String],
  read_literal : (Token) -> T raise ParseError,
  depth : Int32,
) -> Selector[T] raise ParseError {
  let parser = {
    chars: [
      for ch in token.text => ch
    ],
    index: Ref(0),
    location: token.location,
    bindings,
    active,
    read_literal,
  }
  let result = parser.read(depth)
  parser.skip_spaces()
  if parser.peek() is Some(_) {
    raise Invalid(parser.position(), "unexpected text in selector")
  }
  result
}

///|
fn[T] Selector::matches(self : Selector[T], predicate : (T) -> Bool) -> Bool {
  match self {
    Any => true
    Value(value) => predicate(value)
    Exclude(item) => !item.matches(predicate)
    Group(items) => {
      let mut has_include = false
      let mut included = false
      for item in items {
        if item is Exclude(value) {
          if value.matches(predicate) {
            return false
          }
        } else {
          has_include = true
          included = included || item.matches(predicate)
        }
      }
      !has_include || included
    }
  }
}
