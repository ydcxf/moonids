///|
priv struct Content {
  bytes : Bytes
  location : @rules.Location
  mut nocase : Bool
  mut explicit_fast : Bool
  mut offset : Int32?
  mut depth : Int32?
  mut distance : Int32?
  mut within : Int32?
}

///|
struct CompiledRule {
  action : String
  header : @rules.CompiledHeader
  alert : @packet.Alert
  contents : Array[Content]
}

///|
pub fn CompiledRule::id(self : CompiledRule) -> UInt32 {
  self.alert.sid
}

///|
fn required_value(
  keyword : @rules.Keyword,
) -> @rules.Token raise @rules.ParseError {
  guard keyword.value is Some(value) else {
    raise @rules.Invalid(
      keyword.location,
      "keyword '\{keyword.name}' requires a value",
    )
  }
  value
}

///|
fn require_flag(keyword : @rules.Keyword) -> Unit raise @rules.ParseError {
  if keyword.value is Some(value) {
    raise @rules.Invalid(
      value.location,
      "keyword '\{keyword.name}' does not take a value",
    )
  }
}

///|
fn read_uint(keyword : @rules.Keyword) -> UInt32 raise @rules.ParseError {
  let value = required_value(keyword)
  for ch in value.text {
    if !(ch is ('0'..<='9')) {
      raise @rules.Invalid(
        value.location,
        "expected an unsigned decimal integer",
      )
    }
  }
  @string.parse_uint(value.text) catch {
    _ =>
      raise @rules.Invalid(
        value.location,
        "unsigned decimal integer out of range",
      )
  }
}

///|
fn read_window(
  keyword : @rules.Keyword,
  low : Int32,
) -> Int32 raise @rules.ParseError {
  let value = required_value(keyword)
  let number = @string.parse_int(value.text) catch {
    _ => raise @rules.Invalid(value.location, "expected a decimal byte offset")
  }
  if number < low || number > 1048576 {
    raise @rules.Invalid(value.location, "byte offset out of range")
  }
  number
}

///|
pub fn is_supported_keyword(name : String) -> Bool {
  name
  is ("sid"
  | "gid"
  | "rev"
  | "msg"
  | "classtype"
  | "priority"
  | "reference"
  | "metadata"
  | "content"
  | "nocase"
  | "fast_pattern"
  | "offset"
  | "depth"
  | "distance"
  | "within")
}

///|
/// Identify supported names whose value selects a feature outside the current matcher.
pub fn unsupported_variant(keyword : @rules.Keyword) -> String? {
  match (keyword.name, keyword.value) {
    ("content", Some(value)) if value.text.has_prefix("!") =>
      Some("content:negated")
    ("fast_pattern", Some(_)) => Some("fast_pattern:modifier")
    _ => None
  }
}

///|
pub fn supports_action(name : String) -> Bool {
  @rules.supports_action(name)
}

///|
pub fn supports_protocol(name : String) -> Bool {
  @rules.supports_protocol(name)
}

///|
fn Content::apply(
  self : Content,
  keyword : @rules.Keyword,
) -> Unit raise @rules.ParseError {
  match keyword.name {
    "nocase" => {
      require_flag(keyword)
      self.nocase = true
    }
    "fast_pattern" => {
      require_flag(keyword)
      self.explicit_fast = true
    }
    "offset" => self.offset = Some(read_window(keyword, 0))
    "depth" => self.depth = Some(read_window(keyword, 1))
    "distance" => self.distance = Some(read_window(keyword, -1048576))
    "within" => self.within = Some(read_window(keyword, 1))
    _ => raise @rules.Invalid(keyword.location, "unexpected content modifier")
  }
}

///|
fn Content::validate(
  self : Content,
  previous : Bool,
) -> Unit raise @rules.ParseError {
  let relative = self.distance is Some(_) || self.within is Some(_)
  if relative && !previous {
    raise @rules.Invalid(
      self.location,
      "relative content requires a preceding content",
    )
  }
  if relative && (self.offset is Some(_) || self.depth is Some(_)) {
    raise @rules.Invalid(
      self.location,
      "cannot mix absolute and relative content modifiers",
    )
  }
  for width in [self.depth, self.within] {
    if width is Some(size) && size < self.bytes.length() {
      raise @rules.Invalid(
        self.location,
        "content does not fit its search window",
      )
    }
  }
}

///|
pub fn read_sid(rule : @rules.Rule) -> UInt32 raise @rules.ParseError {
  let mut sid = None
  for keyword in rule.keywords {
    if keyword.name == "sid" {
      if sid is Some(_) {
        raise @rules.Invalid(keyword.location, "duplicate sid keyword")
      }
      let id = read_uint(keyword)
      if id == 0 {
        raise @rules.Invalid(keyword.location, "sid must be positive")
      }
      sid = Some(id)
    }
  }
  guard sid is Some(id) else {
    raise @rules.Invalid(rule.header.action.location, "missing sid")
  }
  id
}

///|
pub fn compile_rule(
  rule : @rules.Rule,
  vars : @rules.Variables,
) -> CompiledRule raise @rules.ParseError {
  let sid = read_sid(rule)
  let header = @rules.compile_header(rule.header, vars)
  let contents : Array[Content] = []
  let singletons : Map[String, Unit] = Map([])
  let modifiers : Map[String, Unit] = Map([])
  let mut gid = 1U
  let mut rev = 0U
  let mut msg = ""
  let mut category = ""
  let mut severity = 3
  for keyword in rule.keywords {
    if !is_supported_keyword(keyword.name) ||
      unsupported_variant(keyword) is Some(_) {
      raise @rules.Invalid(
        keyword.location,
        "unsupported keyword '\{keyword.name}'",
      )
    }
    match keyword.name {
      "sid" => ()
      "reference" | "metadata" => ignore(required_value(keyword))
      "content" => {
        contents.push({
          bytes: @rules.decode_content(required_value(keyword)),
          location: keyword.location,
          nocase: false,
          explicit_fast: false,
          offset: None,
          depth: None,
          distance: None,
          within: None,
        })
        modifiers.clear()
      }
      "offset" | "depth" | "distance" | "within" | "nocase" | "fast_pattern" => {
        guard contents.last() is Some(content) else {
          raise @rules.Invalid(
            keyword.location,
            "'\{keyword.name}' must follow content",
          )
        }
        if modifiers.contains(keyword.name) {
          raise @rules.Invalid(
            keyword.location,
            "duplicate content modifier '\{keyword.name}'",
          )
        }
        modifiers[keyword.name] = ()
        content.apply(keyword)
      }
      name => {
        if singletons.contains(name) {
          raise @rules.Invalid(keyword.location, "duplicate keyword '\{name}'")
        }
        singletons[name] = ()
        match name {
          "gid" => gid = read_uint(keyword)
          "rev" => rev = read_uint(keyword)
          "msg" => msg = @rules.decode_quoted(required_value(keyword))
          "classtype" => category = required_value(keyword).text
          "priority" => {
            let value = read_uint(keyword)
            if value == 0 || value > 255 {
              raise @rules.Invalid(
                keyword.location,
                "priority must be within 1..255",
              )
            }
            severity = value.reinterpret_as_int()
          }
          _ => ()
        }
      }
    }
  }
  let mut explicit_count = 0
  for i, content in contents {
    content.validate(i != 0)
    if content.explicit_fast {
      explicit_count += 1
      if explicit_count > 1 {
        raise @rules.Invalid(
          content.location,
          "multiple fast_pattern modifiers in one rule",
        )
      }
    }
  }
  {
    header,
    action: rule.header.action.text,
    contents,
    alert: { sid, gid, rev, msg, category, severity, matches: [], },
  }
}

///|
pub fn CompiledRule::fast_pattern(
  self : CompiledRule,
  rule_index : Int32,
) -> @prefilter.Pattern? {
  let mut longest : @prefilter.Pattern? = None
  for content in self.contents {
    let pattern : @prefilter.Pattern = {
      bytes: content.bytes,
      nocase: content.nocase,
      rule_index,
    }
    if content.explicit_fast {
      return Some(pattern)
    }
    if longest is None ||
      content.bytes.length() > longest.unwrap().bytes.length() {
      longest = Some(pattern)
    }
  }
  longest
}
