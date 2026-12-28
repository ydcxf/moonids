///|
priv struct Content {
  bytes : Bytes
  negated : Bool
  mut starts : Bool
  mut ends : Bool
  mut slice : Bytes?
  location : @rules.Location
  mut nocase : Bool
  mut explicit_fast : Bool
  mut offset : Operand?
  mut depth : Operand?
  mut distance : Operand?
  mut within : Operand?
}

///|
struct CompiledRule {
  action : String
  target : String?
  header : @rules.CompiledHeader
  alert : @packet.Alert
  programs : Array[Program]
  fields : Array[Field]
  flow : FlowSpec
  threshold : Threshold?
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
) -> Operand raise @rules.ParseError {
  let value = required_value(keyword)
  if identifier(value.text) {
    return Local(value.text)
  }
  let number = @string.parse_int(value.text) catch {
    _ => raise @rules.Invalid(value.location, "expected a decimal byte offset")
  }
  if number < low || number > 1048576 {
    raise @rules.Invalid(value.location, "byte offset out of range")
  }
  Number(number.to_int64())
}

///|
pub fn is_supported_keyword(name : String) -> Bool {
  name is ("flow" | "flowbits" | "target" | "noalert") ||
  name is ("pcre" | "threshold" | "detection_filter") ||
  @packet.is_transform(name) ||
  byte_keyword(name) ||
  is_field(name) ||
  name is ("bsize" | "moonids.buffer" | "dataset" | "datarep") ||
  sticky_buffer(name) is Some(_) ||
  legacy_buffer(name) is Some(_) ||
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
  | "within"
  | "startswith"
  | "endswith"
  | "rawbytes")
}

///|
pub fn unsupported_variant(
  keyword : @rules.Keyword,
  lookups~ : Lookups = Lookups::empty(),
) -> String? {
  if keyword.name is ("dataset" | "datarep") {
    let operation = lookups.resolve(keyword) catch { _ => return None }
    if operation is None {
      return Some(keyword.name)
    }
  }
  if keyword.value is Some(v) {
    if keyword.name == "pcre" {
      ignore(regex_value(v)) catch {
        @rx.Unsupported(_, why) => return Some("pcre:" + why)
        _ => ()
      }
      return None
    }
    if keyword.name != "flow" && !byte_keyword(keyword.name) {
      return None
    }
    for part in v.text.split(",") {
      let word = part.trim()
      if keyword.name == "flow" && word is ("only_stream" | "only_frag") {
        return Some("flow:" + word.to_owned())
      }
      if byte_keyword(keyword.name) && word is ("dce" | "endian dce") {
        return Some(keyword.name + ":dce")
      }
    }
  }
  None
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
    "startswith" => {
      require_flag(keyword)
      self.starts = true
    }
    "endswith" => {
      require_flag(keyword)
      self.ends = true
    }
    "fast_pattern" => {
      if self.negated {
        raise @rules.Invalid(
          keyword.location,
          "cannot prefilter a negated literal",
        )
      }
      self.explicit_fast = true
      if keyword.value is Some(v) && v.text != "only" {
        guard v.text.split(",").collect() is [a, b] else {
          raise @rules.Invalid(v.location, "expected only or offset,length")
        }
        let i = @string.parse_int(a.trim()) catch {
          _ => raise @rules.Invalid(v.location, "invalid fast_pattern offset")
        }
        let n = @string.parse_int(b.trim()) catch {
          _ => raise @rules.Invalid(v.location, "invalid fast_pattern length")
        }
        if i < 0 || n <= 0 || i > self.bytes.length() - n {
          raise @rules.Invalid(v.location, "fast_pattern slice outside content")
        }
        self.slice = Some(self.bytes[i:i + n].to_owned())
      }
    }
    "offset" => self.offset = Some(read_window(keyword, 0))
    "depth" => self.depth = Some(read_window(keyword, 1))
    "distance" => self.distance = Some(read_window(keyword, -1048576))
    "within" => self.within = Some(read_window(keyword, 1))
    _ => raise @rules.Invalid(keyword.location, "unexpected content modifier")
  }
}

///|
fn Content::validate(self : Content) -> Unit raise @rules.ParseError {
  let relative = self.distance is Some(_) || self.within is Some(_)
  if self.starts &&
    (relative || self.offset is Some(_) || self.depth is Some(_)) {
    raise @rules.Invalid(
      self.location,
      "startswith conflicts with a byte window",
    )
  }
  if relative && (self.offset is Some(_) || self.depth is Some(_)) {
    raise @rules.Invalid(
      self.location,
      "cannot mix absolute and relative content modifiers",
    )
  }
  for width in [self.depth, self.within] {
    if width is Some(Number(size)) && size < self.bytes.length().to_int64() {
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
  lookups~ : Lookups = Lookups::empty(),
) -> CompiledRule raise @rules.ParseError {
  let sid = read_sid(rule)
  let header = @rules.compile_header(rule.header, vars)
  let plan = builder()
  let fields = []
  let flow = flow_spec()
  let mut threshold = None
  let singletons : Map[String, Unit] = Map([])
  let mut gid = 1U
  let mut rev = 0U
  let mut msg = ""
  let mut category = ""
  let mut target = None
  let mut severity = 3
  for keyword in rule.keywords {
    if !is_supported_keyword(keyword.name) ||
      (
        !(keyword.name is ("pcre" | "dataset" | "datarep")) &&
        unsupported_variant(keyword, lookups~) is Some(_)
      ) {
      raise @rules.Invalid(
        keyword.location,
        "unsupported keyword '\{keyword.name}'",
      )
    }
    if @packet.is_transform(keyword.name) {
      require_flag(keyword)
      if plan.active == "payload" || plan.active.split("|").count() > 16 {
        raise @rules.Invalid(
          keyword.location,
          "transform requires a buffer selection with at most 16 transforms",
        )
      }
      // Later transforms select a new view. Keep earlier checks on the
      // unmodified instance and require a consumer for the new buffer.
      plan.pending = Some(keyword.location)
      plan.active = plan.active + "|" + keyword.name
      continue
    }
    if sticky_buffer(keyword.name) is Some(buffer) {
      require_flag(keyword)
      plan.select(buffer, keyword.location)
      continue
    }
    if legacy_buffer(keyword.name) is Some(_) {
      plan.modify(keyword)
      continue
    }
    match keyword.name {
      "sid" => ()
      "moonids.buffer" => plan.select(custom_buffer(keyword), keyword.location)
      "dataset" | "datarep" => {
        guard plan.active != "payload" else {
          raise @rules.Invalid(
            keyword.location,
            "lookup requires a sticky buffer",
          )
        }
        guard lookups.resolve(keyword) is Some(query) else {
          raise @rules.Invalid(
            keyword.location,
            "unsupported lookup or missing provider",
          )
        }
        plan.add(query)
      }
      "pcre" => plan.regex(required_value(keyword))
      "flowbits" => flow.bit(required_value(keyword))
      name if byte_keyword(name) => plan.add(BytesOp(byte_spec(keyword)))
      "bsize" => {
        let v = required_value(keyword)
        plan.add(Size(bound(v.text, 2147483647, v.location)))
      }
      "reference" | "metadata" => ignore(required_value(keyword))
      "content" => {
        let token = required_value(keyword)
        let negated = token.text.has_prefix("!")
        let value : @rules.Token = if negated {
          {
            text: token.text[1:].trim().to_owned(),
            location: { ..token.location, column: token.location.column + 1, },
          }
        } else {
          token
        }
        plan.add(
          Literal({
            bytes: @rules.decode_content(value),
            negated,
            location: keyword.location,
            nocase: false,
            explicit_fast: false,
            slice: None,
            starts: false,
            ends: false,
            offset: None,
            depth: None,
            distance: None,
            within: None,
          }),
        )
      }
      "offset"
      | "depth"
      | "distance"
      | "within"
      | "nocase"
      | "fast_pattern"
      | "startswith"
      | "endswith"
      | "rawbytes" => plan.modify(keyword)
      name => {
        if name == "target" &&
          target is Some(first) &&
          required_value(keyword).text == first {
          continue
        }
        if singletons.contains(name) {
          raise @rules.Invalid(keyword.location, "duplicate keyword '\{name}'")
        }
        singletons[name] = ()
        match name {
          "threshold" | "detection_filter" => {
            if threshold is Some(_) {
              raise @rules.Invalid(
                keyword.location,
                "only one threshold is allowed",
              )
            }
            threshold = Some(parse_threshold(keyword))
          }
          "target" => {
            let v = required_value(keyword)
            if !(v.text is ("src_ip" | "dest_ip")) {
              raise @rules.Invalid(
                v.location,
                "target must be src_ip or dest_ip",
              )
            }
            target = Some(v.text)
          }
          "noalert" => {
            require_flag(keyword)
            flow.silent = true
          }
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
          "flow" => flow.parse(required_value(keyword))
          _ if is_field(name) => fields.push(field(keyword))
          _ => raise @rules.Invalid(keyword.location, "unhandled keyword")
        }
      }
    }
  }
  {
    header,
    action: rule.header.action.text,
    target,
    programs: plan.finish(),
    fields,
    flow,
    threshold,
    alert: { sid, gid, rev, msg, category, severity, matches: [], },
  }
}

///|
fn CompiledRule::anchor(
  self : CompiledRule,
  index : Int32,
) -> (String, @prefilter.Pattern)? {
  let mut longest : (String, @prefilter.Pattern)? = None
  let mut length = 0
  for group in self.programs {
    for op in group.ops {
      if op is Literal(c) && !c.negated {
        let pattern : @prefilter.Pattern = {
          bytes: c.slice.unwrap_or(c.bytes),
          nocase: c.nocase,
          rule_index: index,
        }
        if c.explicit_fast {
          return Some((group.name, pattern))
        }
        if c.bytes.length() > length {
          longest = Some((group.name, pattern))
          length = c.bytes.length()
        }
      }
    }
  }
  longest
}

///|
pub fn CompiledRule::fast_pattern(
  self : CompiledRule,
  rule_index : Int32,
) -> @prefilter.Pattern? {
  self.anchor(rule_index).map(pair => pair.1)
}
