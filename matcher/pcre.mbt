///|
priv struct Regex {
  location : @rules.Location
  pattern : @rx.Pattern
  negated : Bool
  relative : Bool
  override_limit : Bool
  buffer : String?
}

///|
fn regex_flag(c : Char) -> String? {
  match c {
    'U' => Some("http.uri")
    'I' => Some("http.uri.raw")
    'P' => Some("http.request_body")
    'Q' => Some("http.response_body")
    'H' => Some("http.header")
    'D' => Some("http.header.raw")
    'M' => Some("http.method")
    'C' => Some("http.cookie")
    'S' => Some("http.stat_code")
    'Y' => Some("http.stat_msg")
    'V' => Some("http.user_agent")
    'W' => Some("http.host")
    _ => None
  }
}

///|
fn regex_value(token : @rules.Token) -> Regex raise @rx.RegexError {
  let text = token.text.trim()
  let raw = if text.has_prefix("!") { text[1:].trim_start() } else { text }
  guard raw.length() >= 4 && raw.has_prefix("\"") && raw.has_suffix("\"") else {
    raise @rx.Syntax(0, "expected a quoted /expression/flags")
  }
  let inner = raw[1:raw.length() - 1]
  let source = if inner.has_prefix("!") { inner[1:] } else { inner }
  guard source.has_prefix("/") && source.rev_find("/") is Some(end) && end > 0 else {
    raise @rx.Syntax(0, "missing / delimiters")
  }
  let flags = StringBuilder()
  let mut buffer = None
  let mut relative = false
  let mut override_limit = false
  for c in source[end + 1:] {
    if regex_flag(c) is Some(name) {
      if buffer is Some(_) {
        raise @rx.Syntax(end, "conflicting PCRE buffer flags")
      }
      buffer = Some(name)
    } else {
      match c {
        'R' => relative = true
        'B' => ()
        'O' => override_limit = true
        'i' | 's' | 'm' | 'x' | 'A' | 'E' | 'G' => flags.write_char(c)
        _ => raise @rx.Unsupported(end, "modifier \{c}")
      }
    }
  }
  let pattern = @rx.compile(source[1:end].to_owned(), flags=flags.to_string())
  {
    location: token.location,
    pattern,
    negated: text.has_prefix("!") || inner.has_prefix("!"),
    relative,
    override_limit,
    buffer,
  }
}

///|
fn Builder::regex(
  self : Builder,
  token : @rules.Token,
) -> Unit raise @rules.ParseError {
  let re = regex_value(token) catch {
    @rx.Unsupported(i, why) | @rx.Syntax(i, why) =>
      raise @rules.Invalid(token.location, "pcre byte \{i}: \{why}")
    @rx.Limit => raise @rules.Invalid(token.location, "pcre compile limit")
    @rx.CalloutAborted(_) =>
      raise @rules.Invalid(token.location, "pcre callout aborted")
  }
  self.add(Regular(re))
  if re.buffer is Some(name) {
    // In our HTTP decoder file.data is the uncompressed response body.
    // A legacy Q selector after file_data stays on that view for /R.
    if name == "http.response_body" && self.active == "file.data" {
      return
    }
    if self.active != "payload" && self.active != name {
      raise @rules.Invalid(
        token.location,
        "PCRE buffer conflicts with sticky buffer",
      )
    }
    self.clauses[self.clauses.length() - 1].name = name
  }
}

///|
fn Regex::search(
  self : Regex,
  data : Bytes,
  state : Position,
  from : Int32,
  ctx : Evaluation,
) -> Choice? {
  let base = if self.relative { state.cursor } else { 0 }
  let (result, cost) = self.pattern.search_counted(
    data[base:],
    (from - base).max(0),
    // O may relax only the optional per-expression limit. The caller's
    // packet budget and any in-pattern limits always remain in force.
    if self.override_limit {
      ctx.left
    } else {
      ctx.left.min(ctx.regex_limit)
    },
    ctx.depth,
  ) catch {
    _ => {
      ctx.stopped = true
      return None
    }
  }
  ignore(ctx.spend(cost))
  match result {
    Some(_) if self.negated => None
    Some((a, b)) => {
      // A subroutine in lookaround can use \K to report a start past
      // the end. Keep the cursor and an empty packet span at that end.
      if a > b && ctx.steps is Some(_) {
        ctx.log("[pcre] raw offsets (\{a + base},\{b + base})")
      }
      let left = a.min(b) + base
      // A lookbehind can also reset the start before the search cursor.
      // Retrying a later condition must always move the search forward.
      let retry = left.max(from)
      let next = if retry < data.length() { Some(retry + 1) } else { None }
      Some(found(state, left, b + base, next))
    }
    None if self.negated => Some(advance(state))
    None => None
  }
}
