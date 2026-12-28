///|
/// Sticky selectors affect subsequent operations. Legacy keywords below
/// redirect just the preceding literal and leave the active selector intact.
fn sticky_buffer(name : String) -> String? {
  match name {
    "http.method"
    | "http.uri"
    | "http.uri.raw"
    | "http.header"
    | "http.header.raw"
    | "http.host"
    | "http.host.raw"
    | "http.header_names"
    | "http.user_agent"
    | "http.cookie"
    | "http.request_body"
    | "http.response_body"
    | "http.protocol"
    | "http.stat_code"
    | "http.stat_msg"
    | "http.content_type"
    | "http.content_len"
    | "http.request_line"
    | "http.response_line"
    | "http.referer"
    | "http.accept"
    | "http.start"
    | "http.accept_lang"
    | "http.accept_enc"
    | "file.data"
    | "http.connection"
    | "http.location"
    | "http.server"
    | "dns.query"
    | "tls.sni"
    | "tls.certs"
    | "tls.cert_serial"
    | "tls.cert_subject"
    | "tls.cert_issuer"
    | "tls.cert_fingerprint"
    | "ja3.string"
    | "ja3.hash"
    | "ja3s.hash"
    | "ja3s.string"
    | "ja4.hash" => Some(name)
    "tls_cert_serial" => Some("tls.cert_serial")
    "tls_cert_subject" => Some("tls.cert_subject")
    "tls_cert_issuer" => Some("tls.cert_issuer")
    "tls_cert_fingerprint" => Some("tls.cert_fingerprint")
    "tls_sni" => Some("tls.sni")
    "ja3s_hash" => Some("ja3s.hash")
    "ja3s_string" => Some("ja3s.string")
    "ja3_hash" => Some("ja3.hash")
    "ja3_string" => Some("ja3.string")
    "dns_query" => Some("dns.query")
    "http_protocol" => Some("http.protocol")
    "http_header_names" => Some("http.header_names")
    "http_content_len" => Some("http.content_len")
    "http_content_type" => Some("http.content_type")
    "http_accept" => Some("http.accept")
    "http_accept_lang" => Some("http.accept_lang")
    "http_accept_enc" => Some("http.accept_enc")
    "http_connection" => Some("http.connection")
    "http_referer" => Some("http.referer")
    "http_start" => Some("http.start")
    "http_request_line" => Some("http.request_line")
    "http_response_line" => Some("http.response_line")
    "file_data" => Some("file.data")
    "pkt_data" => Some("payload")
    _ => None
  }
}

///|
fn legacy_buffer(name : String) -> String? {
  match name {
    "http_method" => Some("http.method")
    "http_uri" => Some("http.uri")
    "http_raw_uri" => Some("http.uri.raw")
    "http_header" => Some("http.header")
    "http_raw_header" => Some("http.header.raw")
    "http_host" => Some("http.host")
    "http_raw_host" => Some("http.host.raw")
    "http_user_agent" => Some("http.user_agent")
    "http_cookie" => Some("http.cookie")
    "http_server_body" => Some("http.response_body")
    "http_client_body" => Some("http.request_body")
    "http_stat_code" => Some("http.stat_code")
    "http_stat_msg" => Some("http.stat_msg")
    _ => None
  }
}

///|
priv enum Operation {
  Literal(Content)
  Regular(Regex)
  Size(Bound)
  Query(String, (Bytes) -> Bool)
  BytesOp(ByteSpec)
}

///|
priv struct Program {
  name : String
  ops : Array[Operation]
}

///|
priv struct Clause {
  mut name : String
  fresh : Bool
  op : Operation
}

///|
priv struct Builder {
  mut active : String
  mut pending : @rules.Location?
  clauses : Array[Clause]
  modifiers : Map[String, Unit]
}

///|
fn builder() -> Builder {
  { active: "payload", pending: None, clauses: [], modifiers: Map([]), }
}

///|
fn Builder::check_selector(self : Builder) -> Unit raise @rules.ParseError {
  if self.pending is Some(loc) {
    raise @rules.Invalid(loc, "empty buffer selection '\{self.active}'")
  }
}

///|
fn Builder::select(
  self : Builder,
  name : String,
  loc : @rules.Location,
) -> Unit raise @rules.ParseError {
  self.check_selector()
  self.active = name
  self.pending = Some(loc)
}

///|
fn Builder::add(self : Builder, op : Operation) -> Unit {
  self.clauses.push({ name: self.active, fresh: self.pending is Some(_), op, })
  if op is Literal(_) {
    self.modifiers.clear()
  }
  self.pending = None
}

///|
/// Content modifiers may follow PCRE, size and availability checks. Never
/// search backwards through a sticky buffer boundary.
fn Builder::last_literal(self : Builder) -> Clause? {
  for i = self.clauses.length() - 1; i >= 0; i = i - 1 {
    let c = self.clauses[i]
    if c.op is Literal(_) {
      return Some(c)
    }
    if c.fresh {
      return None
    }
    match c.op {
      Size(_) => ()
      Regular(_) if c.name == self.active => ()
      BytesOp(b) if b.kind is Present(_) => ()
      _ => return None
    }
  }
  None
}

///|
fn Builder::modify(
  self : Builder,
  key : @rules.Keyword,
) -> Unit raise @rules.ParseError {
  guard self.pending is None &&
    self.last_literal() is Some(clause) &&
    clause.op is Literal(content) else {
    raise @rules.Invalid(key.location, "'\{key.name}' must follow content")
  }
  if self.modifiers.contains(key.name) {
    raise @rules.Invalid(
      key.location,
      "duplicate content modifier '\{key.name}'",
    )
  }
  self.modifiers[key.name] = ()
  if legacy_buffer(key.name) is Some(name) {
    require_flag(key)
    if clause.name != "payload" || self.modifiers.contains("rawbytes") {
      raise @rules.Invalid(key.location, "conflicting buffer modifiers")
    }
    clause.name = name
  } else if key.name == "rawbytes" {
    require_flag(key)
    if clause.name != "payload" {
      raise @rules.Invalid(key.location, "rawbytes requires payload")
    }
  } else {
    content.apply(key)
  }
}

///|
fn Builder::finish(self : Builder) -> Array[Program] raise @rules.ParseError {
  self.check_selector()
  let groups : Array[Program] = []
  let mut saw_fast = false
  let mut previous = false
  let vars : Map[String, Unit] = Map([])
  for clause in self.clauses {
    if clause.fresh || groups.last().map(g => g.name) != Some(clause.name) {
      // A transaction can supply byte variables across its HTTP views.
      // Cursors and relative-match validation still restart per selection.
      if !(clause.name.has_prefix("http.") &&
        groups.last() is Some(prev) &&
        prev.name.has_prefix("http.")) {
        vars.clear()
      }
      groups.push({ name: clause.name, ops: [], })
      previous = false
    }
    match clause.op {
      BytesOp(b) => previous = b.validate(vars) || previous
      Regular(re) => {
        if re.relative && !previous && clause.name == "payload" {
          raise @rules.Invalid(
            re.location,
            "relative pcre requires a preceding match in this buffer",
          )
        }
        previous = previous || !re.negated
      }
      Size(_) | Query(_, _) => ()
      Literal(content) => {
        content.validate()
        for
          arg in [
            content.offset,
            content.depth,
            content.within,
            content.distance,
          ] {
          if arg is Some(value) {
            value.check(vars, content.location)
          }
        }
        if content.explicit_fast {
          if saw_fast {
            raise @rules.Invalid(
              content.location,
              "multiple fast_pattern modifiers in one rule",
            )
          }
          saw_fast = true
        }
        previous = previous || !content.negated
      }
    }
    groups[groups.length() - 1].ops.push(clause.op)
  }
  groups
}
