///|
priv struct BitOperation {
  action : String
  names : Array[String]
}

///|
priv struct FlowSpec {
  mut direction : Bool?
  mut established : Bool?
  mut silent : Bool
  bits : Array[BitOperation]
}

///|
fn flow_spec() -> FlowSpec {
  { direction: None, established: None, silent: false, bits: [], }
}

///|
fn FlowSpec::uses_state(self : FlowSpec) -> Bool {
  self.direction is Some(_) ||
  self.established is Some(_) ||
  !self.bits.is_empty()
}

///|
fn FlowSpec::parse(
  self : FlowSpec,
  v : @rules.Token,
) -> Unit raise @rules.ParseError {
  let mut status = false
  let seen : Map[String, Unit] = Map([])
  for part in v.text.split(",") {
    let word = part.trim().to_owned()
    if seen.contains(word) {
      raise @rules.Invalid(v.location, "duplicate flow option")
    }
    seen[word] = ()
    match word {
      "to_server" | "to_client" | "from_server" | "from_client" => {
        if self.direction is Some(_) {
          raise @rules.Invalid(v.location, "conflicting flow directions")
        }
        self.direction = Some(word is ("to_server" | "from_client"))
      }
      "established" | "not_established" | "stateless" => {
        if status {
          raise @rules.Invalid(v.location, "conflicting connection states")
        }
        status = true
        if word != "stateless" {
          self.established = Some(word == "established")
        }
      }
      "no_stream" | "no_frag" => ()
      _ => raise @rules.Invalid(v.location, "unsupported flow option '\{word}'")
    }
  }
}

///|
fn FlowSpec::bit(
  self : FlowSpec,
  v : @rules.Token,
) -> Unit raise @rules.ParseError {
  let args = v.text.split(",").map(s => s.trim().to_owned()).collect()
  match args {
    ["noalert"] => self.silent = true
    [action, list] if action
      is ("set" | "unset" | "toggle" | "isset" | "isnotset") => {
      let names = list.split("|").map(n => n.trim().to_owned()).collect()
      if names.length() > 1 && !(action is ("isset" | "isnotset")) {
        raise @rules.Invalid(v.location, "OR lists require a flowbits check")
      }
      for name in names {
        if name.is_empty() {
          raise @rules.Invalid(v.location, "empty flowbit")
        }
        for c in name {
          if !(c is ('a'..<='z' | 'A'..<='Z' | '0'..<='9' | '_' | '.' | '-')) {
            raise @rules.Invalid(v.location, "invalid flowbit name")
          }
        }
      }
      self.bits.push({ action, names, })
    }
    _ => raise @rules.Invalid(v.location, "invalid flowbits operation")
  }
}

///|
fn FlowSpec::accept(
  self : FlowSpec,
  event : @packet.Event,
  bits : Map[String, Unit],
) -> Bool {
  if self.direction is Some(_) && self.direction != event.to_server {
    return false
  }
  if self.established is Some(_) && self.established != event.established {
    return false
  }
  for op in self.bits {
    if op.action is ("isset" | "isnotset") {
      let required = op.action == "isset"
      if !op.names.any(n => bits.contains(n) == required) {
        return false
      }
    }
  }
  true
}

///|
/// Mutate the connection only after all packet and buffer predicates pass.
fn FlowSpec::commit(self : FlowSpec, bits : Map[String, Unit]) -> Unit {
  for op in self.bits {
    let key = op.names[0]
    match op.action {
      "set" => bits[key] = ()
      "unset" => bits.remove(key)
      "toggle" =>
        if bits.contains(key) {
          bits.remove(key)
        } else {
          bits[key] = ()
        }
      _ => ()
    }
  }
}

///|
priv enum Phase {
  New
  Syn
  SynAck
  Established
}

///|
priv struct Connection {
  client : String
  bits : Map[String, Unit]
  mut phase : Phase
  mut client_seen : Bool
  mut server_seen : Bool
  mut client_fin : Bool
  mut server_fin : Bool
}

///|
fn endpoint(ip : @rules.Ip, port : Int32?) -> String {
  ip.words.map(n => n.to_string()).join(".") +
  ":" +
  port.unwrap_or(-1).to_string()
}

///|
/// Explicit decoder metadata takes precedence. With a partial capture, TCP
/// establishment is unknown until either the handshake or a decoder confirms it.
fn Engine::observe(
  self : Engine,
  event : @packet.Event,
  src : @rules.Ip,
  dest : @rules.Ip,
) -> (@packet.Event, Map[String, Unit]) {
  let p = event.packet
  let a = endpoint(src, p.src_port)
  let b = endpoint(dest, p.dest_port)
  let key = p.protocol.name() + (if a < b { a + "/" + b } else { b + "/" + a })
  let flags = event.flags.unwrap_or(0)
  let tcp = p.protocol == Tcp
  let syn = tcp && (flags & 2) != 0
  let ack = (flags & 16) != 0
  let initial = syn && !ack
  let conn = match self.flows.get(key) {
    Some(existing) if !initial => existing
    _ => {
      self.flows.remove(key)
      if self.flows.length() >= self.flow_limit &&
        self.flows.keys().next() is Some(first) {
        self.flows.remove(first)
      }
      let to_server = event.to_server.unwrap_or(!(syn && ack))
      let c : Connection = {
        client: if to_server {
          a
        } else {
          b
        },
        bits: Map([]),
        phase: if initial {
          Syn
        } else {
          New
        },
        client_seen: false,
        server_seen: false,
        client_fin: false,
        server_fin: false,
      }
      self.flows[key] = c
      c
    }
  }
  let to_server = event.to_server.unwrap_or(a == conn.client)
  if to_server {
    conn.client_seen = true
  } else {
    conn.server_seen = true
  }
  if event.established == Some(true) ||
    (!tcp && conn.client_seen && conn.server_seen) {
    conn.phase = Established
  } else if syn && ack && !to_server && conn.phase is Syn {
    conn.phase = SynAck
  } else if !syn && ack && to_server && conn.phase is SynAck {
    conn.phase = Established
  }
  let established = match event.established {
    Some(v) => Some(v)
    None =>
      match conn.phase {
        Established => Some(true)
        New if tcp => None
        _ => Some(false)
      }
  }
  if tcp && (flags & 1) != 0 {
    if to_server {
      conn.client_fin = true
    } else {
      conn.server_fin = true
    }
  }
  if tcp && ((flags & 4) != 0 || (conn.client_fin && conn.server_fin)) {
    self.flows.remove(key)
  }
  ({ ..event, to_server: Some(to_server), established, }, conn.bits)
}

///|
pub fn Engine::clear_flows(self : Engine) -> Unit {
  self.flows.clear()
  self.windows.clear()
}

///|
pub fn Engine::flow_count(self : Engine) -> Int32 {
  self.flows.length()
}
