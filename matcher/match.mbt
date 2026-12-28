///|
priv struct MatchPath {
  span : @packet.Span
  previous : MatchPath?
}

///|
fn bytes_match(
  payload : Bytes,
  start : Int32,
  pattern : Bytes,
  nocase : Bool,
) -> Bool {
  for i in 0..<pattern.length() {
    let a = payload[start + i]
    let b = pattern[i]
    if a != b &&
      (!nocase || @prefilter.fold_ascii(a) != @prefilter.fold_ascii(b)) {
      return false
    }
  }
  true
}

///|
priv struct Position {
  cursor : Int32
  path : MatchPath?
  locals : Map[String, Int64]
}

///|
priv struct Choice {
  state : Position
  next : Int32?
}

///|
priv struct Attempt {
  step : Int32
  state : Position
  from : Int32
}

///|
fn found(state : Position, start : Int32, end : Int32, next : Int32?) -> Choice {
  let path = { span: { start, end, }, previous: state.path, }
  { state: { ..state, cursor: end, path: Some(path), }, next, }
}

///|
fn advance(state : Position) -> Choice {
  { state, next: None, }
}

///|
fn Content::search(
  self : Content,
  data : Bytes,
  state : Position,
  from : Int32,
  ctx : Evaluation,
) -> Choice? {
  let relative = self.distance is Some(_) || self.within is Some(_)
  let delta = state.window(
    if relative {
      self.distance
    } else {
      self.offset
    },
    0,
  )
  let width = state.window(
    if relative {
      self.within
    } else {
      self.depth
    },
    2147483647,
  )
  if delta < -2147483648 ||
    delta > 2147483647 ||
    width < 0 ||
    width > 2147483647 ||
    (!relative && delta < 0) {
    return None
  }
  let start = if relative { state.cursor.to_int64() + delta } else { delta }
  let left = start.max(0).min(2147483647).to_int()
  let right = (start + width).min(data.length().to_int64()).max(0).to_int()
  let size = self.bytes.length()
  let last = if self.starts { (right - size).min(0) } else { right - size }
  let first = if self.ends {
    from.max(left).max(data.length() - size)
  } else {
    from.max(left)
  }
  if first <= last {
    for at in first..<=last {
      if at > first && (at - first) % 64 == 0 && !ctx.spend(1) {
        return None
      }
      if bytes_match(data, at, self.bytes, self.nocase) {
        if self.negated {
          return None
        }
        return Some(
          found(
            state,
            at,
            at + size,
            if at < last {
              Some(at + 1)
            } else {
              None
            },
          ),
        )
      }
    }
  }
  if self.negated {
    Some(advance(state))
  } else {
    None
  }
}

///|
fn Operation::apply(
  self : Operation,
  data : Bytes,
  state : Position,
  from : Int32,
  ctx : Evaluation,
) -> Choice? {
  match self {
    Regular(re) => re.search(data, state, from, ctx)
    BytesOp(b) => b.apply(data, state)
    Query(_, test_buffer) =>
      if test_buffer(data) {
        Some(advance(state))
      } else {
        None
      }
    Size(condition) =>
      if condition.accept(data.length()) {
        Some(advance(state))
      } else {
        None
      }
    Literal(c) => c.search(data, state, from, ctx)
  }
}

///|
priv struct ProgramMatch {
  spans : Array[@packet.Span]
  locals : Map[String, Int64]
}

///|
/// Only an unresolved alternative needs a stack slot. State is immutable so
/// failing a relative condition cannot change a retry's cursor or earlier spans.
fn Program::evaluate(
  self : Program,
  data : Bytes,
  ctx : Evaluation,
  locals : Map[String, Int64],
) -> ProgramMatch? {
  let initial : Position = { cursor: 0, path: None, locals, }
  let stack : Array[Attempt] = [{ step: 0, state: initial, from: 0, }]
  while stack.pop() is Some(attempt) {
    let i = attempt.step
    if !ctx.spend(1) {
      return None
    }
    let result = self.ops[i].apply(data, attempt.state, attempt.from, ctx)
    ctx.step(self, attempt, result)
    if ctx.stopped {
      return None
    }
    guard result is Some(choice) else { continue }
    if i + 1 == self.ops.length() {
      let spans = []
      let mut link = choice.state.path
      while link is Some(path) {
        spans.push(path.span)
        link = path.previous
      }
      return Some({ spans: spans.rev(), locals: choice.state.locals, })
    }
    if choice.next is Some(from) {
      stack.push({ ..attempt, from, })
    }
    stack.push({ step: i + 1, state: choice.state, from: 0, })
  }
  None
}

///|
fn Program::match_buffer(
  self : Program,
  event : @packet.Event,
  ctx : Evaluation,
  locals : Map[String, Int64],
) -> (Int32, ProgramMatch)? {
  if event.buffer(self.name) is Some(primary) {
    if self.evaluate(primary, ctx, locals) is Some(hit) {
      return Some((0, hit))
    }
  }
  if event.alternatives.get(self.name) is Some(others) {
    for i, data in others {
      if self.evaluate(data, ctx, locals) is Some(hit) {
        return Some((i + 1, hit))
      }
    }
  }
  if event.buffer(self.name) is None && ctx.steps is Some(_) {
    ctx.log("[missing] " + self.name)
  }
  None
}

///|
/// Each match is local to the correspondingly indexed buffer. The action
/// describes the rule only. Inspecting packets never modifies network traffic.
#derive(Debug)
pub(all) struct Finding {
  alert : @packet.Alert
  action : String
  target : String?
  buffers : Array[String]
  instances : Array[Int32]
}

///|
fn CompiledRule::inspect_one(
  self : CompiledRule,
  event : @packet.Event,
  protocol : String,
  src_ip : @rules.Ip,
  dest_ip : @rules.Ip,
  bits : Map[String, Unit],
  ctx : Evaluation,
) -> Finding? {
  let packet = event.packet
  let failed = self.header.rejection(
    protocol,
    event.app_protocol,
    src_ip,
    packet.src_port,
    dest_ip,
    packet.dest_port,
  )
  ctx.header(failed)
  if failed is Some(_) {
    return None
  }
  if !self.flow.accept(event, bits) {
    ctx.log("[fail] flow/flowbits")
    return None
  }
  if self.flow.uses_state() {
    ctx.log("[ok] flow/flowbits")
  }
  for field in self.fields {
    let ok = field.matches(event)
    if ctx.steps is Some(_) {
      let name = match field {
        TcpFlags(_) => "flags"
        Numeric(name, _) => name
      }
      ctx.log((if ok { "[ok] " } else { "[fail] " }) + name)
    }
    if !ok {
      return None
    }
  }
  let matches = []
  let buffers = []
  let instances = []
  let mut locals = Map([])
  for group in self.programs {
    guard group.match_buffer(event, ctx, locals) is Some((instance, hit)) else {
      return None
    }
    locals = hit.locals
    for span in hit.spans {
      matches.push(span)
      buffers.push(group.name)
      instances.push(instance)
    }
  }
  Some({
    alert: { ..self.alert, matches, },
    action: self.action,
    target: self.target,
    buffers,
    instances,
  })
}

///|
/// Evaluate one isolated packet using caller-resolved addresses. For a series
/// of events retain an Engine to preserve flow bits and threshold windows.
pub fn CompiledRule::inspect_packet(
  self : CompiledRule,
  packet : @packet.Packet,
  protocol : String,
  src_ip : @rules.Ip,
  dest_ip : @rules.Ip,
) -> @packet.Alert? {
  if self.flow.silent || self.action == "pass" {
    return None
  }
  if self.flow.uses_state() || self.threshold is Some(_) {
    let single = Engine::from_rules([self])
    let result = single.scan_resolved(
      packet.decode(),
      protocol,
      src_ip,
      dest_ip,
      None,
      None,
    ) catch {
      _ => return None
    }
    return result.get(0).map(f => f.alert)
  }
  let views = [
    for group in self.programs if group.name.contains("|") => group.name
  ]
  self
  .inspect_one(
    project(packet.decode(), views),
    protocol,
    src_ip,
    dest_ip,
    Map([]),
    evaluation(None, 350000, 64),
  )
  .map(f => f.alert)
}
