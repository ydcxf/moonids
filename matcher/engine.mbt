///|
struct Engine {
  rules : Array[CompiledRule]
  indexes : Map[String, @prefilter.Index]
  derived : Array[String]
  fallback : Array[Int32]
  flows : Map[String, Connection]
  windows : Map[String, Window]
  timed : Bool
  stateful : Bool
  flow_limit : Int32
  regex_limit : Int32
  match_limit : Int32
  depth_limit : Int32
  limited : Array[UInt32]
}

///|
pub fn Engine::from_rules(
  rules : ArrayView[CompiledRule],
  flow_limit~ : Int32 = 65536,
  match_limit~ : Int32 = 350000,
  regex_limit~ : Int32 = 2147483647,
  depth_limit~ : Int32 = 64,
) -> Engine {
  let patterns : Map[String, Array[@prefilter.Pattern]] = Map([])
  let fallback = []
  let views : Map[String, Unit] = Map([])
  for i, rule in rules {
    for group in rule.programs {
      if group.name.contains("|") {
        views[group.name] = ()
      }
    }
    match rule.anchor(i) {
      Some((name, pattern)) =>
        if patterns.get(name) is Some(entries) {
          entries.push(pattern)
        } else {
          patterns[name] = [pattern]
        }
      None => fallback.push(i)
    }
  }
  let indexes = Map([])
  for name, entries in patterns {
    indexes[name] = @prefilter.Index::new(entries)
  }
  {
    rules: rules.to_owned(),
    indexes,
    derived: views.keys().collect(),
    fallback,
    flows: Map([]),
    windows: Map([]),
    timed: rules.any(r => r.threshold is Some(_)),
    stateful: rules.any(r => r.flow.uses_state()),
    flow_limit: flow_limit.max(1),
    match_limit: match_limit.max(1),
    regex_limit: regex_limit.max(1),
    depth_limit: depth_limit.max(1),
    limited: [],
  }
}

///|
pub fn Engine::rule_count(self : Engine) -> Int32 {
  self.rules.length()
}

///|
fn packet_ip(
  text : String,
  column : Int32,
) -> @rules.Ip raise @rules.ParseError {
  @rules.parse_ip({ text, location: { line: 1, column, }, })
}

///|
/// Match one decoded packet and return one alert per matching rule, in rule order.
pub fn Engine::inspect(
  self : Engine,
  packet : @packet.Packet,
) -> Array[@packet.Alert] raise @rules.ParseError {
  self.inspect_event(packet.decode()).map(f => f.alert)
}

///|
pub fn Engine::inspect_event(
  self : Engine,
  event : @packet.Event,
) -> Array[Finding] raise @rules.ParseError {
  self.scan(event, None, None)
}

///|
fn Engine::scan(
  self : Engine,
  event : @packet.Event,
  target : Int32?,
  lines : Array[String]?,
) -> Array[Finding] raise @rules.ParseError {
  self.limited.clear()
  let packet = event.packet
  let src = packet_ip(packet.src_ip, 1)
  let dest = packet_ip(packet.dest_ip, 2)
  let protocol = match packet.protocol {
    Tcp => "tcp"
    Udp => "udp"
    Icmp => "icmp"
    Icmpv6 => "icmpv6"
  }
  self.scan_resolved(event, protocol, src, dest, target, lines)
}

///|
fn Engine::scan_resolved(
  self : Engine,
  event : @packet.Event,
  protocol : String,
  src : @rules.Ip,
  dest : @rules.Ip,
  target : Int32?,
  lines : Array[String]?,
) -> Array[Finding] raise @rules.ParseError {
  let packet = event.packet
  let time = if self.timed {
    guard seconds_utc(packet.timestamp) is Some(t) else {
      raise @rules.Invalid(
        { line: 1, column: 1, },
        "invalid packet timestamp for threshold",
      )
    }
    t
  } else {
    0L
  }
  for port in [packet.src_port, packet.dest_port] {
    if port is Some(value) && (value < 0 || value > 65535) {
      raise @rules.Invalid(
        { line: 1, column: 1, },
        "packet port must be within 0..65535",
      )
    }
  }
  let (event, bits) = if self.stateful {
    self.observe(event, src, dest)
  } else {
    (event, Map([]))
  }
  let event = project(event, self.derived)
  let candidates = self.fallback.copy()
  for name, index in self.indexes {
    if event.buffer(name) is Some(data) {
      candidates.append(index.candidates(data))
    }
    if event.alternatives.get(name) is Some(others) {
      for data in others {
        candidates.append(index.candidates(data))
      }
    }
  }
  if target is Some(i) {
    candidates.push(i)
  }
  candidates.sort()
  let alerts = []
  for passes in [true, false] {
    let mut previous = -1
    for index in candidates {
      if index == previous {
        continue
      }
      previous = index
      let rule = self.rules[index]
      if (rule.action == "pass") != passes {
        continue
      }
      let selected = target == Some(index)
      let ctx = evaluation(
        if selected {
          lines
        } else {
          None
        },
        self.match_limit,
        self.depth_limit,
        regex_limit=self.regex_limit,
      )
      let finding = rule.inspect_one(event, protocol, src, dest, bits, ctx)
      if ctx.stopped {
        self.limited.push(rule.id())
        if selected {
          ctx.log("[limit] sid \{rule.id()} aborted")
        }
        continue
      }
      if finding is Some(alert) {
        rule.flow.commit(bits)
        if passes {
          if lines is Some(trace) {
            trace.push(
              if selected {
                "[pass] sid \{rule.id()}"
              } else {
                "[skip] pass sid \{rule.id()}"
              },
            )
          }
          return []
        }
        if !self.allow_alert(rule, src, dest, time) {
          if selected {
            ctx.log("[skip] threshold")
          }
          continue
        }
        if selected {
          ctx.log(
            if rule.flow.silent {
              "[noalert] sid \{rule.id()}"
            } else {
              "[alert] sid \{rule.id()}"
            },
          )
        }
        if !rule.flow.silent {
          alerts.push(alert)
        }
      }
    }
  }
  alerts
}

///|
/// Compute each transformed buffer once for all indexes and matching rules.
/// The caller may reuse the same event with a different engine.
fn project(event : @packet.Event, names : Array[String]) -> @packet.Event {
  if names.is_empty() {
    return event
  }
  let buffers = event.buffers.copy()
  let alternatives = event.alternatives.copy()
  for name in names {
    let list = event.values(name)
    if list.get(0) is Some(primary) {
      buffers[name] = primary
      if list.length() > 1 {
        alternatives[name] = list[1:].to_owned()
      }
    }
  }
  { ..event, buffers, alternatives, }
}
