///|
struct Engine {
  rules : Array[CompiledRule]
  prefilter : @prefilter.Index
  fallback : Array[Int32]
}

///|
pub fn Engine::from_rules(rules : ArrayView[CompiledRule]) -> Engine {
  let patterns = []
  let fallback = []
  for i, rule in rules {
    match rule.fast_pattern(i) {
      Some(pattern) => patterns.push(pattern)
      None => fallback.push(i)
    }
  }
  {
    rules: rules.to_owned(),
    prefilter: @prefilter.Index::new(patterns),
    fallback,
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
  let packet = event.packet
  let src = packet_ip(packet.src_ip, 1)
  let dest = packet_ip(packet.dest_ip, 2)
  for port in [packet.src_port, packet.dest_port] {
    if port is Some(value) && (value < 0 || value > 65535) {
      raise @rules.Invalid(
        { line: 1, column: 1, },
        "packet port must be within 0..65535",
      )
    }
  }
  let protocol = match packet.protocol {
    Tcp => "tcp"
    Udp => "udp"
    Icmp => "icmp"
    Icmpv6 => "icmpv6"
  }
  let candidates = self.prefilter.candidates(packet.payload)
  for index in self.fallback {
    candidates.push(index)
  }
  if !self.fallback.is_empty() {
    candidates.sort()
  }
  let alerts = []
  for index in candidates {
    if self.rules[index].inspect_one(event, protocol, src, dest) is Some(alert) {
      if alert.action == "pass" {
        return []
      }
      alerts.push(alert)
    }
  }
  alerts
}
