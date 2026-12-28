///|
struct CompiledHeader {
  protocol : String
  src_ip : Selector[Network]
  src_port : Selector[PortRange]
  dest_ip : Selector[Network]
  dest_port : Selector[PortRange]
  direction : Direction
}

///|
pub fn compile_header(
  header : Header,
  vars : Variables,
) -> CompiledHeader raise ParseError {
  if !supports_action(header.action.text) {
    raise Invalid(
      header.action.location,
      "unsupported action '\{header.action.text}'",
    )
  }
  let protocol = header.protocol.text
  if !supports_protocol(protocol) {
    raise Invalid(
      header.protocol.location,
      "unsupported protocol '\{protocol}'",
    )
  }
  let src_ip = read_selector(header.src_ip, vars.ips, [], parse_network, 0)
  let dest_ip = read_selector(header.dest_ip, vars.ips, [], parse_network, 0)
  let src_port = read_selector(
    header.src_port,
    vars.ports,
    [],
    parse_port_range,
    0,
  )
  let dest_port = read_selector(
    header.dest_port,
    vars.ports,
    [],
    parse_port_range,
    0,
  )
  {
    protocol: if protocol == "tcp-pkt" {
      "tcp"
    } else {
      protocol
    },
    src_ip,
    src_port,
    dest_ip,
    dest_port,
    direction: header.direction,
  }
}

///|
fn port_matches(selector : Selector[PortRange], port : Int32?) -> Bool {
  match (selector, port) {
    (Any, _) => true
    (_, None) => false
    (_, Some(number)) =>
      selector.matches(range => number >= range.low && number <= range.high)
  }
}

///|
pub fn supports_action(name : String) -> Bool {
  name is ("alert" | "pass" | "drop" | "reject")
}

///|
pub fn supports_protocol(name : String) -> Bool {
  name
  is ("ip"
  | "tcp"
  | "tcp-pkt"
  | "udp"
  | "icmp"
  | "icmpv6"
  | "http"
  | "dns"
  | "tls")
}

///|
/// Return the first failed header stage. Keep each port pair tied to the
/// orientation in which the corresponding address pair matched.
pub fn CompiledHeader::rejection(
  self : CompiledHeader,
  protocol : String,
  app : String?,
  src_ip : Ip,
  src_port : Int32?,
  dest_ip : Ip,
  dest_port : Int32?,
) -> String? {
  if self.protocol != "ip" &&
    self.protocol != protocol &&
    app != Some(self.protocol) {
    return Some("protocol")
  }
  let fwd = self.src_ip.matches(net => net.contains(src_ip)) &&
    self.dest_ip.matches(net => net.contains(dest_ip))
  if fwd &&
    port_matches(self.src_port, src_port) &&
    port_matches(self.dest_port, dest_port) {
    return None
  }
  let back = self.direction == Both &&
    self.src_ip.matches(net => net.contains(dest_ip)) &&
    self.dest_ip.matches(net => net.contains(src_ip))
  if back &&
    port_matches(self.src_port, dest_port) &&
    port_matches(self.dest_port, src_port) {
    return None
  }
  if fwd || back {
    Some("port")
  } else {
    Some("ip")
  }
}

///|
pub fn CompiledHeader::matches(
  self : CompiledHeader,
  protocol : String,
  src_ip : Ip,
  src_port : Int32?,
  dest_ip : Ip,
  dest_port : Int32?,
) -> Bool {
  self.rejection(protocol, None, src_ip, src_port, dest_ip, dest_port) is None
}
