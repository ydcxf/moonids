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
  if header.action.text != "alert" {
    raise Invalid(
      header.action.location,
      "unsupported action '\{header.action.text}'",
    )
  }
  let protocol = header.protocol.text
  if !(protocol is ("ip" | "tcp" | "udp" | "icmp" | "icmpv6")) {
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
    protocol,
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
fn CompiledHeader::endpoints(
  self : CompiledHeader,
  src_ip : Ip,
  src_port : Int32?,
  dest_ip : Ip,
  dest_port : Int32?,
) -> Bool {
  self.src_ip.matches(network => network.contains(src_ip)) &&
  self.dest_ip.matches(network => network.contains(dest_ip)) &&
  port_matches(self.src_port, src_port) &&
  port_matches(self.dest_port, dest_port)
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
  (self.protocol == "ip" || self.protocol == protocol) &&
  (
    self.endpoints(src_ip, src_port, dest_ip, dest_port) ||
    (
      self.direction == Both &&
      self.endpoints(dest_ip, dest_port, src_ip, src_port)
    )
  )
}
