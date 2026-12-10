///|
#derive(Eq, Debug)
pub(all) enum Protocol {
  Tcp
  Udp
  Icmp
  Icmpv6
}

///|
pub fn Protocol::name(self : Protocol) -> String {
  match self {
    Tcp => "TCP"
    Udp => "UDP"
    Icmp => "ICMP"
    Icmpv6 => "ICMPV6"
  }
}

///|
/// One decoded packet with a raw application payload. Ports are absent for ICMP.
#derive(Debug)
pub(all) struct Packet {
  timestamp : String
  protocol : Protocol
  src_ip : String
  src_port : Int32?
  dest_ip : String
  dest_port : Int32?
  payload : Bytes
}

///|
/// A zero-based half-open range in the packet payload.
#derive(Eq, Debug)
pub(all) struct Span {
  start : Int32
  end : Int32
}

///|
#derive(Debug)
pub(all) struct Alert {
  sid : UInt32
  gid : UInt32
  rev : UInt32
  msg : String
  category : String
  severity : Int32
  matches : Array[Span]
}
