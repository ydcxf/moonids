///|
suberror CliError {
  InvalidInput(String)
}

///|
#derive(FromJson)
struct PacketInput {
  timestamp : String
  proto : String
  src_ip : String
  src_port : Int32?
  dest_ip : String
  dest_port : Int32?
  payload_text : String?
  payload_hex : String?
}

///|
fn PacketInput::decode(self : PacketInput) -> @moonids.Packet raise {
  let protocol : @moonids.Protocol = match self.proto {
    "TCP" | "tcp" => Tcp
    "UDP" | "udp" => Udp
    "ICMP" | "icmp" => Icmp
    "ICMPV6" | "icmpv6" => Icmpv6
    _ => raise InvalidInput("packet protocol must be TCP, UDP, ICMP or ICMPV6")
  }
  let payload = match (self.payload_text, self.payload_hex) {
    (Some(text), None) => @utf8.encode(text)
    (None, Some(hex)) if hex.trim().is_empty() => b""
    (None, Some(hex)) => {
      for ch in hex {
        if !(ch is ('0'..<='9' | 'A'..<='F' | 'a'..<='f' | ' ' | '\t')) {
          raise InvalidInput(
            "payload_hex only accepts hexadecimal octets and whitespace",
          )
        }
      }
      @rules.decode_content({
        text: "\"|\{hex}|\"",
        location: { line: 1, column: 1, },
      })
    }
    _ =>
      raise InvalidInput(
        "packet requires exactly one of payload_text or payload_hex",
      )
  }
  {
    timestamp: self.timestamp,
    protocol,
    src_ip: self.src_ip,
    src_port: self.src_port,
    dest_ip: self.dest_ip,
    dest_port: self.dest_port,
    payload,
  }
}

///|
fn read_packets(path : String) -> Array[@moonids.Packet] raise {
  let json = @json.parse(
    @fs.read_file_to_string(path),
    reject_duplicate_keys=true,
  )
  let rows : Array[PacketInput] = @json.from_json(json)
  [
    for row in rows => row.decode()
  ]
}

///|
#derive(FromJson)
struct VariableInput {
  ips : Map[String, String]
  ports : Map[String, String]
}

///|
fn read_vars(path : String?) -> @moonids.Variables raise {
  match path {
    None => @rules.Variables::empty()
    Some(path) => {
      let vars : VariableInput = @json.from_json(
        @json.parse(@fs.read_file_to_string(path), reject_duplicate_keys=true),
      )
      { ips: vars.ips, ports: vars.ports, }
    }
  }
}
