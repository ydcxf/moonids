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
  to_server : Bool?
  established : Bool?
  ttl : Int32?
  tcp_flags : Int32?
  icmp_type : Int32?
  icmp_code : Int32?
  icmp_id : Int32?
  icmp_seq : Int32?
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
fn range(n : Int32?, max : Int32) -> Int32? raise CliError {
  if n is Some(value) && (value < 0 || value > max) {
    raise InvalidInput("packet field outside 0..\{max}")
  }
  n
}

///|
fn read_events(path : String) -> Array[@moonids.Event] raise {
  if path.to_lower().has_suffix(".pcap") ||
    path.to_lower().has_suffix(".cap") ||
    path.to_lower().has_suffix(".pcapng") {
    let data = @fs.read_file_to_bytes(path)
    let capture = @moonids.read_pcap(data) catch {
      @packet.BadCapture(pos, message) =>
        raise InvalidInput("\{path} byte \{pos}: \{message}")
    }
    if capture.skipped > 0 {
      diagnostic(
        "\{path}: skipped \{capture.skipped} unsupported or incomplete frames",
      )
    }
    return capture.events
  }
  let json = @json.parse(
    @fs.read_file_to_string(path),
    reject_duplicate_keys=true,
  )
  let rows : Array[PacketInput] = @json.from_json(json)
  let events = []
  for row in rows {
    let event = row.decode().decode()
    let direction = if row.to_server is Some(_) {
      row.to_server
    } else {
      event.to_server
    }
    events.push({
      ..event,
      to_server: direction,
      established: row.established,
      ttl: range(row.ttl, 255),
      flags: range(row.tcp_flags, 255),
      icmp_type: range(row.icmp_type, 255),
      icmp_code: range(row.icmp_code, 255),
      icmp_id: range(row.icmp_id, 65535),
      icmp_seq: range(row.icmp_seq, 65535),
    })
  }
  events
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
