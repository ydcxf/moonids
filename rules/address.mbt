///|
#derive(Eq, Debug)
pub struct Ip {
  words : Array[Int32]
}

///|
fn parse_number(
  text : StringView,
  maximum : Int32,
  location : Location,
) -> Int32 raise ParseError {
  let mut value = 0
  if text.is_empty() {
    raise Invalid(location, "expected a decimal number")
  }
  for ch in text {
    let digit = ch.to_int() - '0'.to_int()
    if digit < 0 ||
      digit > 9 ||
      digit > maximum ||
      value > (maximum - digit) / 10 {
      raise Invalid(location, "decimal number out of range")
    }
    value = value * 10 + digit
  }
  value
}

///|
fn ipv4_words(
  text : StringView,
  location : Location,
) -> Array[Int32] raise ParseError {
  let parts = text.split(".").collect()
  if parts.length() != 4 {
    raise Invalid(location, "expected four IPv4 octets")
  }
  [
    for part in parts => parse_number(part, 255, location)
  ]
}

///|
fn ipv6_words(
  text : StringView,
  location : Location,
  allow_ipv4 : Bool,
) -> Array[Int32] raise ParseError {
  let result = []
  if text.is_empty() {
    return result
  }
  let parts = text.split(":").collect()
  for i, part in parts {
    if part.contains(".") && allow_ipv4 && i == parts.length() - 1 {
      let quad = ipv4_words(part, location)
      result.push(quad[0] * 256 + quad[1])
      result.push(quad[2] * 256 + quad[3])
    } else {
      if part.is_empty() || part.length() > 4 {
        raise Invalid(location, "invalid IPv6 field")
      }
      let mut word = 0
      for ch in part {
        guard hex_digit(ch) is Some(digit) else {
          raise Invalid(location, "invalid IPv6 hex digit")
        }
        word = word * 16 + digit
      }
      result.push(word)
    }
  }
  result
}

///|
pub fn parse_ip(token : Token) -> Ip raise ParseError {
  let text = token.text[:]
  let location = token.location
  if !text.contains(":") {
    return { words: ipv4_words(text, location), }
  }
  let halves = text.split("::").collect()
  match halves {
    [full] => {
      let words = ipv6_words(full, location, true)
      if words.length() != 8 {
        raise Invalid(location, "expected eight IPv6 fields")
      }
      { words, }
    }
    [left, right] => {
      let words = ipv6_words(left, location, false)
      let tail = ipv6_words(right, location, true)
      let missing = 8 - words.length() - tail.length()
      if missing <= 0 {
        raise Invalid(location, "'::' must compress at least one IPv6 field")
      }
      for _ in 0..<missing {
        words.push(0)
      }
      for word in tail {
        words.push(word)
      }
      { words, }
    }
    _ => raise Invalid(location, "IPv6 may contain only one '::'")
  }
}

///|
priv struct Network {
  ip : Ip
  prefix : Int32
}

///|
fn parse_network(token : Token) -> Network raise ParseError {
  let parts = token.text.split("/").collect()
  guard parts is ([address] | [address, _]) else {
    raise Invalid(token.location, "expected an IP address or CIDR")
  }
  let ip = parse_ip({ text: address.to_owned(), location: token.location, })
  let bits = if ip.words.length() == 4 { 32 } else { 128 }
  let prefix = match parts.get(1) {
    Some(value) => parse_number(value, bits, token.location)
    None => bits
  }
  { ip, prefix, }
}

///|
fn Network::contains(self : Network, ip : Ip) -> Bool {
  if self.ip.words.length() != ip.words.length() {
    return false
  }
  let width = if ip.words.length() == 4 { 8 } else { 16 }
  let full = self.prefix / width
  for i in 0..<full {
    if self.ip.words[i] != ip.words[i] {
      return false
    }
  }
  let extra = self.prefix % width
  extra == 0 ||
  self.ip.words[full] >> (width - extra) == ip.words[full] >> (width - extra)
}

///|
priv struct PortRange {
  low : Int32
  high : Int32
}

///|
fn parse_port_range(token : Token) -> PortRange raise ParseError {
  let location = token.location
  match token.text.split(":").collect() {
    [port] => {
      let number = parse_number(port, 65535, location)
      { low: number, high: number, }
    }
    [low, high] if !low.is_empty() || !high.is_empty() => {
      let low = if low.trim().is_empty() {
        0
      } else {
        parse_number(low.trim(), 65535, location)
      }
      let high = if high.trim().is_empty() {
        65535
      } else {
        parse_number(high.trim(), 65535, location)
      }
      if low > high {
        raise Invalid(location, "port range start exceeds its end")
      }
      { low, high, }
    }
    _ => raise Invalid(location, "invalid port range")
  }
}
