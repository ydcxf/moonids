///|
fn loc() -> @rules.Location {
  { line: 1, column: 1, }
}

///|
fn ip(text : String) -> @rules.Ip raise {
  @rules.parse_ip({ text, location: loc(), })
}

///|
fn test_header(
  address : String,
  port : String,
  direction : String,
) -> @rules.CompiledHeader raise {
  let source = "alert tcp \{address} any \{direction} any \{port} (sid:1;)"
  let vars : @rules.Variables = {
    ips: {
      "HOME_NET": "[192.0.2.0/24, !192.0.2.1]",
      "EXTERNAL_NET": "!$HOME_NET",
      "CYCLE": "$CYCLE",
    },
    ports: { "HTTP_PORTS": "[80,8080]" },
  }
  @rules.compile_header(@rules.parse(source).rules[0].header, vars)
}

///|
test "IPv4 network allows host" {
  let header = test_header("192.0.2.0/24", "any", "->")
  let matches = header.matches(
    "tcp",
    ip("192.0.2.99"),
    Some(42000),
    ip("198.51.100.1"),
    Some(80),
  )
  assert_eq(matches, true)
}

///|
test "IPv4 network rejects outside" {
  let header = test_header("192.0.2.0/24", "any", "->")
  let matches = header.matches(
    "tcp",
    ip("192.0.3.99"),
    Some(42000),
    ip("198.51.100.1"),
    Some(80),
  )
  assert_eq(matches, false)
}

///|
test "IPv4 prefix zero" {
  let header = test_header("0.0.0.0/0", "any", "->")
  let matches = header.matches(
    "tcp",
    ip("192.0.3.99"),
    Some(42000),
    ip("198.51.100.1"),
    Some(80),
  )
  assert_eq(matches, true)
}

///|
test "CIDR non-octet mask" {
  let header = test_header("192.0.2.0/25", "any", "->")
  let matches = header.matches(
    "tcp",
    ip("192.0.2.129"),
    Some(42000),
    ip("198.51.100.1"),
    Some(80),
  )
  assert_eq(matches, false)
}

///|
test "CIDR non-octet inside" {
  let header = test_header("192.0.2.128/25", "any", "->")
  let matches = header.matches(
    "tcp",
    ip("192.0.2.129"),
    Some(42000),
    ip("198.51.100.1"),
    Some(80),
  )
  assert_eq(matches, true)
}

///|
test "exact IPv4" {
  let header = test_header("192.0.2.1", "any", "->")
  let matches = header.matches(
    "tcp",
    ip("192.0.2.1"),
    Some(42000),
    ip("198.51.100.1"),
    Some(80),
  )
  assert_eq(matches, true)
}

///|
test "excluded IP" {
  let header = test_header("[192.0.2.0/24, !192.0.2.1]", "any", "->")
  let matches = header.matches(
    "tcp",
    ip("192.0.2.1"),
    Some(42000),
    ip("198.51.100.1"),
    Some(80),
  )
  assert_eq(matches, false)
}

///|
test "positive and negative IP list" {
  let header = test_header("[192.0.2.0/24, !192.0.2.1]", "any", "->")
  let matches = header.matches(
    "tcp",
    ip("192.0.2.2"),
    Some(42000),
    ip("198.51.100.1"),
    Some(80),
  )
  assert_eq(matches, true)
}

///|
test "negative-only IP list" {
  let header = test_header("[!192.0.2.1]", "any", "->")
  let matches = header.matches(
    "tcp",
    ip("192.0.2.2"),
    Some(42000),
    ip("198.51.100.1"),
    Some(80),
  )
  assert_eq(matches, true)
}

///|
test "negative nested IP list" {
  let header = test_header("![192.0.2.1,192.0.2.2]", "any", "->")
  let matches = header.matches(
    "tcp",
    ip("192.0.2.2"),
    Some(42000),
    ip("198.51.100.1"),
    Some(80),
  )
  assert_eq(matches, false)
}

///|
test "IPv6 compression" {
  let header = test_header("2001:db8:0:0::/64", "any", "->")
  let matches = header.matches(
    "tcp",
    ip("2001:db8::56"),
    Some(42000),
    ip("198.51.100.1"),
    Some(80),
  )
  assert_eq(matches, true)
}

///|
test "IPv6 prefix exclusion" {
  let header = test_header("2001:db8:1::/48", "any", "->")
  let matches = header.matches(
    "tcp",
    ip("2001:db8:2::"),
    Some(42000),
    ip("198.51.100.1"),
    Some(80),
  )
  assert_eq(matches, false)
}

///|
test "IPv6 embedded IPv4" {
  let header = test_header("::ffff:192.0.2.1", "any", "->")
  let matches = header.matches(
    "tcp",
    ip("::ffff:c000:201"),
    Some(42000),
    ip("198.51.100.1"),
    Some(80),
  )
  assert_eq(matches, true)
}

///|
test "address family isolation" {
  let header = test_header("0.0.0.0/0", "any", "->")
  let matches = header.matches(
    "tcp",
    ip("::1"),
    Some(42000),
    ip("198.51.100.1"),
    Some(80),
  )
  assert_eq(matches, false)
}

///|
test "range upper bound" {
  let header = test_header("any", "80:90", "->")
  let matches = header.matches(
    "tcp",
    ip("192.0.2.1"),
    Some(42000),
    ip("198.51.100.1"),
    Some(90),
  )
  assert_eq(matches, true)
}

///|
test "range outside" {
  let header = test_header("any", "80:90", "->")
  let matches = header.matches(
    "tcp",
    ip("192.0.2.1"),
    Some(42000),
    ip("198.51.100.1"),
    Some(91),
  )
  assert_eq(matches, false)
}

///|
test "open upper range" {
  let header = test_header("any", "1024:", "->")
  let matches = header.matches(
    "tcp",
    ip("192.0.2.1"),
    Some(42000),
    ip("198.51.100.1"),
    Some(65535),
  )
  assert_eq(matches, true)
}

///|
test "open lower range" {
  let header = test_header("any", ":1023", "->")
  let matches = header.matches(
    "tcp",
    ip("192.0.2.1"),
    Some(42000),
    ip("198.51.100.1"),
    Some(0),
  )
  assert_eq(matches, true)
}

///|
test "range list spaces" {
  let header = test_header("any", "[80: 82, 443]", "->")
  let matches = header.matches(
    "tcp",
    ip("192.0.2.1"),
    Some(42000),
    ip("198.51.100.1"),
    Some(82),
  )
  assert_eq(matches, true)
}

///|
test "port exclusion" {
  let header = test_header("any", "[80:90, !86]", "->")
  let matches = header.matches(
    "tcp",
    ip("192.0.2.1"),
    Some(42000),
    ip("198.51.100.1"),
    Some(86),
  )
  assert_eq(matches, false)
}

///|
test "nested negated port range" {
  let header = test_header("any", "[80:90, ![84, 85:87]]", "->")
  let matches = header.matches(
    "tcp",
    ip("192.0.2.1"),
    Some(42000),
    ip("198.51.100.1"),
    Some(88),
  )
  assert_eq(matches, true)
}

///|
test "variable expansion" {
  let header = test_header("$HOME_NET", "$HTTP_PORTS", "->")
  let matches = header.matches(
    "tcp",
    ip("192.0.2.2"),
    Some(42000),
    ip("198.51.100.1"),
    Some(8080),
  )
  assert_eq(matches, true)
}

///|
test "nested variable exclusion" {
  let header = test_header("$EXTERNAL_NET", "any", "->")
  let matches = header.matches(
    "tcp",
    ip("192.0.2.2"),
    Some(42000),
    ip("198.51.100.1"),
    Some(80),
  )
  assert_eq(matches, false)
}

///|
test "IPv4 too large" {
  let result = Some(test_header("999.0.0.1", "any", "->")) catch { _ => None }
  assert_true(result is None)
}

///|
test "IPv4 missing octet" {
  let result = Some(test_header("10.0.0", "any", "->")) catch { _ => None }
  assert_true(result is None)
}

///|
test "IPv4 invalid prefix" {
  let result = Some(test_header("192.0.2.0/33", "any", "->")) catch {
    _ => None
  }
  assert_true(result is None)
}

///|
test "IPv6 invalid prefix" {
  let result = Some(test_header("::/129", "any", "->")) catch { _ => None }
  assert_true(result is None)
}

///|
test "IPv6 duplicate compression" {
  let result = Some(test_header("2001::1::2", "any", "->")) catch { _ => None }
  assert_true(result is None)
}

///|
test "IPv6 missing fields" {
  let result = Some(test_header("2001:db8", "any", "->")) catch { _ => None }
  assert_true(result is None)
}

///|
test "IPv6 too many fields" {
  let result = Some(test_header("1:2:3:4:5:6:7:8:9", "any", "->")) catch {
    _ => None
  }
  assert_true(result is None)
}

///|
test "malformed IPv6 embedded IPv4" {
  let result = Some(test_header("::ffff:192.0.2.999", "any", "->")) catch {
    _ => None
  }
  assert_true(result is None)
}

///|
test "empty IP list" {
  let result = Some(test_header("[]", "any", "->")) catch { _ => None }
  assert_true(result is None)
}

///|
test "empty IP list entry" {
  let result = Some(test_header("[192.0.2.1,]", "any", "->")) catch {
    _ => None
  }
  assert_true(result is None)
}

///|
test "negated any" {
  let result = Some(test_header("!any", "any", "->")) catch { _ => None }
  assert_true(result is None)
}

///|
test "reversed port range" {
  let result = Some(test_header("any", "9000:80", "->")) catch { _ => None }
  assert_true(result is None)
}

///|
test "out of bounds port" {
  let result = Some(test_header("any", "65536", "->")) catch { _ => None }
  assert_true(result is None)
}

///|
test "undefined variable" {
  let result = Some(test_header("$UNKNOWN", "any", "->")) catch { _ => None }
  assert_true(result is None)
}

///|
test "cyclic variable" {
  let result = Some(test_header("$CYCLE", "any", "->")) catch { _ => None }
  assert_true(result is None)
}

///|
test "separate namespaces" {
  let result = Some(test_header("$HTTP_PORTS", "any", "->")) catch { _ => None }
  assert_true(result is None)
}

///|
test "bidirectional port and IP reversal" {
  let header = test_header("192.0.2.1", "443", "<>")
  assert_true(
    header.matches(
      "tcp",
      ip("198.51.100.1"),
      Some(443),
      ip("192.0.2.1"),
      Some(42000),
    ),
  )
  assert_false(
    header.matches(
      "udp",
      ip("198.51.100.1"),
      Some(443),
      ip("192.0.2.1"),
      Some(42000),
    ),
  )
}

///|
test "directional header rejects reverse packet" {
  let header = test_header("192.0.2.1", "443", "->")
  assert_false(
    header.matches(
      "tcp",
      ip("198.51.100.1"),
      Some(443),
      ip("192.0.2.1"),
      Some(42000),
    ),
  )
}
