///|
fn compiled(source : String) -> @matcher.CompiledRule raise {
  let parsed = @rules.parse(source)
  guard parsed.rules is [rule] else { fail("test must contain one valid rule") }
  @matcher.compile_rule(rule, @rules.Variables::empty())
}

///|
test "application protocol must be present even for a matching port" {
  let e = @matcher.Engine::from_rules([
    compiled("alert http any any -> any 80 (sid:9;)"),
  ])
  assert_eq(e.inspect(packet(b"GET / HTTP/1.1\r\n\r\n")).length(), 1)
  assert_true(e.inspect(packet(b"GET")).is_empty())
}

///|
test "TCP header also matches decoded HTTP" {
  let e = @matcher.Engine::from_rules([test_rule("content:\"HTTP\";")])
  assert_eq(e.inspect(packet(b"GET / HTTP/1.1\r\n\r\n")).length(), 1)
}

///|
test "upstream can identify protocol for an already decoded event" {
  let e = @matcher.Engine::from_rules([
    compiled("alert tls any any -> any any (sid:1;)"),
  ])
  let event = packet(b"raw").decode()
  assert_true(e.inspect_event(event).is_empty())
  assert_eq(
    e.inspect_event({ ..event, app_protocol: Some("tls"), }).length(),
    1,
  )
}

///|
test "pass applies before alerts even when written last" {
  let e = @matcher.Engine::from_rules([
    test_rule("content:\"OK\";"),
    compiled("pass tcp any any -> any any (content:\"skip\"; sid:2;)"),
  ])
  assert_true(e.inspect(packet(b"OK skip")).is_empty())
  assert_eq(e.inspect(packet(b"OK")).length(), 1)
}

///|
test "drop and reject are offline action metadata" {
  let e = @matcher.Engine::from_rules([
    compiled("drop ip any any -> any any (sid:1;)"),
    compiled("reject tcp any any -> any 80 (sid:2;)"),
  ])
  let found = e.inspect_event(packet(b"").decode())
  assert_eq(found.length(), 2)
  assert_eq(found[0].action, "drop")
  assert_eq(found[1].action, "reject")
}

///|
test "bidirectional application header uses one orientation for IP and port" {
  let e = @matcher.Engine::from_rules([
    compiled("alert http 198.51.100.1 80 <> 192.0.2.1 any (sid:9;)"),
    compiled("alert http 198.51.100.1 54000 <> 192.0.2.1 80 (sid:8;)"),
  ])
  let found = e.inspect(packet(b"GET / HTTP/1.0\r\n\r\n"))
  assert_eq(found.length(), 1)
  assert_eq(found[0].sid, 9U)
}
