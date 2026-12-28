///|
test "tcp-pkt only consumes the current packet" {
  let e = @matcher.Engine::from_rules([
    compiled("alert tcp-pkt any any -> any any (sid:10; content:\"abc\";)"),
  ])
  assert_true(e.inspect(packet(b"ab")).is_empty())
  assert_true(e.inspect(packet(b"c")).is_empty())
  assert_eq(e.inspect(packet(b"abc")).length(), 1)
  assert_true(e.inspect({ ..packet(b"abc"), protocol: Udp, }).is_empty())
}

///|
test "a noalert rule can update flow state" {
  let e = @matcher.Engine::from_rules([
    flow_rule(1, "content:\"open\"; noalert; flowbits:set,ok;"),
    flow_rule(2, "flowbits:isset,ok; target:dest_ip;"),
  ])
  let f = e.inspect_event(packet(b"open").decode())
  assert_eq(f.length(), 1)
  assert_eq(f[0].alert.sid, 2U)
  assert_eq(f[0].target, Some("dest_ip"))
}

///|
test "target accepts only an explicit source or destination" {
  assert_true(rejects("target:ip;"))
  assert_true(rejects("target:src_ip; target:dest_ip;"))
  assert_true(rejects("noalert:yes;"))
}

///|
test "repeating the same target is idempotent" {
  let rule = test_rule("target:src_ip; target:src_ip;")
  let findings = @matcher.Engine::from_rules([rule]).inspect_event(
    packet(b"").decode(),
  )
  assert_eq(findings[0].target, Some("src_ip"))
}

///|
test "msg quotes the next character without interpreting C-style escapes" {
  let rule = compiled(
    "alert tcp any any -> any any (msg:\"read\\.txt\\n\\w\\/\\x42\"; sid:1;)",
  )
  let alerts = @matcher.Engine::from_rules([rule]).inspect(packet(b""))
  assert_eq(alerts[0].msg, "read.txtnw/x42")
}
