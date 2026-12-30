///|
fn trace(options : String, data : Bytes) -> String raise {
  let e = @matcher.Engine::from_rules([test_rule(options)])
  e.explain(packet(data).decode(), 7).join("\n")
}

///|
test "explain shows the exact failed byte step after a successful content" {
  let log = trace(
    "content:\"book\"; byte_test:1,=,7,0,relative;", b"...book\x03",
  )
  for
    s in [
      "[ok] ip", "[ok] port", "[ok] payload #1 content [3,7)", "[fail] payload #2 byte_test cursor=7",
    ] {
    assert_true(log.contains(s))
  }
}

///|
test "explain bypasses a missing fast-pattern candidate" {
  let log = trace("content:\"abc\"; fast_pattern;", b"def")
  assert_true(log.contains("[fail] payload #1 content"))
}

///|
test "missing buffer is distinguished from a failed match" {
  let log = trace("http.cookie; content:\"abc\";", request())
  assert_true(log.contains("[missing] http.cookie"))
}

///|
test "explain distinguishes IP, port and protocol rejection" {
  for
    entry in [
      ("alert tcp 203.0.113.1 any -> any any (sid:1;)", "ip"),
      ("alert tcp any any -> any 81 (sid:1;)", "port"),
      ("alert udp any any -> any any (sid:1;)", "protocol"),
    ] {
    let e = @matcher.Engine::from_rules([compiled(entry.0)])
    assert_true(
      e.explain(packet(b"").decode(), 1).join(" ").contains("[fail] " + entry.1),
    )
  }
}

///|
test "explain honors state from earlier packets and a noalert setter" {
  let e = session_rules()
  let p = packet(b"start")
  assert_true(e.explain(p.decode(), 1).join("").contains("noalert"))
  assert_true(
    e
    .explain(reverse(p, b"reply").decode(), 2)
    .join("")
    .contains("[alert] sid 2"),
  )
}

///|
test "unknown SID fails before mutating state" {
  let e = session_rules()
  let p = packet(b"start")
  let failed = try {
    ignore(e.explain(p.decode(), 99))
    false
  } catch {
    _ => true
  }
  assert_true(failed)
  assert_eq(e.flow_count(), 0)
}

///|
test "explain identifies pass suppression" {
  let e = @matcher.Engine::from_rules([
    test_rule("content:\"x\";"),
    compiled("pass tcp any any -> any any (sid:8;)"),
  ])
  assert_true(
    e.explain(packet(b"x").decode(), 7).join("").contains("[skip] pass sid 8"),
  )
}

///|
test "aborted regex does not silently make a negative rule succeed" {
  let e = @matcher.Engine::from_rules(
    [test_rule("pcre:!\"/(?R)/\";")],
    depth_limit=3,
  )
  let log = e.explain(packet(b"x").decode(), 7).join(" ")
  assert_true(log.contains("[limit]"))
  assert_eq(e.limited_sids(), [7U])
}

///|
test "limit is per rule, is observable, and resets for each packet" {
  let e = @matcher.Engine::from_rules(
    [
      test_rule("content:\"a\"; content:\"a\"; content:\"b\";"),
      flow_rule(8, "content:\"b\";"),
    ],
    match_limit=2,
  )
  let alerts = e.inspect(packet(b"aab"))
  assert_eq(alerts.length(), 1)
  assert_eq(alerts[0].sid, 8U)
  assert_eq(e.limited_sids(), [7U])
  ignore(e.inspect(packet(b"z")))
  assert_eq(e.limited_sids(), [])
}

///|
test "O opts out of a local regex cap but cannot override the rule budget" {
  let regular = test_rule("pcre:\"/Book/\";")
  let relaxed = test_rule("pcre:\"/Book/O\";")
  let low = @matcher.Engine::from_rules([regular], regex_limit=2)
  assert_true(low.inspect(packet(b"Book")).is_empty())
  assert_eq(low.limited_sids(), [7U])
  let ok = @matcher.Engine::from_rules([relaxed], regex_limit=2)
  assert_eq(ok.inspect(packet(b"Book")).length(), 1)
  assert_true(ok.limited_sids().is_empty())
  let hard = @matcher.Engine::from_rules(
    [relaxed],
    match_limit=2,
    regex_limit=1,
  )
  assert_true(hard.inspect(packet(b"Book")).is_empty())
  assert_eq(hard.limited_sids(), [7U])
}

///|
test "a reversed regex offset pair keeps the end cursor and a valid span" {
  let options = "pcre:\"/^(?(DEFINE)(?<part>Bo\\Ko))(?=(?&part))B/\"; content:\"ook\"; within:3;"
  let e = @matcher.Engine::from_rules([test_rule(options)])
  guard e.inspect(packet(b"Book")) is [hit] else { fail("missing match") }
  assert_eq(hit.matches, [{ start: 1, end: 1, }, { start: 1, end: 4, }])
  assert_true(trace(options, b"Book").contains("[pcre] raw offsets (2,1)"))
}

///|
test "retry after a lookbehind reset advances beyond the last attempt" {
  let options = "pcre:\"/(?(DEFINE)(?<part>B\\Ko))(?<=(?&part))o/\"; content:\"z\"; within:1;"
  let e = @matcher.Engine::from_rules([test_rule(options)], match_limit=2000)
  assert_true(e.inspect(packet(b"Book")).is_empty())
  assert_true(e.limited_sids().is_empty())
  guard e.inspect(packet(b"BookBooz")) is [hit] else { fail("missing retry") }
  assert_eq(hit.matches, [{ start: 5, end: 7, }, { start: 7, end: 8, }])
}

///|
test "relative retry after a UTF match resumes at a character boundary" {
  let options = "pcre:\"/(*UTF)./\"; content:\"!\"; within:1;"
  let e = @matcher.Engine::from_rules([test_rule(options)])
  guard e.inspect(packet(b"\xe4\xb9\xa6\xe6\x9e\xb6!")) is [hit] else {
    fail("missing second UTF match")
  }
  assert_eq(hit.matches, [{ start: 3, end: 6, }, { start: 6, end: 7, }])
  assert_true(e.limited_sids().is_empty())
}
