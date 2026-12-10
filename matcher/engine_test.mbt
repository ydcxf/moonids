///|
fn test_rule(options : String) -> @matcher.CompiledRule raise {
  let source = "alert tcp 192.0.2.0/24 any -> 198.51.100.1 80 (sid:7; \{options})"
  @matcher.compile_rule(
    @rules.parse(source).rules[0],
    @rules.Variables::empty(),
  )
}

///|
fn packet(payload : Bytes) -> @packet.Packet {
  {
    timestamp: "2026-01-01T00:00:00.000000+0000",
    protocol: Tcp,
    src_ip: "192.0.2.1",
    src_port: Some(54000),
    dest_ip: "198.51.100.1",
    dest_port: Some(80),
    payload,
  }
}

///|
test "offset and depth are a bounded absolute byte window" {
  let engine = @matcher.Engine::from_rules([
    test_rule("content:\"AB\"; offset:3; depth:2;"),
  ])
  let alerts = engine.inspect(packet(b"ABzAB"))
  assert_eq(alerts[0].matches, [{ start: 3, end: 5, }])
  assert_true(engine.inspect(packet(b"ABzzAB")).is_empty())
}

///|
test "within without distance begins at the previous end" {
  let engine = @matcher.Engine::from_rules([
    test_rule("content:\"AB\"; content:\"CD\"; within:3;"),
  ])
  assert_eq(engine.inspect(packet(b"AB_CD"))[0].matches, [
    { start: 0, end: 2, },
    { start: 3, end: 5, },
  ])
  assert_true(engine.inspect(packet(b"AB__CD")).is_empty())
}

///|
test "negative distance supports overlapping contents" {
  let engine = @matcher.Engine::from_rules([
    test_rule("content:\"ABC\"; content:\"BCD\"; distance:-2; within:3;"),
  ])
  assert_eq(engine.inspect(packet(b"ABCD"))[0].matches, [
    { start: 0, end: 3, },
    { start: 1, end: 4, },
  ])
}

///|
test "distance and within apply to the same relative window" {
  let engine = @matcher.Engine::from_rules([
    test_rule("content:\"AB\"; content:\"CD\"; distance:2; within:3;"),
  ])
  assert_true(engine.inspect(packet(b"AB_CD")).is_empty())
  assert_true(engine.inspect(packet(b"AB__CD")) is [_])
  assert_true(engine.inspect(packet(b"AB___CD")) is [_])
  assert_true(engine.inspect(packet(b"AB____CD")).is_empty())
}

///|
test "relative matching follows the viable occurrence" {
  let engine = @matcher.Engine::from_rules([
    test_rule("content:\"AB\"; content:\"CD\"; within:2;"),
  ])
  assert_eq(engine.inspect(packet(b"AB...ABCD"))[0].matches, [
    { start: 5, end: 7, },
    { start: 7, end: 9, },
  ])
}

///|
test "independent content may appear before its predecessor" {
  let engine = @matcher.Engine::from_rules([
    test_rule("content:\"AB\"; content:\"CD\";"),
  ])
  assert_eq(engine.inspect(packet(b"CDAB"))[0].matches, [
    { start: 2, end: 4, },
    { start: 0, end: 2, },
  ])
}

///|
test "pattern index respects explicit fast_pattern and nocase" {
  let rule = test_rule(
    "content:\"DE\"; nocase; fast_pattern; content:\"Report\";",
  )
  guard rule.fast_pattern(4) is Some(pattern) else {
    fail("expected index pattern")
  }
  assert_eq(pattern.bytes, b"DE")
  assert_true(pattern.nocase)
  assert_eq(pattern.rule_index, 4)
  let engine = @matcher.Engine::from_rules([rule])
  assert_true(engine.inspect(packet(b"deReport")) is [_])
  assert_true(engine.inspect(packet(b"dereport")).is_empty())
}

///|
test "auto prefilter chooses the longest pattern" {
  let rule = test_rule("content:\"DE\"; content:\"Report\";")
  guard rule.fast_pattern(0) is Some(pattern) else {
    fail("expected index pattern")
  }
  assert_eq(pattern.bytes, b"Report")
}

///|
test "prefilter candidates still pass through the header check" {
  let engine = @matcher.Engine::from_rules([test_rule("content:\"report\";")])
  assert_true(
    engine.inspect({ ..packet(b"report"), dest_port: Some(8080), }).is_empty(),
  )
  assert_true(
    engine.inspect({ ..packet(b"report"), protocol: Udp, }).is_empty(),
  )
}

///|
test "header-only rule is evaluated without a prefilter hit" {
  let engine = @matcher.Engine::from_rules([test_rule("msg:\"header-only\";")])
  let alerts = engine.inspect(packet(b""))
  assert_true(alerts is [_])
  assert_eq(alerts[0].matches, [])
}

///|
test "packet validation prevents invalid address and port matches" {
  let engine = @matcher.Engine::from_rules([test_rule("")])
  let invalid = Some(engine.inspect({ ..packet(b""), src_ip: "invalid", })) catch {
    _ => None
  }
  assert_true(invalid is None)
  let invalid = Some(engine.inspect({ ..packet(b""), src_port: Some(-1), })) catch {
    _ => None
  }
  assert_true(invalid is None)
}

///|
test "fifty-rule synthetic HTTP flow yields one exact alert" {
  let rules : Array[@matcher.CompiledRule] = []
  for index in 0..<50 {
    let source = "alert tcp any any -> any 80 (msg:\"Demo \{index}\"; content:\"GET|20|/demo/\{index}|20|\"; offset:0; depth:13; sid:\{1000 + index};)"
    rules.push(
      @matcher.compile_rule(
        @rules.parse(source).rules[0],
        @rules.Variables::empty(),
      ),
    )
  }
  let engine = @matcher.Engine::from_rules(rules)
  let alerts = engine.inspect(
    packet(b"GET /demo/26 HTTP/1.1\x0d\x0aHost: example.test\x0d\x0a\x0d\x0a"),
  )
  assert_eq(engine.rule_count(), 50)
  assert_eq(alerts.length(), 1)
  assert_eq(alerts[0].sid, 1026)
  assert_eq(alerts[0].matches, [{ start: 0, end: 13, }])
}
