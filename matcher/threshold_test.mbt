///|
fn limited(
  mode : String,
  track~ : String = "by_src",
  count~ : Int32 = 2,
) -> @matcher.Engine raise {
  @matcher.Engine::from_rules([
    test_rule(
      "threshold:type \{mode}, track \{track}, count \{count}, seconds 5;",
    ),
  ])
}

///|
test "limit allows N then suppresses until strictly outside the window" {
  let e = limited("limit")
  for i, sec in ["00", "01", "05", "06"] {
    let p = { ..packet(b""), timestamp: "2026-01-01T00:00:\{sec}Z", }
    assert_eq(e.inspect(p).length(), if i == 2 { 0 } else { 1 })
  }
}

///|
test "threshold alerts on each Nth match" {
  let e = limited("threshold")
  for i in 1..<=6 {
    assert_eq(e.inspect(packet(b"")).length(), if i % 2 == 0 { 1 } else { 0 })
  }
}

///|
test "both only alerts once after hitting count" {
  let e = limited("both")
  for i in 1..<=6 {
    assert_eq(e.inspect(packet(b"")).length(), if i == 2 { 1 } else { 0 })
  }
}

///|
test "detection filter alerts after N matches including all later matches" {
  let e = @matcher.Engine::from_rules([
    test_rule("detection_filter:track by_dst, seconds 5, count 2;"),
  ])
  for i in 1..<=6 {
    assert_eq(e.inspect(packet(b"")).length(), if i > 2 { 1 } else { 0 })
  }
}

///|
test "threshold endpoint tracking ignores client port and separates hosts" {
  for track in ["by_src", "by_dst", "by_both", "by_rule"] {
    let e = limited("limit", count=1, track~)
    assert_eq(e.inspect(packet(b"")).length(), 1)
    assert_true(e.inspect({ ..packet(b""), src_port: Some(12345), }).is_empty())
    let alerts = e.inspect({ ..packet(b""), src_ip: "192.0.2.42", })
    assert_eq(
      alerts.length(),
      if track is ("by_src" | "by_both") {
        1
      } else {
        0
      },
    )
    e.clear_flows()
    assert_eq(e.inspect(packet(b"")).length(), 1)
  }
}

///|
test "timezone offsets and leap days share the same elapsed-time window" {
  let e = limited("limit", count=1)
  for
    i, stamp in [
      "2024-02-29T23:59:58Z", "2024-03-01T07:59:59+0800", "2024-02-29T19:00:01-05:00",
      "2024-03-01T00:00:04Z",
    ] {
    assert_eq(
      e.inspect({ ..packet(b""), timestamp: stamp, }).length(),
      if i is (0 | 3) {
        1
      } else {
        0
      },
    )
  }
}

///|
test "suppressed signatures still set bits" {
  let e = @matcher.Engine::from_rules([
    flow_rule(
      1, "content:\"start\"; threshold:type both, track by_rule, count 2, seconds 4; flowbits:set,ready;",
    ),
    flow_rule(2, "flowbits:isset,ready; content:\"read\";"),
  ])
  assert_true(e.inspect(packet(b"start")).is_empty())
  assert_eq(e.inspect(packet(b"read"))[0].sid, 2U)
}

///|
test "invalid packet timestamps are rejected when needed by a threshold" {
  let e = limited("limit")
  for
    stamp in [
      "no time", "2025-02-29T12:00:00Z", "2024-01-01T24:00:00Z", "2025-01-01T01:01:01.1ZZ",
    ] {
    let failed = try {
      ignore(e.inspect({ ..packet(b""), timestamp: stamp, }))
      false
    } catch {
      _ => true
    }
    assert_true(failed)
  }
}

///|
test "invalid threshold combinations rejected" {
  for
    opt in [
      "threshold:type other,track by_src,count 3,seconds 4;", "threshold:type limit,track by_src,count 0,seconds 1;",
      "threshold:type limit,track by_src,count 3;", "threshold:type both,track by_rule,count 2,seconds 3; detection_filter:track by_src,count 1,seconds 1;",
    ] {
    assert_true(rejects(opt))
  }
}

///|
test "standalone evaluation observes the same first event as a new engine" {
  let p = packet(b"demo")
  let src = @rules.parse_ip({
    text: p.src_ip,
    location: { line: 1, column: 1, },
  })
  let dst = @rules.parse_ip({
    text: p.dest_ip,
    location: { line: 1, column: 1, },
  })
  for
    body in [
      "flow:to_server;", "flow:to_client;", "flow:established;", "threshold:type limit,track by_src,count 1,seconds 5;",
      "threshold:type both,track by_rule,count 2,seconds 5;", "detection_filter:track by_dst,count 2,seconds 1;",
    ] {
    let rule = test_rule(body)
    let alerts = @matcher.Engine::from_rules([rule]).inspect(p)
    let got = rule.inspect_packet(p, "tcp", src, dst)
    assert_eq(got is Some(_), !alerts.is_empty())
  }
}
