///|
test "dsize uses payload length, even after a buffer switch" {
  assert_true(matches("http.uri; bsize:5; dsize:>50;", request()))
  assert_false(matches("http.uri; bsize:>5; dsize:>50;", request()))
}

///|
test "exclusive bsize and dsize ranges" {
  assert_true(matches("bsize:1<>3; dsize:1<>3;", b"ab"))
  assert_false(matches("bsize:1<>3;", b"a"))
  assert_false(matches("dsize:1<>3;", b"abc"))
}

///|
test "size comparisons cover inclusive and not equal" {
  for
    condition in [
      "dsize:0;", "dsize:<=0;", "dsize:>=0;", "dsize:!1;", "bsize:=0;",
    ] {
    assert_true(matches(condition, b""))
  }
}

///|
test "raw and normalized URI lengths remain independent" {
  assert_true(matches("urilen:7,raw;", request()))
  assert_true(matches("urilen:5,norm;", request()))
  assert_false(matches("urilen:0,norm;", b""))
}

///|
test "header fields never assume missing values are zero" {
  for s in ["flags:0;", "icmp_seq:0;", "itype:0;", "ttl:0;"] {
    assert_false(matches(s, b""))
  }
}

///|
test "TCP flags exact, ignored, all, any, and none" {
  let e = { ..packet(b"").decode(), ttl: Some(64), flags: Some(194), }
  for
    opt in [
      "flags:S,CE;", "flags:S,12;", "tcp.flags:+S;", "flags:*SA;", "flags:!A;", "ttl:63<>65;",
    ] {
    assert_eq(
      @matcher.Engine::from_rules([test_rule(opt)]).inspect_event(e).length(),
      1,
    )
  }
  for opt in ["flags:S;", "flags:+SA;", "flags:!S;", "flags:0;", "ttl:>64;"] {
    assert_eq(
      @matcher.Engine::from_rules([test_rule(opt)]).inspect_event(e).length(),
      0,
    )
  }
}

///|
test "ICMP type, code, identifier and sequence" {
  let p = { ..packet(b""), protocol: Icmp, src_port: None, dest_port: None, }
  let e = {
    ..p.decode(),
    icmp_type: Some(8),
    icmp_code: Some(0),
    icmp_id: Some(123),
    icmp_seq: Some(42),
  }
  let engine = @matcher.Engine::from_rules([
    compiled(
      "alert icmp any any -> any any (itype:8; icode:0; icmp_id:123; icmp_seq:42; sid:3;)",
    ),
  ])
  assert_eq(engine.inspect_event(e).length(), 1)
  assert_true(engine.inspect_event({ ..e, icmp_id: Some(0), }).is_empty())
}

///|
test "malformed sizes and flags fail at compile time" {
  for
    opt in [
      "dsize:3<>3;", "bsize:3<>1;", "bsize:-1;", "urilen:3,other;", "ttl:256;", "icmp_id:65536;",
      "flags:Z;", "flags:S0;", "flags:;", "flags:S,A,F;", "dsize:4; dsize:5;",
    ] {
    assert_true(rejects(opt))
  }
}
