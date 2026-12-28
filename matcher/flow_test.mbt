///|
fn flow_rule(sid : Int32, opts : String) -> @matcher.CompiledRule raise {
  compiled("alert tcp any any <> any any (sid:\{sid}; \{opts})")
}

///|
fn reverse(p : @packet.Packet, data : Bytes) -> @packet.Packet {
  {
    ..p,
    src_ip: p.dest_ip,
    src_port: p.dest_port,
    dest_ip: p.src_ip,
    dest_port: p.src_port,
    payload: data,
  }
}

///|
fn session_rules() -> @matcher.Engine raise {
  @matcher.Engine::from_rules([
    flow_rule(
      1, "flow:to_server; content:\"start\"; flowbits:set,ready; flowbits:noalert;",
    ),
    flow_rule(2, "flow:to_client; content:\"reply\"; flowbits:isset,ready;"),
  ])
}

///|
test "noalert setter and reverse flow reader" {
  let engine = session_rules()
  let p = packet(b"start")
  assert_true(engine.inspect(p).is_empty())
  assert_eq(engine.inspect(reverse(p, b"reply"))[0].sid, 2U)
  assert_true(engine.inspect(packet(b"reply")).is_empty())
}

///|
test "ports isolate flowbits on the same IP pair" {
  let engine = session_rules()
  let p = packet(b"start")
  ignore(engine.inspect(p))
  assert_true(
    engine
    .inspect(reverse({ ..p, src_port: Some(54321), }, b"reply"))
    .is_empty(),
  )
}

///|
test "explicit flow reset between capture files" {
  let engine = session_rules()
  let p = packet(b"start")
  ignore(engine.inspect(p))
  assert_eq(engine.flow_count(), 1)
  engine.clear_flows()
  assert_eq(engine.flow_count(), 0)
  assert_true(engine.inspect(reverse(p, b"reply")).is_empty())
}

///|
test "independent engines do not share flowbits" {
  let p = packet(b"start")
  ignore(session_rules().inspect(p))
  assert_true(session_rules().inspect(reverse(p, b"reply")).is_empty())
}

///|
test "new TCP SYN reusing a tuple starts a new generation" {
  let e = session_rules()
  let p = packet(b"start")
  ignore(e.inspect(p))
  ignore(e.inspect_event({ ..packet(b"").decode(), flags: Some(2), }))
  assert_true(e.inspect(reverse(p, b"reply")).is_empty())
}

///|
test "TCP three-way handshake determines established state and direction" {
  let e = @matcher.Engine::from_rules([
    flow_rule(1, "flow:established,from_client;"),
    flow_rule(2, "flow:not_established,from_server;"),
  ])
  let syn = packet(b"").decode()
  assert_true(e.inspect_event({ ..syn, flags: Some(2), }).is_empty())
  assert_eq(
    e.inspect_event({ ..reverse(syn.packet, b"").decode(), flags: Some(18), })[0].alert.sid,
    2U,
  )
  assert_eq(e.inspect_event({ ..syn, flags: Some(16), })[0].alert.sid, 1U)
}

///|
test "plain TCP ACK is not proof of an established connection" {
  let e = @matcher.Engine::from_rules([flow_rule(1, "flow:established;")])
  let event = packet(b"").decode()
  assert_true(e.inspect_event({ ..event, flags: Some(16), }).is_empty())
  assert_eq(e.inspect_event({ ..event, established: Some(true), }).length(), 1)
}

///|
test "UDP becomes established after a reply" {
  let e = @matcher.Engine::from_rules([
    compiled("alert udp any any -> any any (flow:established;sid:1;)"),
  ])
  let p = { ..packet(b"hello"), protocol: Udp, }
  assert_true(e.inspect(p).is_empty())
  assert_eq(e.inspect(reverse(p, b"received")).length(), 1)
}

///|
test "set, unset, toggle and OR checks" {
  let e = @matcher.Engine::from_rules([
    flow_rule(1, "content:\"change\"; flowbits:toggle,flag; flowbits:noalert;"),
    flow_rule(2, "content:\"clear\"; flowbits:unset,flag; flowbits:noalert;"),
    flow_rule(3, "flowbits:isset,other|flag;"),
    flow_rule(4, "flowbits:isnotset,flag;"),
  ])
  assert_eq(e.inspect(packet(b""))[0].sid, 4U)
  assert_eq(e.inspect(packet(b"change"))[0].sid, 3U)
  assert_eq(e.inspect(packet(b"change"))[0].sid, 4U)
  assert_eq(e.inspect(packet(b"change"))[0].sid, 3U)
  assert_eq(e.inspect(packet(b"clear"))[0].sid, 4U)
}

///|
test "failure of a later content never sets a flag" {
  let e = @matcher.Engine::from_rules([
    flow_rule(1, "flowbits:set,flag; content:\"must\"; content:\"all\";"),
    flow_rule(2, "flowbits:isset,flag;"),
  ])
  assert_true(e.inspect(packet(b"must")).is_empty())
  assert_true(e.inspect(packet(b"")).is_empty())
}

///|
test "matching pass action suppresses side effects from other rules" {
  let e = @matcher.Engine::from_rules([
    flow_rule(1, "content:\"start\";flowbits:set,flag;"),
    flow_rule(2, "flowbits:isset,flag;"),
    compiled("pass tcp any any -> any any (content:\"start\";sid:3;)"),
  ])
  assert_true(e.inspect(packet(b"start")).is_empty())
  assert_true(e.inspect(packet(b"")).is_empty())
}

///|
test "equivalent IPv6 spellings share a canonical key" {
  let e = session_rules()
  let p = { ..packet(b"start"), src_ip: "2001:db8::1", dest_ip: "2001:db8::2", }
  ignore(e.inspect(p))
  assert_eq(
    e
    .inspect({ ..reverse(p, b"reply"), dest_ip: "2001:0db8:0:0:0:0:0:1", })
    .length(),
    1,
  )
}

///|
test "bounded flow table evicts the oldest connection" {
  let e = @matcher.Engine::from_rules(
    [flow_rule(1, "flowbits:set,a;")],
    flow_limit=2,
  )
  for i in 1..<=5 {
    ignore(e.inspect({ ..packet(b"ok"), src_port: Some(i), }))
  }
  assert_eq(e.flow_count(), 2)
}

///|
test "stateless rules allocate no connection state" {
  let e = @matcher.Engine::from_rules([
    flow_rule(1, "flow:stateless,no_stream;"),
  ])
  assert_eq(e.inspect(packet(b"")).length(), 1)
  assert_eq(e.flow_count(), 0)
}

///|
test "malformed flow state rejected" {
  for
    s in [
      "flow:to_server,to_client;", "flow:stateless,established;", "flowbits:set;",
      "flowbits:unset,a|b;", "flowbits:isset,a|;", "flowbits:unknown,key;", "flow:maybe;",
      "flowbits:noalert,unused;",
    ] {
    assert_true(rejects(s))
  }
}
