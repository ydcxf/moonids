///|
fn lookup_fixture() -> @moonids.Lookups {
  let tables = @moonids.Lookups::empty()
  tables.datasets["titles"] = data => {
    if data == b"unknown" {
      None
    } else {
      Some(data == b"atlas")
    }
  }
  tables.reputations["rank"] = data => {
    if data == b"atlas" {
      Some(42)
    } else {
      None
    }
  }
  tables
}

///|
fn lookup_event(data : Bytes) -> @moonids.Event {
  let p : @moonids.Packet = {
    protocol: Tcp,
    src_ip: "192.0.2.1",
    dest_ip: "192.0.2.2",
    src_port: Some(49152),
    dest_port: Some(8000),
    timestamp: "1",
    payload: b"opaque",
  }
  let event = p.decode()
  event.buffers["app.title"] = data
  event
}

///|
fn lookup_rule(body : String) -> String {
  "alert tcp any any -> any any (moonids.buffer:app.title; \{body} sid:1;)"
}

///|
test "read-only lookups use the entire selected buffer after transforms" {
  let rules = @moonids.load(
    lookup_rule(
      "to_lowercase; content:\"tl\"; dataset:isset,titles,type string; datarep:rank,>,41;",
    ),
    @moonids.Variables::empty(),
    lookups=lookup_fixture(),
  )
  guard rules.engine is Some(engine) else { fail("lookup rejected") }
  let e = lookup_event(b"ATLAS")
  let findings = engine.inspect_event(e)
  assert_eq(findings.length(), 1)
  assert_eq(findings[0].buffers, ["app.title|to_lowercase"])
  assert_eq(findings[0].alert.matches, [{ start: 1, end: 3, }])
  assert_eq(e.buffer("app.title"), Some(b"ATLAS"))
}

///|
test "a missing provider is unsupported and cannot satisfy a negative query" {
  let source = lookup_rule("dataset:isnotset,titles;")
  let vars = @moonids.Variables::empty()
  let report = @moonids.load(source, vars)
  assert_true(report.engine is None)
  assert_true(report.issues[0].level is Unsupported)
  let skipped = @moonids.load(source, vars, skip_unsupported=true)
  assert_eq(skipped.compiled_count, 0)
  assert_true(skipped.engine is Some(_))
}

///|
test "false, unknown and absent are different outcomes for an exclusion" {
  let rules = @moonids.load(
    lookup_rule("dataset:isnotset,titles;"),
    @moonids.Variables::empty(),
    lookups=lookup_fixture(),
  )
  guard rules.engine is Some(engine) else { fail("negative query rejected") }
  assert_eq(engine.inspect_event(lookup_event(b"map")).length(), 1)
  assert_true(engine.inspect_event(lookup_event(b"unknown")).is_empty())
  assert_true(engine.inspect_event(lookup_event(b"atlas")).is_empty())
  assert_true(engine.inspect(lookup_event(b"map").packet).is_empty())
}

///|
test "unrated inputs are not assigned a low score" {
  let rules = @moonids.load(
    lookup_rule("datarep:rank,<,43,type string;"),
    @moonids.Variables::empty(),
    lookups=lookup_fixture(),
  )
  guard rules.engine is Some(engine) else { fail("datarep rejected") }
  assert_eq(engine.inspect_event(lookup_event(b"atlas")).length(), 1)
  assert_true(engine.inspect_event(lookup_event(b"other")).is_empty())
}

///|
test "unconfigured mutation and file options are never executed" {
  for
    option in [
      "dataset:set,titles;", "dataset:unset,titles;", "dataset:isset,titles,load unknown;",
      "datarep:rank,>,1,state file;",
    ] {
    let rules = @moonids.load(
      lookup_rule(option),
      @moonids.Variables::empty(),
      lookups=lookup_fixture(),
    )
    assert_true(rules.engine is None)
    assert_true(rules.issues[0].level is Unsupported)
  }
}

///|
test "custom buffers cannot shadow a built-in or inject a transform" {
  for name in ["payload", "http.uri", "app.a|to_lowercase", "bad name", ""] {
    let rules = @moonids.load(
      "alert ip any any -> any any (moonids.buffer:\{name}; bsize:3; sid:1;)",
      @moonids.Variables::empty(),
    )
    assert_true(rules.engine is None)
  }
}

///|
test "malformed lookups still reject a ruleset when unsupported rules are skipped" {
  for
    option in [
      "datarep:rank,?,18;", "dataset:isset;", "dataset:missing,titles;", "dataset:isset,bad/table;",
      "datarep:rank,>,65536;",
    ] {
    let rules = @moonids.load(
      lookup_rule(option),
      @moonids.Variables::empty(),
      lookups=lookup_fixture(),
      skip_unsupported=true,
    )
    assert_true(rules.engine is None)
    assert_true(rules.issues[0].level is Error)
  }
}
