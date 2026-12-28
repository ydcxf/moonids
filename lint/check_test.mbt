///|
fn examine(options : String) -> @lint.Report {
  @lint.check(
    "alert tcp any any -> any any (\{options})",
    @rules.Variables::empty(),
  )
}

///|
test "duplicate SID refers to first declaration" {
  let source = "alert tcp any any -> any any (sid:3;)\nalert tcp any any -> any any (sid:3;)"
  let report = @lint.check(source, @rules.Variables::empty())
  assert_false(report.can_run(skip_unsupported=true))
  assert_eq(report.issues[1].location.line, 2)
  assert_eq(
    report.issues[1].message,
    "duplicate sid 3; first declared on line 1",
  )
}

///|
test "repeat SID keyword is an error" {
  assert_false(examine("sid:3; sid:4;").can_run())
}

///|
test "missing SID is an error" {
  assert_false(examine("msg:\"Example\";").can_run())
}

///|
test "zero SID is an error" {
  assert_false(examine("sid:0;").can_run())
}

///|
test "SID overflow is an error" {
  assert_false(examine("sid:4294967296;").can_run())
}

///|
test "modifier before content is an error" {
  let report = examine("sid:3; nocase; content:\"Hi\";")
  assert_false(report.can_run())
  assert_eq(report.issues[0].message, "'nocase' must follow content")
}

///|
test "repeated modifier is an error" {
  assert_false(examine("sid:3; content:\"Hi\"; depth:2; depth:3;").can_run())
}

///|
test "distance on a first literal uses buffer start" {
  assert_true(examine("sid:3; content:\"Hi\"; distance:0;").can_run())
}

///|
test "a fixed depth must fit the pattern length" {
  assert_false(examine("sid:3; content:\"Hi\"; depth:1;").can_run())
}

///|
test "within must fit the pattern length" {
  assert_false(
    examine("sid:3; content:\"Hi\"; content:\"there\"; within:4;").can_run(),
  )
}

///|
test "absolute and relative modifiers conflict" {
  assert_false(
    examine("sid:3; content:\"Hi\"; content:\"there\"; within:5; offset:2;").can_run(),
  )
}

///|
test "only one explicit fast pattern per rule" {
  assert_false(
    examine(
      "sid:3; content:\"Hi\"; fast_pattern; content:\"ok\"; fast_pattern;",
    ).can_run(),
  )
}

///|
test "no pattern produces a nonfatal warning" {
  let report = examine("sid:3;")
  assert_true(report.can_run())
  assert_true(report.issues[0].level is Warning)
}

///|
test "unsupported keywords can be skipped with an explicit option" {
  let report = examine("sid:3; file.magic; content:\"/demo\";")
  assert_false(report.can_run())
  assert_true(report.can_run(skip_unsupported=true))
  assert_eq(report.compiled.length(), 0)
  assert_true(report.issues[0].level is Unsupported)
}

///|
test "negated content is compiled and still warns about a missing anchor" {
  let report = examine("sid:3; content:!\"Hi\";")
  assert_true(report.can_run())
  assert_true(report.issues[0].level is Warning)
}

///|
test "inventory counts shared and unsupported features separately" {
  let source = "alert ssh $HOME_NET any -> any 80 (file.magic; content:\"/demo\"; sid:1;)\nalert tcp any any -> any any (content:!\"demo\"; lua:\"local\"; sid:2;)\ninvalid rule"
  let report = @lint.inventory(source)
  assert_eq(report.parsed_count, 2)
  assert_eq(report.syntax_errors.length(), 1)
  assert_eq(report.supported_keywords.get("sid"), Some(2))
  assert_eq(report.supported_keywords.get("content"), Some(2))
  assert_eq(report.unsupported_keywords.get("file.magic"), Some(1))
  assert_eq(report.unsupported_keywords.get("lua"), Some(1))
  assert_eq(report.unsupported_protocols.get("ssh"), Some(1))
  assert_eq(report.rules_using_unsupported_features, 2)
}

///|
test "unsupported regex and reassembly modes skip the whole signature" {
  for opts in ["pcre:\"/a/O\";", "flow:only_stream;", "byte_test:1,=,2,3,dce;"] {
    let r = examine("sid:8; content:\"demo\"; \{opts}")
    assert_true(r.issues[0].level is Unsupported)
    assert_true(r.can_run(skip_unsupported=true))
    assert_eq(r.compiled.length(), 0)
  }
}

///|
test "invalid PCRE remains fatal even when unsupported features can be skipped" {
  let r = examine("sid:8; pcre:\"/(/\";")
  assert_false(r.can_run(skip_unsupported=true))
  assert_true(r.issues[0].level is Error)
}

///|
test "coverage counts rules rather than keyword occurrences" {
  let input =
    #|alert tcp any any -> any any (content:"book"; sid:1;)
    #|alert tcp any any -> any any (sid:1;)
    #|alert tcp any any -> any any (sid:3; lua:"not-executed"; file.magic;)
    #|alert tcp $MISSING any -> any any (sid:4;)
    #|bad line
  let c = @lint.coverage(input, @rules.Variables::empty())
  assert_eq(c.inventory.parsed_count, 4)
  assert_eq(c.inventory.syntax_errors.length(), 1)
  assert_eq(c.compiled, 1)
  assert_eq(c.inventory.rules_using_unsupported_features, 1)
  assert_eq(c.rejected, 2)
}

///|
test "coverage compiles standalone no-content rules despite warnings" {
  let c = @lint.coverage(
    "alert ip any any -> any any (sid:9;)",
    @rules.Variables::empty(),
  )
  assert_eq(c.compiled, 1)
  assert_eq(c.rejected, 0)
}
